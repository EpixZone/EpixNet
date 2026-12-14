# Epix Channel: cryptographic protocol

**Status:** no outside cryptographer has reviewed this protocol. It is written
down here so that one can check the construction against the code, and so that
nobody relies on a claim that has not been checked.

**Scope:** the pairwise engine (`crates/epix-pairwise-engine`), which serves
1:1 threads and small groups by sealing one slot per recipient device, and the
record envelope around it (`crates/epix-envelope/src/multislot.rs`). The record
class of the pool is in `crates/epix-content/src/pool.rs`. The design reasons
are in [`channel-per-xite-pools.md`](channel-per-xite-pools.md), section 14;
the overview is [`channels.md`](channels.md).

There is one protocol version. A node reads and writes bundle version 4 and
handshake version 2 and nothing older.

---

## 1. Notation and primitives

| Symbol | Meaning |
|---|---|
| `a \| b` | byte concatenation |
| `x_le` | little-endian encoding of the integer `x` |
| `0^n` | `n` zero bytes |

Keys are 32 bytes unless stated. Code: `curve.rs`, `crypto.rs`, `pq.rs`,
`kemeleon.rs`.

- **X25519.** `DH(sk, pk)` is the Montgomery ladder with the usual clamping,
  `PUB(sk) = DH(sk, basepoint)`. An exchange whose output is all zeros (a
  public key of small order) is refused everywhere: in a bundle, in a
  handshake and in a ratchet step.
- **Elligator2** (`curve25519-elligator2`, `Randomized` form).
  `ELL_ENC(sk, t)` gives the 32-byte representative of `PUB(sk)` or fails (about
  half of all keys have none; the sender draws a new key). `ELL_DEC(r)` gives a
  public key for every 32-byte string.
- **ML-KEM-1024** (FIPS 203; crate `libcrux-ml-kem`, pinned to an exact
  version). Public key 1568 bytes, ciphertext 1568 bytes, shared secret 32
  bytes. It is always used together with X25519, never instead of it.
- **Kemeleon.** An encoding that makes an ML-KEM ciphertext indistinguishable
  from random bytes. The byte layout is ours and is frozen; section 5 points to
  its definition.
- **HKDF-SHA256.** `HKDF(salt, ikm, info, L)` is extract then expand.
- **HMAC-SHA256.** `MAC(key, data)`, 32 bytes.
- **AEAD.** ChaCha20-Poly1305 with a 16-byte tag.
  `SEAL(key, nonce, ad, pt)` and `OPEN(key, nonce, ad, ct)`.
- **ChaCha20** (RFC 8439) as a plain keystream, for the cell mask only.
- **SHA-256** for transcript hashes, **BLAKE3** for the hash that binds a slot
  to the record body.

Every label is an ASCII string that starts with `epix-channel/` and ends with
`/v2`, except the identity key label, which is `/v1` so that a name's identity
key did not change with this protocol.

---

## 2. Keys and the published bundle

Each channel identity on a device has a 32-byte **seed**, which the node
derives for the engine (`derive_consumer_seed("channel", auth address)`). The
node's master seed never reaches the engine.

- **Identity key.** `IK_priv = HKDF(salt = empty, ikm = seed,
  info = "epix-channel/ik/v1", 32)`. It is permanent and comes back when the
  device is restored from its seed.
- **Prekey generation.** One X25519 prekey `SPK` and one ML-KEM-1024 key `PQK`.
  A generation is made from 32 fresh random bytes `r`:

  ```
  out      = HKDF(salt = seed, ikm = r | pk_idx_le32, info = "epix-channel/prekey/v2", 96)
  SPK_priv = out[0..32]
  pq_seed  = out[32..96]          the ML-KEM seed d | z
  ```

  The seed is mixed in only as a hedge against a weak random source. Without
  `r`, which is stored with the generation and deleted with it, nothing can be
  computed again. So a stolen seed opens no thread opener, and a stolen device
  opens only the openers of the generations it still holds.
- **No one-time prekeys.** There is no server that could hand each one out
  once. Section 6 covers what replaces them: a generation that is deleted, and
  an opener that can be used only once.

**The bundle** (`bundle.rs`), one per device, stored in the directory xite
under the name's folder:

```json
{"v":4,"xid":"...","ik":"...","spk":"...","pqk":"<1568 bytes, base64>",
 "pk_idx":7,"exp":2986,"inst":"<16 bytes, base64>","auth":"...","auth_sig":"..."}
```

| Field | Meaning |
|---|---|
| `ik`, `spk`, `pqk` | the public keys above |
| `pk_idx` | counts the generations of this device; a restored device continues above the highest number it finds published |
| `exp` | the last week in which a sender may start a thread with this bundle |
| `inst` | 16 random bytes that stay the same across generations and change only when the device lost its sessions |
| `auth`, `auth_sig` | the linked address of the device and its signature |

A reader accepts a bundle only when all of this holds:

- It has exactly these 10 fields and `v` is 4.
- `ik` and `spk` are not points of small order, and `pqk` is a valid ML-KEM-1024
  key.
- `auth_sig` is a valid signature by `auth` over the line
  `epix-channel/bundle-auth/v2`, a newline, and the nine other fields as JSON,
  rebuilt field by field in sorted order. Neither the order of the stored JSON
  nor an added field can change what was signed.
- The chain says that `auth` is an active linked address of the name `xid`
  (a Merkle-verified xID lookup). A revoked device's bundle is dropped.

A sender starts a thread with a bundle only in a week up to its `exp`, and
only when `exp` is at most 17 weeks ahead of that week. A device so cannot
publish a generation that stays usable for years.

`bundle_hash = SHA-256(signed payload)` names the bundle, and with it the
generation, inside the handshake.

Rotation and deletion of generations are node behaviour and are described in
[`channels.md`](channels.md), "Key generations".

---

## 3. Handshake

A first contact from device A to device B in the channel with address `C`.
A has `seed_A` and its own `inst_A`; it read B's bundle. Code: `session.rs`,
`begin` (A) and `Receiver::probe` with `open_first` (B).

### 3.1 The first-contact tag

A draws a 32-byte X25519 secret `e` and a random byte `t`, and repeats both
until `ELL_ENC(e, t)` succeeds. The representative is the slot's `tag`. It
looks like 32 random bytes only while three things are random: the low 3 bits
of `e` (they choose one of 8 low-order points added to the public key), bit 0
of `t` (it chooses one of two representatives), and bits 6 and 7 of `t` (they
fill the two bits of byte 31 that the value never uses). The code passes all 32
bytes of `e` and the whole byte `t` from the operating system and clears none
of these bits.

### 3.2 Key schedule

```
DH1    = DH(IK_A, SPK_B)
DH2    = DH(e, IK_B)
DH3    = DH(e, SPK_B)
ctx    = SHA-256("epix-channel/ctx/v2" | C | bundle_hash_B)
(c,ss) = ML-KEM.Encaps(PQK_B)
mk     = HKDF(salt = tag, ikm = DH2, info = "epix-channel/fc-mask/v2", 32)
mask   = ChaCha20(key = mk, nonce = 0^12, from block 0), 1658 bytes
W      = Kemeleon(c) XOR mask
th1    = SHA-256(ctx | tag | W)
fc_key = HKDF(salt = th1, ikm = DH2 | DH3 | ss, info = "epix-channel/fc-hdr/v2", 32)
it_A   = SHA-256("epix-channel/inst/v2" | inst_A)[0..8]
th2    = SHA-256(th1 | IK_A | ratchet_pub_A | hs_ms_le64 | it_A | 0x02)
SK     = HKDF(salt = 0xFF^32, ikm = DH1 | DH2 | DH3 | ss | th2, info = "epix-channel/pqx3dh/v2", 32)
```

- `ss` enters both the header key and the session secret. The header names the
  sender, so a handshake that protected only the session secret would leave
  "who wrote to whom" to a later quantum computer.
- `DH3` enters the header key too. Without it the header would rest on ML-KEM
  alone against someone who later steals the seed, because `IK` never changes.
- `ctx` names the channel and the recipient's whole signed bundle. An opener
  works in one channel and under one generation, and a name cannot publish
  another name's keys as its own.
- `mk` is used for one cell, so the fixed nonce is sound.
- `ratchet_pub_A` is A's first ratchet key, made from fresh randomness.
- `hs_ms` is A's clock at the handshake. It only orders sessions (section 6).
- `it_A` is A's incarnation tag. `ctx` names B's incarnation through the bundle
  hash; `it_A` names A's, so B needs no bundle of A to compute `th2`.
- `0x02` is the handshake version. It is in the transcript and not on the wire.
- Each encapsulation attempt takes 64 fresh bytes from the operating system: 32
  for ML-KEM and a 32-byte seed for the Kemeleon encoder. About 57% of
  ciphertexts have an encoding. A rejected attempt starts again from a new
  encapsulation, and all of its randomness is wiped.

### 3.3 The responder

B has no cheap test for "is this slot a first contact for me". A test that
worked without `ss` would work for an attacker too. For each slot B does:

1. `E = ELL_DEC(tag)`, `DH2 = DH(IK_B, E)`. Stop if `DH2` is all zeros.
2. Unmask the cell with `DH2` and decode it to a ciphertext `c`. The decoder
   accepts every string.
3. For each generation B holds that covers the record's week:
   `DH3 = DH(SPK_B, E)`, `ss = ML-KEM.Decaps(c)`, then `th1` and `fc_key` as
   above, and `OPEN(fc_key, 0^12, th1, header block)`. A failure means "not for
   this generation".
4. From the header: `IK_A`, `ratchet_pub_A`, `hs_ms`, `it_A`. Then
   `DH1 = DH(SPK_B, IK_A)` (refused when `IK_A` is of small order), `th2`,
   `SK`, and the payload opens under the first message key with `th2` as
   associated data.

Steps 1 and 2 are done once per slot, step 3 once per slot and generation. A
record whose slots were all tried and did not open is marked, per identity,
and never probed again.

The handshake authenticates the sender implicitly: only the holder of `IK_A`
can compute `DH1`. Nothing is signed, so a message is deniable. The node binds
`IK_A` to a **name** separately: it must find `IK_A` in a published, verified
bundle of the name the body claims before it shows that name (section 6).

---

## 4. Sessions

After the handshake the Double Ratchet runs with header encryption and a
forward-secure tag chain per direction. Code: `session.rs`.

- Root step: `(rk', ck) = split(HKDF(salt = rk, ikm = dh_out, info = "epix-channel/rk/v2", 64))`.
- Chain step: `ck' = MAC(ck, 0x02)`, `mk = MAC(ck, 0x01)`.
- Message key: `(key, nonce) = split(HKDF(salt = mk, ikm = empty, info = "epix-channel/mk/v2", 44))`, 32 and 12 bytes.

**Start.** A: a fresh ratchet key pair, `dhr = SPK_B`,
`(rk, cks) = root(SK, DH(ratchet_priv_A, SPK_B))`. B: its ratchet key is the
prekey itself, `rk = SK`, no chains; reading the opener is B's first ratchet
step, which gives the same receiving chain and moves B to a fresh ratchet key.
From then on the session no longer depends on the prekey.

**Ratchet step** on a header with a new peer key: remember the old sending
count as `pn`, derive the receiving chain from `DH(own ratchet key, new peer
key)`, make a fresh ratchet key, derive the sending chain. A peer key of small
order is refused before any state changes.

**Tag chain.** Each direction has a chain key `tck`:

```
tck_a2b = HKDF(salt = SK, ikm = "a2b", info = "epix-channel/tck/v2", 32)
tck_b2a = HKDF(salt = SK, ikm = "b2a", info = "epix-channel/tck/v2", 32)
tag_i   = MAC(tck_i, "tag")       the slot's public tag
hk_i    = MAC(tck_i, "hdr")       the header key of that slot
tck_i+1 = MAC(tck_i, "chain")     then tck_i is dropped
```

A session registers its next 64 receive tags (`LOOKAHEAD`). Finding a slot for
a session is an exact lookup of its tag. A session's first slot uses the
Elligator2 tag of section 3 and not `tag_0`; the chain starts with the second
slot the initiator sends.

**Out of order.** Up to 64 skipped message keys and 64 skipped header keys are
kept per session (`MAX_SKIP`), oldest dropped first. A jump of more than 64 is
refused, and the record stays unopened. `LOOKAHEAD` equals `MAX_SKIP`, so a
record whose tag is registered can also be opened.

**Reserved.** An established header carries `kem_kind` (1 byte, 0) and
`kem_obj` (1568 bytes, zeros). They hold one ML-KEM-1024 key or ciphertext and
are reserved for a post-quantum ratchet, so that adding one later does not
change the record format. Today nothing reads them.

---

## 5. Wire layout

A send is one pool record, whatever number of devices it reaches:

```
ct      = 8 x 32-byte tags | 8 x 1888-byte slots | body_ct
body_ct = SEAL(K_msg, 0^12, empty, len_le32(json) | json | zeros)
```

`ct` is exactly one of the pool's pad buckets (20480, 40960 or 131072 bytes).
The body is padded inside the AEAD, so there is no clear length and no tail
that could be told from ciphertext. The fixed part is 15,360 bytes; the room
for the JSON is the bucket minus 15,380. `K_msg` is fresh for each record, so
the zero nonce is sound. The record's own `tag` field is a random value that
only places it in a shard; the detection tags are inside `ct`.

Every slot is 1888 bytes:

| Slot | Contents | Bytes |
|---|---|---|
| First contact | the masked cell `W` | 1658 |
| | `SEAL(fc_key, 0^12, th1, IK_A 32 \| ratchet key 32 \| hs_ms 8 \| it_A 8)` | 96 |
| | `SEAL(message key, th2, payload 118)` | 134 |
| Established | `SEAL(hk_i, nonce, tag, ratchet key 32 \| pn 4 \| ns 4 \| kem_kind 1 \| kem_obj 1568)` | 1625 |
| | `SEAL(message key, tag, payload 247)` | 263 |
| Dummy | random bytes with a random tag | 1888 |

The nonce of an established header is
`HKDF(salt = empty, ikm = tag, info = "epix-channel/est-hdr-nonce/v2", 12)`.
Each header key belongs to one tag index, so a key and a nonce never repeat
together. `fc_key` seals one header only.

The payload of a slot, 114 bytes used, the rest zeros:

| Bytes | Contents |
|---|---|
| 0 | version, 1 |
| 1 | kind: 0 a message, 1 a copy of the sender's own sent mail for a sibling device |
| 2 to 33 | `K_msg` |
| 34 to 65 | BLAKE3 of `body_ct` |
| 66 to 81 | conversation id |
| 82 to 113 | id of the original, on a sent copy; zeros otherwise |

A receiver checks the body hash before it opens the body, so a slot cannot be
moved to another record. The body JSON is
`{"f": sender name, "m": [members], "s": subject, "b": body, "t": sent_ms}`.

**The cell.** `W` before masking is the Kemeleon rejection encoding of the
ML-KEM ciphertext, 1658 bytes. Its exact bytes (integer in little-endian, 3
spare bits at the top of byte 1497 that are random on encode and ignored on
decode, the zero rule on the last 160 bytes, and how the encoder's seed is
expanded) are defined in
[`channel-per-xite-pools.md`](channel-per-xite-pools.md), section 14.5, and
pinned by the vectors in `crates/epix-pairwise-engine/tests/data`. The mask
alone hides the ciphertext only from someone who cannot compute `DH2`. The
encoding is what keeps a first-contact slot looking random to someone who
later gets a device's identity key.

A first-contact slot, an established slot and a dummy slot have the same width
and the same look. An observer cannot count the devices a send reaches, nor
tell a new thread from a reply.

---

## 6. Rules around the handshake

These are enforced by the node (`crates/epix-envelope/src/indexer.rs`,
`crates/epix-channel`), not by the engine.

- **An opener is used once.** Before a session from a first contact is stored,
  the opener is claimed in a ledger that lives outside the channel's own file
  (`private/channels/identity.db`). An opener seen again creates no second
  session, whatever happened to the channel's file in between.
- **Which generation.** A generation is tried only for records of the weeks it
  covers: from the week it was made to its `exp`, 17 weeks at most.
- **Handshake time.** An opener whose `hs_ms` is more than 48 hours ahead of
  its record's day is rejected.
- **Several sessions on one leg.** Both sides may open a thread at the same
  moment, and a device that lost its state opens again. A leg (one
  conversation, one local identity, one peer device) can so hold up to 4
  sessions. They are ranked by (`hs_ms`, initiator identity key). Both sides
  read both values from the handshake, so both rank alike and send on the
  highest. A lower session still receives; it is deleted when a higher one has
  been in use for 4 weeks and nothing more arrived on it.
- **Incarnations.** `inst` changes when a device lost its sessions. A peer
  that sees a new incarnation tag for a device stops sending on the sessions of
  the old one, and those are the first to go when a leg is full.
- **The sender's name.** The body carries the sender's name, and the handshake
  proves the sender's `IK_A`. The node shows the name only after it found
  `IK_A` in a verified bundle of that name. Until that bundle arrives the
  record is tried again later; a forgery, whose key never matches, is never
  shown.
- **Deleting a generation.** A generation's private half is deleted 2 weeks
  after its `exp`, when no record of its weeks is left unscanned, and 6 weeks
  after `exp` at the latest. From then on nobody, the device included, can open
  an opener that was sealed to it.

---

## 7. What is claimed

- **Content** is protected by `SK`, which needs `DH1`, `DH2`, `DH3` and `ss`.
  Someone who stores the pool today and breaks X25519 later still lacks `ss`.
  Someone who breaks ML-KEM alone still lacks the three exchanges.
- **Who wrote to whom** has the same protection: the first-contact header is
  under `fc_key`, which needs `DH2`, `DH3` and `ss`, and established headers
  are under keys that descend from `SK`.
- **Forward secrecy of a first message.** After the generation is deleted, the
  first message of a thread cannot be opened again, not with the seed and not
  with the device. Before that, a stolen device opens the openers of the
  generations it holds.
- **Forward secrecy in a session.** Chain keys and tag chain keys are advanced
  and dropped. A session's state is random and cannot be computed again from
  the seed.
- **Healing after a compromise.** The DH ratchet brings fresh X25519 secrets
  with every round trip. It brings no fresh post-quantum secret: see the
  limits below.
- **Deniability.** Nothing in a message is signed by the sender's identity.
  The pool record is signed by a throwaway key that is made for that record.
- **What an observer sees.** How many records a pool gets, on which day, and
  which of three sizes each has. Not the sender, the recipient, the thread, the
  number of devices, or whether a record opens a thread.

## 8. Limits

- **No outside review.** The construction, the Kemeleon code and the hybrid
  combiner are ours. Treat every claim above as a claim to be checked.
- **Authentication is not post-quantum.** A bundle is signed with a chain key
  (secp256k1). An attacker who has a quantum computer at the time of the attack
  can forge a bundle and take a name's place in new threads. Mail that was
  already sent stays protected. The signed payload is versioned so the
  signature scheme can change with the chain.
- **The ratchet is not post-quantum.** `ss` enters once, at the handshake. All
  later keys descend from `SK`, so they keep its protection against a recorded
  pool. But a session that was compromised once heals only through X25519; an
  attacker who took a session's state and later breaks X25519 can follow that
  session. The reserved header fields are where a post-quantum ratchet goes.
- **The tag chain does not heal.** It is separate from the DH ratchet. Someone
  who takes a session's tag chain key can recognise that direction's later
  records and read their headers, though not their content.
- **The seed.** A stolen seed gives the identity key. That lets the thief
  compute `DH2` for every opener ever sent to the device, which removes the
  mask. What is left is a Kemeleon cell that looks random, so the thief still
  cannot tell which records were openers, and cannot open them without the
  deleted generation.
- **A device that is offline too long.** An opener sealed to a generation that
  was deleted before the device scanned it is lost, and the recipient cannot
  tell the sender so. The 6 week limit after `exp` is the longest a device can
  be away without that risk.
- **Where a record came from.** Hiding a sender's network address is the job
  of the transport (Tor), not of this protocol.
- **The page.** The channel xite's own page code reads the decrypted mail. A
  user can read that code before using it.

---

## 9. Parameters

| Name | Value |
|---|---|
| Slots per record | 8 |
| Slot width | 1888 bytes |
| Kemeleon cell | 1658 bytes |
| Slot payload | 118 bytes (114 used) |
| Pad buckets | 20480, 40960, 131072 bytes |
| `LOOKAHEAD`, `MAX_SKIP` | 64 |
| Sessions per leg | 4 |
| A lower session is deleted after | 4 quiet weeks |
| `exp` at most | 17 weeks ahead |
| `hs_ms` at most | 48 hours ahead of the record's day |
| New generation | every 8 weeks, plus up to 7 days |
| Generation deleted | 2 weeks after `exp` when settled, 6 weeks at the latest |
| Generations kept | 4 |

Labels: `epix-channel/ik/v1`, and with `/v2`: `prekey`, `bundle-auth`, `inst`,
`ctx`, `fc-mask`, `fc-hdr`, `pqx3dh`, `rk`, `mk`, `tck`, `est-hdr-nonce`,
`kemeleon-rand`. MAC inputs: `"tag"`, `"hdr"`, `"chain"`, `0x01`, `0x02`.

## 10. Differences from Signal's PQXDH and Double Ratchet

1. No one-time prekeys and no last-resort key: one X25519 prekey and one
   ML-KEM key per generation, deleted together.
2. `ss` and `DH3` also key an encrypted first-contact header. Signal has no
   hidden header.
3. The ML-KEM ciphertext is Kemeleon-encoded and masked, and the sender's
   ephemeral key is sent as an Elligator2 representative, so that an opener
   looks like random bytes.
4. The transcript (`th1`, `th2`) binds the channel, the recipient's signed
   bundle, the sender's identity key, first ratchet key, handshake time and
   incarnation into `SK`.
5. `0xFF^32` is the HKDF salt of `SK`, not a prefix of the input.
6. A forward-secure tag chain per direction lets a recipient find its records
   in a replicated pool by exact lookup, and its keys encrypt the headers.
7. Nonces of established headers are derived from the public tag.
8. ML-KEM-1024, where PQXDH names Kyber-1024 as one of its options.

## 11. For a reviewer

- [ ] The hybrid combiner: `SK` and `fc_key` from the concatenation of the
      exchanges and `ss` under HKDF, with the transcript in the salt or input.
- [ ] `DH2` is used for the mask key, `fc_key` and `SK`, separated by label
      and salt.
- [ ] The three zero or derived nonces (`fc_key`, `K_msg`, the mask) rest on
      one-time keys. Confirm each key is used once.
- [ ] The Kemeleon encoder and decoder against the definition, and whether the
      rejection form with our byte order is sound.
- [ ] The Elligator2 tag: the three random-bit conditions of section 3.1.
- [ ] Whether a first-contact slot, an established slot and a dummy slot can be
      told apart by any public computation.
- [ ] Single use of an opener without one-time prekeys: the ledger and the
      deletion of generations.
- [ ] Constant-time behaviour of the exchanges, of decapsulation and of the
      big-number code in the encoder.

Test vectors and an interop test between two state machines are in
`crates/epix-pairwise-engine/tests/`.
