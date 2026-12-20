# Epix Channel: cryptographic protocol

**Review status.** See the [internal cryptographic review](channel-crypto-review.md)
and [executable models](../verification/ecx/README.md). No independent
cryptographer has reviewed this profile. The proofs cover specific abstract
properties and do not establish security equivalence to another messenger.

**Scope:** the pairwise engine (`crates/epix-pairwise-engine`), which serves
1:1 threads and small groups by sealing one slot per recipient device, and the
record envelope around it (`crates/epix-envelope/src/multislot.rs`). The record
class of the pool is in `crates/epix-content/src/pool.rs`. The design reasons
are in [`channel-per-xite-pools.md`](channel-per-xite-pools.md), section 14;
the overview is [`channels.md`](channels.md).

A device publishes a version 6 bundle with two signatures. The ECX
handshake (3), encrypted payload (2), and stored session format stay
unchanged. Versions through 5 cannot authenticate a current bundle. The
linked review and symbolic models cover the previous bundle version.
See [upgrade notes](channels.md#upgrading-device-signatures) and the
[post-quantum migration plan](pqc-migration.md).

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
- **Kemeleon.** A rejection encoding intended to make an ML-KEM ciphertext
  look random. Section 5 links the frozen ECX byte layout. Distribution tests
  give empirical evidence only.
- **HKDF-SHA256.** `HKDF(salt, ikm, info, L)` is extract then expand.
- **HMAC-SHA256.** `MAC(key, data)`, 32 bytes.
- **AEAD.** ChaCha20-Poly1305 with a 16-byte tag.
  `SEAL(key, nonce, ad, pt)` and `OPEN(key, nonce, ad, ct)`.
- **ChaCha20** (RFC 8439) as a plain keystream, for the cell mask only.
- **SHA-256** for transcript hashes, **BLAKE3** for the hash that binds a slot
  to the record body.

The key schedule below gives the exact ASCII labels. The identity key
continues to use its original label so the device keeps its identity.

---

## 2. Keys and the published bundle

Each channel identity on a device has a 32-byte **seed**, which the node
derives for the engine (`derive_consumer_seed("channel", auth address)`). The
node's master seed never reaches the engine.

- **Identity key.** `IK_priv = HKDF(salt = empty, ikm = seed,
  info = "epix-channel/ik/v1", 32)`. It is permanent and comes back when the
  device is restored from its seed.
- **Signing key.** A separate 32-byte seed for deterministic, pure
  [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) is
  `HKDF(empty, seed, "epix-channel/bundle-signing/ml-dsa-65/v1", 32)`.
  Use the empty ML-DSA context. The node regenerates this key locally.
  Rotating the encryption prekeys leaves the signing key unchanged.
- **Prekey generation.** One X25519 prekey `SPK` and one ML-KEM-1024 key `PQK`.
  A generation is made from 32 fresh random bytes `r`:

  ```
  out      = HKDF(salt = seed, ikm = r | pk_idx_le32, info = "epix-channel/prekey/v2", 96)
  SPK_priv = out[0..32]
  pq_seed  = out[32..96]          the ML-KEM seed d | z
  ```

  The seed is mixed in as a hedge against a weak random source. The device
  stores `r` with the generation. If `r` was unpredictable and all copies of
  it and the derived private keys are erased, the seed alone should not
  reconstruct that generation. A copied prekey database changes this premise.
- **No one-time prekeys.** There is no server that could hand each one out
  once. Section 6 covers what replaces them: a generation that is deleted, and
  an opener that can be used only once.

**The bundle** (`bundle.rs`), one per device, stored in the directory xite
under the name's folder:

```json
{"v":6,"xid":"...","ik":"...","spk":"...","pqk":"<1568 bytes, base64>",
 "pk_idx":7,"exp":2986,"inst":"<16 bytes, base64>","auth":"...","auth_sig":"...",
 "dsa_pk":"<1952 bytes, base64>","dsa_sig":"<3309 bytes, base64>"}
```

| Field | Meaning |
|---|---|
| `ik`, `spk`, `pqk` | the public keys above |
| `pk_idx` | counts the generations of this device; a restored device continues above the highest number it finds published |
| `exp` | the last week in which a sender may start a thread with this bundle |
| `inst` | 16 random bytes that stay the same across generations and change only when the device lost its sessions |
| `auth`, `auth_sig` | the linked address and its canonical recoverable secp256k1 signature |
| `dsa_pk`, `dsa_sig` | ML-DSA-65 public key and signature, standard padded base64 |

The verifier accepts exactly these 12 fields, with `v` equal to 6. Both
signatures cover the same bytes. Start with the ASCII string
`epix-channel/bundle-auth/v4`, append one LF, then append the compact UTF-8
JSON for the ten non-signature fields in this order.

```text
auth, dsa_pk, exp, ik, inst, pk_idx, pqk, spk, v, xid
```

The engine reconstructs the payload from typed fields. It verifies
`auth_sig` using EpixNet's existing Keccak signing convention and `dsa_sig`
over the payload itself. It checks fixed lengths, rejects small-order
`ik` and `spk`, and validates the ML-KEM-1024 public key. A missing or
invalid signature rejects the entire bundle.

The directory loader binds the signed name and device address to the
directory and slot. On first use of a remote device it requires an active
address in a finalized xID snapshot and a currently usable generation.
Conflicting first-use claims for the same address or identity key are
rejected. The local node can bind its own keys directly when signing.
The shared identity database records the permanent IK and SHA-256 of the
raw ML-DSA public key under the canonical xID and linked address. An IK
can belong to only one linked address of a name. Every subsequent bundle
must match both pinned values, including when the directory advertises
a higher generation. An unavailable resolver cannot enroll a new key.
Known revocations take precedence over pins.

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
th2    = SHA-256(th1 | IK_A | ratchet_pub_A | hs_ms_le64 | it_A | 0x03)
SK     = HKDF(salt = 0xFF^32, ikm = DH1 | DH2 | DH3 | ss | th2, info = "epix-channel/pqx3dh/v3", 32)
```

- `ss` enters both the header key and the session secret. This protects the
  encrypted sender field against later disclosure of the DH secrets under
  the hybrid construction's assumptions. Traffic analysis is a separate risk.
- `DH3` enters the header key too. Without it the header would rest on ML-KEM
  alone against someone who later steals the seed, because `IK` never changes.
- `ctx` names the channel and the recipient's whole signed bundle. An opener
  binds to those values. The directory still has to authenticate the
  association between the name and the keys.
- `mk` is used for one cell, so the fixed nonce is sound.
- `ratchet_pub_A` is A's first ratchet key, made from fresh randomness.
- `hs_ms` is A's clock at the handshake. It only orders sessions (section 6).
- `it_A` is A's incarnation tag. `ctx` names B's incarnation through the bundle
  hash; `it_A` names A's, so B needs no bundle of A to compute `th2`.
- `0x03` is the handshake version. It is in the transcript and not on the wire.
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

The handshake uses `DH1` for implicit sender authentication. With honest,
uncompromised keys, A and B can compute this value using their respective
private keys. The payload has no identity signature. The node binds
`IK_A` to a **name** separately: it must find `IK_A` in a published, verified
bundle of the name the body claims before it shows that name (section 6).

---

## 4. Sessions

The ECX Triple Ratchet follows [Signal's specification, sections 5–7](https://signal.org/docs/specifications/doubleratchet/)
and [ML-KEM Braid, section 2](https://signal.org/docs/specifications/mlkembraid/).
ECX has its own wire format, with ML-KEM-1024, one chunk per component,
encrypted headers, extra routing keys and an opener with no Braid frame.
See `session.rs`, `triple.rs` and `braid.rs`.

### 4.1 Initialization and message keys

HKDF arguments are salt, input key material, info and output length.
Split outputs into consecutive 32-byte keys and a 12-byte nonce where shown.

```
EC | BA | PQ = HKDF(empty, SK, "epix-channel/triple-init/v1", 96)
SPQR = "epix-channel/spqr/v1 "
RK | A_ck | A_tck | B_ck | B_tck = HKDF(empty, PQ, SPQR | "Chain Start", 160)
```

A sends on A's chains and receives on B's. B does the reverse. The opener
consumes A's first symmetric keys, including a routing step, but uses the
Elligator2 representative as its tag. Both sides initialize Braid from `BA`.
B makes the first offer on its first established send.

The X25519 Double Ratchet starts with root `EC`. A performs a root step
against B's prekey using the fresh ratchet pair in the opener. B starts
on its prekey and performs a DH ratchet when it reads the opener. On each
new peer key, save the previous sending count, derive a receiving chain,
generate a new local key pair and derive a sending chain. Reject zero DH
outputs. The parallel symmetric chains advance once per slot.

```
ec_root' | ec_ck = HKDF(ec_root, dh, "epix-channel/rk/v2", 64)
ec_ck' | ec_mk   = MAC(ec_ck, 0x02) | MAC(ec_ck, 0x01)
pq_ck' | pq_mk   = HKDF(empty, pq_ck, SPQR | "Chain Step", 64)
mk               = HKDF(pq_mk, ec_mk, "epix-channel/triple-hybrid/v1", 32)
key | nonce      = HKDF(mk, empty, "epix-channel/mk/v2", 44)
tag | hk | tck'  = MAC(tck, "tag") | MAC(tck, "hdr") | MAC(tck, "chain")
```

The ECX chain step uses its own label. Each step replaces the prior key.
Neither ratchet takes the combined message key as input.

### 4.2 Sparse exchange and recovery

Wire epoch `e` starts at 1. A frame for `e` travels under symmetric epoch
`e − 1`. The Braid protocol identifier is
`EpixNet-ECX-Braid-v1_MLKEM1024_HMAC-SHA256`. The incremental API produces
the same key and assembled ciphertext as ordinary ML-KEM-1024. Unused bytes
in the fixed 1568-byte component field must be zero.

| Kind | Component | Used bytes |
|---|---|---:|
| 0 | waiting or acknowledging the new epoch | 0 |
| 1 | public key header and authenticator | 96 |
| 5 | first ciphertext part | 1408 |
| 3 | public key vector acknowledging the complete first part | 1536 |
| 6 | final ciphertext part and authenticator | 192 |

The encapsulator emits key `e` when it first sends kind 5. The other side
emits it after verifying kind 6. Each side expands this output exactly once.

```
RK' | A_ck | A_tck | B_ck | B_tck = HKDF(RK, output, SPQR | "Chain Add Epoch", 160)
```

The encapsulator pre-registers the next receive window while still sending
under the old keys. The decapsulator sends kind 0 in wire epoch `e + 1`.
Receipt of this acknowledgement lets the encapsulator switch sending keys
and make the next offer. Roles alternate. Repeated sends retransmit the
current component under fresh message keys. Stale authenticated frames
can deliver skipped mail without moving Braid backwards. Invalid padding,
unexpected transitions, key validation failures and authentication failures
discard the trial state.

### 4.3 Ordering and storage

Each direction counts messages from zero in each symmetric epoch. The
encrypted header carries the previous epoch's final sending count. On
transition, keep only the individual skipped keys up to that count and
discard the old receiving chain. The private index contains the next 64
tags of each receivable chain and up to 64 skipped tags in total. The full
tag distinguishes equal counter values in different epochs. At receive
epoch `n`, retire skipped key pairs from epochs older than `n − 1`. Messages
delayed beyond these limits may be unreadable.

If all 64 expected records are missing, later tags on the same chain
remain undiscoverable until a record in the window arrives. A known tag
in the next epoch can bridge up to 64 missing records in the preceding
epoch. A larger gap requires an earlier delivery before retrying that
transition. Permanent loss can require a fresh session.

The payload authenticates the complete encrypted header and public tag.
Only an authenticated slot can advance Braid. A transaction checks the
stored session against the state used to seal or open, installs the new
state and replacement tags, and records the outbox entry or processed mark.
A retry reuses the committed ciphertext. A losing local trial must stay
private. Before using or saving a serialized session, the engine checks
role and opener consistency, component lengths, active and staged epoch
indices, and skipped-key counts, bounds and ordering. These checks cannot
detect a consistent rollback. A restored or forked live session can repeat
keys and nonces. Recovery requires a fresh incarnation.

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
| Established | `SEAL(hk_i, nonce, tag, DH 32 \| pn 4 \| ns 4 \| kind 1 \| e 8 \| n 4 \| previous 4 \| component 1568)` | 1641 |
| | `SEAL(message key, message nonce, tag \| sealed header, padded payload 231)` | 247 |
| Dummy | random bytes with a random tag | 1888 |

The DH counters are little-endian. Wire epoch, PQ counter and previous
PQ sending count are big-endian. The nonce of an established header is
`HKDF(salt = empty, ikm = tag, info = "epix-channel/est-hdr-nonce/v2", 12)`.
Each header key belongs to one tag index. Publication of a single encrypted
slot at that index depends on atomic commit and nonforking state.
`fc_key` seals one opener header.

Ordinary mail and sent copies use 114 payload bytes and zero padding.

| Bytes | Contents |
|---|---|
| 0 | version, 2 |
| 1 | kind: 0 a message, 1 a copy of the sender's own sent mail for a sibling device |
| 2 to 33 | `K_msg` |
| 34 to 65 | BLAKE3 of `body_ct` |
| 66 to 81 | conversation id |
| 82 to 113 | id of the original, on a sent copy; zeros otherwise |

A receiver checks the body hash before it opens the body, so a slot cannot be
moved to another record. The body JSON is
`{"f": sender name, "m": [members], "s": subject, "b": body, "t": sent_ms}`.

**Automatic controls.** Kind 2 is valid only on an established session.
Byte 2 gives the remaining reply budget (0–9), bytes 3 through 34 hold
BLAKE3 of a random cover body, and the rest are zero. The envelope uses
the same smallest bucket, one real slot, seven dummies and ordinary proof
and signing rules. Each reply decrements the budget. An ordinary send
supersedes a queued request for a reply on that session. See
[the scheduling rules](channels.md#automatic-ratchet-replies).

**The cell.** `W` before masking is the Kemeleon rejection encoding of the
ML-KEM ciphertext, 1658 bytes. Its exact bytes (integer in little-endian, 3
spare bits at the top of byte 1497 that are random on encode and ignored on
decode, the zero rule on the last 160 bytes, and how the encoder's seed is
expanded) are defined in
[`channel-per-xite-pools.md`](channel-per-xite-pools.md), section 14.5, and
pinned by the vectors in `crates/epix-pairwise-engine/tests/data`. The mask
alone hides the ciphertext only from someone who cannot compute `DH2`. Protection
against identifying an opener after identity-key disclosure also depends
on the encoding.

A first-contact slot, an established slot and a dummy slot have the same
width. Concealing how many devices a send reaches and whether it opens a
thread also requires that observers cannot distinguish these encodings.
The symbolic models do not verify this property.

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
  after `exp` at the latest. This is a logical deletion. Backups, storage
  snapshots and old device images may retain the private keys.

---

## 7. What is claimed

- **Content.** The opening key schedule uses `DH1`, `DH2`, `DH3` and `ss`.
  In the symbolic disclosure experiments the recorded body remains secret
  after disclosure of either the classical secrets or the ML-KEM private
  key. Disclosure of both exposes it.
- **Header confidentiality.** The first-contact header key combines `DH2`,
  `DH3` and `ss`. Established headers use keys from the routing chain.
  The experiments protect a fresh secret field. They do not prove that an
  observer cannot link a sender to a recipient.
- **Forward secrecy of a first message.** A copied device can expose openers
  for generations it still holds. Protection after deletion requires
  effective erasure of the generation secrets, no prior leak and no other
  readable copy of the message or its keys.
- **Forward secrecy in a session.** Chain keys and tag chain keys are advanced
  and dropped. A session's state is random and cannot be computed again from
  the seed.
- **Recovery from a snapshot.** The DH ratchet introduces fresh classical
  secrets. When a Braid exchange uses fresh secret material from both peers
  after the compromise, subsequent epochs also refresh the post-quantum
  message, tag and header chains. An in-flight exchange can still depend on
  stolen randomness. Recovery requires bidirectional delivery and secure
  deletion of old state. It has no fixed time bound.
- **Signatures.** A throwaway key signs the pool record. The message has no
  sender identity signature. This alone does not prove deniability.
- **Observability.** The pool exposes record counts, days and size buckets.
  The wire format omits explicit party, thread and device-count fields.
  Timing and transport information can still link activity.

## 8. Limits

- **No outside review.** The construction, the Kemeleon code and the hybrid
  combiner are ours. Treat every claim above as a claim to be checked.
- **Scope of hybrid authentication.** Device bundle signatures provide
  continuity after first use. EpixChain still authorizes addresses using
  classical keys. First enrollment, additional linked addresses, recovery
  after losing pins and name ownership depend on that trust. The opener
  still uses X25519 for implicit sender authentication. The bundle
  signature does not prove that a message sender holds the signing key.
  This release makes no claim of end-to-end post-quantum authentication.
- **Ongoing compromise.** A persistent attacker, an active impersonator,
  compromised randomness, rollback of a device image or indefinite packet
  loss can prevent recovery. Access to local mail or backups is outside
  the transport guarantee. Each device leg must recover independently.
- **Metadata.** An observer with a copied routing chain can track messages
  and open headers until a fresh PQ epoch takes effect. Control traffic
  adds records. An authenticated peer can infer that a device processed
  traffic even though replies say nothing about a human reading mail.
- **The seed.** A stolen seed gives the identity key. This lets an observer
  compute `DH2` and remove the mask from an opener. Hiding which records
  were openers then depends on the encodings being indistinguishable from
  random bytes and on the absence of identifying side information. Neither
  condition has been proved.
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

## 10. Differences from Signal's protocols

1. No one-time prekeys and no last-resort key: one X25519 prekey and one
   ML-KEM key per generation, deleted together.
2. ECX includes `ss` and `DH3` in a separate key for the encrypted
   first-contact header.
3. The ML-KEM ciphertext is Kemeleon-encoded and masked, and the sender's
   ephemeral key is sent as an Elligator2 representative. These encodings
   aim to conceal the opening exchange.
4. The transcript (`th1`, `th2`) binds the channel, the recipient's signed
   bundle, the sender's identity key, first ratchet key, handshake time and
   incarnation into `SK`.
5. `0xFF^32` is the HKDF salt of `SK`, not a prefix of the input.
6. A forward-secure tag chain per direction lets a recipient find its records
   in a replicated pool by exact lookup, and its keys encrypt the headers.
7. Nonces of established headers are derived from the public tag.
8. ML-KEM-1024, where PQXDH names Kyber-1024 as one of its options.
9. This ECX profile encrypts a whole Braid component in each established
   slot and derives extra per-epoch routing keys. It has its own KDF labels,
   framing, padding, replay ledger, control policy and AEAD.

## 11. For a reviewer

The [model inventory](../verification/ecx/README.md) separates symbolic
secrecy and authentication, inductive state invariants and implementation
tests. The [Rust Braid model](../crates/epix-pairwise-engine/src/tests/braid_model.rs)
covers four epochs of ideal authenticated components. Its companion test
compares the real transitions against the bounded model. The following
questions remain open for independent review.

- [ ] Review key separation, Braid authentication, the complete header
      binding, epoch changes, delayed delivery and skipped-key expiry.
- [ ] Check crash consistency, nonce reuse under rollback, traffic
      amplification, cover traffic and the limits of device authentication.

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
