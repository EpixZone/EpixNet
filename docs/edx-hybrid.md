# EDX2 hybrid peer links

EDX2 is a coordinated upgrade. Both endpoints must run the new protocol,
including overlay and mesh peers. The first four bytes are `EDX2`. A peer
sending `EDX1` or an earlier Noise handshake is refused. The dialer never
retries a classical suite. This changes the connection protocol only. Existing
`epix1…` Xite addresses, signed files, peer network addresses and local
`edx-node.key` files stay in place.

## Wire format

- **Peer links** use `Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_BLAKE2s`.
  The three empty-payload handshake messages are exactly 1,600, 1,680 and
  64 bytes. Each has a two-byte little-endian length prefix, checked before
  the body is read. The encrypted stream carries the existing multiplexed
  frames. This also runs inside Tor, I2P and Reticulum streams.
  On first contact the dialer waits for the EDX2 echo before sending the
  opener. When reconnecting on the control lane to a recently authenticated
  onion address and port, it can flush the marker and public opener together.
  It checks the echo before reading the reply. The acceptor still echoes
  immediately. Both paths require a fresh session and verified Hello before
  any Xite request. I2P retains its normal marker exchange.
  On a combined redial the 66-byte finish can share a transport flush
  with the encrypted Hello. Standalone handshakes flush immediately.
- **EVX Connect** uses a separate end-to-end
  `Noise_NNhfs_25519+MLKEM1024_ChaChaPoly_BLAKE2s` session. The target address
  is the prologue. The 1,600-byte preflight and 1,632-byte response are
  carried by EDX. The response includes a target proof after the handshake
  bytes. Only after verification does the initiator send its address, proof
  and at most 2,800 bytes of application data inside the encrypted request.
  A legacy source starts with its 43-byte ASCII address. For a native
  source, byte `0x01` precedes its 63-byte ASCII address inside the encrypted
  request. A response carries at most 2,800 encrypted application bytes plus
  its tag. Both nodes need the new reader to exchange native Xite requests.
- [The adapter](../crates/epix-edx/src/noise_kem.rs) uses snow's HFS state
  machine and RustCrypto ML-KEM-1024. The only KEM dispatch slot provided
  by this version of snow is named Kyber1024. The custom resolver uses
  standardized ML-KEM-1024 and specifies its actual name for the transcript.
  Draft Kyber peers are incompatible. This EDX profile requires independent
  review before a general rollout.

## Authentication

Each [possession proof](../crates/epix-edx/src/proof.rs) concatenates a
compact secp256k1 signature, ML-DSA-65 public key and ML-DSA-65 signature,
all in padded Base64. Their lengths are 88, 2,604 and 4,412 ASCII bytes.
Both signatures cover the proof context, address, ML-DSA key and
challenge. Hello binds the session transcript, caller or responder role,
network, capability bits and release version. EVX Connect binds the
end-to-end transcript and role. EVX Ping binds the target and fresh nonce.

First contact sends the original 7,104-byte text Hello. Peers that sign
`BINARY_HELLO` (bit 9) can also exchange the same three fields in
[binary](../crates/epix-edx/src/proof/binary_hello.rs). The fields are
65, 1,952 and 3,309 bytes in the same order. When both sides also sign
`COMPACT_HELLO` (bit 11), a text Hello gets a binary HelloAck on a Noise
link. Older peers continue to receive a text response to a text Hello.

| Negotiated encoding | Hello proof bytes | HelloAck proof bytes |
| --- | ---: | ---: |
| Text | 7,104 | 7,104 |
| First contact with both bits | 7,104 | 5,326 |
| Returning with binary only | 5,326 | 5,326 |
| Returning with both bits and the same public key | 5,358 | 3,374 |
| Returning with both bits and a changed public key | 5,358 | 5,326 |

The dialer remembers up to 2,048 authenticated control endpoints in the
link pool, keyed by exact onion or I2P address and port. Each in-memory
hint expires after ten minutes and contains the signed capabilities and,
when negotiated, the responder's public ML-DSA key. Opening a replacement
stream consumes the hint. Only successful authentication supplies a new
one. A failed attempt leaves the next dial on the first-contact path.

With both bits and a previous key, the dialer appends a 32-byte tag to
the encrypted binary Hello. It uses BLAKE3 derive-key mode with context
`EpixNet EDX2 HelloAck key hint v1`, taking the new 32-byte Noise handshake
hash followed by the raw 1,952-byte public key. After verifying the caller,
the responder compares the tag with the one for its current key. A match
lets it omit just the public key from its proof. Otherwise it includes
the current key in the same response.

Both signatures are fresh on every connection. The dialer accepts a
short reply only after sending a tag and restores the omitted key before
verification. Both sides reconstruct the padded fields and verify the
full proof against this session's transcript, role, capabilities and
version. No session secrets, signatures or authorizations are reused.
EVX proofs are unchanged.

The node derives an independent ML-DSA signing seed from its master secret
for each routing identity. Overlay and direct handshakes use different
identities. Peer credit and lane matching use the compressed node public key
together with a BLAKE2s digest of the verified ML-DSA key. Replacing either
key produces a different peer for accounting. This is a self-authenticated
peer identifier. It does not certify who owns the endpoint.

EVX Ping and Connect check the ML-DSA key against enrolled Xite roots,
including registrations under a `.epix` alias. Conflicting pins fail closed.
A publisher serving an enrolled Xite needs both the owner key and the
original publisher seed. For a native Xite, the verifier recovers the
compressed secp256k1 key from the Keccak-signed proof, checks that its
combination with the ML-DSA key gives the requested Xite address and verifies
the ML-DSA signature. Both keys are authenticated even during discovery
without a local copy. For legacy Xites with no enrolled root, the classical
address still anchors first use. Node Hello proofs and legacy Xites keep
the existing double-SHA-256 signing format. Discovery by itself does not
enroll a Xite or write a lasting pin.
Overlay routing, underlying radio protocols and EpixChain ownership have
separate trust requirements.

## Conditional root checks

When both authenticated peers advertise `CONDITIONAL_ROOT` (bit 10), a
reader with a verified local root can use `CheckRoot` (request 18).
The request carries the Xite address, a fresh 32-byte random nonce and a
32-byte check. Older peers, missing roots and child manifests use
`GetSigned`.

Both sides use BLAKE3 derive-key mode with context `EpixNet EDX2 CheckRoot v1`.
The input in order is the nonce, the address length in bytes as a
little-endian u64, the UTF-8 address and the exact signed file bytes.
The first 32 output bytes form the check. The next 32 form the reply.

The server reads the root under the same serving rules as `GetSigned`.
On a match it sends one terminal `RootMatch` (response 14). The reader
accepts only the expected reply to this request. On a difference the
server streams the full signed root in the same exchange. The reader
applies the usual byte limits, signer checks and file verification.

A match registers interest on the authenticated connection so the peer
can push updates back. It only answers for that peer. Other peers may
have newer roots, and child manifests and merge records can change
independently of the root.

Within each network's sample, the reader checks reusable control links
first and keeps the discovery slot for a new source. A successful
`RootMatch` keeps the return path eligible for up to 360 seconds so a
five-minute check can reuse it. Pool limits, eviction and connection
closure still apply. Other accepted links keep the usual 300-second idle
deadline. No extra keepalive messages are required.

## Publisher confirmation for optional files

A replica can answer `CheckRoot` with a cached copy. Before sharing optional
files, a replica requests `RootFreshness` (request 19) from peers that
answered the root check. Both endpoints must advertise `ROOT_FRESHNESS`
(bit 13). Older peers can still exchange signed manifests.

The request contains the canonical Xite address and a new 32-byte random
nonce. Only a serving owner with the matching signing credentials answers.
The owner reads its verified `content.json` and computes the BLAKE3 digest
of the exact signed bytes. The requester cannot supply a digest to sign.

One terminal `Payload` frame contains the standard dual-signature possession
proof. The challenge consists of four lines joined by LF without a final LF.

1. `EpixNet/EDX/ROOT-FRESHNESS/v1`
2. The canonical Xite address
3. The nonce in lowercase hexadecimal
4. The signed root digest in lowercase hexadecimal

The receiver verifies the proof against its own accepted root and publisher
keys. A changed root, different registration or closed connection invalidates
the confirmation. It expires 60 seconds after the challenge began even if
the connection appears open. Active requests can trigger renewal during
the final 20 seconds. The node never saves confirmations to disk.

## EVX activation

For program execution, verified inspection of a complete Xite also records
the SHA-256 fingerprint of the raw ML-DSA-65 public key in the private EVX
database. This pin survives grant revocation and replacement of local Xite
files. The service checks it again before admitting a program, including
one-shot and background runs. A missing or different key blocks admission.
There is no automatic key rotation. Retain the original user master seed
from which the publisher seed was derived.

Opening the EVX database upgrades its schema from 13 to 14 and preserves
existing grants. Older versions refuse the upgraded database. Legacy Xites
remain usable until enrollment. The standalone Ed25519 envelope API is
separate from the Xite root activation path and remains classical.
