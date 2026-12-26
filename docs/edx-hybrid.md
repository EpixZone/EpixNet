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
  any Xite request. The hint is local to the link pool, expires after ten
  minutes, and carries only the endpoint and time.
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

First contact uses the original 7,104-byte text proof. A verified peer
can advertise `BINARY_HELLO` (bit 9). If both peers support it, the
replacement of a still-pooled onion control link can send the same three fields in
[binary](../crates/epix-edx/src/proof/binary_hello.rs). Their fixed lengths
are 65, 1,952 and 3,309 bytes in the same order. A 5,326-byte Hello
proof requests that exact encoding for HelloAck. A text Hello always
gets a text response. No other EDX messages or EVX proofs change.

Both sides restore the three padded Base64 fields before the existing
identity checks. Both still sign their capabilities and fresh transcript.
Missing support or a malformed binary exchange fails the connection.
Opening the replacement stream consumes the hint, so a subsequent dial
after a failed exchange starts with the original format.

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
