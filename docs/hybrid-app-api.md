# Hybrid credentials for Xites

EpixFrame exposes these commands to any Xite through its own wrapper. Pass
one object per call. The node checks the accepted canonical root and scopes
keys to the current local user and linked identity. Credentials cannot be
requested through `as` or a public gateway. Private keys stay on the node.
These commands supplement the existing classical APIs. Callers requiring
hybrid protection should fail if a peer lacks the command or its credential.

## Signing and verification

Select a linked xID for the Xite before using `hybridSign`, `cryptHybridSign`,
`hybridRecipient` or `hybridDecrypt`. Publisher challenges use the enrolled
owner directly. For offline identities without an xID, use
[local profiles](local-profiles.md).

Use `hybridSign` with a `purpose` and `message`. The wrapper asks the user to
confirm the exact challenge and origin. Choose a purpose of 1–64 ASCII
letters, digits or `_.-/` and a nonempty UTF-8 message up to 4,096 bytes.
For authentication, issue a fresh unpredictable challenge, check its expiry
and consume it once. Use `siteSignHybridMessage` for a publisher challenge.
It requires ADMIN and the [enrolled owner's keys](hybrid-publishing.md).
New Xites and clones are enrolled at creation. The classical
`siteSignMessage` command is available only for legacy Xite addresses.
Applications that accept ownership claims must handle the full
63-character native address and verify the hybrid proof.

Both return a `proof` and a lowercase hex `fingerprint` of the raw ML-DSA-65
public key under SHA-256. Compare the first fingerprint through a trusted
channel or provision it through a signed directory. Keep it with the
expected signer and Xite, and reject changes until independently verified.
For a native publisher you can obtain this fingerprint by hashing the
decoded `epix_publisher.ml_dsa_65` key from a root verified against the
expected Xite address. Never copy the expected fingerprint from the reply
being checked.

```js
frame.cmd("hybridVerify", {
  signer: expectedAddress,
  expected_fingerprint: trustedPin,
  role: "identity",
  purpose: "login",
  message: challenge,
  proof: reply.proof
}, result => {
  if (result === true) acceptChallenge();
});
```

The verifier checks secp256k1 and ML-DSA-65 over a common versioned
transcript binding the signing role, Xite, address, purpose, key and message.
For a publisher use role `publisher` and its canonical Xite address as
`signer`. Use the local operator CLI for unattended signing, with the same
data folder as the Xite. Verify with independently supplied trusted values.

```sh
epix-server cryptHybridSign "$XITE" login "$CHALLENGE" > proof.json
epix-server cryptHybridVerify "$XITE" "$SIGNER" identity login "$CHALLENGE" "$PIN" proof.json
epix-server siteSignHybridMessage "$XITE" listing "$CHALLENGE" > owner.json
epix-server cryptHybridVerify "$XITE" "$XITE" publisher listing "$CHALLENGE" "$OWNER_PIN" owner.json
```

### Checking another native Xite's publisher

A directory can verify an ownership claim without downloading the listed Xite.
Supply the canonical 63-character address from the listing and reconstruct
the challenge from the directory, listing and claimant. Only the proof comes
from the owner's `siteSignHybridMessage` output.

```js
frame.cmd("hybridVerifyPublisher", {
  address: listingAddress,
  purpose: "listing",
  message: challenge,
  proof: packet.proof
}, result => {
  if (result === true) acceptClaim();
});
```

The command checks both signatures and derives the expected address from
the two publisher keys. The native address itself authenticates the key pair.
An identity, recipient or 43-character legacy publisher cannot use this
verification path. Keep using `hybridVerify` with a trusted pin for credentials
bound to the calling Xite. Reject errors and unsupported commands.

## Encrypting a message

1. The recipient calls `hybridRecipient` with `{}` and shares the returned
   `encryption_key` and `proof`. This proof uses a dedicated recipient role.
2. The sender supplies those two fields to `hybridEncrypt` with `signer`,
   `expected_fingerprint` and `message`. The expected pin is the recipient's
   application identity fingerprint. The command verifies the credential
   before encrypting and returns one Base64 string.
3. The recipient calls `hybridDecrypt` with `{ciphertext}` on the same Xite
   and identity. It returns the original UTF-8 message.

[The envelope](../crates/epix-crypt/src/sealed.rs) uses RustCrypto
[X-Wing draft 06](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/06/)
with X25519 and ML-KEM-768. Each message uses a new encapsulation, HKDF-SHA-256
and ChaCha20-Poly1305. The authenticated context binds the application and
recipient. Plaintext is limited to 256 KiB. The box does not authenticate the
sender or provide forward secrecy. Use [private channels](channels.md) for
ongoing conversations. The [local profile API](local-profiles.md) also
supports groups without an xID.
