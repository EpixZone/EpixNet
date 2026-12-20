# Hybrid release signatures

The [release workflow](../.github/workflows/release.yml) can publish
`epix-release-v1.json` next to the final downloads. It covers the project,
tag, commit, both signing identities and a sorted list of asset names,
sizes and SHA-256 digests. Verify both signatures before installing any
file. Platform signing, notarization and store verification remain required.

## One-time operator setup

Provision a dedicated secp256k1 private key and an independent, randomly
generated 32-byte ML-DSA seed. Keep them in protected release secrets
`EPIX_RELEASE_PRIVATE_KEY` (hex or WIF) and `EPIX_RELEASE_MLDSA_SEED`
(hex). Never put keys in the repository, CLI arguments or build logs.
Restrict signing to trusted release revisions and maintain a recovery copy.

From a trusted checkout, use the same two secret environment variables and
run the following to print the signer address and ML-DSA fingerprint.

```sh
cargo run --locked -p epix-crypt --example release_manifest -- pins
```

Publish the two public values independently of GitHub release assets.
Configure them as repository variables `EPIX_RELEASE_SIGNER` and
`EPIX_RELEASE_MLDSA_PIN`. With either variable configured, the workflow
requires both credentials, rechecks the finished inventory without access
to signing secrets, and stops on mismatches. With neither variable set,
existing unsigned publication remains available for new tags. A rerun
cannot omit a previously published signed manifest.

## Offline verification

Use a trusted copy of the verifier and trusted expected values. Put the
manifest outside a directory containing the full set of release downloads.
Pass exactly those assets, with their original filenames.

```sh
cargo run --locked -p epix-crypt --example release_manifest -- verify \
  epix-release-v1.json "$TAG" "$COMMIT" "$SIGNER" "$PIN" downloads/*
```

A missing or invalid signature, unexpected revision, missing file, duplicate
name, extra file or digest mismatch is an error. For upgraded distributions,
require the signed manifest even when an unsigned download is available.
Consumers must enforce the expected version and obtain replacement keys
through a trusted channel. No production key or trust decision ships here.
