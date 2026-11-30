# snow on curve25519-dalek 5

Based on the published `snow` 0.10.0 crate, upstream
<https://github.com/mcginty/snow>, commit
`4bb43f50370bdb3e8b1b57814ac662864db2704f`. The registry archive SHA-256 is
`599b506ccc4aff8cf7844bc42cf783009a434c1e26c964432560fb6d6ad02d82`.
The published `src`, build script, normalized manifest, original manifest,
commit record, README, security policy and both license files are retained.
The examples, benches, integration tests and their 3 MB of test vectors are
omitted. So are the manifest entries and dev-dependencies that only they use.
The package's own lockfile is omitted; the application's root lockfile
resolves dependencies.

snow 0.10.0 is the latest release. It requires `curve25519-dalek` 4.1.3, and
upstream `main` still did on 2026-11-29.
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
covers every 4.x release and is fixed only in 5.1.0. EDX uses snow for its
`Noise_XX_25519_ChaChaPoly_BLAKE2s` handshake.

Changes:

- `Cargo.toml` requires `curve25519-dalek` 5.1 instead of 4.1.3. snow calls two
  functions from it, `MontgomeryPoint::mul_base_clamped` and `mul_clamped`.
  Both are the same in 5.x, so the X25519 source is unchanged.
- Two deprecated `GenericArray::as_slice()` calls in
  `src/resolvers/default.rs` pass the hash output directly. The copied bytes
  are the same. As a path dependency snow builds under the workspace's
  warnings-as-errors.

The handshake, key formats and wire format are unchanged.

The complete published 0.10.0 test suite passes with the dependency change:
28 unit tests, 32 general tests and the Noise vector tests, run with
`--features vector-tests`. The vectors include the Cacophony and snow entries
for the pattern EDX uses. That run used a full copy of the published crate,
since the vectors are not vendored.

In this repository, the `epix-edx` test
`handshake_matches_the_published_noise_vector` replays the Cacophony vector for
that pattern on every CI run. Run snow's own unit tests with:

```sh
cp Cargo.lock vendor/snow/Cargo.lock
cargo test --manifest-path vendor/snow/Cargo.toml --offline
rm vendor/snow/Cargo.lock
```

Remove this patch after adopting a snow release that requires
`curve25519-dalek` 5.1 or later.
