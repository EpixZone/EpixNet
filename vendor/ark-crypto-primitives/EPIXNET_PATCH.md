# Optional derive dependency for ark-crypto-primitives 0.5.1

The registry archive SHA-256 is
`5fbaeff96386f38fbee45bddc45fac97dcecba26a2b900304d3f1ab9e03728c7`.
The upstream commit is `3e85e65f38df14feee1c53310c3966d1063edd43`.
Both upstream licenses are included.

EpixNet's Groth16 prover and verifier use the `snark` and `sponge` features.
The upstream manifest also builds the unmaintained `derivative` macro when
only those features are selected. The patched manifests and macro import
enable it for the `crh`, `encryption` and `signature` features that use it.
Commitment and Merkle tree support already enable `crh`.

The arithmetic, proof formats and implementations of the optional features
are the upstream 0.5.1 sources. 0.5.1 fixes RUSTSEC-2026-0664 in
`MultiPath::verify` (Merkle tree support, which EpixNet does not build). [Upstream source](https://github.com/arkworks-rs/crypto-primitives/tree/3e85e65f38df14feee1c53310c3966d1063edd43/crypto-primitives)
