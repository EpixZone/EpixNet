# Identifier macro maintenance patches

This crate uses the version expected by EpixNet's RLN verification.
The vendored directory includes the upstream source, license and commit metadata from its crates.io release.

| Crate | Version | crates.io archive SHA-256 |
| --- | --- | --- |
| `ark-ff` | 0.5.0 | `a177aba0ed1e0fbb62aa9f6d0502e9b46dad8c2eab04c14258a1212d2557ea70` |

The ark-ff 0.5.0 source never uses the paste macro. Its manifest drops that dependency, following [arkworks/algebra PR 994](https://github.com/arkworks-rs/algebra/pull/994). Two redundant attributes on implementations of the standard negation trait were removed for Rust 1.100. The bit-access test reports which bit assertion failed.
