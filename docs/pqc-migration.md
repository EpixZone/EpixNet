# EpixNet post-quantum migration plan

The immediate goal is to protect private data in transit and let a node
recognize a previously verified device across key updates. The longer-term
goal is to verify every publisher, peer and executable through a trust path
that survives the loss of a classical public-key algorithm.

**Status.** This change implements hybrid signatures and persistent pins for
private-channel device bundles. All other work below is proposed. EpixNet
cannot yet claim system-wide post-quantum authentication or FIPS validation.
An algorithm standard, a reviewed protocol, a validated cryptographic module
and a deployed system are different claims. Track them separately for each
build target.

## Standards and release rules

- Use maintained implementations of [ML-KEM, FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
  for key establishment and [ML-DSA, FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
  for signatures. Follow [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)
  for KEM use. Prefer reviewed protocol profiles and standard library
  implementations for each transport. Require independent review before
  introducing a new composition.
- Give each role its own key and context. Bind both signatures to the same
  canonical bytes, including version, role, authority and scope. Require both
  on hybrid formats. Preserve the strongest accepted version across restarts
  and restores. Do not silently retry under an older profile.
- Inventory each format by writer, verifier, trust anchor, stored data,
  negotiated version, maximum encoded size and recovery procedure. Add a
  fixture from the previous release and independent verification of the new
  format. Record platforms that can only read an old format.
- Release in small steps. Ship readers before switching writers wherever the
  format permits. For an incompatible transition, publish the minimum client
  version, preserve a complete pre-upgrade backup, test interruption and
  give users an explicit recovery path. A security rollback must preserve
  revocations, counter floors and the strongest trusted key bindings.

## 1. Private channels and existing identities

**Implemented here.** [Version 6 bundles](channel-crypto-spec.md#2-keys-and-the-published-bundle)
require secp256k1 and ML-DSA-65. A finalized active xID link authorizes
first use of a remote device. All channel Xites share the local pin for its
permanent identity key and signing key. A later prekey generation cannot
change those keys. The existing X25519 and ML-KEM-1024 handshake, Triple
Ratchet and session format remain in place.

**Before general rollout**

1. Coordinate the [incompatible upgrade](channels.md#upgrading-device-signatures)
   across desktop, Android and iOS. Exercise mixed versions, delayed mail,
   unavailable finality, concurrent enrollment, prekey rotation and lost
   devices. Benchmark directory verification, peak memory, stack, battery
   and time to first message on low-memory phones. A version 5 peer must
   upgrade before a new sender can address it.
2. Have the xID publisher align the signed user limit and clone template
   with the supported device count. The current 65,536-byte allowance fits
   about six 9.5 KB bundles plus a manifest. Derive the target from worst-case
   serialized files, metadata and the maximum supported linked devices.
   Test exactly at and beyond the threshold. Keep the previous signed
   directory intact on failure.
3. Expose the signing fingerprint, first verification date and conflicting
   key state in trusted node UI. Support independent comparison on another
   device. Use a newly linked address for lost keys. Design explicit,
   authenticated rotation and emergency recovery before allowing pin changes.
   An ordinary Xite must never be able to reset a pin.
4. Review [backup and restore](../crates/epix-ui/src/backup.rs). Recovering
   the local signing key requires the same master seed and linked auth address.
   Peer pins stay in the private database.
   Provide authenticated, rollback-aware pin transfer or require explicit
   re-verification. Keep ephemeral prekeys and ratchet state device-local.
5. Update the [ECX verification models](../verification/ecx/README.md) for
   version 6. Model both signatures on one payload and the transition from
   an active xID link to a persistent device pin. Check key continuity and
   revocation across restarts. The existing version 5 results do not cover
   this transition.

**Next protocol review.** The [first-contact sender check](channel-crypto-spec.md#8-limits)
still depends on classical DH. Select a reviewed design for authenticating
the live sender to the recipient. Preserve sender privacy and the existing
message deniability goals. Avoid placing long-lived signatures on public
pool records. Review ephemeral pool admission and the experimental
[group engine](../crates/epix-group-engine/src/lib.rs) separately. Keep
group sender keys experimental until membership changes, sender
authentication and device revocation are covered.

## 2. Protect data that can be recorded today

| Workstream | First deliverable | Acceptance check |
| --- | --- | --- |
| [EDX peer links](../crates/epix-edx/src/noise.rs) and [Hello](../crates/epix-edx/src/msg.rs) | Version the current Noise XX and signed identity exchange. Choose a reviewed hybrid key exchange and authenticate the complete negotiation, including roles and negotiated features. Apply the new protection inside overlay streams as well as direct links. | Exercise direct, relayed and overlay connections, reconnects, version mismatch and failed negotiation. Keep anonymous and direct peer identities separate. |
| [Browser proxy](../crates/epix-browser-net/src/proxy.rs) and HTTPS clients | Inventory rustls providers per target, including reqwest and embedded clients. Select a supported hybrid TLS group where both peers support it. Keep local CA issuance and certificate authentication as separate dependencies. | Capture actual negotiated groups in a controlled TLS test. Cover desktop and mobile, browser trust, restart and endpoints offering classical TLS only. Label the actual protection. |
| [Encrypted profiles](../crates/epix-ui/src/state/local_profile/protocol.rs) and [legacy ECIES](../crates/epix-crypt/src/ecies.rs) | Introduce a versioned recipient envelope using a reviewed hybrid profile and purpose-specific recipient keys. Inventory Xites using legacy CryptMessage commands. | Read existing local data and write new envelopes only for authenticated compatible recipients. Test multiple devices, revocation and interrupted migration. |
| [EVX direct connections](../crates/epix-edx/src/evx.rs) | Version the separate end-to-end handshake and Xite-owner proofs. Replace fixed signature fields with bounded frames. Bind the endpoint, Xite, grant and transcript. | Test relay forwarding, partial frames, large proofs, timeouts, capability revocation and refusal of an older profile after enrollment. |

**Mesh and overlays.** Run EDX over BLE, Wi-Fi and Bluetooth-assisted Wi-Fi
on Android and iOS. Test [Reticulum fragmentation](../crates/epix-reticulum/src/lib.rs),
handoff, constrained MTUs, packet loss and battery use. Preserve anonymity
boundaries between transports. Track Tor onion proofs, Snowflake, I2P router
and destination keys, Reticulum link identities and platform Wi-Fi security
separately with their upstream maintainers. Test actual negotiation before
claiming coverage. Discovery hints, DHT entries and LAN announcements do
not establish peer identity.

## 3. Authenticate content and executable code

1. **Xite publishers.** Keep existing addresses as identifiers. Introduce
   versioned hybrid publisher credentials and a trusted way to enroll them.
   Specify rotation, recovery, delegation and threshold rules. Apply them to
   [manifest creation](../crates/epix-content/src/lib.rs), [verification](../crates/epix-content/src/verify.rs),
   child manifests, user certificates, [wallet signing](../crates/epix-ui/src/state/xite_signers.rs)
   and CLI import/export. Count a verified signer once. Test offline clones,
   alias resolution, stale roots and mixed owner sets.
2. **Reusable signatures.** Add versioned [Xite commands](../crates/epix-ui/src/command.rs)
   and [CLI actions](../crates/epix-server/src/actions.rs) for hybrid message
   signatures and ownership challenges. Bind consent to the requesting Xite,
   purpose and exact payload. Keep `ecdsaSign`, `ecdsaVerify`, `siteSignMessage`,
   `cryptSign` and `cryptVerify` explicitly classical. Test a third-party Xite,
   mismatched origins and cross-application verification.
3. **Signed data.** Cover attributed records, merge-file deduplication,
   profile and device-link proofs, and [tracker lists](../crates/epix-ui/src/state/tracker_lists.rs).
   Define canonical record IDs independently of signature bytes before
   dual-signing. Measure replication and storage overhead. Preserve the
   unlinkability of anonymous records.
4. **EVX and add-ons.** Require the upgraded Xite authority when admitting
   executable content. Version [activation envelopes](../crates/evx-activation/src/envelope.rs),
   shared-owner policies, [grants](../crates/evx-api/src/grant.rs), checkpoints
   and signed ping responses. Reconfirm changed authority in trusted UI.
   Test old saved grants and rollback floors as well as new installs.
5. **Distribution.** Independently pin release verification keys. Sign a
   versioned manifest of final asset hashes, target, version, source revision
   and minimum supported protocol in the [release workflow](../.github/workflows/release.yml).
   Verify from a clean install and test key rotation, partial publication and
   stale releases. Retain Apple, Android, Windows, AMO and store signature
   checks. Platform acceptance of PQ certificates depends on those vendors.

## 4. Coordinate identity and consensus changes in parallel

EpixNet can require a second bundle signature today. A first-time contact
still relies on the name owner and device addresses authorized by EpixChain.
The current [xID link transaction](https://github.com/EpixZone/EpixChain/blob/979559ef8bdad2f87bf9a7afc9027ab817106f03/proto/xid/v1/tx.proto#L157-L171)
requires a classical proof. Storing a fingerprint in owner-editable metadata
would not independently enforce ownership.

- **EpixChain and xID.** Agree a versioned per-device key commitment and proof
  of possession. Enforce initial enrollment, rotation, unlink, revocation,
  transfer and recovery at consensus. Preserve legacy name resolution while
  clients upgrade. Bind the verified commitment into the identity snapshot.
- **Wallets and hardware.** Coordinate owner transaction authorization, EVM
  precompiles, browser wallets and hardware signer support. Test transfers and
  recovery with old and new clients on a test network before activation.
- **Finality and admission.** Coordinate validator keys, attestations and the
  [light client](../crates/epix-chain/src/lightclient.rs). Include RLN proofs,
  their on-chain roster and any other proof systems in the protocol owners'
  migration inventory. Keep existing admission and privacy requirements.
- **Exit criterion.** A fresh node must verify the entire path from its
  trusted checkpoint to the name, owner, linked device and live peer, with
  revocation and recovery enforced at every step. Publish a matrix of
  verified guarantees and remaining external dependencies for each release.

## Verification and sign-off

For each workstream, require cross-implementation vectors, malformed and
oversized input tests, mixed-version interoperability, restart and restore,
and physical Android/iOS plus desktop tests. Record cold and warm latency,
bytes transferred, peak memory and storage growth against the previous
release. Keep CI, dependency review and SonarCloud gates in force.

Inventory symmetric encryption, hashes, KDFs and password-protected backups
separately. Keep suitable existing primitives where the reviewed profile
permits them. Include key management, entropy and platform storage in the
review. Obtain an independent protocol and implementation assessment before
making a public security or compliance claim.
