# EpixNet post-quantum migration plan

The immediate goal is to protect private data in transit and let a node
recognize a previously verified device across key updates. The longer-term
goal is to verify every publisher, peer and executable through a trust path
that survives the loss of a classical public-key algorithm.

**Status.** EpixNet now implements hybrid channel credentials, EDX2,
EVX connections and Xite activation checks, local profiles and reusable
Xite commands. New Xites and clones require hybrid publisher signatures
by default. User manifests and attributed records use dual signatures on
new writes. Existing Xites retain their addresses and aliases. Legacy
publisher enrollment, restricted author rosters and release signing
require operator action. HTTPS negotiates hybrid key exchange when supported
by the server. EpixChain still controls name ownership and xID enrollment.
These changes do not establish system-wide post-quantum authentication or
FIPS validation.

**Deployment order**

1. Test on a backup. Keep the master seed, owner keys and private databases
   available together. Channel identity schema 2 and EVX schema 14 are
   incompatible with older readers. A seed backup alone omits peer pins.
2. Coordinate an EDX2 cutover across seeders, clients, relays and mesh
   endpoints. EDX1 and EDX2 nodes cannot communicate on an EDX link.
   Upgrade channel devices and republish their bundles together.
3. Upgrade readers and seeders before publishing new Xites, cloning or
   enrolling existing Xites. Verify the new root offline, check quotas,
   then publish. Share the full address through a trusted channel.
   Confirm fingerprints independently.
   Use scoped record signing on merger Xites. Enroll record signers before
   enabling a restricted owner-managed roster. Keep a complete
   pre-upgrade copy of local profiles and refresh old xID links.
4. Configure both release identities and distribute their public pins
   independently before relying on release signatures. Complete the
   protocol reviews and interoperability tests below before general rollout.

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
3. Config shows the local fingerprint. Trusted clients can look up peer
   fingerprints. Add first verification dates and a guided comparison
   flow for conflicting keys. Use a newly linked address for lost keys. Design explicit,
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

## 2. Confidentiality in transit and at rest

| Surface | Implemented | Remaining work |
| --- | --- | --- |
| [EDX2 and EVX](edx-hybrid.md) | X25519 and ML-KEM-1024 via Noise HFS. Both secp256k1 and ML-DSA-65 authenticate peer Hello and EVX proofs. EVX Connect adds end-to-end encryption. | Independently review the protocol. Exercise relay failures, handoff and low-memory devices. Peer identities are self-authenticated. For legacy Xites without an enrolled root, EVX discovery still relies on the classical address. |
| [HTTPS clients and proxy](../crates/epix-tls/src/lib.rs) | Shared rustls provider prefers X25519MLKEM768. Tests check the negotiated group and compatibility with classical endpoints. | Certificates, local CA issuance and third-party clients have separate trust requirements. Record negotiated coverage by target. |
| [Local profiles](local-profiles.md) | Version 2 uses two signatures and separate X-Wing recipient keys with authenticated encryption. New sends require compatible recipients. Version 1 history remains readable. | Test multi-device recovery and interrupted upgrades. Refresh existing xID links explicitly. |
| [Xite commands](hybrid-app-api.md) | Scoped hybrid signatures, publisher challenges, recipient credentials and encrypted boxes. | Migrate callers of the legacy ECDSA and ECIES commands. Verify pins independently. Review the X-Wing draft profile before rollout. |

**Mesh and overlays.** Run EDX over BLE, Wi-Fi and Bluetooth-assisted Wi-Fi
on Android and iOS. Test [Reticulum fragmentation](../crates/epix-reticulum/src/lib.rs),
handoff, constrained MTUs, packet loss and battery use. Preserve anonymity
boundaries between transports. Track Tor onion proofs, Snowflake, I2P router
and destination keys, Reticulum link identities and platform Wi-Fi security
separately with their upstream maintainers. Test actual negotiation before
claiming coverage. Discovery hints, DHT entries and LAN announcements do
not establish peer identity.

## 3. Authenticate content and executable code

- [New Xites and clones](hybrid-publishing.md) use a 63-character
  `epix1…` Bech32m address. It commits to both publisher keys. Readers
  check both signatures against that commitment on the first root and
  every update, including delegated publications. A native address cannot
  switch to a single-key policy. Back up the profile's master seed and
  Xite private key together.
- Existing 43-character Xites can enroll through **Hybrid signing** or
  `siteSign <address> --hybrid`. Their classical address authenticates
  enrollment. The accepted root pins the ML-DSA key. A native address
  requires a new Xite or clone and new links. Direct includes can require
  both signatures with `hybrid_owner`. Wallet votes and xID user
  certificates remain classical. Plan authenticated key rotation and
  recovery before relying on a long-lived pin.
- [User signatures](hybrid-publishing.md#user-posts-and-identity-signatures)
  automatically pin signing keys in each verified user directory. An optional
  owner roster can restrict contributions and moderation. Revocation from
  this roster invalidates historical records
  on reverification. Check historical data, storage and replication overhead
  before activating the roster. Anonymous records remain unlinkable by
  these keys. Tracker lists and other standalone signed feeds need separate
  versioning and enrollment.
- [EVX activation](edx-hybrid.md#evx-activation) preserves the verified Xite
  publisher fingerprint across grant revocation and local file changes.
  Check it on inspection and admission, including one-shot runs. Standalone
  Ed25519 activation envelopes, grants and checkpoints require separate
  migration and compatibility tests.
- [Release signing](hybrid-releases.md) covers the final asset inventory,
  sizes, hashes, tag, project and source revision. Operators must provision
  separate signing keys. Test a clean installation, independent pin
  distribution, rotation and stale releases. Retain platform signatures,
  notarization and store checks. Automatic update enforcement still needs
  a trusted bootstrap and version policy.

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
