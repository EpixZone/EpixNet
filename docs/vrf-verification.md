# VRF beacon verification

Status: IMPLEMENTED with the chain's attested beacons (option (b) below).
The chain upgrade that adds `vrf_beacon` / `vrf_beacon_height` to
`AttestationVoteExtension` makes every validator sign, in its vote extension
at height `h + 1`, the beacon the chain produced at `h`. The proposer of block
`h + 2` injects all those extensions as tx[0] (`abci.ExtendedCommitInfo`).

`crates/epix-chain/src/beacon_attest.rs` decodes that tx[0] and verifies each
extension signature against the pinned consensus validator set, the same set
and the same more-than-2/3 rule the xID digest uses (`finality.rs`). With
finality verification on (the default once a pin is installed):

- `vrfGetBeacon(h)`: the REST beacon must equal the value more than 2/3 of
  the pinned power signed for `h` in block `h + 2`, or the command returns
  `{error}`. The result carries `verified: true`.
- `vrfLatestBeacon()`: the head comes from the CometBFT endpoint, so the
  signed block time of the attesting extensions must also be within the
  finality clock skew (`XID_SKEW_SECS`, 120 s) of now. That time is counted
  with the beacon: more than 2/3 must have signed the same beacon and the
  same time, so one validator cannot choose it. An endpoint can only
  choose among the beacons of that window; a xite that needs fairness should
  commit to a future height and use `vrfGetBeacon`.
- `vrfMultiBlockBeacon(end, n)`: every beacon is verified;
  `verified` is true only when all were.
- A height whose signed extensions carry no beacon (before the upgrade):
  `verified: false` with the REST value. After the upgrade an endpoint cannot
  fake this case: it would need more than 2/3 of the power to have signed
  beacon-less extensions at that height.
- The CometBFT endpoints are the light client's candidates
  (`epix_chain::set_cmt_rpc_urls`); the signatures, not the endpoint, carry
  the trust. Validator churn: a beacon whose signers no longer hold more than
  2/3 of the current pinned power fails closed.

Proven in a network-isolated devnet lab: a REST endpoint serving a chosen
beacon is refused ("differs from the one the validators signed"), and a
CometBFT endpoint replaying another block's signed extensions counts 0 power.

With verification off (`xid_verify_finality` off), the commands behave as
before: input hygiene only (`height` must match, 64 hex characters).

The original design note follows.

## Why the xID machinery cannot verify a beacon as is

The xID path does NOT check Merkle proofs of chain state against app hashes.
It works like this:

1. `x/xid` keeps its own SHA-256 Merkle tree over xID domains; its root is the
   "state digest" (`merkle.rs`, `leaf.rs`, `resolver.rs`).
2. Validators sign `(height, block_time, digest)` in their ABCI++ vote
   extensions; the client verifies more than 2/3 of the pinned voting power
   signed it (`finality.rs`, `attestation.rs`).
3. The light client (`lightclient.rs`) only keeps that pinned validator set
   current, from the validator set handovers signed in the vote extensions
   (`valset_attest.rs`, hourly by default, `xid_lc_interval_secs`). It
   verifies no block header and exposes no app hash to the rest of the crate.

The VRF store is not covered by the xID digest, and the crate has no ICS23 /
IAVL proof verifier (`Cargo.toml` excludes `ics23` on purpose, for mobile
weight). So there is nothing existing to plug a beacon proof into.

## What the chain already provides (checked against mainnet, 2026-11-20)

- Store `vrf`, key `0x01 || height (u64 big endian)`, value is the JSON
  `{"height","beacon","proposer","timestamp"}` written in that block's
  `EndBlock` (`x/vrf/types/keys.go`, `x/vrf/keeper/state.go`). Beacons older
  than `LookbackBlocks` (default 256) are pruned from state.
- CometBFT `abci_query?path="/store/vrf/key"&data=0x01..&height=H&prove=true`
  returns the value plus two proof ops: `ics23:iavl` (key in the `vrf` IAVL
  root) and `ics23:simple` (key `vrf` in the multistore root). Standard SDK
  semantics: that proof commits to the state after block `H`, which is the
  `app_hash` in header `H+1`.
- Proof retention is short: `rpc.epix.zone` answered proven queries for
  versions up to about 100 blocks back and refused at 150 ("ensure height has
  not been pruned"). `rpc-epix.onenov.xyz` refused at 300; `rpc-epix.dnsarz.net`
  answered at 300. The node holds no verified header (the light client follows
  validator sets from vote extensions), so it has no `app_hash` to check such
  a proof against.
- Beacons form a hash chain over headers. On mainnet
  `beacon[N] = SHA256(beacon[N-1] || hex(block_hash[N]) || bech32 valcons of
  header[N].proposer || unix(header[N].time) || "")`: the data-hash term is
  always empty (the SDK FinalizeBlock context header does not carry
  `DataHash`), despite the keeper comment. The block hash still commits to the
  transactions, so this is a doc inaccuracy, not an entropy loss.

## What a verified implementation needs

1. An ICS23 verifier: add the `ics23` crate (prost based) and verify both
   proof ops with `iavl_spec` and `tendermint_spec`. This reverses the
   explicit "no ics23" choice in `Cargo.toml`; decide whether the mobile
   size cost is acceptable.
2. On-demand header verification near head: check the commit of the header
   at a chosen recent height `V` against the pinned validator set and return
   its `app_hash`. The node verifies no block header today (the light client
   follows validator sets from vote extensions), so this adds CometBFT header
   hashing and commit sign bytes. Cost per call: one `/commit`, a handful of
   ed25519 verifies; cache per `V` for a few seconds.
3. Read path: query `BeaconKey(h)` at version `V - 1` with `prove=true` against
   the CometBFT RPC (`EPIX_CMT_RPC_URL`, not the REST endpoints), verify against
   `app_hash(V)`, check the decoded JSON `height == h`. Any beacon still in
   state (the last 256 blocks) is provable this way because it is present at
   every version from `h` to `h + 256`.
4. `vrfLatestBeacon`: return the beacon at `V - 1` for the freshly verified `V`
   (a block's beacon exists only after its `EndBlock`, and header `V` commits
   the state after block `V - 1`).
5. `vrfMultiBlockBeacon` (up to 256 blocks): either 256 proven queries at one
   version, or ONE proven anchor beacon plus the hash-chain rule above over
   headers that are linked back from verified header `V` via `last_block_id`
   (no ICS23 per beacon).
6. Failure mode: refuse with `{error}` when no verified header or proof is
   available. If an unverified mode is wanted, mirror xID
   (`xid_verify_finality` / `EPIX_XID_ALLOW_INSECURE_LEGACY`) rather than
   inventing a new switch.

## Alternative without ICS23 (chain upgrade)

Add the beacon (or a root over the retained beacons) to what validators
already sign in vote extensions, or fold it into the xID state digest. The
client then reuses `finality.rs` unchanged and only needs one ed25519 quorum
check per beacon. This is consensus breaking and needs a coordinated upgrade.

## Decisions needed

- ICS23 client-side (no chain change, larger client) or vote-extension
  attestation (chain upgrade, thin client)?
- Is a proof window of about 100 blocks on the default RPC acceptable, or
  should the default CometBFT RPC keep more recent versions?
- Should an unverified fallback exist at all for VRF, given xites use it for
  raffles and games?
