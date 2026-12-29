# Requiring xID finality: the validator pin

Client-side xID finality verification is a **setting plus a pinned validator
set**, not a flag on its own. When a pin is installed, the node REQUIRES every
xID resolution to be a Merkle proof rooted at a state digest signed by more than
two thirds of the pinned voting power, and fails closed otherwise (a malicious or
lagging RPC cannot forge a resolution). Without a pin, startup fails closed.

## Status

The v0.7.2 attestation upgrade is LIVE on mainnet (executed at height 5360000;
signed attestations verified being served), and releases ship NOTHING: a node
with no local pin network-bootstraps trust on its own (below). The pin file
remains supported as an optional explicit anchor. Never fabricate one.

## How the node turns it on

At boot the node reads `xid_pin.json` from its data root:

- present and valid: `install_finality_pin` loads it and enables verification
  (logged: `xID finality: pinned N validators; resolution now requires >2/3
  attestation`).
- absent (the NORMAL fresh-install state): verification is ON and fails closed
  while the light client establishes trust by **network-quorum bootstrap** -
  it asks several independent CometBFT RPC operators (from the
  cosmos/chain-registry: Epix, OneNov, Vinjan.Inc, dnsarz; override with
  `xid_bootstrap_rpcs`, quorum with `xid_bootstrap_quorum`, default 2) for the
  validator set of a recent height and requires EXACT agreement (the same
  set, hashed by the node itself) from at least the quorum AND a strict
  majority of the operators that answered. More than 2/3 of the agreed set
  must also have signed that height's vote extensions for the expected chain
  id, with a block time less than an hour old. The comparison height is the
  highest one that
  enough operators to agree have reached, so one operator reporting a low or
  stale height cannot block the bootstrap, and an operator that cannot serve
  that height counts against agreement. The agreed set is adopted as the trust
  anchor within seconds of first chain contact; the chain, observed from
  several vantage points, is the only source of truth. This is agreement of
  observers, not proof: no signature can be checked before a validator set is
  trusted, so forging it requires controlling the quorum of those operators
  and a majority of the ones that answer, nothing more. At the default quorum
  of 2 that means two colluding operators while a third is unreachable. The
  **Config > Epix Chain > Required RPC agreement** menu offers 1 to 4.
  3 or 4 removes that case but needs that many endpoints online for a cold
  start; 1 trusts whichever single endpoint answers. The value is capped at
  the number of configured endpoints.
- for pre-upgrade development only, an operator can explicitly set
  `EPIX_XID_ALLOW_INSECURE_LEGACY=1` (with no pin file). This is logged as an
  insecure compatibility mode and must not be set in an official release.
- unreadable or invalid pin file: startup fails closed, even when the
  compatibility variable is set.

The node also restores `xid_finality_checkpoint.json` from the data root. It
contains the highest accepted height and digest. Every newer checkpoint is
written atomically and synced before the resolution succeeds. Corruption, an
I/O error, a lower height, or a different digest at the same height fails closed.

So **requiring finality means shipping `xid_pin.json`**. Drop the trusted file
in, restart, and confirm the finality log line.

## When the name registry cannot be verified

Until trust is established, no `.epix` name opens unless its xite is already
on this device. The loading screen shows
"Checking the Epix name registry" and the node keeps retrying by itself. When
the node knows why its last attempt failed, the screen names the cause:

- **The clock is slow** ("Check this device's clock", with a rounded size such
  as "about 3 minutes slow"). Turn on automatic date and time in the system
  settings. The lookup continues by itself once the clock is right. When the
  size is within three minutes of a whole or half hour (up to 23 hours), the
  screen also says to check the time zone. A device on the wrong zone whose
  time was set by hand shows the right local time. Its clock is still off by
  the gap between the zones. If the node holds a pin dated ahead of the
  clock, it can only say how far that pin is ahead. The screen then says "at
  least" and gives no time zone hint. That lasts until the clock has passed
  the pin's date and the node has measured it against a current block. Until
  then the bound gets smaller on each retry.
- **The clock is fast, or the chain has paused** (same label). The newest
  registry data is older than the clock allows. A paused chain reads exactly
  the same as a fast clock, so the text names both and says that nothing
  needs doing if the date and time are right. A fast clock is named only
  when enough name servers confirm that the old block is their newest. On
  the same whole and half hour steps the text also names the time zone.
- **The name servers are slow or unreachable** ("Waiting for the name
  registry", with "Reached X of Y name servers"). Wait. The node keeps trying
  and gives the servers more time. If it reaches none, check the connection.
- **The name servers disagree** (label unchanged). Wait. The node checks again
  and never opens a name it cannot verify.
- **The checkpoint cannot be updated** (label unchanged). Make sure the data
  folder is writable and the disk is not full. The files are
  `xid_finality_checkpoint.json` and `xid_lc_pin.json` in the data root. If
  the folder is fine, the "Name registry detail" line gives the reason.
- **There is no private route yet** ("Connecting privately"). Wait for the
  private route. The registry is checked as soon as it is ready.

With no known cause the screen keeps the first text. After 45 seconds it adds
how many name servers answered.

What the node does on its own while it retries:

- Each bootstrap request gets 10 seconds at first. After a cycle in which
  servers ran out of time, the next cycle allows 20, then 40. A slow route,
  such as Tor through a bridge, needs that. A success goes back to 10. Any
  other failure keeps the current value.
- The block that proves the agreed validator set can come from any server of
  the agreeing group. Its signatures are checked against the agreed set, so
  which server supplies it does not matter.
- A failed bootstrap is tried once per cycle. It asks every server itself, so
  it is not repeated for each RPC endpoint.
- The light client starts a cycle at once when the Tor route opens and when a
  page starts waiting on trust during a long sleep. While name proofs are
  refused with a pin in force, it also runs a cycle at most once a minute, so
  the clock measurement stays current.
- When the endpoint it follows can only move the trusted set to a height
  below a name proof the node has already verified, it moves on to the next
  endpoint. An endpoint that is behind the trusted set itself changes
  nothing.
- The log gets one WARN line per cause in a failure streak: at once for the
  clock, and for any other cause once the streak has reached three failures.
  A missing route while Tor starts is not counted. For a cause other than
  the clock, with a pin still in force the line says that names keep
  resolving.
- The log gets one WARN line when name proofs are refused and a clock
  measurement of the last minute explains it. It can come again after the
  chain has proven a name.

The clock must be right to within about a minute. These are the checks:

- A cold bootstrap accepts a signed block time up to 90 seconds ahead of the
  local clock. A clock that is slow by more than that cannot establish trust.
- A cold bootstrap rejects an agreed set whose signatures are more than an
  hour old. A clock that is far ahead fails here.
- A name proof must be within 120 seconds of the local clock. A clock that is
  a few minutes fast can establish trust and then reject every name proof.

Where to look:

- `serverInfo.xid_trust`: `phase`, `last_error`, `cause`, `clock_offset_secs`,
  `clock_offset_floor`, `sources_reachable`, `sources_total` and
  `next_retry_unix`. `clock_offset_secs` is this device's clock minus the
  chain's. Positive means this device is ahead. It includes up to about a
  minute of normal lag. `clock_offset_floor` is true when the offset was
  taken against the stored pin's date: the clock is behind by at least that
  much.
- The node log lines that start with `xID finality`.
- The loading screen, under "Connection activity". It prints one "Name
  registry detail" line with the node's own error text each time the cause
  changes. Copy it into a bug report.

## Why the pin can only be captured AFTER the chain upgrade

The pin is the mainnet validator set that signs xID state digests. Those
signatures only exist once the **v0.7.2 attestation upgrade** is live (before
then there is nothing to pin). This is exactly why this branch must not be merged
to `main` until the chain upgrade completes: capture the pin from mainnet first,
validate it, include it in release packaging, then merge.

## Capturing the pin (post-upgrade)

Capture the FULL consensus validator set - not the attestation signers - with:

```bash
python3 scripts/capture_xid_pin.py            # default RPC https://rpc.epix.zone
python3 scripts/capture_xid_pin.py https://other-rpc.example   # cross-check
```

The script reads a settled recent height from the CometBFT RPC, fetches
`/validators` (every bonded validator, including any not currently signing
vote extensions), derives each `valcons` as
`bech32("epixvalcons", sha256(consensus_pubkey)[..20])`, and writes
`xid_pin.json`.

Why the full set and not the signers: the pin is the validator set the light
client starts from, and it moves on only when more than 2/3 of the PINNED
voting power signed the next set (below). A signer-derived pin omits any
validator that missed the block, so its powers and total are not the chain's.
A non-signing validator in the pin only counts toward the >2/3 denominator;
capture never has to wait for a fully-signed height. A pin older than the
trusting period is not followed from at all (the node re-anchors by network
quorum, below).

The capture step is the ONE trusted operation (the pin is the root of trust):
verify the output against a second independent RPC before shipping, and place
it where the node reads it (its data root, or the release's default data
dir). Verify the boot log shows `resolution now requires >2/3 attestation`.

## Re-pinning is automatic: the light client

The shipped pin is only the COLD-START ANCHOR. From it, the node's light
client (`epix_chain::lightclient`, `spawn_xid_lightclient`) follows the
validator set as it changes and republishes each verified set as the active
pin - so the trusted set tracks the LIVE set, validator churn and maintenance
never strand resolution, and no re-pin release is ever shipped. A node that
connects at least once per trusting period (2/3 of the 21-day unbonding
period, ~14 days) never needs a new `xid_pin.json`; a year-old binary keeps
working.

How one step works (`epix_chain::valset_attest`). Since EpixChain v0.7.6 every
validator's vote extension at height `h` carries `next_validators_hash`, the
hash of the validator set of `h + 1`, signed with its consensus key like the
rest of the extension. The node:

1. fetches block `h + 1` and reads the extensions made at `h` (its first
   transaction);
2. checks each signature against the set it TRUSTS and requires more than 2/3
   of that set's voting power to have signed one hash and one block time;
3. fetches the validator set of `h + 1` from any endpoint and requires it to
   hash to that value (CometBFT's `ValidatorSet.Hash`, computed by the node);
4. makes that set the pin, dated with the signed block time.

No block header is verified and no CometBFT library is linked. `h` can be far
ahead of the trusted height: the step works as long as validators holding more
than 2/3 of the trusted power still sign there. When they do not (more than a
third of the stake moved since the node last looked), the node tries a nearer
height, takes the set it proves and continues from it. Each cycle is one
`/status`, one `/block` and one `/validators` request when the set is
unchanged.

What this rests on, compared with verifying block headers:

- Forging a step needs more than 2/3 of the trusted voting power to sign a
  false set. That is the bound the xID digest and the beacon checks already
  have, on the same signatures.
- A validator that signs two conflicting blocks can be slashed. One that signs
  a false vote extension cannot: CometBFT has no evidence type for it.
- Heights before the chain upgrade name no validator set. A node whose pin is
  from before the upgrade crosses it as long as more than 2/3 of the pinned
  power still signs after it; otherwise it re-anchors by network quorum.
- A chain that does not attest validator sets at all (before v0.7.6) cannot be
  followed: the light client reports `the chain does not attest validator
  sets yet` and the pin stays until its window ends.

A node offline LONGER than the trusting period re-anchors AUTOMATICALLY the
same way a fresh install does: network-quorum bootstrap. So "off for a year,
start it, it works" holds with zero user action. Manual pinning
(`xid_pin.json`, procedure above) remains only as an optional explicit anchor
for operators who want to hand the node its trust root themselves. The static
weak-subjectivity window (`XID_WS_PERIOD_SECS`, default 7 days) still applies
as the fail-closed backstop whenever the light client is disabled
(`xid_lc_enabled=false`).

Config: `xid_lc_enabled` (default true), `xid_lc_interval_secs` (default 3600),
`xid_trusting_period_secs` (default 1209600), `EPIX_CMT_RPC_URL` (default
`https://rpc.epix.zone`; routed through the same chain egress as every other
chain fetch, so Tor-Always covers it).
