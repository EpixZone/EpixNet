//! Self-advancing validator-set tracking: keeps the xID finality pin current
//! so nodes never need a shipped re-pin.
//!
//! The pin is the root of trust: a validator set, the height it is the set
//! of, and the time it was proven at. It is the operator's `xid_pin.json`, the
//! pin this module recorded on an earlier run, or on a node with neither, the
//! set several independent endpoints agree on ([`bootstrap_from_network`]).
//!
//! From there this module moves trust forward with the validators' own
//! signatures, and nothing else. Every vote extension made at height `h`
//! carries the hash of the validator set of `h + 1`, and the proposer of block
//! `h + 1` includes all of them ([`crate::valset_attest`]). One step is:
//! fetch that block, require more than 2/3 of the TRUSTED voting power to have
//! signed one hash, fetch the validator set of `h + 1` and require it to hash
//! to that value. That set, stamped with the signed block time, becomes the
//! new [`crate::PinnedSet`] the xID, beacon and channel checks verify against.
//!
//! The step may skip any number of heights, as long as validators holding
//! more than 2/3 of the trusted power still sign at the far end. When they do
//! not (too much stake moved since the node last looked), a nearer height is
//! tried first and trust continues from there.
//!
//! Consequences:
//! - The trusted set stays close to the live set, so validator churn and
//!   maintenance do not strand resolution.
//! - A client that runs at least once per trusting period (2/3 of the
//!   unbonding period, 14 days) never re-pins by hand.
//! - No block header is verified and no CometBFT library is needed: a step is
//!   a handful of ed25519 checks and one Merkle root.
//!
//! Fail-closed: any failure leaves the current pin untouched. A hostile
//! endpoint can stall advancement (until the trust window lapses, as before),
//! it cannot rotate the set.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use futures_util::future::join_all;

use crate::beacon_attest::{consensus_address, parse_extended_commit, ExtendedCommit};
use crate::finality::{PinnedSet, PinnedValidator};
use crate::lc_status;
use crate::valset_attest::{
    check_next_set, validator_set_hash, verify_next_set_attestation, NextSetAttestation,
    NextSetError, SetMember,
};

/// Default CometBFT RPC the light client follows. Overridable per-node; routed
/// through the same chain egress (socks/Tor) as every other chain fetch, so
/// Tor-Always mode covers it and no new clearnet path is introduced.
pub const DEFAULT_CMT_RPC_URL: &str = "https://rpc.epix.zone";

/// The chain this client follows. A cold network bootstrap must know which
/// chain it is looking for, or a quorum of endpoints for some OTHER chain
/// would count as agreement.
pub const DEFAULT_CHAIN_ID: &str = "epix_1916-1";

/// Independent CometBFT RPC endpoints for the network-quorum cold bootstrap,
/// run by DIFFERENT validator operators (from the cosmos/chain-registry).
/// Forging a bootstrap requires simultaneously controlling the quorum of
/// these AND a strict majority of the ones that answer (see
/// [`bootstrap_from_network`]); the chain, observed from several vantage
/// points, stays the only source of truth. Overridable per-node
/// (`xid_bootstrap_rpcs`).
pub const DEFAULT_BOOTSTRAP_SOURCES: &[&str] = &[
    "https://rpc.epix.zone",
    "https://rpc-epix.onenov.xyz",
    "https://rpc-m.epix.vinjan-inc.com",
    "https://rpc-epix.dnsarz.net:443",
];

/// How many bootstrap sources must agree EXACTLY (the same validator set at
/// a common height) before their answer is adopted as a fresh trust anchor.
/// This is a floor: the agreeing group must also be a strict majority of the
/// sources that answered.
pub const DEFAULT_BOOTSTRAP_QUORUM: usize = 2;

/// A bootstrap set must have signed recently: every quorum source would have
/// to collude to replay an old snapshot, and even then this bound rejects it.
const BOOTSTRAP_MAX_HEADER_AGE_SECS: i64 = 3600;

/// Trusting period: how stale a trusted set may be and still serve as a
/// verification base. 2/3 of the chain's unbonding period (21 d), the standard
/// light-client margin: within it, >1/3 of any trusted set is still bonded and
/// slashable, so signatures from it cannot be costlessly forged.
pub const DEFAULT_TRUSTING_PERIOD_SECS: u64 = 14 * 24 * 3600;

/// Max handover checks in one advance attempt. Finding a nearer height takes
/// about 20 halvings across a full trusting period, and the search starts
/// over from every set it proves, so this covers a few large stake shifts in
/// one gap. An attempt that runs out keeps the sets it proved.
const MAX_BISECTION_STEPS: usize = 60;

/// Total timeout for one CometBFT RPC request on the normal path.
const RPC_TIMEOUT: Duration = Duration::from_secs(20);

/// Total timeout for the cold-bootstrap probes (`/status` and `/validators` on
/// every source at once). Shorter than the normal one because a dead source
/// holds up the whole step for this long; still long enough for a Tor round
/// trip plus TLS.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The consensus-address bech32 prefix attestations key validators by.
const VALCONS_HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("epixvalcons");

/// Configuration for one advance cycle.
#[derive(Clone, Debug)]
pub struct LightClientConfig {
    /// CometBFT RPC base URL (`/status`, `/block`, `/validators`).
    pub rpc_url: String,
    /// How old the trusted set may be and still be followed from.
    pub trusting_period_secs: u64,
    /// How far a signed block time may be ahead of this node's clock.
    pub clock_drift_secs: u64,
    /// The chain id a network bootstrap must find.
    pub chain_id: String,
    /// Independent endpoints for the network-quorum bootstrap; empty disables
    /// network bootstrapping (a stale pin then reports [`Advance::AnchorExpired`]).
    pub bootstrap_sources: Vec<String>,
    /// How many bootstrap sources must agree exactly.
    pub bootstrap_quorum: usize,
    /// Where the finality checkpoint lives, so a bootstrap on a node with NO
    /// pin installed can configure it after publishing the first pin.
    pub checkpoint_path: Option<PathBuf>,
    /// Where each published pin persists (same JSON as `xid_pin.json`), so the
    /// NEXT boot re-anchors trust from it instantly instead of failing closed
    /// until the network is reachable. `None` disables persistence.
    pub auto_pin_path: Option<PathBuf>,
}

impl Default for LightClientConfig {
    fn default() -> Self {
        Self {
            rpc_url: std::env::var("EPIX_CMT_RPC_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_CMT_RPC_URL.to_string()),
            trusting_period_secs: DEFAULT_TRUSTING_PERIOD_SECS,
            clock_drift_secs: 30,
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            bootstrap_sources: DEFAULT_BOOTSTRAP_SOURCES.iter().map(ToString::to_string).collect(),
            bootstrap_quorum: DEFAULT_BOOTSTRAP_QUORUM,
            checkpoint_path: None,
            auto_pin_path: None,
        }
    }
}

impl LightClientConfig {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Outcome of one [`advance_trusted_set`] cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Advance {
    /// Verified up to `height`; the pinned set was refreshed from it.
    Advanced { height: u64, validators: usize },
    /// Already at (or within a block or two of) the chain head; nothing to do.
    UpToDate { height: u64 },
    /// The pin is older than the trusting period and network bootstrapping is
    /// disabled, so no fresh anchor can be established. The current pin is
    /// left untouched (it fails closed on its own weak-subjectivity clock).
    AnchorExpired { trusted_unix: i64 },
}

// ---- RPC fetch (reuses the crate's egress: socks/Tor route, fail-closed) ----

/// `timeout` bounds the whole request (connect, TLS, body): the only knob the
/// egress client has, and over a SOCKS route a connect timeout would only
/// cover the hop to the proxy anyway.
async fn rpc_json_with_timeout(
    base: &str,
    path: &str,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    crate::chain_egress_ok().map_err(|e| e.to_string())?;
    let (_, client) = crate::http_client(timeout).map_err(|e| e.to_string())?;
    let url = format!("{base}{path}");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("light client: fetch {url}: {e}"))?;
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("light client: parse {url}: {e}"))
}

/// One validator of a CometBFT `/validators` answer. The `address` the
/// endpoint lists is ignored: the consensus address is derived from the key.
fn set_member_from(entry: &serde_json::Value) -> Result<SetMember, String> {
    let key = &entry["pub_key"];
    if key["type"].as_str() != Some("tendermint/PubKeyEd25519") {
        return Err("a consensus key that is not ed25519".to_string());
    }
    let pubkey: [u8; 32] = key["value"]
        .as_str()
        .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "a consensus key that is not 32 bytes of base64".to_string())?;
    let voting_power: u64 = entry["voting_power"]
        .as_str()
        .and_then(|power| power.parse().ok())
        .ok_or_else(|| "no voting power".to_string())?;
    Ok(SetMember { pubkey, voting_power })
}

async fn fetch_validators(base: &str, height: u64) -> Result<Vec<SetMember>, String> {
    fetch_validators_with_timeout(base, height, RPC_TIMEOUT).await
}

async fn fetch_validators_with_timeout(
    base: &str,
    height: u64,
    timeout: Duration,
) -> Result<Vec<SetMember>, String> {
    // One page is enough for this chain (21 validators, cap 100); page anyway
    // so a larger future set cannot silently truncate (truncation = wrong
    // set hash = fail closed, but loop to be correct, not just safe).
    let mut members: Vec<SetMember> = Vec::new();
    let mut page = 1u32;
    loop {
        let v = rpc_json_with_timeout(
            base,
            &format!("/validators?height={height}&per_page=100&page={page}"),
            timeout,
        )
        .await?;
        let total: u64 = v["result"]["total"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("light client: validators total missing at {height}"))?;
        let batch = v["result"]["validators"]
            .as_array()
            .ok_or_else(|| format!("light client: validators missing at {height}"))?;
        for entry in batch {
            members.push(
                set_member_from(entry)
                    .map_err(|e| format!("light client: validator at {height}: {e}"))?,
            );
        }
        if members.len() as u64 >= total || batch.is_empty() || page > 64 {
            break;
        }
        page += 1;
    }
    Ok(members)
}

/// The vote extensions block `block_height` carries as its first transaction:
/// the ones the validators made at `block_height - 1`.
async fn fetch_extended_commit(
    base: &str,
    block_height: u64,
    timeout: Duration,
) -> Result<ExtendedCommit, String> {
    let v = rpc_json_with_timeout(base, &format!("/block?height={block_height}"), timeout).await?;
    let tx0 = v
        .pointer("/result/block/data/txs/0")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            format!("light client: block {block_height} is not available or carries no vote extensions")
        })?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(tx0.trim())
        .map_err(|_| format!("light client: block {block_height} tx[0] is not base64"))?;
    parse_extended_commit(&bytes)
        .ok_or_else(|| format!("light client: block {block_height} tx[0] is not vote extensions"))
}

async fn fetch_latest_height(base: &str) -> Result<u64, String> {
    fetch_latest_height_with_timeout(base, RPC_TIMEOUT).await
}

async fn fetch_latest_height_with_timeout(base: &str, timeout: Duration) -> Result<u64, String> {
    let v = rpc_json_with_timeout(base, "/status", timeout).await?;
    v["result"]["sync_info"]["latest_block_height"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "light client: latest height missing".to_string())
}

// ---- validator-set mapping ----

/// The bech32 consensus address (`epixvalcons1…`) attestations key this
/// validator by: CometBFT's validator address, `sha256(pubkey)[..20]`.
fn valcons_of(member: &SetMember) -> Result<String, String> {
    bech32::encode::<bech32::Bech32>(VALCONS_HRP, &consensus_address(&member.pubkey))
        .map_err(|e| format!("light client: valcons encode: {e}"))
}

/// Map a verified validator set into the `PinnedSet` the vote-extension
/// verifiers consume, stamped with the height it is the set of and the signed
/// time it was proven at, so the weak-subjectivity clock restarts at every
/// advance.
fn pinned_set_from(
    set: &[SetMember],
    chain_id: &str,
    proven_at_unix: i64,
    height: u64,
) -> Result<PinnedSet, String> {
    let mut validators: HashMap<String, PinnedValidator> = HashMap::new();
    for member in set {
        let valcons = valcons_of(member)?;
        let validator =
            PinnedValidator { pubkey: member.pubkey, voting_power: member.voting_power };
        if validators.insert(valcons.clone(), validator).is_some() {
            return Err(format!("light client: duplicate validator {valcons}"));
        }
    }
    PinnedSet::new(validators, chain_id, proven_at_unix, height)
}

fn secs(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

// ---- following the set ----

/// What the vote extensions made at one height say about the next set.
enum Handover {
    /// The validator set of the next height, proven and fetched.
    Next(PinnedSet),
    /// The trusted validators signed, but the chain did not attest the next
    /// set at this height (a height before the chain upgrade).
    NotCarried,
    /// Too little of the trusted voting power signed at this height.
    NotEnoughTrust,
}

/// Check the handover the validators signed at `signed_height` against
/// `trusted`, and fetch the set it names.
async fn handover(
    cfg: &LightClientConfig,
    trusted: &PinnedSet,
    signed_height: u64,
) -> Result<Handover, String> {
    let block_height = signed_height
        .checked_add(1)
        .ok_or_else(|| "light client: height overflow".to_string())?;
    let commit = fetch_extended_commit(&cfg.rpc_url, block_height, RPC_TIMEOUT).await?;
    let (_, _, min_power_bps) = crate::finality_policy();
    let attested = match verify_next_set_attestation(
        &commit,
        signed_height,
        trusted,
        crate::now_unix(),
        secs(cfg.trusting_period_secs),
        secs(cfg.clock_drift_secs),
        min_power_bps,
    ) {
        Ok(NextSetAttestation::Attested(attested)) => attested,
        Ok(NextSetAttestation::NotCarried { .. }) => return Ok(Handover::NotCarried),
        Err(NextSetError::InsufficientPower { .. }) => return Ok(Handover::NotEnoughTrust),
        Err(e) => {
            return Err(format!(
                "light client: validator set handover at {signed_height} REJECTED: {e} \
                 (leaving current pin untouched)"
            ));
        }
    };
    let members = fetch_validators(&cfg.rpc_url, block_height).await?;
    check_next_set(&attested, &members)
        .map_err(|e| format!("light client: validator set at {block_height}: {e}"))?;
    pinned_set_from(&members, &trusted.chain_id, attested.signed_block_time, block_height)
        .map(Handover::Next)
}

/// Move `trusted` forward to the validator set the chain attested at `target`
/// (the set of `target + 1`).
///
/// The far end is tried first. When too little of the trusted power signed
/// there, a height nearer to the trusted one is tried, the set it proves
/// becomes the trusted one, and the far end is tried again from it. A height
/// from before the chain attested validator sets moves the search up instead.
///
/// On an error `trusted` holds the last set that was proven on the way, which
/// may be newer than the one passed in.
async fn follow(
    cfg: &LightClientConfig,
    trusted: &mut PinnedSet,
    target: u64,
) -> Result<(), String> {
    let start = trusted.pinned_at_height;
    // Signed heights still worth trying: `floor..=ceil`.
    let mut floor = start;
    let mut ceil = target;
    let mut goal = target;
    for _ in 0..MAX_BISECTION_STEPS {
        match handover(cfg, trusted, goal).await? {
            Handover::Next(next) => {
                *trusted = next;
                if goal == target {
                    return Ok(());
                }
                floor = trusted.pinned_at_height;
                ceil = target;
                goal = target;
                continue;
            }
            Handover::NotEnoughTrust => ceil = goal.saturating_sub(1),
            Handover::NotCarried if goal == target => {
                return Err(format!(
                    "light client: the chain does not attest validator sets yet (height {goal}); \
                     the trusted set cannot be followed until it does"
                ));
            }
            Handover::NotCarried => floor = goal.saturating_add(1),
        }
        if floor > ceil || ceil < start {
            return Err(format!(
                "light client: cannot bridge trust from {} to {target}",
                trusted.pinned_at_height
            ));
        }
        goal = floor + (ceil - floor) / 2;
    }
    Err("light client: bisection exceeded step budget".to_string())
}

/// Run one advance cycle:
///
/// 1. Take the installed pin as the trusted set. If there is none, or it is
///    older than the trusting period, establish a fresh one by NETWORK-QUORUM
///    bootstrap: several independent endpoints must agree exactly on the
///    current validator set before it is adopted ([`bootstrap_from_network`]).
/// 2. Follow the signed validator set handovers from it to (near) the chain
///    head ([`follow`]).
/// 3. Publish the verified set as the active pin (fail-closed, monotonic) and
///    record it for the next boot.
///
/// Any error leaves the active pin untouched.
pub async fn advance_trusted_set(cfg: &LightClientConfig) -> Result<Advance, String> {
    // Status is display data for the UI (serverInfo.xid_trust). A failure
    // leaves the phase where it got to; the node loop marks it "failed" with
    // the error and the next retry time.
    lc_status::mark_attempt();
    lc_status::set_phase("verifying");
    let now = crate::now_unix();
    let installed = crate::pinned_validators();
    if let Some(pin) = &installed {
        if pin.pinned_at_unix > now.saturating_add(secs(cfg.clock_drift_secs)) {
            return Err(format!(
                "light client: the trusted validator set is dated {}s ahead of this node's clock",
                pin.pinned_at_unix.saturating_sub(now)
            ));
        }
    }
    // Signatures from a set only bind while its validators are still bonded
    // and slashable. Past the trusting period their keys cost nothing to
    // misuse, so a pin that old anchors nothing. The age comes from the pin
    // itself, never from anything an endpoint serves.
    let pin_age = installed.as_ref().map(|pin| now.saturating_sub(pin.pinned_at_unix));
    let usable = pin_age.is_some_and(|age| age <= secs(cfg.trusting_period_secs));
    // `lineage`: the operator pin this trust descends from (see
    // `crate::finality_pin_anchor`), carried into the pin published below.
    let (mut trusted, lineage, bootstrapped) = match installed {
        Some(pin) if usable => (pin, crate::finality_pin_anchor(), false),
        stale => {
            let why = match pin_age {
                Some(age) => format!("the installed pin is {age}s old, past the trusting period"),
                None => "no local pin".to_string(),
            };
            if cfg.bootstrap_sources.is_empty() {
                let error = format!(
                    "light client: cannot establish a trust anchor ({why}) and network \
                     bootstrapping is disabled"
                );
                let Some(pin) = stale else { return Err(error) };
                // An Ok outcome, but not a working one: nothing will
                // re-anchor trust, so say so where the UI looks.
                lc_status::set_last_error(Some(error));
                lc_status::set_phase("failed");
                return Ok(Advance::AnchorExpired { trusted_unix: pin.pinned_at_unix });
            }
            let anchor = bootstrap_from_network(cfg)
                .await
                .map_err(|e| format!("light client: {why}; {e}"))?;
            // The agreed set is trust in its own right: put it in force before
            // following the chain from it, so a failure further on does not
            // throw the agreement away.
            publish_pin(cfg, anchor.clone(), None)?;
            (anchor, None, true)
        }
    };
    // A network bootstrap moves the phase through probing/bootstrapping on
    // its way here; from this point on it is verification again.
    lc_status::set_phase("verifying");

    let head = fetch_latest_height(&cfg.rpc_url).await?;
    // The extensions made at `target` travel in block `target + 1`, and they
    // prove the set of `target + 1`. Two below the head, so both always exist.
    let target = head.saturating_sub(2);
    if target < trusted.pinned_at_height {
        mark_anchored();
        let height = trusted.pinned_at_height;
        return Ok(match bootstrapped {
            true => Advance::Advanced { height, validators: trusted.validators.len() },
            false => Advance::UpToDate { height },
        });
    }

    let from = trusted.pinned_at_height;
    let followed = follow(cfg, &mut trusted, target).await;
    let height = trusted.pinned_at_height;
    let validators = trusted.validators.len();
    if height > from {
        // Also after a failure part of the way: every set in `trusted` was
        // proven, and the next cycle continues from it instead of repeating
        // the search.
        publish_pin(cfg, trusted, lineage)?;
    }
    followed?;
    mark_anchored();
    Ok(Advance::Advanced { height, validators })
}

/// A cycle ended with a verified pin in force.
fn mark_anchored() {
    lc_status::mark_success();
    lc_status::set_phase("anchored");
}

/// Publish a verified set as the active pin. With a pin already installed
/// this is the monotonic [`crate::advance_finality_pin`] path; on a node that
/// booted with NO pin (pure network bootstrap) it installs the first one and
/// configures the durable checkpoint beside it.
fn publish_pin(
    cfg: &LightClientConfig,
    new_pin: PinnedSet,
    lineage: Option<String>,
) -> Result<(), String> {
    // Serialized before publishing consumes the pin; written only AFTER the
    // publish is accepted, so a rejected (non-monotonic, cross-chain) set can
    // never become the next boot's trust anchor.
    let pin_json = cfg
        .auto_pin_path
        .as_ref()
        .map(|_| crate::finality_pin_json_anchored(&new_pin, lineage.as_deref()));
    if crate::pinned_validators().is_some() {
        crate::advance_finality_pin(new_pin)?;
        crate::set_finality_pin_anchor(lineage);
        persist_auto_pin(cfg, pin_json);
        return Ok(());
    }
    crate::set_pinned_validators(Some(new_pin));
    crate::set_verify_finality(true);
    if let Some(path) = &cfg.checkpoint_path {
        crate::configure_finality_checkpoint(path).map_err(|e| {
            // Roll back so a broken checkpoint cannot leave a pin active
            // without its anti-rollback store.
            crate::set_pinned_validators(None);
            format!("light client: checkpoint configure after bootstrap: {e}")
        })?;
    }
    crate::set_finality_pin_anchor(lineage);
    persist_auto_pin(cfg, pin_json);
    Ok(())
}

/// Write the just-published pin for the next boot. Best-effort: a full disk
/// must not fail the advance that already succeeded - the next boot then
/// simply network-bootstraps.
fn persist_auto_pin(cfg: &LightClientConfig, pin_json: Option<Vec<u8>>) {
    let (Some(path), Some(bytes)) = (&cfg.auto_pin_path, pin_json) else {
        return;
    };
    if bytes.is_empty() {
        return;
    }
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, bytes).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Network-quorum cold bootstrap: the chain, observed from several
/// independent vantage points, is the source of truth.
///
/// Fetch the validator set of a common recent height from every configured
/// source and require at least `bootstrap_quorum` of them, and a strict
/// majority of the sources that answered, to serve EXACTLY the same set (its
/// hash is computed here, never taken from a source). That set must then have
/// signed, with more than 2/3 of its voting power, the vote extensions of
/// that height for the expected chain id, with a recent block time.
///
/// Trust statement (honest): this is agreement-of-observers, not proof. A
/// node with no pin has no validator set to check a signature against, so the
/// agreeing sources alone decide the set; its signatures only show that it is
/// a set that signs for this chain id now, and fix the time trust starts at.
/// Forging it requires controlling the quorum of the listed operators AND a
/// majority of the ones that answer. The comparison height is the highest
/// one that enough sources to agree have reached, so no smaller group can
/// steer it, and a source that cannot serve that height counts against
/// agreement. Disagreement, staleness, or ambiguity fails closed and is
/// retried later.
async fn bootstrap_from_network(cfg: &LightClientConfig) -> Result<PinnedSet, String> {
    // 1. Which sources answer, and how far along is each? All probes run at
    // once (results come back in source order), so a hanging source costs
    // one probe timeout for the step, not one per source in turn.
    lc_status::set_phase("probing");
    let probes = join_all(cfg.bootstrap_sources.iter().map(|source| async move {
        (
            source.clone(),
            fetch_latest_height_with_timeout(source, PROBE_TIMEOUT).await,
        )
    }))
    .await;
    let mut reachable: Vec<(String, u64)> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for (source, probe) in probes {
        match probe {
            Ok(height) => reachable.push((source, height)),
            Err(e) => failures.push(e),
        }
    }
    lc_status::set_sources(reachable.len() as u32, cfg.bootstrap_sources.len() as u32);
    if reachable.len() < cfg.bootstrap_quorum {
        return Err(format!(
            "network bootstrap: only {}/{} sources reachable (need {}): {}",
            reachable.len(),
            cfg.bootstrap_sources.len(),
            cfg.bootstrap_quorum,
            failures.join("; ")
        ));
    }
    lc_status::set_phase("bootstrapping");

    // 2. How many sources must agree: the configured quorum, and never less
    // than a strict majority of the sources that answered. A source that
    // answered the probe but cannot (or will not) serve the comparison height
    // therefore counts AGAINST agreement instead of dropping out of the
    // count, so a minority cannot win by steering the height to one the
    // others have pruned or not reached.
    let needed = cfg.bootstrap_quorum.max(reachable.len() / 2 + 1);

    // 3. A settled height that enough sources to agree have reached: the
    // `needed`-th highest reported head. A single source reporting a tiny
    // head, a stale one or an absurdly high one cannot move it; that source
    // simply fails to serve the height and is outvoted.
    let mut heads: Vec<u64> = reachable.iter().map(|(_, height)| *height).collect();
    heads.sort_unstable_by_key(|height| std::cmp::Reverse(*height));
    let common = heads
        .get(needed.saturating_sub(1))
        .copied()
        .unwrap_or(0)
        .saturating_sub(3);
    if common == 0 {
        return Err("network bootstrap: no common height".to_string());
    }

    // 4. Group the sources by the validator set they serve for that height.
    // Fetched from every reachable source at once, like the probes.
    let answers = join_all(reachable.iter().map(|(source, _)| async move {
        (
            source.clone(),
            fetch_validators_with_timeout(source, common, PROBE_TIMEOUT).await,
        )
    }))
    .await;
    let mut claims: Vec<SetClaim> = Vec::new();
    for (source, answer) in answers {
        let Ok(members) = answer else { continue };
        // A set CometBFT could not hold is no claim at all.
        let Some(hash) = validator_set_hash(&members) else { continue };
        claims.push(SetClaim { source, hash, members });
    }
    let agreed = agree_on_set(&claims, needed)?;

    // 5. The agreed set must be one that signs for THIS chain: more than 2/3
    // of it signed the vote extensions of that height, which bind the chain
    // id. Their signed block time is where the trust window starts.
    let now = crate::now_unix();
    let candidate = pinned_set_from(&agreed.members, &cfg.chain_id, now, common)?;
    let commit = fetch_extended_commit(&agreed.source, common + 1, PROBE_TIMEOUT).await?;
    let (_, _, min_power_bps) = crate::finality_policy();
    let signed_block_time = match verify_next_set_attestation(
        &commit,
        common,
        &candidate,
        now,
        secs(cfg.trusting_period_secs),
        secs(cfg.clock_drift_secs),
        min_power_bps,
    ) {
        Ok(NextSetAttestation::Attested(attested)) => attested.signed_block_time,
        Ok(NextSetAttestation::NotCarried { signed_block_time }) => signed_block_time,
        Err(e) => {
            return Err(format!(
                "network bootstrap: the agreed validator set did not sign height {common} of \
                 chain {}: {e}",
                cfg.chain_id
            ));
        }
    };

    // 6. Freshness: every quorum source would have to collude to replay an old
    // snapshot; reject one anyway.
    let age = now.saturating_sub(signed_block_time);
    if age.saturating_abs() > BOOTSTRAP_MAX_HEADER_AGE_SECS {
        return Err(format!(
            "network bootstrap: the agreed validator set at height {common} signed {age}s ago; \
             refusing a stale snapshot"
        ));
    }
    pinned_set_from(&agreed.members, &cfg.chain_id, signed_block_time, common)
}

/// The validator set one bootstrap source serves for the comparison height.
struct SetClaim {
    source: String,
    hash: [u8; 32],
    members: Vec<SetMember>,
}

/// Pick the validator set a quorum of sources agrees on, failing closed on
/// ambiguity.
fn agree_on_set(claims: &[SetClaim], quorum: usize) -> Result<&SetClaim, String> {
    let quorum = quorum.max(1);
    let mut groups: Vec<([u8; 32], Vec<usize>)> = Vec::new();
    for (index, claim) in claims.iter().enumerate() {
        match groups.iter_mut().find(|(hash, _)| *hash == claim.hash) {
            Some((_, members)) => members.push(index),
            None => groups.push((claim.hash, vec![index])),
        }
    }
    groups.sort_by_key(|(_, members)| std::cmp::Reverse(members.len()));
    let Some((_, winners)) = groups.first() else {
        return Err("network bootstrap: no source returned a validator set".to_string());
    };
    if winners.len() < quorum {
        return Err(format!(
            "network bootstrap: strongest agreement is {}/{} sources (need {})",
            winners.len(),
            claims.len(),
            quorum
        ));
    }
    // A rival group also reaching quorum is a fork or an attack: fail closed.
    if let Some((_, rival)) = groups.get(1) {
        if rival.len() >= quorum {
            return Err(format!(
                "network bootstrap: AMBIGUOUS, two groups of sources ({} and {}) disagree on \
                 the validator set; refusing to pick a side",
                winners.len(),
                rival.len()
            ));
        }
    }
    Ok(&claims[winners[0]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finality::canonical_vote_ext_bytes;
    use crate::valset_attest::put_uvarint;
    use ed25519_dalek::Signer as _;
    use serde_json::json;
    use std::io::{Read as _, Write as _};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const TEST_CHAIN: &str = "epix_1916-1";

    /// A validator whose consensus key the test holds, so it can sign vote
    /// extensions.
    #[derive(Clone)]
    struct KeyedValidator {
        key: ed25519_dalek::SigningKey,
        power: u64,
    }

    fn keyed(seed: u8, power: u64) -> KeyedValidator {
        KeyedValidator { key: ed25519_dalek::SigningKey::from_bytes(&[seed; 32]), power }
    }

    fn member(validator: &KeyedValidator) -> SetMember {
        SetMember { pubkey: validator.key.verifying_key().to_bytes(), voting_power: validator.power }
    }

    fn members(set: &[KeyedValidator]) -> Vec<SetMember> {
        set.iter().map(member).collect()
    }

    fn set_hash(set: &[KeyedValidator]) -> [u8; 32] {
        validator_set_hash(&members(set)).expect("a usable set")
    }

    fn pin_of(set: &[KeyedValidator], proven_at_unix: i64, height: u64) -> PinnedSet {
        pinned_set_from(&members(set), TEST_CHAIN, proven_at_unix, height).unwrap()
    }

    /// True when the pin holds exactly `set`: same keys, same voting power,
    /// nothing extra or missing.
    fn pin_is(pin: &PinnedSet, set: &[KeyedValidator]) -> bool {
        pin.validators.len() == set.len()
            && set.iter().all(|validator| {
                let member = member(validator);
                pin.validators.get(&valcons_of(&member).unwrap()).is_some_and(|pinned| {
                    pinned.pubkey == member.pubkey && pinned.voting_power == member.voting_power
                })
            })
    }

    // The address derivation, against a validator of the live chain (height
    // 6875689): CometBFT lists its address as A380…F53B.
    #[test]
    fn valcons_is_the_cometbft_address_of_the_key() {
        let entry = json!({
            "address": "A380AC0C0EA0F020E782D18A3029D9C00990F53B",
            "pub_key": {
                "type": "tendermint/PubKeyEd25519",
                "value": "UugDDzh1HVQr0MCf+PZ7tBJXKdihHNj1FKR8PqgT4gE="
            },
            "voting_power": "3800424903",
            "proposer_priority": "-1"
        });
        let member = set_member_from(&entry).unwrap();
        assert_eq!(member.voting_power, 3_800_424_903);
        let valcons = valcons_of(&member).unwrap();
        let (hrp, data) = bech32::decode(&valcons).unwrap();
        assert_eq!(hrp, VALCONS_HRP);
        let address: String = data.iter().map(|byte| format!("{byte:02X}")).collect();
        assert_eq!(address, "A380AC0C0EA0F020E782D18A3029D9C00990F53B");
    }

    #[test]
    fn a_validator_entry_must_carry_an_ed25519_key_and_a_power() {
        let good = json!({
            "pub_key": {"type": "tendermint/PubKeyEd25519", "value": "UugDDzh1HVQr0MCf+PZ7tBJXKdihHNj1FKR8PqgT4gE="},
            "voting_power": "7"
        });
        assert!(set_member_from(&good).is_ok());
        for (field, value) in [
            ("/pub_key/type", json!("tendermint/PubKeySecp256k1")),
            ("/pub_key/value", json!("UugD")),
            ("/pub_key/value", json!("not base64")),
            ("/voting_power", json!("-1")),
            ("/voting_power", json!(7)),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(field).unwrap() = value.clone();
            assert!(set_member_from(&bad).is_err(), "{field} = {value} was accepted");
        }
    }

    #[test]
    fn pinned_set_from_maps_all_fields() {
        let set = [keyed(1, 100), keyed(2, 50)];
        let pin = pinned_set_from(&members(&set), "epix_1916-1", 1_800_000_000, 6_000_000).unwrap();
        assert_eq!(pin.validators.len(), 2);
        assert_eq!(pin.total_power, 150);
        assert_eq!(pin.chain_id, "epix_1916-1");
        assert_eq!(pin.pinned_at_unix, 1_800_000_000);
        assert_eq!(pin.pinned_at_height, 6_000_000);
        assert!(pin_is(&pin, &set));
        assert!(!pin_is(&pin, &[keyed(1, 100), keyed(2, 51)]));
        assert!(!pin_is(&pin, &[keyed(1, 100)]));
        // The same key twice is not a validator set.
        let twice = [member(&set[0]), member(&set[0])];
        assert!(pinned_set_from(&twice, "epix_1916-1", 1, 1).is_err());
    }

    // ---- network-quorum agreement ----

    fn claim(source: &str, set: &[KeyedValidator]) -> SetClaim {
        SetClaim { source: source.to_string(), hash: set_hash(set), members: members(set) }
    }

    #[test]
    fn quorum_agreement_adopts_the_majority_set() {
        let (real, forged) = ([keyed(1, 10)], [keyed(9, 10)]);
        let claims = [claim("a", &real), claim("b", &forged), claim("c", &real)];
        let agreed = agree_on_set(&claims, 2).unwrap();
        assert_eq!(agreed.source, "a");
        assert_eq!(agreed.hash, set_hash(&real));
    }

    #[test]
    fn below_quorum_fails_closed() {
        let claims = [claim("a", &[keyed(1, 10)])];
        let err = agree_on_set(&claims, 2).err().unwrap();
        assert!(err.contains("strongest agreement is 1/1"), "{err}");
        assert!(agree_on_set(&[], 1).is_err());
    }

    #[test]
    fn ambiguous_split_fails_closed() {
        let (real, forged) = ([keyed(1, 10)], [keyed(9, 10)]);
        let claims =
            [claim("a", &real), claim("b", &real), claim("c", &forged), claim("d", &forged)];
        let err = agree_on_set(&claims, 2).err().unwrap();
        assert!(err.contains("AMBIGUOUS"), "{err}");
    }

    // ---- The rest runs the real fetch and verification code against local
    // CometBFT RPC stand-ins that serve chains signed with test keys.

    fn put_bytes(field: u8, bytes: &[u8], out: &mut Vec<u8>) {
        out.push((field << 3) | 2);
        put_uvarint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    fn put_varint(field: u8, value: u64, out: &mut Vec<u8>) {
        out.push(field << 3);
        put_uvarint(value, out);
    }

    /// One `abci.ExtendedVoteInfo` as the proposer injects it: the vote
    /// extension `signer` made at `height`, listed under `listed_as`'s
    /// address. The extension names `next_set` when given.
    fn signed_vote(
        signer: &KeyedValidator,
        listed_as: &KeyedValidator,
        height: u64,
        block_time: i64,
        next_set: Option<[u8; 32]>,
        chain_id: &str,
    ) -> Vec<u8> {
        let mut extension = Vec::new();
        put_varint(1, height, &mut extension);
        put_varint(2, block_time as u64, &mut extension);
        put_bytes(3, "ab".repeat(32).as_bytes(), &mut extension);
        if let Some(hash) = next_set {
            put_bytes(9, &hash, &mut extension);
        }
        let message = canonical_vote_ext_bytes(&extension, height as i64, 0, chain_id);
        let mut validator = Vec::new();
        put_bytes(1, &consensus_address(&member(listed_as).pubkey), &mut validator);
        put_varint(3, listed_as.power, &mut validator);
        let mut vote = Vec::new();
        put_bytes(1, &validator, &mut vote);
        put_bytes(3, &extension, &mut vote);
        put_bytes(4, &signer.key.sign(&message).to_bytes(), &mut vote);
        put_varint(5, 2, &mut vote);
        vote
    }

    /// A local CometBFT RPC stand-in. `handler` maps a request path to the
    /// JSON body; `None` answers with a JSON-RPC error, as a node does for a
    /// height it cannot serve. Runs until dropped.
    struct RpcMock {
        url: String,
        stop: Arc<AtomicBool>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl RpcMock {
        fn spawn(handler: impl Fn(&str) -> Option<serde_json::Value> + Send + 'static) -> Self {
            let listener =
                std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = stop.clone();
            let worker = std::thread::spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 2048];
                    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(read) => request.extend_from_slice(&chunk[..read]),
                        }
                    }
                    let request = String::from_utf8_lossy(&request).into_owned();
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = match handler(path) {
                        Some(body) => ("200 OK", body),
                        None => (
                            "500 Internal Server Error",
                            json!({"jsonrpc": "2.0", "id": -1, "error": {
                                "code": -32603,
                                "message": "Internal error",
                                "data": "height is not available"
                            }}),
                        ),
                    };
                    let body = serde_json::to_vec(&body).unwrap();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(&body);
                }
            });
            Self {
                url,
                stop,
                worker: Some(worker),
            }
        }
    }

    impl Drop for RpcMock {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn height_of(path: &str) -> Option<u64> {
        path.split_once("height=")?.1.split('&').next()?.parse().ok()
    }

    /// One chain as an RPC source tells it: the head it reports, the heights
    /// it serves, and the validator set in force from each listed height on.
    /// At every height the full set of that height signs a vote extension
    /// naming the next set, unless `votes` replaces them. Blocks are one
    /// second apart.
    #[derive(Clone)]
    struct FakeChain {
        chain_id: String,
        head: u64,
        head_time: i64,
        /// Lowest height served (a pruned node); lower requests fail.
        earliest: u64,
        /// Serve any requested height, whatever head `/status` reports.
        serve_any_height: bool,
        sets: Vec<(u64, Vec<KeyedValidator>)>,
        /// The first height whose vote extensions name the next validator
        /// set: the chain upgrade.
        attests_from: u64,
        /// Replaces the vote extensions made at a height.
        votes: HashMap<u64, Vec<Vec<u8>>>,
    }

    impl FakeChain {
        fn new(head: u64, head_time: i64, sets: Vec<(u64, Vec<KeyedValidator>)>) -> Self {
            Self {
                chain_id: TEST_CHAIN.to_string(),
                head,
                head_time,
                earliest: 1,
                serve_any_height: false,
                sets,
                attests_from: 1,
                votes: HashMap::new(),
            }
        }

        fn set_at(&self, height: u64) -> &[KeyedValidator] {
            let (_, set) = self
                .sets
                .iter()
                .rev()
                .find(|(from, _)| *from <= height)
                .expect("a validator set for the height");
            set
        }

        fn time_at(&self, height: u64) -> i64 {
            self.head_time - (self.head as i64 - height as i64)
        }

        /// The vote extensions made at `height`.
        fn votes_at(&self, height: u64) -> Vec<Vec<u8>> {
            if let Some(votes) = self.votes.get(&height) {
                return votes.clone();
            }
            let next_set = (height >= self.attests_from).then(|| set_hash(self.set_at(height + 1)));
            self.set_at(height)
                .iter()
                .map(|validator| {
                    signed_vote(validator, validator, height, self.time_at(height), next_set, &self.chain_id)
                })
                .collect()
        }

        fn answer(&self, path: &str) -> Option<serde_json::Value> {
            if path == "/status" {
                return Some(json!({"result": {"sync_info": {
                    "latest_block_height": self.head.to_string()
                }}}));
            }
            let height = height_of(path)?;
            if height < self.earliest {
                return None;
            }
            if path.starts_with("/block?") {
                if height > self.head && !self.serve_any_height {
                    return None;
                }
                let mut commit = Vec::new();
                for vote in self.votes_at(height - 1) {
                    put_bytes(2, &vote, &mut commit);
                }
                let tx0 = base64::engine::general_purpose::STANDARD.encode(commit);
                return Some(json!({"result": {"block": {
                    "header": {"height": height.to_string()},
                    "data": {"txs": [tx0]}
                }}}));
            }
            if path.starts_with("/validators?") {
                if height > self.head + 1 && !self.serve_any_height {
                    return None;
                }
                let validators: Vec<serde_json::Value> = self
                    .set_at(height)
                    .iter()
                    .map(|validator| {
                        let pubkey = member(validator).pubkey;
                        json!({
                            "address": "",
                            "pub_key": {
                                "type": "tendermint/PubKeyEd25519",
                                "value": base64::engine::general_purpose::STANDARD.encode(pubkey)
                            },
                            "voting_power": validator.power.to_string(),
                            "proposer_priority": "0"
                        })
                    })
                    .collect();
                return Some(json!({"result": {
                    "block_height": height.to_string(),
                    "count": validators.len().to_string(),
                    "total": validators.len().to_string(),
                    "validators": validators
                }}));
            }
            None
        }

        fn serve(&self) -> RpcMock {
            let chain = self.clone();
            RpcMock::spawn(move |path| chain.answer(path))
        }
    }

    /// The process-global trust state for one light-client test: serialized
    /// against every other test that moves it (the light client also writes
    /// the status cell `lc_status_tests` asserts on), and restored after.
    struct LcTestGlobals {
        verify: bool,
        pinned: Option<PinnedSet>,
        anchor: Option<String>,
        _route: tokio::sync::MutexGuard<'static, ()>,
        _finality: tokio::sync::MutexGuard<'static, ()>,
    }

    async fn lc_test_globals(pin: Option<PinnedSet>) -> LcTestGlobals {
        let finality = crate::finality_state_test_guard().await;
        let route = crate::chain_route_test_guard().await;
        crate::set_chain_route(None, false);
        let saved = LcTestGlobals {
            verify: crate::verify_finality_enabled(),
            pinned: crate::pinned_validators(),
            anchor: crate::finality_pin_anchor(),
            _route: route,
            _finality: finality,
        };
        crate::set_verify_finality(false);
        crate::checkpoint::reset_for_test();
        crate::set_pinned_validators(pin);
        crate::set_finality_pin_anchor(None);
        crate::set_verify_finality(true);
        saved
    }

    impl Drop for LcTestGlobals {
        fn drop(&mut self) {
            crate::set_verify_finality(false);
            crate::checkpoint::reset_for_test();
            crate::set_pinned_validators(self.pinned.take());
            crate::set_finality_pin_anchor(self.anchor.take());
            crate::set_verify_finality(self.verify);
        }
    }

    fn test_cfg(dir: &Path, rpc_url: &str, bootstrap_sources: &[&RpcMock]) -> LightClientConfig {
        let mut cfg = LightClientConfig::new();
        cfg.rpc_url = rpc_url.to_string();
        cfg.chain_id = TEST_CHAIN.to_string();
        cfg.bootstrap_sources = bootstrap_sources
            .iter()
            .map(|source| source.url.clone())
            .collect();
        cfg.bootstrap_quorum = DEFAULT_BOOTSTRAP_QUORUM;
        cfg.checkpoint_path = Some(dir.join("xid_finality_checkpoint.json"));
        cfg.auto_pin_path = Some(dir.join("xid_lc_pin.json"));
        cfg
    }

    /// A node that starts from the operator pin `set` at height 100, proven
    /// ten minutes ago, with its checkpoint in `dir`.
    async fn pinned_node(set: &[KeyedValidator], dir: &Path) -> (LcTestGlobals, PinnedSet) {
        let pin = pin_of(set, crate::now_unix() - 600, 100);
        let globals = lc_test_globals(Some(pin.clone())).await;
        crate::configure_finality_checkpoint(dir.join("xid_finality_checkpoint.json")).unwrap();
        (globals, pin)
    }

    fn pinned_validators_set() -> [KeyedValidator; 3] {
        [keyed(1, 10), keyed(2, 10), keyed(3, 10)]
    }

    fn attacker_set() -> [KeyedValidator; 3] {
        [keyed(11, 10), keyed(12, 10), keyed(13, 10)]
    }

    fn assert_pin_untouched(cfg: &LightClientConfig, pin: &PinnedSet) {
        let active = crate::pinned_validators().expect("a pin stays installed");
        assert_eq!(
            crate::finality_pin_fingerprint(&active),
            crate::finality_pin_fingerprint(pin),
            "the pin must still be the trust root (now at height {})",
            active.pinned_at_height
        );
        assert!(
            !cfg.auto_pin_path.as_ref().unwrap().exists(),
            "no pin may be persisted for the next boot"
        );
    }

    #[tokio::test]
    async fn no_pin_and_no_bootstrap_sources_is_an_error() {
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_cfg(dir.path(), "http://127.0.0.1:1", &[]);
        let err = advance_trusted_set(&cfg).await.unwrap_err();
        assert!(err.contains("network bootstrapping is disabled"), "{err}");
        assert!(crate::pinned_validators().is_none());
    }

    /// One hostile RPC serves a chain run by its own validator set from the
    /// height after the pin. Without a pinned key all it can put under the
    /// pinned validators' addresses are signatures made with its own keys.
    /// The trusted set must not move.
    #[tokio::test]
    async fn hostile_rpc_cannot_replace_the_pinned_set() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let attacker = attacker_set();
        let dir = tempfile::tempdir().unwrap();
        let (_globals, pin) = pinned_node(&pinned, dir.path()).await;

        let mut chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (101, attacker.to_vec())],
        );
        let handover_to_attacker = Some(set_hash(&attacker));
        let impostors = pinned
            .iter()
            .zip(&attacker)
            .map(|(pinned, attacker)| {
                signed_vote(attacker, pinned, 100, chain.time_at(100), handover_to_attacker, TEST_CHAIN)
            })
            .collect();
        chain.votes.insert(100, impostors);
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let outcome = advance_trusted_set(&cfg).await;
        let err = outcome.expect_err("a handover no pinned validator signed was followed");
        assert!(err.contains("cannot bridge trust from 100"), "{err}");
        assert_pin_untouched(&cfg, &pin);
    }

    /// Positive control: the pinned set hands over to a rotated set, and the
    /// light client follows it to the head. Two thirds of the pinned power
    /// are still validators at the head, which is not MORE than two thirds,
    /// so the head alone proves nothing and the handover itself is found.
    #[tokio::test]
    async fn a_rotation_the_pinned_set_signed_is_followed() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let rotated = [pinned[0].clone(), pinned[1].clone(), keyed(4, 10)];
        let dir = tempfile::tempdir().unwrap();
        let (_globals, _pin) = pinned_node(&pinned, dir.path()).await;

        let chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (150, rotated.to_vec())],
        );
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let outcome = advance_trusted_set(&cfg).await;
        assert_eq!(outcome, Ok(Advance::Advanced { height: 201, validators: 3 }));
        let active = crate::pinned_validators().expect("pin");
        assert_eq!(active.pinned_at_height, 201);
        assert_eq!(active.pinned_at_unix, chain.time_at(200), "the signed block time of height 200");
        assert!(pin_is(&active, &rotated));
        assert!(cfg.auto_pin_path.as_ref().unwrap().exists(), "the pin is kept for the next boot");

        // Nothing new on the chain: the next cycle has nothing to do.
        assert_eq!(advance_trusted_set(&cfg).await, Ok(Advance::UpToDate { height: 201 }));
    }

    /// A set that did not change is followed in one step, however far ahead
    /// the head is.
    #[tokio::test]
    async fn an_unchanged_set_is_followed_in_one_step() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let dir = tempfile::tempdir().unwrap();
        let (_globals, _pin) = pinned_node(&pinned, dir.path()).await;
        let chain = FakeChain::new(5_000_000, now - 5, vec![(1, pinned.to_vec())]);
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        let rpc = RpcMock::spawn(move |path| {
            seen.lock().unwrap().push(path.to_string());
            chain.answer(path)
        });
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let outcome = advance_trusted_set(&cfg).await;
        assert_eq!(outcome, Ok(Advance::Advanced { height: 4_999_999, validators: 3 }));
        let asked = asked.lock().unwrap();
        assert_eq!(asked.len(), 3, "status, one block, one validator set: {asked:?}");
    }

    /// The handover needs MORE than two thirds of the trusted voting power:
    /// one validator, or exactly two thirds, cannot hand the set over.
    #[tokio::test]
    async fn a_handover_needs_more_than_two_thirds_of_the_pinned_set() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let attacker = attacker_set();
        let dir = tempfile::tempdir().unwrap();
        let (_globals, pin) = pinned_node(&pinned, dir.path()).await;

        for signers in [&pinned[..1], &pinned[..2]] {
            let mut chain = FakeChain::new(
                202,
                now - 60,
                vec![(1, pinned.to_vec()), (101, attacker.to_vec())],
            );
            let votes = signers
                .iter()
                .map(|signer| {
                    signed_vote(signer, signer, 100, chain.time_at(100), Some(set_hash(&attacker)), TEST_CHAIN)
                })
                .collect();
            chain.votes.insert(100, votes);
            let rpc = chain.serve();
            let cfg = test_cfg(dir.path(), &rpc.url, &[]);
            let outcome = advance_trusted_set(&cfg).await;
            let err = outcome.expect_err("the set was handed over by too few validators");
            assert!(err.contains("cannot bridge trust from 100"), "{} of 3 signed: {err}", signers.len());
            assert_pin_untouched(&cfg, &pin);
        }
    }

    /// The validator set an endpoint serves must be the one the validators
    /// signed. Here every signature is real and names the honest next set,
    /// and the endpoint serves its own set for that height.
    #[tokio::test]
    async fn a_set_that_is_not_the_signed_one_is_refused() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let dir = tempfile::tempdir().unwrap();
        let (_globals, pin) = pinned_node(&pinned, dir.path()).await;
        let chain = FakeChain::new(202, now - 60, vec![(1, pinned.to_vec())]);
        let forged = FakeChain::new(202, now - 60, vec![(1, attacker_set().to_vec())]);
        let rpc = RpcMock::spawn(move |path| match path.starts_with("/validators?") {
            true => forged.answer(path),
            false => chain.answer(path),
        });
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let err = advance_trusted_set(&cfg).await.unwrap_err();
        assert!(err.contains("does not hash to the value the validators signed"), "{err}");
        assert_pin_untouched(&cfg, &pin);
    }

    /// Signatures only bind while the signers are still accountable. A pin
    /// older than the trusting period must not be followed from at all, even
    /// when every pinned key signs the handover (keys of long-unbonded
    /// validators cost nothing to misuse).
    #[tokio::test]
    async fn a_pin_older_than_the_trusting_period_is_not_followed() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let attacker = attacker_set();
        let stale = now - DEFAULT_TRUSTING_PERIOD_SECS as i64 - 3600;
        let pin = pin_of(&pinned, stale, 100);
        let _globals = lc_test_globals(Some(pin.clone())).await;
        let dir = tempfile::tempdir().unwrap();
        crate::configure_finality_checkpoint(dir.path().join("xid_finality_checkpoint.json"))
            .unwrap();

        // Every pinned key signs the handover to the attacker's set.
        let chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (101, attacker.to_vec())],
        );
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);
        let outcome = advance_trusted_set(&cfg).await;
        assert_eq!(outcome, Ok(Advance::AnchorExpired { trusted_unix: stale }));
        assert_pin_untouched(&cfg, &pin);
    }

    /// Before the chain upgrade the extensions name no validator set. The
    /// light client says so and leaves the pin alone.
    #[tokio::test]
    async fn a_chain_that_does_not_attest_validator_sets_is_named() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let dir = tempfile::tempdir().unwrap();
        let (_globals, pin) = pinned_node(&pinned, dir.path()).await;
        let mut chain = FakeChain::new(202, now - 60, vec![(1, pinned.to_vec())]);
        chain.attests_from = u64::MAX;
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let err = advance_trusted_set(&cfg).await.unwrap_err();
        assert!(err.contains("does not attest validator sets yet"), "{err}");
        assert_pin_untouched(&cfg, &pin);
    }

    /// A node that was last online before the chain upgrade crosses it: the
    /// heights before the upgrade prove nothing, and the handover to a much
    /// changed set after it is found and followed.
    #[tokio::test]
    async fn trust_crosses_the_chain_upgrade() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let changed = [pinned[0].clone(), keyed(4, 10), keyed(5, 10)];
        let dir = tempfile::tempdir().unwrap();
        let (_globals, _pin) = pinned_node(&pinned, dir.path()).await;
        let mut chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (190, changed.to_vec())],
        );
        chain.attests_from = 180;
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let outcome = advance_trusted_set(&cfg).await;
        assert_eq!(outcome, Ok(Advance::Advanced { height: 201, validators: 3 }));
        assert!(pin_is(&crate::pinned_validators().expect("pin"), &changed));
    }

    /// The set changed for good before the chain attested validator sets:
    /// there is no signed handover to find, and the pin stays.
    #[tokio::test]
    async fn a_change_from_before_the_upgrade_cannot_be_followed() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let changed = [pinned[0].clone(), keyed(4, 10), keyed(5, 10)];
        let dir = tempfile::tempdir().unwrap();
        let (_globals, pin) = pinned_node(&pinned, dir.path()).await;
        let mut chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (150, changed.to_vec())],
        );
        chain.attests_from = 180;
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let err = advance_trusted_set(&cfg).await.unwrap_err();
        assert!(err.contains("cannot bridge trust"), "{err}");
        assert_pin_untouched(&cfg, &pin);
    }

    /// A catch-up that fails part of the way keeps the sets it proved: the
    /// pin moves to the last proven one, and the error is still reported.
    #[tokio::test]
    async fn a_catch_up_that_fails_keeps_what_it_proved() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let middle = [pinned[0].clone(), keyed(4, 10), keyed(5, 10)];
        let last = [keyed(6, 10), keyed(7, 10), keyed(8, 10)];
        let dir = tempfile::tempdir().unwrap();
        let (_globals, _pin) = pinned_node(&pinned, dir.path()).await;
        let mut chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (130, middle.to_vec()), (170, last.to_vec())],
        );
        // Nobody signs the second handover.
        chain.votes.insert(169, Vec::new());
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let err = advance_trusted_set(&cfg).await.unwrap_err();
        assert!(err.contains("cannot bridge trust"), "{err}");
        let active = crate::pinned_validators().expect("pin");
        assert!(pin_is(&active, &middle), "the pin is at height {}", active.pinned_at_height);
        assert!((130..=169).contains(&active.pinned_at_height));
    }

    /// A signed block time ahead of this machine's clock means the clock is
    /// behind: the error says so (the node turns it into a hint).
    #[tokio::test]
    async fn a_signed_time_ahead_of_the_clock_names_the_clock() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let dir = tempfile::tempdir().unwrap();
        let (_globals, pin) = pinned_node(&pinned, dir.path()).await;
        let chain = FakeChain::new(202, now + 3600, vec![(1, pinned.to_vec())]);
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let err = advance_trusted_set(&cfg).await.unwrap_err();
        assert!(err.contains("ahead of this node's clock"), "{err}");
        assert_pin_untouched(&cfg, &pin);
    }

    // ---- network bootstrap ----

    fn honest_set() -> [KeyedValidator; 4] {
        [keyed(21, 10), keyed(22, 10), keyed(23, 10), keyed(24, 10)]
    }

    /// A node with no pin takes the set its sources agree on as the first
    /// pin, and follows the chain from it.
    #[tokio::test]
    async fn a_node_without_a_pin_bootstraps_from_agreeing_sources() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let honest = FakeChain::new(1000, now - 5, vec![(1, honest_set().to_vec())]);
        let sources = [honest.serve(), honest.serve(), honest.serve()];
        let cfg = test_cfg(dir.path(), &sources[0].url, &[&sources[0], &sources[1], &sources[2]]);

        let outcome = advance_trusted_set(&cfg).await;
        assert_eq!(outcome, Ok(Advance::Advanced { height: 999, validators: 4 }));
        let active = crate::pinned_validators().expect("the first pin");
        assert!(pin_is(&active, &honest_set()));
        assert_eq!(active.chain_id, TEST_CHAIN);
        assert!(crate::verify_finality_enabled());
        assert!(cfg.auto_pin_path.as_ref().unwrap().exists());
    }

    /// The agreed set is in force even when the chain cannot be followed from
    /// it yet (a chain that does not attest validator sets).
    #[tokio::test]
    async fn the_agreed_set_is_kept_when_following_fails() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let mut honest = FakeChain::new(1000, now - 5, vec![(1, honest_set().to_vec())]);
        honest.attests_from = u64::MAX;
        let sources = [honest.serve(), honest.serve()];
        let cfg = test_cfg(dir.path(), &sources[0].url, &[&sources[0], &sources[1]]);

        let err = advance_trusted_set(&cfg).await.unwrap_err();
        assert!(err.contains("does not attest validator sets yet"), "{err}");
        let active = crate::pinned_validators().expect("the agreed set");
        assert_eq!(active.pinned_at_height, 997);
        assert_eq!(active.pinned_at_unix, honest.time_at(997));
        assert!(pin_is(&active, &honest_set()));
    }

    /// Sources that agree on a set that signs for ANOTHER chain id are not an
    /// anchor for this one.
    #[tokio::test]
    async fn a_set_that_signs_for_another_chain_is_refused() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let mut other = FakeChain::new(1000, now - 5, vec![(1, honest_set().to_vec())]);
        other.chain_id = "other_1-1".to_string();
        let sources = [other.serve(), other.serve()];
        let cfg = test_cfg(dir.path(), &sources[0].url, &[&sources[0], &sources[1]]);

        let err = bootstrap_from_network(&cfg).await.unwrap_err();
        assert!(err.contains("did not sign height 997 of chain epix_1916-1"), "{err}");
    }

    /// Sources that agree on a set whose last signatures are hours old are
    /// replaying a snapshot.
    #[tokio::test]
    async fn a_stale_agreed_set_is_refused() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let old = FakeChain::new(1000, now - 2 * 3600, vec![(1, honest_set().to_vec())]);
        let sources = [old.serve(), old.serve()];
        let cfg = test_cfg(dir.path(), &sources[0].url, &[&sources[0], &sources[1]]);

        let err = bootstrap_from_network(&cfg).await.unwrap_err();
        assert!(err.contains("refusing a stale snapshot"), "{err}");
    }

    /// One source that reports a tiny height, or a height the others
    /// have pruned, must not keep the honest sources from agreeing.
    #[tokio::test]
    async fn one_low_source_cannot_block_bootstrap() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let mut honest = FakeChain::new(1000, now - 5, vec![(1, honest_set().to_vec())]);
        honest.earliest = 900;
        let honest_sources = [honest.serve(), honest.serve(), honest.serve()];

        let mut blocked = Vec::new();
        for low_head in [3u64, 500] {
            let low = FakeChain::new(low_head, now - 5, vec![(1, attacker_set().to_vec())]);
            let low_source = low.serve();
            let cfg = test_cfg(
                dir.path(),
                &honest_sources[0].url,
                &[
                    &honest_sources[0],
                    &honest_sources[1],
                    &honest_sources[2],
                    &low_source,
                ],
            );
            match bootstrap_from_network(&cfg).await {
                Ok(anchor) => {
                    assert!(pin_is(&anchor, &honest_set()));
                    assert_eq!(anchor.pinned_at_unix, honest.time_at(anchor.pinned_at_height));
                }
                Err(e) => blocked.push(format!("a source reporting height {low_head}: {e}")),
            }
        }
        assert!(
            blocked.is_empty(),
            "one source blocked 3 agreeing sources: {blocked:#?}"
        );
    }

    /// The forged chain two colluding sources serve: their own validator set,
    /// every height signed, at whatever height they are asked for.
    fn colluding_chain(reported_head: u64, now: i64) -> FakeChain {
        let mut chain = FakeChain::new(
            reported_head,
            now - 600,
            vec![(1, attacker_set().to_vec())],
        );
        chain.serve_any_height = true;
        chain
    }

    /// A pruned honest node near the real mainnet head.
    fn pruned_honest_chain(now: i64) -> FakeChain {
        let mut chain = FakeChain::new(6_786_879, now - 5, vec![(1, honest_set().to_vec())]);
        chain.earliest = 6_599_001;
        chain
    }

    /// Two of four sources report a low head, so the comparison height
    /// is one the honest (pruned) sources cannot serve, and only the two
    /// forged answers are left to "agree". Their set must not become the
    /// node's first pin.
    #[tokio::test]
    async fn two_colluding_sources_cannot_choose_the_height() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let honest = pruned_honest_chain(now);
        let forged = colluding_chain(5, now);
        let (honest_a, honest_b) = (honest.serve(), honest.serve());
        let (evil_a, evil_b) = (forged.serve(), forged.serve());
        let cfg = test_cfg(
            dir.path(),
            &evil_a.url,
            &[&evil_a, &honest_a, &evil_b, &honest_b],
        );

        let outcome = advance_trusted_set(&cfg).await;
        let installed = crate::pinned_validators();
        assert!(
            outcome.is_err() && installed.is_none(),
            "2 of 4 sources chose the height and their forged chain was adopted; \
             the attacker's set is now the pin: {}",
            installed.as_ref().is_some_and(|pin| pin_is(pin, &attacker_set())),
        );
        assert!(!cfg.auto_pin_path.as_ref().unwrap().exists(), "no pin may be persisted");
    }

    /// Guard for the height rule itself: reporting a head far ABOVE the
    /// honest sources must not let two sources pick the height either.
    #[tokio::test]
    async fn two_colluding_sources_cannot_choose_a_future_height() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let honest = pruned_honest_chain(now);
        let forged = colluding_chain(9_000_000, now);
        let (honest_a, honest_b) = (honest.serve(), honest.serve());
        let (evil_a, evil_b) = (forged.serve(), forged.serve());
        let cfg = test_cfg(
            dir.path(),
            &evil_a.url,
            &[&evil_a, &honest_a, &evil_b, &honest_b],
        );
        let anchor = bootstrap_from_network(&cfg).await;
        assert!(
            anchor.is_err(),
            "2 of 4 sources reported a future head and their forged set was adopted"
        );
    }

    /// RESIDUAL, not fixed: with one honest source unreachable, two
    /// colluding sources are a majority of the three that answer, and their
    /// forged anchor is adopted. Closing this needs agreement from a majority
    /// of the CONFIGURED sources, which with today's defaults lets a single
    /// lagging source block every cold bootstrap; that trade-off is the
    /// owner's call. Ignored so the gap stays written down and re-checkable.
    #[tokio::test]
    #[ignore = "accepted residual at the default quorum of 2; a quorum of 3 closes it, see the next test"]
    async fn residual_two_colluders_with_one_honest_source_down() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let honest = pruned_honest_chain(now);
        let forged = colluding_chain(5, now);
        let honest_a = honest.serve();
        let (evil_a, evil_b) = (forged.serve(), forged.serve());
        let mut cfg = test_cfg(dir.path(), &evil_a.url, &[&evil_a, &honest_a, &evil_b]);
        // The fourth configured source refuses connections.
        let dead = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        cfg.bootstrap_sources
            .push(format!("http://{}", dead.local_addr().unwrap()));
        drop(dead);
        let anchor = bootstrap_from_network(&cfg).await;
        assert!(
            anchor.is_err(),
            "2 colluding sources out of 3 reachable (4 configured) had their forged set adopted"
        );
    }

    /// The default quorum stays 2 (the residual above),
    /// and an operator who picks 3 on the Config page closes it: two
    /// colluders out of three reachable sources no longer suffice.
    #[tokio::test]
    async fn a_quorum_of_three_refuses_two_colluders_with_one_source_down() {
        let now = crate::now_unix();
        let _globals = lc_test_globals(None).await;
        let dir = tempfile::tempdir().unwrap();
        let honest = pruned_honest_chain(now);
        let forged = colluding_chain(5, now);
        let honest_a = honest.serve();
        let (evil_a, evil_b) = (forged.serve(), forged.serve());
        let mut cfg = test_cfg(dir.path(), &evil_a.url, &[&evil_a, &honest_a, &evil_b]);
        let dead = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        cfg.bootstrap_sources
            .push(format!("http://{}", dead.local_addr().unwrap()));
        drop(dead);
        cfg.bootstrap_quorum = 3;
        let anchor = bootstrap_from_network(&cfg).await;
        assert!(anchor.is_err(), "a quorum of 3 adopted the colluders' set");
    }
}
