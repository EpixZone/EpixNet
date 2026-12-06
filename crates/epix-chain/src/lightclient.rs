//! Self-advancing validator-set tracking: a CometBFT light client that keeps
//! the xID finality pin current so nodes never need a shipped re-pin.
//!
//! The static pin (`xid_pin.json`) remains the COLD-START ANCHOR — the root of
//! trust a fresh install starts from. From there, this module advances trust
//! forward using CometBFT's own consensus: each new signed header is accepted
//! only if validators holding at least 1/3 of an already-trusted set signed it
//! (skipping verification, audited `tendermint-light-client-verifier`), exactly
//! how IBC light clients follow a chain. Each accepted header carries the
//! `validators_hash` of the set at that height; the set fetched for that height
//! must hash to it, and that set becomes the new [`crate::PinnedSet`] the xID
//! vote-extension verifier checks attestations against.
//!
//! Consequences:
//! - The trusted set is always ≈ the live set, so no drift buffer is needed on
//!   top of the >2/3 attestation threshold, and validator churn/maintenance
//!   does not strand resolution.
//! - A continuously-running client (or one that connects at least once per
//!   trusting period, 2/3 × unbonding ≈ 14 days) NEVER re-pins manually — a
//!   year-old binary keeps working.
//! - Verification cost is a handful of ed25519 verifies per advance: fine for
//!   mobile.
//!
//! Fail-closed: any verification failure leaves the current pin untouched.
//! The light client can only ever be a liveness upgrade, not a safety
//! downgrade — a hostile RPC that serves garbage stalls advancement (until the
//! weak-subjectivity window lapses, as before), it cannot rotate the set.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::future::join_all;
use tendermint::block::signed_header::SignedHeader;
use tendermint::validator::{Info as TmValidatorInfo, Set as TmValidatorSet};
use tendermint_light_client_verifier::options::Options;
use tendermint_light_client_verifier::types::{TrustedBlockState, UntrustedBlockState};
use tendermint_light_client_verifier::{ProdVerifier, Verdict, Verifier};

use crate::finality::{PinnedSet, PinnedValidator};
use crate::lc_status;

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

/// How many bootstrap sources must agree EXACTLY (same chain id, same header
/// hash, same validator-set hashes at a common height) before their answer is
/// adopted as a fresh trust anchor. This is a floor: the agreeing group must
/// also be a strict majority of the sources that answered.
pub const DEFAULT_BOOTSTRAP_QUORUM: usize = 2;

/// A bootstrap header must be recent: every quorum source would have to
/// collude to replay an old snapshot, and even then this bound rejects it.
const BOOTSTRAP_MAX_HEADER_AGE_SECS: i64 = 3600;

/// Trusting period: how stale a trusted header may be and still serve as a
/// verification base. 2/3 of the chain's unbonding period (21 d), the standard
/// light-client margin: within it, >1/3 of any trusted set is still bonded and
/// slashable, so signatures from it cannot be costlessly forged.
pub const DEFAULT_TRUSTING_PERIOD_SECS: u64 = 14 * 24 * 3600;

/// Max bisection steps before giving up on one advance attempt. 2^40 blocks is
/// far beyond any real gap inside a trusting period.
const MAX_BISECTION_STEPS: usize = 40;

/// Total timeout for one CometBFT RPC request on the normal path.
const RPC_TIMEOUT: Duration = Duration::from_secs(20);

/// Total timeout for the cold-bootstrap probes (`/status` and `/commit` on
/// every source at once). Shorter than the normal one because a dead source
/// holds up the whole step for this long; still long enough for a Tor round
/// trip plus TLS.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The consensus-address bech32 prefix attestations key validators by.
const VALCONS_HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("epixvalcons");

/// Configuration for one advance cycle.
#[derive(Clone, Debug)]
pub struct LightClientConfig {
    /// CometBFT RPC base URL (`/commit`, `/validators`, `/status`).
    pub rpc_url: String,
    /// Where the trusted state persists (beside the finality checkpoint).
    pub state_path: PathBuf,
    pub trusting_period_secs: u64,
    pub clock_drift_secs: u64,
    /// The chain id a network bootstrap must find.
    pub chain_id: String,
    /// Independent endpoints for the network-quorum bootstrap; empty disables
    /// network bootstrapping (a stale anchor then reports [`Advance::AnchorExpired`]).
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

impl LightClientConfig {
    pub fn new(state_path: PathBuf) -> Self {
        Self {
            rpc_url: std::env::var("EPIX_CMT_RPC_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_CMT_RPC_URL.to_string()),
            state_path,
            trusting_period_secs: DEFAULT_TRUSTING_PERIOD_SECS,
            clock_drift_secs: 30,
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            bootstrap_sources: DEFAULT_BOOTSTRAP_SOURCES
                .iter()
                .map(ToString::to_string)
                .collect(),
            bootstrap_quorum: DEFAULT_BOOTSTRAP_QUORUM,
            checkpoint_path: None,
            auto_pin_path: None,
        }
    }
}

/// Outcome of one [`advance_trusted_set`] cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Advance {
    /// Verified up to `height`; the pinned set was refreshed from it.
    Advanced { height: u64, validators: usize },
    /// Already at (or within one block of) the chain head; nothing to do.
    UpToDate { height: u64 },
    /// The trusted state is older than the trusting period and network
    /// bootstrapping is disabled, so no fresh anchor can be established. The
    /// current pin is left untouched (it fails closed on its own
    /// weak-subjectivity clock).
    AnchorExpired { trusted_unix: i64 },
}

/// The durable trusted state: the last light-client-verified signed header and
/// the NEXT validator set it committed to (`next_validators_hash`), which is
/// exactly what verifying the following untrusted header requires. Stored as
/// the CometBFT RPC JSON shapes so (de)serialization is tendermint-rs's own.
#[derive(serde::Serialize, serde::Deserialize)]
struct TrustedStateFile {
    version: u32,
    chain_id: String,
    signed_header: SignedHeader,
    next_validators: Vec<TmValidatorInfo>,
    /// The operator pin this trust was first spliced from
    /// ([`crate::finality_pin_anchor`]); absent for a network bootstrap or a
    /// state an older build wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchor: Option<String>,
}

const TRUSTED_STATE_VERSION: u32 = 1;

fn read_trusted_state(path: &Path) -> Result<Option<TrustedStateFile>, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("light client: cannot read {}: {e}", path.display())),
    };
    let state: TrustedStateFile = serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "light client: corrupt trusted state {}: {e}",
            path.display()
        )
    })?;
    if state.version != TRUSTED_STATE_VERSION {
        return Err(format!(
            "light client: trusted state version {} unsupported",
            state.version
        ));
    }
    Ok(Some(state))
}

/// Atomic write + fsync, same durability contract as the finality checkpoint:
/// a crash mid-write must never leave a torn or missing trust anchor.
fn write_trusted_state(path: &Path, state: &TrustedStateFile) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "light client: state path has no parent".to_string())?;
    let json = serde_json::to_vec(state)
        .map_err(|e| format!("light client: serialize trusted state: {e}"))?;
    let tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("light client: temp file: {e}"))?;
    use std::io::Write as _;
    let mut file = tmp;
    file.write_all(&json)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.as_file().sync_all())
        .map_err(|e| format!("light client: write trusted state: {e}"))?;
    let persisted = file
        .persist(path)
        .map_err(|e| format!("light client: persist trusted state: {e}"))?;
    persisted
        .sync_all()
        .map_err(|e| format!("light client: sync trusted state: {e}"))?;
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

// ---- RPC fetch (reuses the crate's egress: socks/Tor route, fail-closed) ----

async fn rpc_json(base: &str, path: &str) -> Result<serde_json::Value, String> {
    rpc_json_with_timeout(base, path, RPC_TIMEOUT).await
}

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

async fn fetch_signed_header(base: &str, height: u64) -> Result<SignedHeader, String> {
    fetch_signed_header_with_timeout(base, height, RPC_TIMEOUT).await
}

async fn fetch_signed_header_with_timeout(
    base: &str,
    height: u64,
    timeout: Duration,
) -> Result<SignedHeader, String> {
    let v = rpc_json_with_timeout(base, &format!("/commit?height={height}"), timeout).await?;
    serde_json::from_value(v["result"]["signed_header"].clone())
        .map_err(|e| format!("light client: signed header at {height}: {e}"))
}

async fn fetch_validators(base: &str, height: u64) -> Result<Vec<TmValidatorInfo>, String> {
    // One page is enough for this chain (19 validators, cap 100); page anyway
    // so a larger future set cannot silently truncate (truncation = wrong
    // validators_hash = fail closed, but loop to be correct, not just safe).
    let mut infos: Vec<TmValidatorInfo> = Vec::new();
    let mut page = 1u32;
    loop {
        let v = rpc_json(
            base,
            &format!("/validators?height={height}&per_page=100&page={page}"),
        )
        .await?;
        let total: u64 = v["result"]["total"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("light client: validators total missing at {height}"))?;
        let batch = v["result"]["validators"]
            .as_array()
            .cloned()
            .ok_or_else(|| format!("light client: validators missing at {height}"))?;
        for entry in batch {
            infos.push(
                serde_json::from_value(entry)
                    .map_err(|e| format!("light client: validator at {height}: {e}"))?,
            );
        }
        if infos.len() as u64 >= total || page > 64 {
            break;
        }
        page += 1;
    }
    Ok(infos)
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
/// validator by. CometBFT's validator `address` IS `sha256(pubkey)[..20]`
/// (verified against all live validators), so encode it directly.
fn valcons_of(info: &TmValidatorInfo) -> Result<String, String> {
    bech32::encode::<bech32::Bech32>(VALCONS_HRP, info.address.as_bytes())
        .map_err(|e| format!("light client: valcons encode: {e}"))
}

/// Map a light-client-verified validator set into the `PinnedSet` the xID
/// vote-extension verifier consumes, stamped with the verified header's
/// height/time so the weak-subjectivity clock restarts at every advance.
fn pinned_set_from(
    set: &[TmValidatorInfo],
    chain_id: &str,
    header_time_unix: i64,
    height: u64,
) -> Result<PinnedSet, String> {
    let mut validators: HashMap<String, PinnedValidator> = HashMap::new();
    for info in set {
        let valcons = valcons_of(info)?;
        let pubkey: [u8; 32] = info
            .pub_key
            .ed25519()
            .ok_or_else(|| format!("light client: {valcons} has a non-ed25519 consensus key"))?
            .as_bytes()
            .try_into()
            .map_err(|_| format!("light client: {valcons} pubkey is not 32 bytes"))?;
        let voting_power = info.power.value();
        if validators
            .insert(
                valcons.clone(),
                PinnedValidator {
                    pubkey,
                    voting_power,
                },
            )
            .is_some()
        {
            return Err(format!("light client: duplicate validator {valcons}"));
        }
    }
    PinnedSet::new(validators, chain_id, header_time_unix, height)
}

/// True when the header's validator set equals the given pin: same valcons
/// keys, same consensus pubkeys, same voting power, nothing extra or missing.
/// This is the trust splice — it proves the signed header chain and the shipped
/// pin describe the SAME set, so trust rooted in the pin may continue along the
/// header chain.
fn set_matches_pin(set: &[TmValidatorInfo], pin: &PinnedSet) -> Result<bool, String> {
    if set.len() != pin.validators.len() {
        return Ok(false);
    }
    for info in set {
        let valcons = valcons_of(info)?;
        let Some(pinned) = pin.validators.get(&valcons) else {
            return Ok(false);
        };
        let pk = info.pub_key.ed25519().map(|k| k.as_bytes().to_vec());
        if pk.as_deref() != Some(&pinned.pubkey[..]) || info.power.value() != pinned.voting_power {
            return Ok(false);
        }
    }
    Ok(true)
}

fn header_time_unix(sh: &SignedHeader) -> i64 {
    sh.header.time.unix_timestamp()
}

fn now_tm() -> Result<tendermint::Time, String> {
    tendermint::Time::from_unix_timestamp(crate::now_unix(), 0)
        .map_err(|e| format!("light client: clock: {e}"))
}

fn lc_options(cfg: &LightClientConfig) -> Options {
    Options {
        trust_threshold: Default::default(), // 1/3, the standard skipping bound
        trusting_period: Duration::from_secs(cfg.trusting_period_secs),
        clock_drift: Duration::from_secs(cfg.clock_drift_secs),
    }
}

/// Verify `target` against `trusted` (skipping verification). On
/// `NotEnoughTrust`, bisect: verify a midpoint first, adopt it as the new
/// trusted base, and continue toward the target.
async fn verify_forward(
    cfg: &LightClientConfig,
    mut trusted_sh: SignedHeader,
    mut trusted_next_vals: Vec<TmValidatorInfo>,
    target: u64,
) -> Result<(SignedHeader, Vec<TmValidatorInfo>), String> {
    let verifier = ProdVerifier::default();
    let opts = lc_options(cfg);
    let chain_id = trusted_sh.header.chain_id.clone();
    let mut goal = target;
    for _ in 0..MAX_BISECTION_STEPS {
        let trusted_height = trusted_sh.header.height.value();
        if trusted_height >= target {
            return Ok((trusted_sh, trusted_next_vals));
        }
        let untrusted_sh = fetch_signed_header(&cfg.rpc_url, goal).await?;
        let untrusted_vals = fetch_validators(&cfg.rpc_url, goal).await?;
        let untrusted_next_vals = fetch_validators(&cfg.rpc_url, goal + 1).await?;
        let untrusted_set = TmValidatorSet::without_proposer(untrusted_vals.clone());
        let untrusted_next_set = TmValidatorSet::without_proposer(untrusted_next_vals.clone());
        let trusted_next_set = TmValidatorSet::without_proposer(trusted_next_vals.clone());

        let trusted_state = TrustedBlockState {
            chain_id: &chain_id,
            header_time: trusted_sh.header.time,
            height: trusted_sh.header.height,
            next_validators: &trusted_next_set,
            next_validators_hash: trusted_sh.header.next_validators_hash,
        };
        let untrusted_state = UntrustedBlockState {
            signed_header: &untrusted_sh,
            validators: &untrusted_set,
            next_validators: Some(&untrusted_next_set),
        };
        match verifier.verify_update_header(untrusted_state, trusted_state, &opts, now_tm()?) {
            Verdict::Success => {
                trusted_sh = untrusted_sh;
                trusted_next_vals = untrusted_next_vals;
                goal = target;
            }
            Verdict::NotEnoughTrust(_) => {
                // The set changed too much across the gap: verify a midpoint
                // first. Strictly between trusted and goal, else give up.
                let mid = trusted_height + (goal - trusted_height) / 2;
                if mid <= trusted_height || mid >= goal {
                    return Err(format!(
                        "light client: cannot bridge trust from {trusted_height} to {goal}"
                    ));
                }
                goal = mid;
            }
            Verdict::Invalid(detail) => {
                return Err(format!(
                    "light client: header {goal} REJECTED: {detail} (leaving current pin untouched)"
                ));
            }
        }
    }
    Err("light client: bisection exceeded step budget".to_string())
}

/// Run one advance cycle:
///
/// 1. Load the persisted trusted state. If it is missing or older than the
///    trusting period, establish a fresh anchor: splice onto the installed pin
///    when one matches the chain, else NETWORK-QUORUM bootstrap — several
///    independent endpoints must agree exactly on the current chain before
///    their answer is adopted ([`bootstrap_from_network`]).
/// 2. Skip-verify from the trusted header to (near) the chain head.
/// 3. Persist the new trusted state, then publish the verified set as the
///    active pin (fail-closed, monotonic).
///
/// Any error leaves both the persisted state and the active pin untouched.
pub async fn advance_trusted_set(cfg: &LightClientConfig) -> Result<Advance, String> {
    // Status is display data for the UI (serverInfo.xid_trust). A failure
    // leaves the phase where it got to; the node loop marks it "failed" with
    // the error and the next retry time.
    lc_status::mark_attempt();
    lc_status::set_phase("verifying");
    // `lineage`: the operator pin this trust descends from (see
    // `crate::finality_pin_anchor`), carried into the state and pin below.
    let (anchor, lineage) = match read_trusted_state(&cfg.state_path)? {
        Some(state) => {
            // A trusted header older than the trusting period cannot anchor
            // skipping verification — re-anchor instead of going dark.
            let trusted_unix = header_time_unix(&state.signed_header);
            let age = crate::now_unix().saturating_sub(trusted_unix);
            if age > cfg.trusting_period_secs as i64 {
                match fresh_anchor(cfg).await {
                    Ok((sh, vals, lineage)) => ((sh, vals), lineage),
                    Err(e) if cfg.bootstrap_sources.is_empty() => {
                        // An Ok outcome, but not a working one: nothing will
                        // re-anchor trust, so say so where the UI looks.
                        lc_status::set_last_error(Some(e));
                        lc_status::set_phase("failed");
                        return Ok(Advance::AnchorExpired { trusted_unix });
                    }
                    Err(e) => return Err(e),
                }
            } else {
                ((state.signed_header, state.next_validators), state.anchor)
            }
        }
        None => {
            let (sh, vals, lineage) = fresh_anchor(cfg).await?;
            ((sh, vals), lineage)
        }
    };
    let (trusted_sh, trusted_next_vals) = anchor;
    // A network bootstrap moves the phase through probing/bootstrapping on
    // its way here; from this point on it is header verification again.
    lc_status::set_phase("verifying");

    let head = fetch_latest_height(&cfg.rpc_url).await?;
    // Verify to head-2 so /validators at target+1 always exists.
    let target = head.saturating_sub(2);
    let trusted_height = trusted_sh.header.height.value();
    if target <= trusted_height {
        mark_anchored();
        return Ok(Advance::UpToDate {
            height: trusted_height,
        });
    }

    let (new_sh, new_next_vals) =
        verify_forward(cfg, trusted_sh, trusted_next_vals, target).await?;
    let height = new_sh.header.height.value();
    let chain_id = new_sh.header.chain_id.to_string();

    // The set that signs vote extensions AT `height` is the set of `height`
    // itself; fetch and bind it to the verified header's validators_hash.
    let vals = fetch_validators(&cfg.rpc_url, height).await?;
    let set = TmValidatorSet::without_proposer(vals.clone());
    if set.hash() != new_sh.header.validators_hash {
        return Err(format!(
            "light client: validator set at {height} does not hash to the verified header"
        ));
    }
    let new_pin = pinned_set_from(&vals, &chain_id, header_time_unix(&new_sh), height)?;
    let validators = new_pin.validators.len();

    // Persist trust BEFORE publishing, so a crash between the two re-derives
    // the same pin on restart instead of resurrecting an older set.
    write_trusted_state(
        &cfg.state_path,
        &TrustedStateFile {
            version: TRUSTED_STATE_VERSION,
            chain_id,
            signed_header: new_sh,
            next_validators: new_next_vals,
            anchor: lineage.clone(),
        },
    )?;
    publish_pin(cfg, new_pin, lineage)?;
    mark_anchored();
    Ok(Advance::Advanced { height, validators })
}

/// A cycle ended with a verified pin in force.
fn mark_anchored() {
    lc_status::mark_success();
    lc_status::set_phase("anchored");
}

/// Publish a light-client-verified set as the active pin. With a pin already
/// installed this is the monotonic [`crate::advance_finality_pin`] path; on a
/// node that booted with NO pin (pure network bootstrap) it installs the first
/// one and configures the durable checkpoint beside it.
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

/// Write the just-published pin beside the trusted state. Best-effort: a full
/// disk must not fail the advance that already succeeded - the next boot then
/// simply network-bootstraps like today.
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

/// Establish a fresh trust anchor. The installed pin is preferred (the trust
/// splice is exact-set equality against a header that set signed); when there
/// is no pin, the pin is older than the trusting period, or the splice cannot
/// be completed, fall back to the network-quorum bootstrap. Also returns the
/// operator pin the anchor descends from: the installed pin's, for a splice
/// onto it; none for a network bootstrap.
async fn fresh_anchor(
    cfg: &LightClientConfig,
) -> Result<(SignedHeader, Vec<TmValidatorInfo>, Option<String>), String> {
    let pin_err = match crate::pinned_validators() {
        Some(_) => match bootstrap_from_pin(cfg).await {
            Ok((sh, vals)) => return Ok((sh, vals, crate::finality_pin_anchor())),
            Err(e) => e,
        },
        None => "no local pin".to_string(),
    };
    if cfg.bootstrap_sources.is_empty() {
        return Err(format!(
            "light client: cannot establish a trust anchor ({pin_err}) and network \
             bootstrapping is disabled"
        ));
    }
    bootstrap_from_network(cfg)
        .await
        .map(|(sh, vals)| (sh, vals, None))
        .map_err(|e| format!("light client: pin splice failed ({pin_err}); {e}"))
}

/// Network-quorum cold bootstrap: the chain — observed from several
/// independent vantage points — is the source of truth.
///
/// Fetch the current signed header from every configured source at a common
/// recent height and require at least `bootstrap_quorum` of them, and a
/// strict majority of the sources that answered, to agree EXACTLY (chain id,
/// header hash, validator-set hashes). The validator sets are then fetched
/// and hash-bound to the agreed header, so nothing about the set itself is
/// taken on faith from any single endpoint.
///
/// Trust statement (honest): this is agreement-of-observers, not proof. No
/// signature is checked here, because a node with no pin has no validator set
/// to check one against: the agreeing sources alone decide the anchor.
/// Forging it requires controlling the quorum of the listed operators AND a
/// majority of the ones that answer. The comparison height is the highest
/// one that enough sources to agree have reached, so no smaller group can
/// steer it, and a source that cannot serve that height counts against
/// agreement. Disagreement, staleness, or ambiguity fails closed and is
/// retried later.
async fn bootstrap_from_network(
    cfg: &LightClientConfig,
) -> Result<(SignedHeader, Vec<TmValidatorInfo>), String> {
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

    // 4. Group the sources by what they claim that height IS. Fetched from
    // every reachable source at once, like the probes.
    let answers = join_all(reachable.iter().map(|(source, _)| async move {
        (
            source.clone(),
            fetch_signed_header_with_timeout(source, common, PROBE_TIMEOUT).await,
        )
    }))
    .await;
    let mut claims: Vec<(String, SignedHeader)> = Vec::new();
    for (source, answer) in answers {
        match answer {
            Ok(sh) => claims.push((source, sh)),
            Err(e) => failures.push(e),
        }
    }
    let agreed = agree_on_header(&claims, needed, &cfg.chain_id)?;
    let (agreed_source, agreed_sh) = agreed;

    // 5. Freshness: every quorum source would have to collude to replay an old
    // snapshot; reject one anyway.
    let age = crate::now_unix().saturating_sub(header_time_unix(&agreed_sh));
    if age.saturating_abs() > BOOTSTRAP_MAX_HEADER_AGE_SECS {
        return Err(format!(
            "network bootstrap: agreed header at height {common} is {age}s old; refusing a \
             stale snapshot"
        ));
    }

    // 6. Bind the validator sets to the agreed header by hash: after this,
    // no single endpoint is trusted for the set contents.
    let vals = fetch_validators(&agreed_source, common).await?;
    let set = TmValidatorSet::without_proposer(vals.clone());
    if set.hash() != agreed_sh.header.validators_hash {
        return Err(format!(
            "network bootstrap: validator set at {common} does not hash to the agreed header"
        ));
    }
    let next_vals = fetch_validators(&agreed_source, common + 1).await?;
    let next_set = TmValidatorSet::without_proposer(next_vals.clone());
    if next_set.hash() != agreed_sh.header.next_validators_hash {
        return Err(format!(
            "network bootstrap: next validator set at {common} does not hash to the agreed header"
        ));
    }
    Ok((agreed_sh, next_vals))
}

/// Pick the header a quorum of sources agrees on, failing closed on ambiguity.
fn agree_on_header(
    claims: &[(String, SignedHeader)],
    quorum: usize,
    expected_chain_id: &str,
) -> Result<(String, SignedHeader), String> {
    let quorum = quorum.max(1);
    // Group by full header hash (covers chain id, height, time, app/valset
    // hashes — every field of the header).
    let mut groups: Vec<(tendermint::Hash, Vec<usize>)> = Vec::new();
    for (index, (_, sh)) in claims.iter().enumerate() {
        let hash = sh.header.hash();
        match groups.iter_mut().find(|(h, _)| *h == hash) {
            Some((_, members)) => members.push(index),
            None => groups.push((hash, vec![index])),
        }
    }
    groups.sort_by_key(|(_, members)| std::cmp::Reverse(members.len()));
    let Some((_, winners)) = groups.first() else {
        return Err("network bootstrap: no source returned a header".to_string());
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
                "network bootstrap: AMBIGUOUS — two groups of sources ({} and {}) disagree on \
                 the chain head; refusing to pick a side",
                winners.len(),
                rival.len()
            ));
        }
    }
    let (source, sh) = &claims[winners[0]];
    if sh.header.chain_id.as_str() != expected_chain_id {
        return Err(format!(
            "network bootstrap: agreed chain id {} is not the expected {expected_chain_id}",
            sh.header.chain_id
        ));
    }
    Ok((source.clone(), sh.clone()))
}

/// First run: splice light-client trust onto the shipped pin. The header at
/// the pin height must carry a validator set EQUAL to the pinned one (same
/// valcons, pubkeys, powers) and hash-match its `validators_hash`, and more
/// than 2/3 of that set's voting power must have SIGNED it; that header then
/// becomes the initial trusted state.
///
/// The signature check is what makes this a splice. The pinned set and its
/// hash are public, so set equality alone proves nothing about the header: a
/// single RPC could return a header that names the pinned set and hands over
/// to a validator set of its own choosing at the next height.
async fn bootstrap_from_pin(
    cfg: &LightClientConfig,
) -> Result<(SignedHeader, Vec<TmValidatorInfo>), String> {
    let pin = crate::pinned_validators()
        .ok_or_else(|| "light client: no finality pin installed to bootstrap from".to_string())?;
    // Signatures from the pinned set only bind while its validators are still
    // bonded and slashable. Past the trusting period their keys cost nothing
    // to misuse, so a pin that old anchors nothing: the caller falls back to
    // the network bootstrap. The age comes from the pin itself, never from
    // the header the RPC serves.
    let pin_age = crate::now_unix().saturating_sub(pin.pinned_at_unix);
    if pin_age > cfg.trusting_period_secs as i64 {
        return Err(format!(
            "light client: the installed pin is {pin_age}s old, past the trusting period; \
             refusing to splice onto it"
        ));
    }
    let height = pin.pinned_at_height;
    let sh = fetch_signed_header(&cfg.rpc_url, height).await?;
    if sh.header.height.value() != height {
        return Err(format!(
            "light client: asked for the header at pin height {height}, got height {}",
            sh.header.height
        ));
    }
    if sh.header.chain_id.as_str() != pin.chain_id {
        return Err(format!(
            "light client: pin chain_id {} != header chain_id {}",
            pin.chain_id, sh.header.chain_id
        ));
    }
    let vals = fetch_validators(&cfg.rpc_url, height).await?;
    let set = TmValidatorSet::without_proposer(vals.clone());
    if set.hash() != sh.header.validators_hash {
        return Err(format!(
            "light client: bootstrap set at {height} does not hash to the header"
        ));
    }
    if !set_matches_pin(&vals, &pin)? {
        return Err(format!(
            "light client: validator set at pin height {height} does not match the shipped pin; \
             refusing to bootstrap from an unverifiable anchor"
        ));
    }
    let next_vals = fetch_validators(&cfg.rpc_url, height + 1).await?;
    let next_set = TmValidatorSet::without_proposer(next_vals.clone());
    if next_set.hash() != sh.header.next_validators_hash {
        return Err(format!(
            "light client: bootstrap next-set at {height} does not hash to the header"
        ));
    }
    // `set` equals the pin, so this proves the PINNED validators committed
    // this exact header (the commit names its hash), and with it the next
    // validator set and the time the light client goes on to trust.
    let untrusted = UntrustedBlockState {
        signed_header: &sh,
        validators: &set,
        next_validators: Some(&next_set),
    };
    let verifier = ProdVerifier::default();
    let signed = match verifier.verify_validator_sets(&untrusted) {
        Verdict::Success => verifier.verify_commit(&untrusted),
        other => other,
    };
    if signed != Verdict::Success {
        return Err(format!(
            "light client: the header at pin height {height} is not signed by more than 2/3 of \
             the pinned set ({signed:?}); refusing to bootstrap from an unverifiable anchor"
        ));
    }
    Ok((sh, next_vals))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tm_validator(pubkey_seed: u8, power: u64) -> TmValidatorInfo {
        let sk = tendermint::PrivateKey::Ed25519(
            tendermint::crypto::ed25519::SigningKey::try_from(&[pubkey_seed; 32][..]).unwrap(),
        );
        TmValidatorInfo::new(
            sk.public_key(),
            tendermint::vote::Power::try_from(power).unwrap(),
        )
    }

    #[test]
    fn valcons_matches_cometbft_address_derivation() {
        // CometBFT: address = sha256(pubkey)[..20]; tendermint-rs computes the
        // same in Info::new. Our valcons must bech32-encode exactly that.
        let info = tm_validator(7, 10);
        let pk = info.pub_key.ed25519().unwrap();
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(pk.as_bytes());
        assert_eq!(info.address.as_bytes(), &digest[..20]);
        let valcons = valcons_of(&info).unwrap();
        assert!(valcons.starts_with("epixvalcons1"), "{valcons}");
        let (hrp, data) = bech32::decode(&valcons).unwrap();
        assert_eq!(hrp.as_str(), "epixvalcons");
        assert_eq!(data, digest[..20]);
    }

    #[test]
    fn pinned_set_from_maps_all_fields() {
        let vals = vec![tm_validator(1, 700), tm_validator(2, 300)];
        let pin = pinned_set_from(&vals, "epix_1916-1", 1_700_000_000, 42).unwrap();
        assert_eq!(pin.total_power, 1000);
        assert_eq!(pin.chain_id, "epix_1916-1");
        assert_eq!(pin.pinned_at_unix, 1_700_000_000);
        assert_eq!(pin.pinned_at_height, 42);
        assert_eq!(pin.validators.len(), 2);
        for info in &vals {
            let valcons = valcons_of(info).unwrap();
            let pinned = pin.validators.get(&valcons).expect("mapped");
            assert_eq!(pinned.pubkey, info.pub_key.ed25519().unwrap().as_bytes());
            assert_eq!(pinned.voting_power, info.power.value());
        }
    }

    #[test]
    fn set_matches_pin_detects_all_divergence() {
        let vals = vec![tm_validator(1, 700), tm_validator(2, 300)];
        let pin = pinned_set_from(&vals, "epix_1916-1", 1, 1).unwrap();
        assert!(set_matches_pin(&vals, &pin).unwrap());
        // extra validator
        let mut extra = vals.clone();
        extra.push(tm_validator(3, 5));
        assert!(!set_matches_pin(&extra, &pin).unwrap());
        // power change
        let changed = vec![tm_validator(1, 701), tm_validator(2, 300)];
        assert!(!set_matches_pin(&changed, &pin).unwrap());
        // different key entirely
        let swapped = vec![tm_validator(1, 700), tm_validator(9, 300)];
        assert!(!set_matches_pin(&swapped, &pin).unwrap());
    }

    #[test]
    fn trusted_state_roundtrip_and_corruption_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("xid_lc_state.json");
        assert!(read_trusted_state(&path).unwrap().is_none());

        // A real signed header requires consensus data; exercise the file
        // contract with raw JSON instead: corrupt content must error, not
        // silently reset trust.
        std::fs::write(&path, b"{ not json").unwrap();
        assert!(read_trusted_state(&path).is_err());

        std::fs::write(
            &path,
            br#"{"version":99,"chain_id":"x","signed_header":{},"next_validators":[]}"#,
        )
        .unwrap();
        assert!(read_trusted_state(&path).is_err());
    }

    /// A real mainnet signed header (height 5373600, signatures trimmed —
    /// agreement groups by HEADER hash only), so the quorum logic is exercised
    /// offline against genuine wire data.
    const REAL_SIGNED_HEADER: &str = r#"{"header":{"version":{"block":"11"},"chain_id":"epix_1916-1","height":"5373600","time":"2026-08-30T04:01:42.235486113Z","last_block_id":{"hash":"A5CBCC5FA7ABC1542BE1AD201AD83D5AE49E3F0802252615056BB70E533A4D26","parts":{"total":1,"hash":"0F2EB2188CBEB28103808CEEED3925EBAFDDFA1027A5485535DA74F5E000FA88"}},"last_commit_hash":"401E10A0552826AB5356A00BA2205C44B9DD0B9AA269B83CECD81F022AFFA635","data_hash":"F3F92C03CE895B95FFEC01DE7851A5A7FEE97B0F95F5FBE43C05D1A6C714FFEB","validators_hash":"E214F7AAA8D202A86C438C05AAF10BF188663D208D70F59533E3AFD9BED5C88B","next_validators_hash":"E214F7AAA8D202A86C438C05AAF10BF188663D208D70F59533E3AFD9BED5C88B","consensus_hash":"BE697DE122FE70FC144F90782F96407BFDE7D2048BB2FDADA8CA54544540F208","app_hash":"2B21C70D6481138168D84EE147E201EA6A564D0AB6857B56BB2CD02EE5B5CE9F","last_results_hash":"E081E63DEE838A4941FB539216F804F6A7BC2B385E29996B5D37EF9BAB74C59E","evidence_hash":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","proposer_address":"F0F6A4F37C27DC7D52CFC0087B348CD615819E16"},"commit":{"height":"5373600","round":0,"block_id":{"hash":"9C1164970FF0B9A82CBAB7A7260C5F29E68340935CB31988DC9C2F26FDA6416D","parts":{"total":1,"hash":"DEABF33E521368EAAABDE296501E8F8C5EB084170465BC57235129A5D24D46A4"}},"signatures":[{"block_id_flag":2,"validator_address":"A380AC0C0EA0F020E782D18A3029D9C00990F53B","timestamp":"2026-08-30T04:01:47.940592259Z","signature":"gA0pWyIoeMatNsF9rT2h/6QMlvs+DtRuJIoB3++0YNTYh9OQ6IyYbLeKJKawzHLFl56ksuOcMJXjo4wr95h/Bg=="},{"block_id_flag":2,"validator_address":"F0F6A4F37C27DC7D52CFC0087B348CD615819E16","timestamp":"2026-08-30T04:01:47.971816144Z","signature":"+jIYIJlu/cVr53+UaJGrOGkspIBDXnJD4KxD/i+u9knLZjMz20DMT154OqLsvkaED9q4wZ0W6IDP5r6hoBy2Cg=="}]}}"#;

    fn real_header() -> SignedHeader {
        serde_json::from_str(REAL_SIGNED_HEADER).expect("fixture parses")
    }

    /// The same header with one hash byte flipped: a rival chain's claim.
    fn forged_header() -> SignedHeader {
        let mut v: serde_json::Value = serde_json::from_str(REAL_SIGNED_HEADER).unwrap();
        v["header"]["app_hash"] = serde_json::json!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
        serde_json::from_value(v).unwrap()
    }

    fn claims(entries: &[(&str, SignedHeader)]) -> Vec<(String, SignedHeader)> {
        entries
            .iter()
            .map(|(s, h)| (s.to_string(), h.clone()))
            .collect()
    }

    #[test]
    fn quorum_agreement_adopts_the_majority_header() {
        let c = claims(&[
            ("a", real_header()),
            ("b", real_header()),
            ("evil", forged_header()),
        ]);
        let (source, sh) = agree_on_header(&c, 2, "epix_1916-1").expect("agreement");
        assert_eq!(source, "a");
        assert_eq!(sh.header.hash(), real_header().header.hash());
    }

    #[test]
    fn below_quorum_fails_closed() {
        let c = claims(&[("a", real_header()), ("evil", forged_header())]);
        let err = agree_on_header(&c, 2, "epix_1916-1").unwrap_err();
        assert!(err.contains("strongest agreement is 1/2"), "{err}");
    }

    #[test]
    fn ambiguous_split_fails_closed() {
        // Two groups both reaching quorum = a visible fork or an attack in
        // progress; refusing to pick a side is the only safe answer.
        let c = claims(&[
            ("a", real_header()),
            ("b", real_header()),
            ("x", forged_header()),
            ("y", forged_header()),
        ]);
        let err = agree_on_header(&c, 2, "epix_1916-1").unwrap_err();
        assert!(err.contains("AMBIGUOUS"), "{err}");
    }

    #[test]
    fn wrong_chain_id_fails_closed() {
        let c = claims(&[("a", real_header()), ("b", real_header())]);
        let err = agree_on_header(&c, 2, "epix_9999-9").unwrap_err();
        assert!(err.contains("not the expected"), "{err}");
    }

    #[test]
    fn no_pin_and_no_bootstrap_sources_is_an_error() {
        // fresh_anchor with nothing to anchor from must refuse, not fabricate.
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = LightClientConfig::new(dir.path().join("state.json"));
        cfg.bootstrap_sources.clear();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Note: relies on no pin being installed in this test process.
        if crate::pinned_validators().is_none() {
            let err = rt.block_on(fresh_anchor(&cfg)).unwrap_err();
            assert!(err.contains("network bootstrapping is disabled"), "{err}");
        }
    }

    // ---- Pin splice and network bootstrap. Each test runs the real fetch and verification code against
    // local CometBFT RPC stand-ins that serve chains signed with test keys.

    use ed25519_dalek::Signer as _;
    use serde_json::json;
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const TEST_CHAIN: &str = "epix_1916-1";

    /// A validator whose consensus key the test holds, so it can sign commits.
    #[derive(Clone)]
    struct KeyedValidator {
        key: ed25519_dalek::SigningKey,
        info: TmValidatorInfo,
    }

    fn keyed(seed: u8, power: u64) -> KeyedValidator {
        let info = tm_validator(seed, power);
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        assert_eq!(
            key.verifying_key().as_bytes(),
            info.pub_key.ed25519().unwrap().as_bytes(),
            "both libraries derive the same key from the seed"
        );
        KeyedValidator { key, info }
    }

    fn infos(set: &[KeyedValidator]) -> Vec<TmValidatorInfo> {
        set.iter().map(|validator| validator.info.clone()).collect()
    }

    /// A header for `height` naming `vals` and `next_vals`. Its commit carries
    /// a precommit signature made with the key of each entry of `signers`, in
    /// the slot of the validator whose address that entry names, and an
    /// absent vote for every other validator.
    fn signed_header(
        height: u64,
        time_unix: i64,
        vals: &[KeyedValidator],
        next_vals: &[KeyedValidator],
        signers: &[KeyedValidator],
    ) -> SignedHeader {
        let set = TmValidatorSet::without_proposer(infos(vals));
        let next_set = TmValidatorSet::without_proposer(infos(next_vals));
        let time = tendermint::Time::from_unix_timestamp(time_unix, 0).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(REAL_SIGNED_HEADER).unwrap();
        v["header"]["chain_id"] = json!(TEST_CHAIN);
        v["header"]["height"] = json!(height.to_string());
        v["header"]["time"] = json!(time.to_rfc3339());
        v["header"]["validators_hash"] = json!(set.hash().to_string());
        v["header"]["next_validators_hash"] = json!(next_set.hash().to_string());
        v["header"]["proposer_address"] = json!(set.validators()[0].address.to_string());
        let header: tendermint::block::Header =
            serde_json::from_value(v["header"].clone()).unwrap();
        v["commit"]["height"] = json!(height.to_string());
        v["commit"]["block_id"]["hash"] = json!(header.hash().to_string());
        v["commit"]["signatures"] = json!([]);
        let mut commit: tendermint::block::Commit =
            serde_json::from_value(v["commit"].clone()).unwrap();
        let signatures = set
            .validators()
            .iter()
            .enumerate()
            .map(|(index, info)| {
                let Some(signer) = signers.iter().find(|s| s.info.address == info.address) else {
                    return tendermint::block::CommitSig::BlockIdFlagAbsent;
                };
                let vote = tendermint::vote::Vote {
                    vote_type: tendermint::vote::Type::Precommit,
                    height: commit.height,
                    round: commit.round,
                    block_id: Some(commit.block_id),
                    timestamp: Some(time),
                    validator_address: info.address,
                    validator_index: tendermint::vote::ValidatorIndex::try_from(index).unwrap(),
                    signature: None,
                    extension: Vec::new(),
                    extension_signature: None,
                };
                let sign_bytes = vote.into_signable_vec(header.chain_id.clone());
                let signature = signer.key.sign(&sign_bytes).to_bytes();
                tendermint::block::CommitSig::BlockIdFlagCommit {
                    validator_address: info.address,
                    timestamp: time,
                    signature: Some(tendermint::Signature::try_from(&signature[..]).unwrap()),
                }
            })
            .collect();
        commit.signatures = signatures;
        SignedHeader::new(header, commit).unwrap()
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

    /// One chain as an RPC source tells it: the head it reports, the heights
    /// it serves, and the validator set in force from each listed height on.
    /// Every block is signed by the full set of its height unless `overrides`
    /// replaces its signed header. Blocks are one second apart.
    #[derive(Clone)]
    struct FakeChain {
        head: u64,
        head_time: i64,
        /// Lowest height served (a pruned node); lower requests fail.
        earliest: u64,
        /// Serve any requested height, whatever head `/status` reports.
        serve_any_height: bool,
        sets: Vec<(u64, Vec<KeyedValidator>)>,
        overrides: HashMap<u64, SignedHeader>,
    }

    impl FakeChain {
        fn new(head: u64, head_time: i64, sets: Vec<(u64, Vec<KeyedValidator>)>) -> Self {
            Self {
                head,
                head_time,
                earliest: 1,
                serve_any_height: false,
                sets,
                overrides: HashMap::new(),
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

        fn header_at(&self, height: u64) -> SignedHeader {
            if let Some(sh) = self.overrides.get(&height) {
                return sh.clone();
            }
            let time = self.head_time - (self.head as i64 - height as i64);
            let set = self.set_at(height);
            signed_header(height, time, set, self.set_at(height + 1), set)
        }

        fn answer(&self, path: &str) -> Option<serde_json::Value> {
            if path == "/status" {
                return Some(json!({"result": {"sync_info": {
                    "latest_block_height": self.head.to_string()
                }}}));
            }
            let height: u64 = path
                .split_once("height=")?
                .1
                .split('&')
                .next()?
                .parse()
                .ok()?;
            if height < self.earliest {
                return None;
            }
            if path.starts_with("/commit?") {
                if height > self.head && !self.serve_any_height {
                    return None;
                }
                return Some(json!({"result": {
                    "signed_header": self.header_at(height),
                    "canonical": true
                }}));
            }
            if path.starts_with("/validators?") {
                if height > self.head + 1 && !self.serve_any_height {
                    return None;
                }
                let validators = infos(self.set_at(height));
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
        let mut cfg = LightClientConfig::new(dir.join("xid_lc_state.json"));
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

    fn pinned_validators_set() -> [KeyedValidator; 3] {
        [keyed(1, 10), keyed(2, 10), keyed(3, 10)]
    }

    fn attacker_set() -> [KeyedValidator; 3] {
        [keyed(11, 10), keyed(12, 10), keyed(13, 10)]
    }

    /// The pinned validators' commit slots, filled with signatures made by
    /// the attacker's keys: all a party without a pinned key can produce.
    fn impostors(pinned: &[KeyedValidator], attacker: &[KeyedValidator]) -> Vec<KeyedValidator> {
        pinned
            .iter()
            .zip(attacker)
            .map(|(pinned, attacker)| KeyedValidator {
                key: attacker.key.clone(),
                info: pinned.info.clone(),
            })
            .collect()
    }

    /// One hostile RPC answers the pin-height request with a header that
    /// names the pinned set but that no pinned key signed, hands over to its
    /// own validator set at the next height, and serves a chain signed by
    /// that set. The trusted set must not move.
    #[tokio::test]
    async fn hostile_rpc_cannot_replace_pinned_set_via_splice() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let attacker = attacker_set();
        let pin = pinned_set_from(&infos(&pinned), TEST_CHAIN, now - 600, 100).unwrap();
        let _globals = lc_test_globals(Some(pin.clone())).await;
        let dir = tempfile::tempdir().unwrap();
        crate::configure_finality_checkpoint(dir.path().join("xid_finality_checkpoint.json"))
            .unwrap();

        let mut chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (101, attacker.to_vec())],
        );
        chain.overrides.insert(
            100,
            signed_header(
                100,
                now - 600,
                &pinned,
                &attacker,
                &impostors(&pinned, &attacker),
            ),
        );
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let outcome = advance_trusted_set(&cfg).await;
        let active = crate::pinned_validators().expect("a pin stays installed");
        assert!(
            outcome.is_err(),
            "a header no pinned validator signed was adopted as the trust anchor: {outcome:?}; \
             the active pin is now at height {} with the attacker's keys: {}",
            active.pinned_at_height,
            crate::finality_pin_fingerprint(&active)
                == crate::finality_pin_fingerprint(
                    &pinned_set_from(
                        &infos(&attacker),
                        TEST_CHAIN,
                        active.pinned_at_unix,
                        active.pinned_at_height
                    )
                    .unwrap()
                ),
        );
        assert_eq!(
            crate::finality_pin_fingerprint(&active),
            crate::finality_pin_fingerprint(&pin),
            "the operator pin must still be the trust root"
        );
        assert!(!cfg.state_path.exists(), "no trusted state may be written");
        assert!(
            !cfg.auto_pin_path.as_ref().unwrap().exists(),
            "no pin may be persisted for the next boot"
        );
    }

    /// Positive control: a pin-height header that the pinned set really
    /// signed still splices, and the light client follows a validator
    /// rotation from it.
    #[tokio::test]
    async fn header_signed_by_the_pinned_set_still_splices() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let rotated = [pinned[0].clone(), pinned[1].clone(), keyed(4, 10)];
        let pin = pinned_set_from(&infos(&pinned), TEST_CHAIN, now - 600, 100).unwrap();
        let _globals = lc_test_globals(Some(pin)).await;
        let dir = tempfile::tempdir().unwrap();
        crate::configure_finality_checkpoint(dir.path().join("xid_finality_checkpoint.json"))
            .unwrap();

        let chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (150, rotated.to_vec())],
        );
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);

        let outcome = advance_trusted_set(&cfg).await;
        assert_eq!(
            outcome,
            Ok(Advance::Advanced {
                height: 200,
                validators: 3
            })
        );
        let active = crate::pinned_validators().expect("pin");
        assert_eq!(active.pinned_at_height, 200);
        assert!(set_matches_pin(&infos(&rotated), &active).unwrap());
        assert!(cfg.state_path.exists());
    }

    /// The splice needs MORE than two thirds of the pinned voting power
    /// behind the pin-height header; one validator, or exactly two thirds,
    /// is not enough.
    #[tokio::test]
    async fn splice_needs_more_than_two_thirds_of_the_pinned_set() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let attacker = attacker_set();
        let pin = pinned_set_from(&infos(&pinned), TEST_CHAIN, now - 600, 100).unwrap();
        let _globals = lc_test_globals(Some(pin)).await;
        let dir = tempfile::tempdir().unwrap();

        for signers in [&pinned[..1], &pinned[..2]] {
            let mut chain = FakeChain::new(
                202,
                now - 60,
                vec![(1, pinned.to_vec()), (101, attacker.to_vec())],
            );
            chain.overrides.insert(
                100,
                signed_header(100, now - 600, &pinned, &attacker, signers),
            );
            let rpc = chain.serve();
            let cfg = test_cfg(dir.path(), &rpc.url, &[]);
            let spliced = bootstrap_from_pin(&cfg).await;
            assert!(
                spliced.is_err(),
                "{} of 3 equal validators signed, yet the header was adopted",
                signers.len()
            );
        }
    }

    /// The header must be the one AT the pin height. A real, fully
    /// signed header of another height does not describe the pinned block.
    #[tokio::test]
    async fn splice_header_must_be_at_the_pin_height() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let pin = pinned_set_from(&infos(&pinned), TEST_CHAIN, now - 600, 100).unwrap();
        let _globals = lc_test_globals(Some(pin)).await;
        let dir = tempfile::tempdir().unwrap();

        let mut chain = FakeChain::new(202, now - 60, vec![(1, pinned.to_vec())]);
        let other = chain.header_at(90);
        chain.overrides.insert(100, other);
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);
        let spliced = bootstrap_from_pin(&cfg).await;
        assert!(
            spliced.is_err(),
            "a header of height 90 was adopted as the anchor for a pin at height 100"
        );
    }

    /// Signatures only bind while the signers are still accountable. A
    /// pin older than the trusting period must not be spliced at all, even
    /// onto a header every pinned key signed (keys of long-unbonded
    /// validators cost nothing to misuse); the caller falls back to the
    /// network bootstrap instead.
    #[tokio::test]
    async fn pin_older_than_the_trusting_period_is_not_spliced() {
        let now = crate::now_unix();
        let pinned = pinned_validators_set();
        let attacker = attacker_set();
        let stale = now - DEFAULT_TRUSTING_PERIOD_SECS as i64 - 3600;
        let pin = pinned_set_from(&infos(&pinned), TEST_CHAIN, stale, 100).unwrap();
        let _globals = lc_test_globals(Some(pin)).await;
        let dir = tempfile::tempdir().unwrap();

        let mut chain = FakeChain::new(
            202,
            now - 60,
            vec![(1, pinned.to_vec()), (101, attacker.to_vec())],
        );
        // Signed by every pinned key, and claiming to be ten minutes old.
        chain.overrides.insert(
            100,
            signed_header(100, now - 600, &pinned, &attacker, &pinned),
        );
        let rpc = chain.serve();
        let cfg = test_cfg(dir.path(), &rpc.url, &[]);
        let spliced = bootstrap_from_pin(&cfg).await;
        assert!(
            spliced.is_err(),
            "a pin older than the trusting period was spliced onto a fresh-looking header"
        );
    }

    fn honest_set() -> [KeyedValidator; 4] {
        [keyed(21, 10), keyed(22, 10), keyed(23, 10), keyed(24, 10)]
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
                Ok((sh, next_vals)) => {
                    let height = sh.header.height.value();
                    assert_eq!(sh.header.hash(), honest.header_at(height).header.hash());
                    assert_eq!(next_vals, infos(&honest_set()));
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
    /// every block signed, at whatever height they are asked for.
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
            "2 of 4 sources chose the height and their forged chain was adopted: {outcome:?}; \
             the attacker's set is now the pin: {}",
            installed
                .as_ref()
                .is_some_and(|pin| set_matches_pin(&infos(&attacker_set()), pin).unwrap()),
        );
        assert!(!cfg.state_path.exists(), "no trusted state may be written");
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
            "2 of 4 sources reported a future head and their forged header was adopted"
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
            "2 colluding sources out of 3 reachable (4 configured) had their forged header adopted"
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
        eprintln!("quorum 3, two colluders + one honest + one down: {:?}", anchor.as_ref().map(|_| "adopted"));
        assert!(anchor.is_err(), "a quorum of 3 adopted the colluders' header");
    }
}
