//! `epix-chain` - the Epix chain layer.
//!
//! Resolves `.epix` names to their on-chain records, **chain-verified**: every
//! answer is checked with a Merkle inclusion proof against a state digest that
//! has been finalized by 2/3+ validators. A malicious or buggy RPC cannot forge
//! a resolution - a tampered proof is rejected.

mod attestation;
pub mod beacon_attest;
mod checkpoint;
mod finality;
mod identity_snapshot;
mod leaf;
mod lightclient;
mod merkle;
mod resolver;
mod types;
pub mod valset_attest;
mod vrf;

pub use attestation::{ChainAttestation, StateDigest};
pub use checkpoint::FinalityCheckpoint;
pub use finality::{
    canonical_vote_ext_bytes, parse_bundle, verify_finality, AttestationEntry, FinalityBundle,
    FinalityError, PinnedSet, PinnedValidator, VerifyParams, DEFAULT_MIN_POWER_BPS,
};
pub use identity_snapshot::{
    resolve_xid_identity_snapshot, XidFinalityBinding, XidIdentityAuth, XidIdentitySnapshot,
    XidIdentityStatus,
};
pub use leaf::verify_and_parse_leaf;
pub use lightclient::{
    advance_trusted_set, Advance, AdvanceError, LightClientConfig, TrustCause,
    DEFAULT_BOOTSTRAP_QUORUM, DEFAULT_BOOTSTRAP_SOURCES, DEFAULT_CHAIN_ID, DEFAULT_CMT_RPC_URL,
    DEFAULT_TRUSTING_PERIOD_SECS, PROBE_TIMEOUT,
};
pub use resolver::{XidResolver, DEFAULT_RPC_URL};
pub use types::{DomainSnapshot, Identity};
pub use vrf::{combine_beacons, derive_random, Beacon, Vrf};

use std::sync::Arc;
use std::sync::OnceLock;

/// One process-wide `XidResolver` against the default RPC, so every resolve
/// reuses its HTTP connection pool (one TLS handshake instead of one per call)
/// and its short-lived digest cache (one digest fetch per burst, not per
/// name). Built lazily on first use so it captures the chain-socks setting the
/// node configured at boot.
pub fn shared_resolver() -> Arc<XidResolver> {
    static SHARED: OnceLock<Arc<XidResolver>> = OnceLock::new();
    SHARED
        .get_or_init(|| {
            // The env override pins a single endpoint (devnet); otherwise the
            // resolver follows the node-configured endpoint list LIVE (it is
            // built lazily, possibly before the node loads its config, so the
            // list is re-read per request rather than captured here).
            let resolver = XidResolver::new(resolver_rpc_url());
            Arc::new(match std::env::var("EPIX_XID_RPC_URL") {
                Ok(url) if !url.trim().is_empty() => resolver,
                _ => resolver.following_configured_endpoints(),
            })
        })
        .clone()
}

/// The chain REST base the xID resolver targets. This is the single chain RPC
/// URL — the resolver appends the `/xid/v1/...` paths itself, so there is no
/// separate xID endpoint. Defaults to [`DEFAULT_RPC_URL`] (mainnet); set
/// `EPIX_XID_RPC_URL` to override it for a local devnet or an alternate chain
/// (e.g. `EPIX_XID_RPC_URL=http://127.0.0.1:1317`) without rebuilding.
pub fn resolver_rpc_url() -> String {
    std::env::var("EPIX_XID_RPC_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RPC_URL.to_string())
}

/// Drop every in-memory xID cache in this process - the shared resolver's
/// verified snapshots, the signer cache, and the identity cache - so the next
/// resolve of any name is a fresh, chain-verified lookup. Backs the node's
/// "Clear xID cache" action; the node clears its own on-disk resolve cache and
/// display-name bindings alongside this.
pub async fn clear_xid_caches() {
    shared_resolver().clear().await;
    xid_signers::clear();
    xid_identity::clear();
}

use thiserror::Error;

#[derive(Clone, Debug)]
struct ChainRoute {
    socks: Option<String>,
    require_tor: bool,
    generation: u64,
    error: Option<String>,
}

impl ChainRoute {
    const fn direct() -> Self {
        Self {
            socks: None,
            require_tor: false,
            generation: 0,
            error: None,
        }
    }

    fn ensure_egress(&self) -> Result<()> {
        if let Some(error) = &self.error {
            return Err(ChainError::Rpc(error.clone()));
        }
        if self.require_tor && self.socks.is_none() {
            return Err(ChainError::Rpc(
                "Tor-always mode: chain RPC blocked until Tor is ready".into(),
            ));
        }
        Ok(())
    }
}

/// The node's configured chain REST endpoints, in preference order. Consumers
/// with `follow_global` (the shared resolver) re-read this per request, so a
/// Config change applies live with no rebuild. Empty = not configured; those
/// consumers then use the endpoint they were constructed with.
static CHAIN_RPC_URLS: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// Install the configured chain REST endpoint list (first = most preferred).
/// Entries are trimmed and trailing slashes dropped; blanks are skipped.
pub fn set_chain_rpc_urls(urls: &[String]) {
    let urls: Vec<String> = urls
        .iter()
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .collect();
    if let Ok(mut guard) = CHAIN_RPC_URLS.write() {
        *guard = urls;
    }
}

pub(crate) fn configured_chain_rpc_urls() -> Vec<String> {
    CHAIN_RPC_URLS.read().map(|guard| guard.clone()).unwrap_or_default()
}

/// The chain REST endpoint the process currently trusts to be live: the
/// shared resolver's sticky choice, kept fresh by its own traffic - every
/// failed call rotates it to the next configured endpoint. Serve THIS to
/// xites that ask for "the" chain RPC.
pub fn preferred_chain_rpc_url() -> String {
    shared_resolver().preferred_endpoint()
}

/// Try `op` against each endpoint starting at the sticky `preferred` index;
/// the first success becomes the new preference, so later calls start on the
/// endpoint that actually answers. This is DELIBERATELY failure-driven, not a
/// health-check timer: rotation costs nothing while everything works, needs
/// no idle traffic (which matters over Tor), and reacts on the first real
/// failure instead of at the next poll tick.
pub(crate) async fn rotate_endpoints<T, F, Fut>(
    endpoints: &[String],
    preferred: &std::sync::atomic::AtomicUsize,
    mut op: F,
) -> Result<T>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    use std::sync::atomic::Ordering;
    if endpoints.is_empty() {
        return Err(ChainError::Rpc("no chain RPC endpoints configured".into()));
    }
    if let Some(remaining) = endpoint_outage_remaining(endpoints) {
        return Err(ChainError::Rpc(format!(
            "every chain RPC endpoint was unreachable; not dialing again for {}s",
            remaining.as_secs().max(1)
        )));
    }
    let count = endpoints.len();
    let start = preferred.load(Ordering::Relaxed) % count;
    let mut last = None;
    // Only transport-level failures count towards an outage: an endpoint that
    // ANSWERED with a proof error or "no such name" is up.
    let mut all_unreachable = true;
    for offset in 0..count {
        let index = (start + offset) % count;
        match op(endpoints[index].clone()).await {
            Ok(value) => {
                if index != start {
                    preferred.store(index, Ordering::Relaxed);
                }
                note_endpoint_rotation(endpoints, false);
                return Ok(value);
            }
            Err(error) => {
                all_unreachable &= matches!(error, ChainError::Rpc(_));
                last = Some(error);
            }
        }
    }
    note_endpoint_rotation(endpoints, all_unreachable);
    Err(last.expect("at least one endpoint was attempted"))
}

/// Map a failed request to one endpoint for [`rotate_endpoints`]. Only a
/// failure to REACH the endpoint (connect, timeout, a transport error) stays
/// [`ChainError::Rpc`] and so counts towards the outage memo. A request this
/// node could not even build (an oversized or invalid URL: nothing was sent)
/// and an answer that is not the JSON asked for (an HTTP error page from the
/// endpoint or a proxy in front of it) are [`ChainError::Malformed`]: neither
/// says the endpoint is down, and counting them let one lookup a xite page
/// chose stop every lookup in the process from dialing for the cooldown.
pub(crate) fn endpoint_request_error(error: reqwest::Error) -> ChainError {
    if error.is_timeout() || error.is_connect() {
        return ChainError::Rpc(error.to_string());
    }
    if error.is_builder() {
        // The message would carry the whole (possibly huge) URL.
        return ChainError::Malformed("invalid chain request, not sent".into());
    }
    if error.is_status() || error.is_decode() || error.is_body() || error.is_redirect() {
        return ChainError::Malformed(format!("chain endpoint answered unusably: {error}"));
    }
    ChainError::Rpc(error.to_string())
}

/// How long a rotation that failed to REACH every endpoint short-circuits the
/// next calls against the same list. Sized so a node that boots with no route
/// out (power back before the router, a VPN front-end still down) spends one
/// round of connect timeouts learning the chain is unreachable, not one round
/// per name it verifies: each xite it restores resolves its signers, and a
/// seeder restoring a few dozen xites that way sat for 15 minutes before it
/// served anything - and was power-cycled by hand before it got there. Cached
/// resolutions answer in the meantime, exactly as they do after the slow
/// failure.
const ENDPOINT_OUTAGE_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);

/// Endpoint lists whose last rotation reached nothing, with the instant the
/// verdict expires. Keyed by the exact list so unrelated lists (a devnet
/// override, tests) never see each other's outage.
fn endpoint_outages(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    static OUTAGES: OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = OnceLock::new();
    OUTAGES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn endpoint_outage_key(endpoints: &[String]) -> String {
    endpoints.join("\n")
}

fn endpoint_outage_remaining(endpoints: &[String]) -> Option<std::time::Duration> {
    let outages = endpoint_outages().lock().ok()?;
    outages
        .get(&endpoint_outage_key(endpoints))?
        .checked_duration_since(std::time::Instant::now())
}

fn note_endpoint_rotation(endpoints: &[String], all_unreachable: bool) {
    let Ok(mut outages) = endpoint_outages().lock() else {
        return;
    };
    let key = endpoint_outage_key(endpoints);
    if all_unreachable {
        outages.insert(key, std::time::Instant::now() + ENDPOINT_OUTAGE_COOLDOWN);
    } else {
        outages.remove(&key);
    }
}

/// Proxy URL, Tor requirement, validation state, and cached-client generation
/// share one lock. A reader can never observe a new proxy with the old
/// generation and reuse a direct client for a Tor-routed request.
static CHAIN_ROUTE: OnceLock<std::sync::RwLock<ChainRoute>> = OnceLock::new();

fn chain_route() -> &'static std::sync::RwLock<ChainRoute> {
    CHAIN_ROUTE.get_or_init(|| std::sync::RwLock::new(ChainRoute::direct()))
}

fn chain_route_snapshot() -> Result<ChainRoute> {
    let route = chain_route()
        .read()
        .map_err(|_| ChainError::Rpc("chain proxy configuration lock poisoned".into()))?
        .clone();
    route.ensure_egress()?;
    Ok(route)
}

fn build_http_client(socks: Option<&str>, timeout: std::time::Duration) -> Result<reqwest::Client> {
    let mut builder = epix_tls::http_client().timeout(timeout);
    if let Some(socks) = socks {
        let proxy = reqwest::Proxy::all(socks)
            .map_err(|error| ChainError::Rpc(format!("invalid chain SOCKS proxy: {error}")))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|error| ChainError::Rpc(format!("cannot build chain HTTP client: {error}")))
}

fn normalized_chain_socks(
    socks: Option<String>,
) -> (Option<String>, std::result::Result<(), String>) {
    let socks = socks
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string());
    // Validate both proxy parsing and client construction before the route can
    // be observed as ready. An invalid candidate is published as an error with
    // no proxy, which makes every request fail closed instead of going direct.
    let validation = build_http_client(socks.as_deref(), std::time::Duration::from_secs(15))
        .map(|_| ())
        .map_err(|error| error.to_string());
    (socks, validation)
}

fn set_chain_socks_inner(socks: Option<String>, before_commit: impl FnOnce()) {
    let (socks, validation) = normalized_chain_socks(socks);
    let Ok(mut route) = chain_route().write() else {
        return;
    };
    before_commit();
    route.generation = route.generation.wrapping_add(1);
    match validation {
        Ok(()) => {
            route.socks = socks;
            route.error = None;
        }
        Err(error) => {
            route.socks = None;
            route.error = Some(error);
        }
    }
}

/// Atomically publish the complete chain egress route. Proxy validation happens
/// before the write lock is taken. Readers then observe the proxy, validation
/// result, Tor requirement, and client generation as one state transition.
pub fn set_chain_route(socks: Option<String>, require_tor: bool) {
    let (socks, validation) = normalized_chain_socks(socks);
    let Ok(mut route) = chain_route().write() else {
        return;
    };
    route.generation = route.generation.wrapping_add(1);
    route.require_tor = require_tor;
    match validation {
        Ok(()) => {
            route.socks = socks;
            route.error = None;
        }
        Err(error) => {
            route.socks = None;
            route.error = Some(error);
        }
    }
}

/// Route all chain RPC through the node's selected `socks` endpoint, or
/// `None` for direct. Set by the node in Tor-always mode so the chain server
/// never sees the node's real IP or which `.epix` names it resolves (`socks5h`
/// resolves the hostname through Tor too, so DNS doesn't leak). Clients rebuild
/// to pick up the new setting.
pub fn set_chain_socks(socks: Option<String>) {
    set_chain_socks_inner(socks, || {});
    }

#[cfg(test)]
fn set_chain_socks_with_hook(socks: Option<String>, before_commit: impl FnOnce()) {
    set_chain_socks_inner(socks, before_commit);
}

/// Whether chain RPC is currently routed through a proxy.
pub fn chain_socks() -> Option<String> {
    chain_route().read().ok().and_then(|route| {
        if route.error.is_none() {
            route.socks.clone()
        } else {
            None
        }
    })
}

/// Require chain RPC to route through Tor (Tor-always mode). Set once at
/// startup; until the SOCKS proxy is wired, [`chain_egress_ok`] refuses calls.
pub fn set_chain_require_tor(required: bool) {
    if let Ok(mut route) = chain_route().write() {
        route.require_tor = required;
        route.generation = route.generation.wrapping_add(1);
    }
}

/// The current SOCKS generation - cached HTTP clients rebuild when it changes.
#[cfg(test)]
pub(crate) fn socks_generation() -> u64 {
    chain_route()
        .read()
        .map(|route| route.generation)
        .unwrap_or(u64::MAX)
}

/// Whether a chain request may egress right now. In Tor-always mode a request
/// before the SOCKS proxy is set would go direct over clearnet, leaking the
/// real IP and the queried name, so it is refused; the caller retries once Tor
/// is up. A no-op in enable/disable modes.
pub(crate) fn chain_egress_ok() -> Result<()> {
    chain_route_snapshot().map(|_| ())
}

/// The egress route for node-owned HTTPS requests, with the same atomic
/// Tor readiness and proxy validation as chain RPC. Take a fresh snapshot for
/// each request so that a Tor-only node never falls back to direct DNS or HTTP.
pub fn node_https_proxy() -> Result<Option<String>> {
    chain_route_snapshot().map(|route| route.socks)
}

/// Build an HTTP client and return the exact atomic route generation it uses.
/// Proxy parse/build failures are errors and never fall back to a direct client.
pub(crate) fn http_client(timeout: std::time::Duration) -> Result<(u64, reqwest::Client)> {
    let route = chain_route_snapshot()?;
    let client = build_http_client(route.socks.as_deref(), timeout)?;
    Ok((route.generation, client))
        }

#[cfg(test)]
static CHAIN_ROUTE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
static FINALITY_STATE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) async fn chain_route_test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    CHAIN_ROUTE_TEST_LOCK.lock().await
    }

#[cfg(test)]
pub(crate) async fn finality_state_test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    FINALITY_STATE_TEST_LOCK.lock().await
}

// ---------------------------------------------------------------------------
// Client-side finality verification config (see finality.rs, leaf.rs and
// docs/xid-lightclient-finality.md). All process-global so a resolver created
// anywhere picks them up; the node sets them at boot.
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};

/// The pinned validator set — the client's root of trust for finality. `None`
/// until the node installs it; while `None` and [`XID_VERIFY_FINALITY`] is on,
/// finality fails closed.
static PINNED_VALIDATORS: std::sync::RwLock<Option<finality::PinnedSet>> =
    std::sync::RwLock::new(None);

/// Whether to cryptographically verify digest finality against the pinned set
/// (and require leaf-binding). Default OFF — the node enables it once a pin is
/// installed and the chain serves signed attestations. OFF = legacy RPC-boolean.
static XID_VERIFY_FINALITY: AtomicBool = AtomicBool::new(false);

/// Max `|now − block_time|` and future pin clock skew, in seconds.
static XID_SKEW_SECS: AtomicI64 = AtomicI64::new(120);
/// Max pin age (seconds) before finality fails closed (weak subjectivity).
/// Default 7 days — must be < the chain's unbonding period.
static XID_WS_PERIOD_SECS: AtomicI64 = AtomicI64::new(7 * 24 * 3600);
/// Required fraction of pinned voting power, in basis points (default: more
/// than two thirds, [`finality::DEFAULT_MIN_POWER_BPS`]).
static XID_MIN_POWER_BPS: AtomicU32 = AtomicU32::new(finality::DEFAULT_MIN_POWER_BPS);

/// Install (or clear) the pinned validator set the client verifies finality
/// against. Shipped from a signed app release and re-pinned within the WS window.
pub fn set_pinned_validators(set: Option<finality::PinnedSet>) {
    if let Ok(mut w) = PINNED_VALIDATORS.write() {
        *w = set;
    }
}

/// A clone of the current pinned set, if installed.
pub fn pinned_validators() -> Option<finality::PinnedSet> {
    PINNED_VALIDATORS.read().ok().and_then(|r| r.clone())
}

/// The trust-root fingerprint ([`finality_pin_fingerprint`]) of the operator
/// pin (`xid_pin.json`) the active pin descends from: the pin itself while it
/// is active, then every set the light client verified forward from it.
/// `None` when the active pin came from a network bootstrap, or from a light
/// client that never spliced onto an operator pin (or ran an older build that
/// did not record it). The light client writes it into each pin it persists,
/// so a node that boots with the same operator pin after the light client
/// advanced can tell the advanced pin was verified from that very pin.
static PIN_ANCHOR: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Record which operator pin the active pin descends from (see [`PIN_ANCHOR`]).
pub fn set_finality_pin_anchor(anchor: Option<String>) {
    if let Ok(mut w) = PIN_ANCHOR.write() {
        *w = anchor;
    }
}

/// The operator pin the active pin descends from, if known.
pub fn finality_pin_anchor() -> Option<String> {
    PIN_ANCHOR.read().ok().and_then(|r| r.clone())
}

/// The fingerprint of a pin's exact trust root (chain, height, time and
/// validator set), the value the durable checkpoint binds to.
pub fn finality_pin_fingerprint(pin: &finality::PinnedSet) -> String {
    checkpoint::pinned_set_fingerprint(pin)
}

/// The CometBFT RPC endpoints the node reads blocks from (the light client's
/// candidates). Beacon proofs read the vote extensions a block carries from
/// here; the signatures, not the endpoint, carry the trust.
static CMT_RPC_URLS: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// Install the CometBFT RPC endpoints, most preferred first.
pub fn set_cmt_rpc_urls(urls: Vec<String>) {
    if let Ok(mut w) = CMT_RPC_URLS.write() {
        *w = urls
            .into_iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
    }
}

/// The CometBFT RPC endpoints: the installed list, else `EPIX_CMT_RPC_URL`,
/// else [`DEFAULT_CMT_RPC_URL`].
pub fn cmt_rpc_urls() -> Vec<String> {
    let installed = CMT_RPC_URLS.read().map(|r| r.clone()).unwrap_or_default();
    if !installed.is_empty() {
        return installed;
    }
    vec![std::env::var("EPIX_CMT_RPC_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CMT_RPC_URL.to_string())]
}

/// The finality policy knobs `(skew_secs, ws_period_secs, min_power_bps)`.
pub(crate) fn finality_policy() -> (i64, i64, u32) {
    (
        XID_SKEW_SECS.load(Ordering::Relaxed),
        XID_WS_PERIOD_SECS.load(Ordering::Relaxed),
        XID_MIN_POWER_BPS.load(Ordering::Relaxed),
    )
}

/// Enable/disable client-side finality verification (and leaf-binding enforcement).
pub fn set_verify_finality(on: bool) {
    XID_VERIFY_FINALITY.store(on, Ordering::Relaxed);
}

/// Whether client-side finality verification is enabled.
pub fn verify_finality_enabled() -> bool {
    XID_VERIFY_FINALITY.load(Ordering::Relaxed)
}

/// Whether the installed pin can back a verified resolution right now: a
/// pinned validator set is installed AND it is inside its weak-subjectivity
/// window. An expired pin counts as no pin: finality fails closed on it, so
/// anything waiting for trust must keep waiting (the light client re-anchors
/// it, see [`lightclient`]).
pub fn trust_usable() -> bool {
    finality_pin_floor_at(now_unix()).is_some()
}

/// Whether a resolve may go ahead as far as trust is concerned: either
/// client-side finality verification is off (legacy RPC-boolean mode) or the
/// pin is usable. The on-demand resolve path waits on this before asking the
/// chain for a name.
pub fn trust_ready() -> bool {
    !verify_finality_enabled() || trust_usable()
}

/// Install a pinned validator set from a JSON pin file and turn ON client-side
/// xID finality verification. After this, xID resolution REQUIRES a digest signed
/// by more than two thirds of the pinned voting power and fails closed otherwise
/// (see [`XidResolver`]).
///
/// The pin is captured from a trusted mainnet height AFTER the v0.7.2 attestation
/// upgrade is live (before then there are no signed attestations to pin). Shape:
///
/// ```json
/// { "chain_id": "epix_1917-1", "pinned_at_height": 5360001,
///   "pinned_at_unix": 1790000000,
///   "validators": [ { "valcons": "epixvalcons1...", "pubkey": "<64 hex>",
///                     "voting_power": 1000000 } ] }
/// ```
///
/// Returns the number of validators pinned.
pub fn install_finality_pin(json: &[u8]) -> std::result::Result<usize, String> {
    let pinned = parse_finality_pin(json)?;
    let n = pinned.validators.len();
    set_pinned_validators(Some(pinned));
    set_verify_finality(true);
    Ok(n)
}

/// Replace the active pin with a light-client-verified NEWER set (see
/// [`lightclient`]). Monotonic and fail-closed: the new pin must be for the
/// same chain and a strictly higher height than the current one, and the
/// durable checkpoint must accept the rebind (its supersede rules) BEFORE the
/// in-memory set swaps — so a failure at any step leaves the previous trust
/// root fully in force. A same-height call is an idempotent no-op.
pub fn advance_finality_pin(new_pin: finality::PinnedSet) -> std::result::Result<(), String> {
    let current = pinned_validators()
        .ok_or_else(|| "cannot advance the finality pin: none installed".to_string())?;
    if new_pin.chain_id != current.chain_id {
        return Err(format!(
            "cannot advance the finality pin across chains ({} -> {})",
            current.chain_id, new_pin.chain_id
        ));
    }
    if new_pin.pinned_at_height < current.pinned_at_height {
        return Err(format!(
            "refusing to roll the finality pin back ({} -> {})",
            current.pinned_at_height, new_pin.pinned_at_height
        ));
    }
    if new_pin.pinned_at_height == current.pinned_at_height {
        return Ok(());
    }
    checkpoint::rebind(&new_pin)?;
    set_pinned_validators(Some(new_pin));
    Ok(())
}

/// Configure and restore the durable anti-rollback checkpoint used by every
/// finality-verifying resolver in this process. Call this after
/// [`install_finality_pin`] and before resolving any xID name. A malformed,
/// unreadable, or wrong-chain checkpoint fails closed.
pub fn configure_finality_checkpoint(
    path: impl Into<std::path::PathBuf>,
) -> std::result::Result<Option<FinalityCheckpoint>, String> {
    let pinned = pinned_validators().ok_or_else(|| {
        "install the xID finality pin before configuring its checkpoint".to_string()
    })?;
    checkpoint::configure(path, &pinned)
}

/// [`configure_finality_checkpoint`] for a pin the node resumes from rather
/// than installs: the durable checkpoint must already be bound to exactly the
/// installed pin. It is never created here, and the pin never supersedes a
/// checkpoint bound to another one, so node-written files alone cannot make
/// a new trust root. The light client rebinds the checkpoint to each pin it
/// verified before it records that pin, so the pin it last recorded matches.
pub fn resume_finality_checkpoint(
    path: impl Into<std::path::PathBuf>,
) -> std::result::Result<Option<FinalityCheckpoint>, String> {
    let pinned = pinned_validators()
        .ok_or_else(|| "install the xID finality pin before resuming its checkpoint".to_string())?;
    checkpoint::resume(path, &pinned)
}

/// Return whether an exact finality height and digest still identify the
/// process's durable checkpoint under a pin that remains inside its weak-
/// subjectivity window. Disk caches use this to reject legacy, superseded, or
/// pin-expired entries once client-side finality is enabled.
pub fn finality_checkpoint_matches(height: u64, digest_hex: &str) -> bool {
    verify_finality_enabled() && xid_verified_binding_current(height, digest_hex)
}

/// Run a synchronous cache publication only while `height` and `digest_hex`
/// are the exact durable finality checkpoint and the installed pin remains
/// inside its weak-subjectivity window. The pin read guard and checkpoint mutex
/// stay held until `publish` returns, so neither a repin nor another resolver
/// can change the trust decision between the check and publication itself.
///
/// `publish` must not call another finality checkpoint or pin-configuration API.
pub fn publish_if_finality_checkpoint_current<T>(
    height: u64,
    digest_hex: &str,
    publish: impl FnOnce() -> T,
) -> Option<T> {
    if !verify_finality_enabled() {
        return None;
    }
    // Retain the pin read guard through publication. A repin cannot race the
    // age check and publish a cache entry under a different trust root.
    let pinned_guard = PINNED_VALIDATORS.read().ok()?;
    let pinned = pinned_guard.as_ref()?;
    let pin_current = pin_within_weak_subjectivity(
        pinned.pinned_at_unix,
        now_unix(),
        XID_WS_PERIOD_SECS.load(Ordering::Relaxed),
        XID_SKEW_SECS.load(Ordering::Relaxed),
    );
    if !pin_current || height < pinned.pinned_at_height {
        return None;
    }
    let result = checkpoint::publish_if_current(height, digest_hex, publish);
    drop(pinned_guard);
    result
}

/// Parse a pin file into a [`finality::PinnedSet`] without touching global state.
pub fn parse_finality_pin(json: &[u8]) -> std::result::Result<finality::PinnedSet, String> {
    let v: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| format!("pin JSON: {e}"))?;
    let miss = |f: &str| format!("pin: missing {f}");
    let chain_id = v.get("chain_id").and_then(|x| x.as_str()).ok_or_else(|| miss("chain_id"))?;
    let height = v
        .get("pinned_at_height")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| miss("pinned_at_height"))?;
    let unix =
        v.get("pinned_at_unix").and_then(|x| x.as_i64()).ok_or_else(|| miss("pinned_at_unix"))?;
    let arr = v.get("validators").and_then(|x| x.as_array()).ok_or_else(|| miss("validators"))?;

    let mut validators = std::collections::HashMap::new();
    for e in arr {
        let valcons = e
            .get("valcons")
            .and_then(|x| x.as_str())
            .ok_or_else(|| "pin: validator missing valcons".to_string())?;
        let pk_hex = e
            .get("pubkey")
            .and_then(|x| x.as_str())
            .ok_or_else(|| "pin: validator missing pubkey".to_string())?;
        let power = e
            .get("voting_power")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| "pin: validator missing voting_power".to_string())?;
        let pk = hex::decode(pk_hex).map_err(|_| "pin: pubkey not hex".to_string())?;
        let pubkey: [u8; 32] = pk
            .try_into()
            .map_err(|_| "pin: pubkey not 32 bytes".to_string())?;
        if validators
            .insert(
                valcons.to_string(),
                finality::PinnedValidator {
                    pubkey,
                    voting_power: power,
                },
            )
            .is_some()
        {
            return Err(format!("pin: duplicate valcons {valcons}"));
    }
    }
    finality::PinnedSet::new(validators, chain_id, unix, height)
}

/// Serialize a pin to the exact JSON [`install_finality_pin`] parses, so a
/// light-client-verified set can persist across restarts and re-anchor trust
/// at boot with no network. Validators are sorted by valcons for a stable
/// file.
pub fn finality_pin_json(pin: &finality::PinnedSet) -> Vec<u8> {
    finality_pin_json_anchored(pin, None)
}

/// [`finality_pin_json`] that also records `anchor`, the operator pin the set
/// descends from ([`finality_pin_anchor`]). [`parse_finality_pin`] ignores
/// the field; [`parse_finality_pin_anchor`] reads it back.
pub fn finality_pin_json_anchored(pin: &finality::PinnedSet, anchor: Option<&str>) -> Vec<u8> {
    let mut validators: Vec<_> = pin.validators.iter().collect();
    validators.sort_by(|a, b| a.0.cmp(b.0));
    let validators: Vec<serde_json::Value> = validators
        .into_iter()
        .map(|(valcons, validator)| {
            serde_json::json!({
                "valcons": valcons,
                "pubkey": hex::encode(validator.pubkey),
                "voting_power": validator.voting_power,
            })
        })
        .collect();
    let mut json = serde_json::json!({
        "chain_id": pin.chain_id,
        "pinned_at_height": pin.pinned_at_height,
        "pinned_at_unix": pin.pinned_at_unix,
        "validators": validators,
    });
    if let Some(anchor) = anchor {
        json["anchor"] = serde_json::json!(anchor);
    }
    serde_json::to_vec_pretty(&json).unwrap_or_default()
}

/// The light client's persisted pin (`xid_lc_pin.json` bytes) when it may
/// continue the operator pin `operator`: it records that the light client
/// verified it forward from exactly that pin (the same trust-root
/// fingerprint), and it is for the same chain, at a higher height and no
/// earlier in time. Anything else is an error. The record is a hint, not a
/// proof (the fingerprint is public): the result is trusted only when the
/// durable checkpoint is already bound to exactly it
/// ([`resume_finality_checkpoint`]).
pub fn operator_pin_successor(
    operator: &finality::PinnedSet,
    lc_pin: &[u8],
) -> std::result::Result<finality::PinnedSet, String> {
    let root = finality_pin_fingerprint(operator);
    if parse_finality_pin_anchor(lc_pin).as_deref() != Some(root.as_str()) {
        return Err("the light client's pin does not descend from this operator pin".into());
    }
    let successor = parse_finality_pin(lc_pin)?;
    if successor.chain_id != operator.chain_id
        || successor.pinned_at_height <= operator.pinned_at_height
        || successor.pinned_at_unix < operator.pinned_at_unix
    {
        return Err("the light client's pin is not a newer pin of the same chain".into());
    }
    Ok(successor)
}

/// The operator-pin anchor a persisted pin records
/// ([`finality_pin_json_anchored`]): a fingerprint, or `None` when it records
/// none or anything else.
pub fn parse_finality_pin_anchor(json: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(json).ok()?;
    let anchor = value.get("anchor")?.as_str()?;
    (anchor.len() == 64 && anchor.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| anchor.to_ascii_lowercase())
}

/// Whether a durable cache entry proven at `height` may still be used as a
/// FALLBACK when the chain cannot be asked: verification must be on, the pin
/// inside its weak-subjectivity window, and the entry at or below the durable
/// checkpoint (an entry "from the future" was never proven by this trust
/// lineage). Unlike [`finality_checkpoint_matches`] this is monotonic - it
/// accepts entries proven at superseded checkpoints, trading bounded
/// staleness (a revocation that landed after the entry was stored) for
/// boot-time availability. Never use it to gate a LIVE resolution.
pub fn finality_checkpoint_covers(height: u64) -> bool {
    let checkpoint_height = checkpoint::height();
    verify_finality_enabled()
        && finality_pin_floor_at(now_unix()).is_some()
        && height > 0
        && height <= checkpoint_height
}

// ---------------------------------------------------------------------------
// Light-client status and wake signal. The bootstrap code and the node's
// light-client loop write the status; the UI reads it (serverInfo.xid_trust)
// so a user sitting through a slow first start can see what is going on.
// Nothing here gates a resolve: [`trust_usable`] does that.
// ---------------------------------------------------------------------------

/// Process-wide status of the light-client loop that establishes and
/// advances trust: the phase it is in, what its last attempt found, and when
/// it will try again. Display data only.
pub mod lc_status {
    use std::sync::{OnceLock, RwLock};

    /// One reading of the light-client loop.
    #[derive(Clone, Debug, serde::Serialize)]
    pub struct LightClientStatus {
        /// `idle` | `probing` | `bootstrapping` | `verifying` | `anchored` | `failed`.
        pub phase: String,
        /// The most recent failure; cleared by [`mark_success`].
        pub last_error: Option<String>,
        /// What kind of failure the last attempt ended in
        /// ([`crate::TrustCause::as_str`]), so a screen can say
        /// what the wait is about without reading `last_error`. `None` after
        /// a success. During the next attempt the previous cause is kept,
        /// with two exceptions: a missing route is dropped once a route
        /// exists, and a clock failure once a bootstrap has passed its clock
        /// checks.
        pub cause: Option<String>,
        /// This machine's clock minus the chain's, in seconds, as the last
        /// measurement found it: a block time that the validators signed,
        /// for a height that enough independent sources report as (nearly)
        /// their newest. It includes the age of that block and the time the
        /// fetch took (well under a minute), so only a large value means a
        /// wrong clock. `None` until one is measured, and when the sources
        /// did not confirm the height as current. Never an input to any
        /// check.
        pub clock_offset_secs: Option<i64>,
        /// Whether `clock_offset_secs` only bounds a slow clock from below.
        /// True when it was taken against the date of the stored pin and not
        /// against a current block: the clock is behind by that much plus
        /// the time since the pin last advanced, which this node cannot
        /// know.
        pub clock_offset_floor: bool,
        /// Bootstrap sources that answered the last `/status` probe, once one
        /// has run.
        pub sources_reachable: Option<u32>,
        pub sources_total: Option<u32>,
        pub last_attempt_unix: i64,
        pub last_success_unix: i64,
        pub next_retry_unix: i64,
    }

    fn cell() -> &'static RwLock<LightClientStatus> {
        static CELL: OnceLock<RwLock<LightClientStatus>> = OnceLock::new();
        CELL.get_or_init(|| {
            RwLock::new(LightClientStatus {
                phase: "idle".to_string(),
                last_error: None,
                cause: None,
                clock_offset_secs: None,
                clock_offset_floor: false,
                sources_reachable: None,
                sources_total: None,
                last_attempt_unix: 0,
                last_success_unix: 0,
                next_retry_unix: 0,
            })
        })
    }

    // A panic while holding the lock poisons it; the status is only display
    // data, so keep serving it rather than going blank for the process life.
    fn update(apply: impl FnOnce(&mut LightClientStatus)) {
        match cell().write() {
            Ok(mut status) => apply(&mut status),
            Err(poisoned) => apply(&mut poisoned.into_inner()),
        }
    }

    /// A clone of the current status.
    pub fn get() -> LightClientStatus {
        match cell().read() {
            Ok(status) => status.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn set_phase(phase: &str) {
        update(|status| status.phase = phase.to_string());
    }

    pub fn set_sources(reachable: u32, total: u32) {
        update(|status| {
            status.sources_reachable = Some(reachable);
            status.sources_total = Some(total);
        });
    }

    pub fn set_last_error(error: Option<String>) {
        update(|status| status.last_error = error);
    }

    pub fn set_cause(cause: Option<&str>) {
        update(|status| status.cause = cause.map(str::to_string));
    }

    /// Drop the cause of the last failure if it is `cause`: what it described
    /// has just been seen to be over.
    pub fn clear_cause_if(cause: &str) {
        update(|status| {
            if status.cause.as_deref() == Some(cause) {
                status.cause = None;
            }
        });
    }

    /// Record a measurement against a current block, or that there is none.
    pub fn set_clock_offset_secs(offset: Option<i64>) {
        update(|status| {
            status.clock_offset_secs = offset;
            status.clock_offset_floor = false;
        });
    }

    /// Record an offset that only bounds a slow clock from below (see
    /// [`LightClientStatus::clock_offset_floor`]).
    pub fn set_clock_offset_floor_secs(offset: i64) {
        update(|status| {
            status.clock_offset_secs = Some(offset);
            status.clock_offset_floor = true;
        });
    }

    /// The last probe is no longer a description of the network (the route
    /// changed, or no probe could be sent at all).
    pub fn clear_sources() {
        update(|status| {
            status.sources_reachable = None;
            status.sources_total = None;
        });
    }

    pub fn set_next_retry_unix(at: i64) {
        update(|status| status.next_retry_unix = at);
    }

    /// Stamp the start of an attempt. The cause of the previous failure is
    /// kept until this one ends, so a reader between two attempts still sees
    /// why the last one failed.
    pub fn mark_attempt() {
        let now = crate::now_unix();
        update(|status| status.last_attempt_unix = now);
    }

    /// Stamp a successful attempt. The last error is cleared with it: a
    /// success has just disproved it, and a stale message next to
    /// `anchored` would only confuse the reader.
    pub fn mark_success() {
        let now = crate::now_unix();
        update(|status| {
            status.last_success_unix = now;
            status.last_error = None;
            status.cause = None;
        });
    }

    /// A measured clock offset this far ahead explains name proofs that are
    /// refused for their age: it is the resolver's own allowance
    /// (`XID_SKEW_SECS`). The offset includes the age of the measured block,
    /// and so does the resolver's check, so nothing below it is blamed.
    const CLOCK_FAST_SECS: i64 = 120;

    /// Whether this machine's clock is what stands between the user and a
    /// name: `Some("slow")`, `Some("fast")` or `None`.
    ///
    /// It is said only on evidence: the last attempt failed a clock check
    /// (`cause` is `clock`), or `proofs_rejected` (a pin is in force and
    /// name proofs are being refused) while the measured offset is as far
    /// ahead as the resolver allows. An offset alone says nothing: with a
    /// working lookup nobody needs to be told about their clock.
    ///
    /// A slow clock is named only on the typed cause. The light client
    /// refuses a signed time ahead of the clock before the resolver would,
    /// so every offset it accepted is one the resolver accepts too. A fast
    /// clock needs the large offset under either kind of evidence: a clock
    /// failure with a small one is a failure the clock has since got past.
    pub fn clock_verdict(status: &LightClientStatus, proofs_rejected: bool) -> Option<&'static str> {
        let offset = status.clock_offset_secs?;
        let failed_on_clock = status.cause.as_deref() == Some("clock");
        if failed_on_clock && offset < 0 {
            return Some("slow");
        }
        ((failed_on_clock || proofs_rejected) && offset >= CLOCK_FAST_SECS).then_some("fast")
    }

    /// The status as JSON with exactly the struct's fields (snake_case), for
    /// `serverInfo.xid_trust`.
    pub fn snapshot() -> serde_json::Value {
        serde_json::to_value(get()).unwrap_or(serde_json::Value::Null)
    }
}

/// The signal everything parked on trust sleeps on (a name lookup, the
/// homepage verifier), so a "network is back" report or a newly anchored pin
/// ends the wait at once. Only `notify_waiters` is sent here: each of those
/// waiters also re-checks on a short timer, so one that is not waiting at
/// that instant loses nothing.
pub fn light_client_wake() -> &'static tokio::sync::Notify {
    static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
    &WAKE
}

/// The signal the light-client loop itself sleeps on between attempts, so a
/// "network is back" report (the shells' connectivity callback, the wrapper's
/// Retry button, the chain route opening) ends its backoff at once instead of
/// after up to an hour. It is the loop's own: a permit left here while the
/// loop is in the middle of an attempt cannot be taken by a waiting page, as
/// it could when both shared [`light_client_wake`].
pub fn light_client_kick() -> &'static tokio::sync::Notify {
    static KICK: tokio::sync::Notify = tokio::sync::Notify::const_new();
    &KICK
}

/// Wake the light-client loop and everything parked on trust. The loop gets a
/// permit (`notify_one`), so a wake sent while it is mid-attempt is seen when
/// it next sleeps; the cost is at most one extra retry.
pub fn wake_light_client() {
    light_client_kick().notify_one();
    light_client_wake().notify_waiters();
}

#[cfg(test)]
mod lc_status_tests {
    use super::*;

    /// Asserts exact values of the status cell, so it holds the lock the
    /// light-client tests (which run real cycles and write the cell too) hold.
    #[test]
    fn setters_land_in_the_snapshot_and_success_clears_the_error() {
        let _guard = FINALITY_STATE_TEST_LOCK.blocking_lock();
        lc_status::set_phase("probing");
        lc_status::set_sources(2, 4);
        lc_status::set_last_error(Some("only 2/4 sources reachable".into()));
        lc_status::set_next_retry_unix(99);
        lc_status::mark_attempt();

        let snapshot = lc_status::snapshot();
        // serde_json sorts object keys, so compare as a set.
        let mut keys: Vec<&str> =
            snapshot.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected = [
            "phase",
            "last_error",
            "cause",
            "clock_offset_secs",
            "clock_offset_floor",
            "sources_reachable",
            "sources_total",
            "last_attempt_unix",
            "last_success_unix",
            "next_retry_unix",
        ];
        expected.sort_unstable();
        assert_eq!(keys, expected, "exactly the struct's fields, nothing else");
        assert_eq!(snapshot["phase"], "probing");
        assert_eq!(snapshot["last_error"], "only 2/4 sources reachable");
        assert_eq!(snapshot["sources_reachable"], 2);
        assert_eq!(snapshot["sources_total"], 4);
        assert_eq!(snapshot["next_retry_unix"], 99);
        lc_status::set_cause(Some("clock"));
        lc_status::set_clock_offset_secs(Some(-180));
        assert_eq!(lc_status::snapshot()["cause"], "clock");
        assert_eq!(lc_status::snapshot()["clock_offset_secs"], -180);
        assert_eq!(lc_status::snapshot()["clock_offset_floor"], false);
        // An offset against the stored pin is a lower bound, until the next
        // measurement against a current block.
        lc_status::set_clock_offset_floor_secs(-3000);
        assert_eq!(lc_status::snapshot()["clock_offset_secs"], -3000);
        assert_eq!(lc_status::snapshot()["clock_offset_floor"], true);
        lc_status::set_clock_offset_secs(Some(-180));
        assert_eq!(lc_status::snapshot()["clock_offset_floor"], false);
        assert!(snapshot["last_attempt_unix"].as_i64().unwrap() > 0);
        assert_eq!(snapshot["last_success_unix"], 0);

        lc_status::mark_success();
        lc_status::set_phase("anchored");
        let status = lc_status::get();
        assert_eq!(status.phase, "anchored");
        assert!(status.last_error.is_none(), "a success disproves the last error");
        assert!(status.cause.is_none(), "and its cause");
        assert_eq!(status.clock_offset_secs, Some(-180), "a measurement outlives the attempt");
        assert!(status.last_success_unix >= status.last_attempt_unix);
        assert_eq!(status.next_retry_unix, 99, "success leaves the retry schedule alone");

        lc_status::set_cause(Some("route"));
        lc_status::clear_cause_if("clock");
        assert_eq!(lc_status::get().cause.as_deref(), Some("route"), "another cause stays");
        lc_status::clear_cause_if("route");
        assert!(lc_status::get().cause.is_none());

        lc_status::set_sources(1, 4);
        lc_status::clear_sources();
        let status = lc_status::get();
        assert!(status.sources_reachable.is_none() && status.sources_total.is_none());
        lc_status::set_clock_offset_secs(None);
        lc_status::set_phase("idle");
    }

    /// The loop's wake is one process-wide permit. The two tests that send
    /// and take it would otherwise use up each other's.
    static KICK_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn wake_reaches_the_loop_whether_or_not_it_is_waiting_yet() {
        let _kick = KICK_TEST_LOCK.lock().await;
        // Not waiting yet: the permit from notify_one is picked up later.
        wake_light_client();
        tokio::time::timeout(std::time::Duration::from_secs(2), light_client_kick().notified())
            .await
            .expect("a wake sent before the wait must still be seen");

        // Already waiting: the permit reaches it.
        let waiter = tokio::spawn(async { light_client_kick().notified().await });
        tokio::task::yield_now().await;
        wake_light_client();
        tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("a waiting loop must be woken")
            .unwrap();
    }

    #[test]
    fn the_clock_is_blamed_only_on_evidence() {
        let reading = |cause: Option<&str>, offset: Option<i64>| lc_status::LightClientStatus {
            phase: "failed".to_string(),
            last_error: None,
            cause: cause.map(str::to_string),
            clock_offset_secs: offset,
            clock_offset_floor: false,
            sources_reachable: None,
            sources_total: None,
            last_attempt_unix: 0,
            last_success_unix: 0,
            next_retry_unix: 0,
        };
        let verdict = lc_status::clock_verdict;
        // A failed clock check names the direction.
        assert_eq!(verdict(&reading(Some("clock"), Some(-180)), false), Some("slow"));
        assert_eq!(verdict(&reading(Some("clock"), Some(7200)), false), Some("fast"));
        // A clock failure next to a small, newer measurement is over.
        assert_eq!(verdict(&reading(Some("clock"), Some(10)), false), None);
        assert_eq!(verdict(&reading(Some("clock"), Some(10)), true), None);
        // No measurement, no verdict, whatever failed.
        assert_eq!(verdict(&reading(Some("clock"), None), true), None);
        // Anchored with rejected proofs: only an offset past the bounds.
        assert_eq!(verdict(&reading(None, Some(300)), true), Some("fast"));
        assert_eq!(verdict(&reading(None, Some(120)), true), Some("fast"));
        assert_eq!(verdict(&reading(None, Some(119)), true), None);
        // A slow clock fails the light client's own check first, so behind
        // an anchored pin an offset the light client accepted is not blamed.
        assert_eq!(verdict(&reading(None, Some(-60)), true), None);
        assert_eq!(verdict(&reading(None, Some(-90)), true), None);
        // A wrong clock with a working lookup is nobody's business.
        assert_eq!(verdict(&reading(None, Some(300)), false), None);
        // Another failure is not the clock's, whatever the offset.
        assert_eq!(verdict(&reading(Some("sources"), Some(300)), false), None);
    }

    /// A page parked on trust must not be able to take the wake meant for
    /// the loop: the loop's permit survives any number of parked waiters.
    #[tokio::test]
    async fn a_parked_waiter_cannot_take_the_loops_wake() {
        let _kick = KICK_TEST_LOCK.lock().await;
        let parked = tokio::spawn(async { light_client_wake().notified().await });
        tokio::task::yield_now().await;
        wake_light_client();
        tokio::time::timeout(std::time::Duration::from_secs(2), parked)
            .await
            .expect("a parked waiter is woken too")
            .unwrap();
        // The waiter parks again, as a lookup does after each check.
        let again = tokio::spawn(async { light_client_wake().notified().await });
        tokio::task::yield_now().await;
        tokio::time::timeout(std::time::Duration::from_secs(2), light_client_kick().notified())
            .await
            .expect("the loop's own permit is still there");
        again.abort();
    }
}

#[cfg(test)]
mod trust_gate_tests {
    use super::*;

    /// Puts the process-global finality state back the way it was, since
    /// these tests move it under the shared test lock.
    struct Restore {
        verify: bool,
        pinned: Option<finality::PinnedSet>,
    }

    impl Restore {
        fn capture() -> Self {
            Self {
                verify: verify_finality_enabled(),
                pinned: pinned_validators(),
            }
        }
    }

    impl Drop for Restore {
        fn drop(&mut self) {
            set_verify_finality(false);
            set_pinned_validators(self.pinned.take());
            set_verify_finality(self.verify);
        }
    }

    fn pin_captured_at(unix: i64) -> finality::PinnedSet {
        let mut validators = std::collections::HashMap::new();
        validators.insert(
            "epixvalcons1gate".to_string(),
            finality::PinnedValidator { pubkey: [3u8; 32], voting_power: 1 },
        );
        finality::PinnedSet::new(validators, "epix_1917-1", unix, 7).unwrap()
    }

    #[tokio::test]
    async fn trust_usable_needs_a_pin_inside_its_window() {
        let _guard = finality_state_test_guard().await;
        let _restore = Restore::capture();

        set_pinned_validators(None);
        assert!(!trust_usable(), "no pin: nothing to trust");

        set_pinned_validators(Some(pin_captured_at(now_unix())));
        assert!(trust_usable(), "a fresh pin is usable");

        // Just past the window even after the allowed clock skew.
        let expired = now_unix()
            - XID_WS_PERIOD_SECS.load(Ordering::Relaxed)
            - XID_SKEW_SECS.load(Ordering::Relaxed)
            - 1;
        set_pinned_validators(Some(pin_captured_at(expired)));
        assert!(!trust_usable(), "an expired pin is as good as none");
    }

    #[tokio::test]
    async fn trust_ready_only_waits_when_verification_is_on() {
        let _guard = finality_state_test_guard().await;
        let _restore = Restore::capture();

        set_pinned_validators(None);
        set_verify_finality(false);
        assert!(trust_ready(), "legacy mode never waits for a pin");

        set_verify_finality(true);
        assert!(!trust_ready(), "verification on and no pin: wait");

        set_pinned_validators(Some(pin_captured_at(now_unix())));
        assert!(trust_ready(), "verification on and a fresh pin: go");
    }
}

#[cfg(test)]
mod endpoint_rotation_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn endpoints(names: &[&str]) -> Vec<String> {
        names.iter().map(ToString::to_string).collect()
    }

    #[tokio::test]
    async fn rotates_to_the_next_endpoint_on_failure_and_stays_there() {
        let list = endpoints(&["https://a", "https://b", "https://c"]);
        let preferred = AtomicUsize::new(0);
        let result = rotate_endpoints(&list, &preferred, |base| async move {
            if base == "https://c" {
                Ok(base)
            } else {
                Err(ChainError::Rpc(format!("{base} down")))
            }
        })
        .await
        .unwrap();
        assert_eq!(result, "https://c");
        assert_eq!(
            preferred.load(Ordering::Relaxed),
            2,
            "the endpoint that answered must become the preference"
        );

        // The NEXT call must start at the working endpoint, not retry the
        // dead ones first.
        let calls = std::sync::Mutex::new(Vec::new());
        rotate_endpoints(&list, &preferred, |base| {
            calls.lock().unwrap().push(base.clone());
            async move { Ok::<_, ChainError>(base) }
        })
        .await
        .unwrap();
        assert_eq!(*calls.lock().unwrap(), vec!["https://c".to_string()]);
    }

    #[tokio::test]
    async fn every_endpoint_down_returns_the_last_error() {
        let list = endpoints(&["https://a", "https://b"]);
        let preferred = AtomicUsize::new(0);
        let error = rotate_endpoints::<serde_json::Value, _, _>(&list, &preferred, |base| {
            async move { Err(ChainError::Rpc(format!("{base} down"))) }
        })
        .await
        .unwrap_err();
        assert!(matches!(error, ChainError::Rpc(message) if message == "https://b down"));
    }

    #[tokio::test]
    async fn a_rotation_that_reaches_nothing_short_circuits_the_next_calls() {
        let list = endpoints(&["https://outage-a.test", "https://outage-b.test"]);
        let preferred = AtomicUsize::new(0);
        let _ = rotate_endpoints::<(), _, _>(&list, &preferred, |base| async move {
            Err(ChainError::Rpc(format!("{base} unreachable")))
        })
        .await;

        // Within the cooldown nothing is dialed: the caller gets an immediate
        // transport error (non-authoritative, so cached answers still serve).
        let dialed = AtomicUsize::new(0);
        let error = rotate_endpoints::<(), _, _>(&list, &preferred, |_| {
            dialed.fetch_add(1, Ordering::Relaxed);
            async move { Err(ChainError::Rpc("must not be reached".into())) }
        })
        .await
        .unwrap_err();
        assert_eq!(
            dialed.load(Ordering::Relaxed),
            0,
            "no endpoint dialed during the cooldown"
        );
        assert!(!error.is_authoritative());
        assert!(matches!(error, ChainError::Rpc(message) if message.contains("not dialing again")));

        // An unrelated list is unaffected.
        let other = endpoints(&["https://outage-c.test"]);
        let answered = rotate_endpoints(&other, &AtomicUsize::new(0), |base| async move {
            Ok::<_, ChainError>(base)
        })
        .await
        .unwrap();
        assert_eq!(answered, "https://outage-c.test");

        // A success (the network is back) clears the verdict at once.
        note_endpoint_rotation(&list, false);
        let answered = rotate_endpoints(&list, &preferred, |base| async move {
            Ok::<_, ChainError>(base)
        })
        .await
        .unwrap();
        assert_eq!(answered, "https://outage-a.test");
        assert!(endpoint_outage_remaining(&list).is_none());
    }

    #[tokio::test]
    async fn an_endpoint_that_answered_with_an_error_is_not_an_outage() {
        // "No such name" and proof failures mean the endpoint is up: the next
        // call still dials.
        let list = endpoints(&["https://answered-a.test", "https://answered-b.test"]);
        let preferred = AtomicUsize::new(0);
        let _ = rotate_endpoints::<(), _, _>(&list, &preferred, |base| async move {
            if base == "https://answered-a.test" {
                Err(ChainError::Rpc(format!("{base} unreachable")))
            } else {
                Err(ChainError::NotFound("nobody".into()))
            }
        })
        .await;
        let dialed = AtomicUsize::new(0);
        let _ = rotate_endpoints::<(), _, _>(&list, &preferred, |_| {
            dialed.fetch_add(1, Ordering::Relaxed);
            async move { Err(ChainError::NotFound("nobody".into())) }
        })
        .await;
        assert_eq!(
            dialed.load(Ordering::Relaxed),
            2,
            "both endpoints dialed again"
        );
    }

    #[tokio::test]
    async fn empty_endpoint_list_is_an_rpc_error_not_a_panic() {
        let preferred = AtomicUsize::new(0);
        let error = rotate_endpoints::<(), _, _>(&[], &preferred, |_| async move {
            unreachable!("no endpoint to try")
        })
        .await
        .unwrap_err();
        assert!(matches!(error, ChainError::Rpc(_)));
    }

    #[test]
    fn configured_urls_are_cleaned_and_apply_live() {
        set_chain_rpc_urls(&[
            " https://one.example/ ".to_string(),
            String::new(),
            "https://two.example".to_string(),
        ]);
        assert_eq!(
            configured_chain_rpc_urls(),
            vec!["https://one.example".to_string(), "https://two.example".to_string()]
        );
        set_chain_rpc_urls(&[]);
        assert!(configured_chain_rpc_urls().is_empty());
    }
}

#[cfg(test)]
mod boot_trust_tests {
    use super::*;

    /// Guards the boot re-anchor path: the pin the light client persists must
    /// parse back into the identical trust root, or a restart silently loses
    /// trust it had.
    #[test]
    fn finality_pin_json_roundtrips_through_parse() {
        let mut validators = std::collections::HashMap::new();
        validators.insert(
            "epixvalcons1aaa".to_string(),
            finality::PinnedValidator { pubkey: [7u8; 32], voting_power: 10 },
        );
        validators.insert(
            "epixvalcons1bbb".to_string(),
            finality::PinnedValidator { pubkey: [9u8; 32], voting_power: 20 },
        );
        let pin =
            finality::PinnedSet::new(validators, "epix_1917-1", 1_790_000_000, 42).unwrap();
        let parsed = parse_finality_pin(&finality_pin_json(&pin)).unwrap();
        assert_eq!(parsed.chain_id, pin.chain_id);
        assert_eq!(parsed.pinned_at_height, 42);
        assert_eq!(parsed.pinned_at_unix, 1_790_000_000);
        assert_eq!(parsed.total_power, 30);
        assert_eq!(parsed.validators.len(), 2);
        assert_eq!(parsed.validators["epixvalcons1aaa"].pubkey, [7u8; 32]);
        assert_eq!(parsed.validators["epixvalcons1bbb"].voting_power, 20);
    }

    /// The light client's pin records the operator pin it was verified
    /// forward from, and that record leaves the trust root itself unchanged.
    #[test]
    fn a_persisted_pin_carries_its_operator_pin_anchor() {
        let mut validators = std::collections::HashMap::new();
        validators.insert(
            "epixvalcons1aaa".to_string(),
            finality::PinnedValidator {
                pubkey: [7u8; 32],
                voting_power: 10,
            },
        );
        let operator =
            finality::PinnedSet::new(validators.clone(), "epix_1917-1", 1_790_000_000, 42).unwrap();
        let advanced =
            finality::PinnedSet::new(validators, "epix_1917-1", 1_790_000_600, 900).unwrap();
        let root = finality_pin_fingerprint(&operator);
        assert_ne!(root, finality_pin_fingerprint(&advanced));
        let json = finality_pin_json_anchored(&advanced, Some(&root));
        assert_eq!(parse_finality_pin_anchor(&json), Some(root.clone()));
        let parsed = parse_finality_pin(&json).unwrap();
        assert_eq!(
            finality_pin_fingerprint(&parsed),
            finality_pin_fingerprint(&advanced)
        );
        // No record, or anything but a fingerprint, is no anchor.
        assert_eq!(
            parse_finality_pin_anchor(&finality_pin_json(&advanced)),
            None
        );
        let mut forged: serde_json::Value = serde_json::from_slice(&json).unwrap();
        forged["anchor"] = serde_json::json!("not-a-fingerprint");
        assert_eq!(
            parse_finality_pin_anchor(&serde_json::to_vec(&forged).unwrap()),
            None
        );
        forged["anchor"] = serde_json::json!(42);
        assert_eq!(
            parse_finality_pin_anchor(&serde_json::to_vec(&forged).unwrap()),
            None
        );
    }

    /// LAB-3: a node with an operator xid_pin.json refused to boot once its
    /// light client had advanced, because the checkpoint is then bound to the
    /// newer pin. The newer pin takes the operator pin's place only when the
    /// light client recorded that it verified it forward from that exact pin,
    /// for the same chain, higher and no earlier in time.
    #[test]
    fn only_a_pin_verified_forward_from_the_operator_pin_continues_it() {
        let set = |unix: i64, height: u64, chain: &str, power: u64| {
            let mut validators = std::collections::HashMap::new();
            validators.insert(
                "epixvalcons1aaa".to_string(),
                finality::PinnedValidator {
                    pubkey: [7u8; 32],
                    voting_power: power,
                },
            );
            finality::PinnedSet::new(validators, chain, unix, height).unwrap()
        };
        let operator = set(1_790_000_000, 3, "test_262144-1", 10);
        let root = finality_pin_fingerprint(&operator);
        let advanced = set(1_790_009_000, 2_534, "test_262144-1", 10);
        let json = |pin: &finality::PinnedSet, anchor: Option<&str>| {
            finality_pin_json_anchored(pin, anchor)
        };

        let resumed = operator_pin_successor(&operator, &json(&advanced, Some(&root))).unwrap();
        assert_eq!(resumed.pinned_at_height, 2_534);
        assert_eq!(
            finality_pin_fingerprint(&resumed),
            finality_pin_fingerprint(&advanced)
        );

        // No record (a network bootstrap, an older build), or another pin's.
        assert!(operator_pin_successor(&operator, &json(&advanced, None)).is_err());
        let other = finality_pin_fingerprint(&set(1_790_000_000, 3, "test_262144-1", 11));
        assert!(operator_pin_successor(&operator, &json(&advanced, Some(&other))).is_err());
        // Never lower, the same height, earlier, or another chain, even with
        // the right record.
        for wrong in [
            set(1_790_009_000, 2, "test_262144-1", 10),
            set(1_790_009_000, 3, "test_262144-1", 10),
            set(1_789_999_000, 2_534, "test_262144-1", 10),
            set(1_790_009_000, 2_534, "epix_1916-1", 10),
        ] {
            assert!(operator_pin_successor(&operator, &json(&wrong, Some(&root))).is_err());
        }
        assert!(operator_pin_successor(&operator, b"not json").is_err());
    }

    /// The durable-cache gate: nothing is covered without verification, a
    /// pin, and a checkpoint - and nothing past the checkpoint is EVER
    /// covered (an entry "from the future" was not proven by this lineage).
    #[tokio::test]
    async fn checkpoint_covers_gates_the_durable_cache() {
        let _guard = finality_state_test_guard().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_pinned_validators(None);
                set_verify_finality(false);
            }
        }
        let _reset = Reset;

        set_pinned_validators(None);
        set_verify_finality(false);
        assert!(!finality_checkpoint_covers(1), "verification off: no coverage");
        set_verify_finality(true);
        assert!(!finality_checkpoint_covers(1), "no pin: no coverage");

        // A pin captured "now", so the weak-subjectivity window is open.
        let mut validators = std::collections::HashMap::new();
        validators.insert(
            "epixvalcons1cover".to_string(),
            finality::PinnedValidator { pubkey: [1u8; 32], voting_power: 1 },
        );
        let pin =
            finality::PinnedSet::new(validators, "epix_1917-1", now_unix(), 42).unwrap();
        install_finality_pin(&finality_pin_json(&pin)).unwrap();
        // NOTE: the checkpoint path is a process-global that refuses to move;
        // this is the only test in the crate that configures it.
        let dir = tempfile::tempdir().unwrap();
        configure_finality_checkpoint(dir.path().join("xid_finality_checkpoint.json"))
            .unwrap();

        // The floor checkpoint sits at the pin height.
        assert!(finality_checkpoint_covers(42), "at the checkpoint: covered");
        assert!(finality_checkpoint_covers(1), "older than the checkpoint: covered");
        assert!(!finality_checkpoint_covers(43), "future of the checkpoint: never");
        assert!(!finality_checkpoint_covers(0), "height 0 is not a proof");
    }
}

#[cfg(test)]
mod chain_error_tests {
    use super::*;

    /// The whole point of the classifier: a boot-time outage and a genuinely
    /// unregistered name must NOT be treated the same. The first defers (no
    /// verdict recorded, retried when trust arrives); the second is the
    /// chain's answer and rejects permanently.
    #[test]
    fn outage_defers_but_unregistered_rejects() {
        let outage = ChainError::Rpc("Tor-always mode: chain RPC blocked".into());
        let unregistered = ChainError::NotFound("nosuchname".into());
        assert!(!outage.is_authoritative(), "an outage must never be a verdict");
        assert!(unregistered.is_authoritative(), "the chain answered: reject");
    }

    /// Exhaustive by construction: every variant is listed, so a new one added
    /// later fails to compile here until someone decides whether the chain
    /// actually answered. Defaulting a new variant to "authoritative" would
    /// let it permanently reject user content.
    #[test]
    fn only_not_found_is_authoritative() {
        let cases = [
            (ChainError::NotFound("x".into()), true),
            (ChainError::Rpc("unreachable".into()), false),
            (ChainError::MerkleInvalid, false),
            (ChainError::DigestMismatch, false),
            (ChainError::NotFinalized, false),
            (ChainError::LeafBindingFailed("x".into()), false),
            (ChainError::FinalityUnverified("x".into()), false),
            (ChainError::FinalityAdvanced, false),
            (ChainError::TrustNotEstablished, false),
            (ChainError::Malformed("x".into()), false),
        ];
        for (error, expected) in cases {
            assert_eq!(
                error.is_authoritative(),
                expected,
                "{error} classified wrong"
            );
        }
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    #[test]
    fn parses_a_valid_pin() {
        let json = br#"{ "chain_id": "epix_1917-1", "pinned_at_height": 5360001,
            "pinned_at_unix": 1790000000, "validators": [
              { "valcons": "epixvalcons1aa", "pubkey": "aa00000000000000000000000000000000000000000000000000000000000011", "voting_power": 700000 },
              { "valcons": "epixvalcons1bb", "pubkey": "bb00000000000000000000000000000000000000000000000000000000000022", "voting_power": 300000 } ] }"#;
        let pin = parse_finality_pin(json).unwrap();
        assert_eq!(pin.validators.len(), 2);
        assert_eq!(pin.total_power, 1_000_000);
        assert_eq!(pin.chain_id, "epix_1917-1");
        assert_eq!(pin.pinned_at_height, 5360001);
    }

    #[test]
    fn rejects_malformed_pins() {
        assert!(parse_finality_pin(b"not json").is_err());
        assert!(parse_finality_pin(br#"{"chain_id":"x","pinned_at_height":1,"pinned_at_unix":1,"validators":[]}"#).is_err());
        // bad pubkey length
        assert!(parse_finality_pin(br#"{"chain_id":"x","pinned_at_height":1,"pinned_at_unix":1,"validators":[{"valcons":"v","pubkey":"aa","voting_power":1}]}"#).is_err());
    }

    #[test]
    fn rejects_ambiguous_or_overflowing_validator_pins() {
        let key_a = "11".repeat(32);
        let key_b = "22".repeat(32);
        let pin = |chain: &str, height: u64, unix: i64, validators: serde_json::Value| {
            serde_json::to_vec(&serde_json::json!({
                "chain_id": chain,
                "pinned_at_height": height,
                "pinned_at_unix": unix,
                "validators": validators,
            }))
            .unwrap()
        };
        let validator = |valcons: &str, pubkey: &str, power: u64| {
            serde_json::json!({
                "valcons": valcons,
                "pubkey": pubkey,
                "voting_power": power,
            })
        };

        assert!(parse_finality_pin(&pin(
            "",
            1,
            1,
            serde_json::json!([validator("v1", &key_a, 1)])
        ))
        .is_err());
        assert!(parse_finality_pin(&pin(
            "chain",
            0,
            1,
            serde_json::json!([validator("v1", &key_a, 1)])
        ))
        .is_err());
        assert!(parse_finality_pin(&pin(
            "chain",
            1,
            0,
            serde_json::json!([validator("v1", &key_a, 1)])
        ))
        .is_err());
        assert!(parse_finality_pin(&pin(
            "chain",
            1,
            1,
            serde_json::json!([validator("v1", &key_a, 0)])
        ))
        .is_err());
        assert!(parse_finality_pin(&pin(
            "chain",
            1,
            1,
            serde_json::json!([validator("v1", &key_a, 1), validator("v1", &key_b, 1)])
        ))
        .is_err());
        assert!(parse_finality_pin(&pin(
            "chain",
            1,
            1,
            serde_json::json!([validator("v1", &key_a, 1), validator("v2", &key_a, 1)])
        ))
        .is_err());
        assert!(parse_finality_pin(&pin(
            "chain",
            1,
            1,
            serde_json::json!([
                validator("v1", &key_a, u64::MAX),
                validator("v2", &key_b, 1)
            ])
        ))
        .is_err());
}

    #[test]
    fn weak_subjectivity_boundary_invalidates_every_verified_cache_binding() {
        let pinned_at = 1_000_000;
        let period = 7 * 24 * 3600;
        assert!(pin_within_weak_subjectivity(
            pinned_at,
            pinned_at + period,
            period,
            120,
        ));
        assert!(!pin_within_weak_subjectivity(
            pinned_at,
            pinned_at + period + 1,
            period,
            120,
        ));

        let now = pinned_at;
        assert!(pin_within_weak_subjectivity(now + 120, now, period, 120,));
        assert!(!pin_within_weak_subjectivity(now + 121, now, period, 120,));
        assert!(!pin_within_weak_subjectivity(now, now, period, -1));
        assert!(!pin_within_weak_subjectivity(now, now, -1, 120));

        let binding = (42, "11".repeat(32));
        assert!(xid_cache_binding_current_with(
            Some(&binding),
            true,
            Some(42),
            |height, digest| height == 42 && digest == "11".repeat(32),
        ));
        assert!(
            !xid_cache_binding_current_with(Some(&binding), true, None, |_height, _digest| true),
            "an expired pin must invalidate snapshot, digest, identity, and signer caches"
        );
        assert!(
            xid_cache_binding_current_with(None, false, None, |_height, _digest| false),
            "explicit legacy mode does not require a pin or binding"
        );
        assert!(
            !xid_cache_binding_current_with(Some(&binding), true, Some(43), |_height, _digest| {
                true
            },),
            "a cache below a newly installed pin height must not survive a repin"
        );
    }
}

/// Set the finality policy knobs. `skew_secs` bounds both signed block-time
/// drift and how far a pin capture timestamp may be ahead of the local clock.
pub fn set_finality_policy(skew_secs: i64, ws_period_secs: i64, min_power_bps: u32) {
    XID_SKEW_SECS.store(skew_secs, Ordering::Relaxed);
    XID_WS_PERIOD_SECS.store(ws_period_secs, Ordering::Relaxed);
    XID_MIN_POWER_BPS.store(min_power_bps, Ordering::Relaxed);
}

/// The monotonic anti-replay floor (persist across restarts).
pub fn xid_max_height() -> u64 {
    checkpoint::height()
}

pub(crate) fn xid_cache_binding_current(
    binding: Option<&(u64, String)>,
    verification_enabled: bool,
) -> bool {
    xid_cache_binding_current_with(
        binding,
        verification_enabled,
        finality_pin_floor_at(now_unix()),
        checkpoint::matches,
    )
}

pub(crate) fn xid_verified_binding_current(height: u64, digest: &str) -> bool {
    finality_pin_floor_at(now_unix()).is_some_and(|pinned_at_height| height >= pinned_at_height)
        && checkpoint::matches(height, digest)
}

fn xid_cache_binding_current_with(
    binding: Option<&(u64, String)>,
    verification_enabled: bool,
    pin_floor: Option<u64>,
    checkpoint_current: impl Fn(u64, &str) -> bool,
) -> bool {
    !verification_enabled
        || binding.is_some_and(|(height, digest)| {
            pin_floor.is_some_and(|pinned_at_height| *height >= pinned_at_height)
                && checkpoint_current(*height, digest)
        })
}

fn finality_pin_floor_at(now_unix: i64) -> Option<u64> {
    let Ok(pinned) = PINNED_VALIDATORS.read() else {
        return None;
    };
    let pinned = pinned.as_ref()?;
    pin_within_weak_subjectivity(
        pinned.pinned_at_unix,
        now_unix,
        XID_WS_PERIOD_SECS.load(Ordering::Relaxed),
        XID_SKEW_SECS.load(Ordering::Relaxed),
    )
    .then_some(pinned.pinned_at_height)
}

fn pin_within_weak_subjectivity(
    pinned_at_unix: i64,
    now_unix: i64,
    ws_period_secs: i64,
    skew_secs: i64,
) -> bool {
    ws_period_secs >= 0
        && skew_secs >= 0
        && pinned_at_unix <= now_unix.saturating_add(skew_secs)
        && now_unix.saturating_sub(pinned_at_unix) <= ws_period_secs
}

/// Build [`finality::VerifyParams`] from the configured policy + a `now` unix time.
pub(crate) fn finality_params(now_unix: i64, max_height_seen: u64) -> finality::VerifyParams {
    finality::VerifyParams {
        now_unix,
        skew_secs: XID_SKEW_SECS.load(Ordering::Relaxed),
        ws_period_secs: XID_WS_PERIOD_SECS.load(Ordering::Relaxed),
        min_power_bps: XID_MIN_POWER_BPS.load(Ordering::Relaxed),
        max_height_seen,
    }
}

/// Current unix time in seconds (for finality freshness).
pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Error, Debug)]
pub enum ChainError {
    #[error("rpc request failed: {0}")]
    Rpc(String),
    #[error("name not found: {0}")]
    NotFound(String),
    #[error("Merkle proof verification failed")]
    MerkleInvalid,
    #[error("proof root does not match the attested state digest")]
    DigestMismatch,
    #[error("state digest not finalized by validators")]
    NotFinalized,
    /// The returned domain data does not hash to the proven leaf, or is for a
    /// different name — a hostile RPC swapping data behind a genuine proof.
    #[error("leaf binding failed: {0}")]
    LeafBindingFailed(String),
    /// Client-side finality verification rejected the attestation bundle
    /// (bad signatures, <required power, stale, expired pin, …).
    #[error("finality not verified: {0}")]
    FinalityUnverified(String),
    /// A newer valid checkpoint won a concurrent race before this snapshot
    /// could be published. The resolver catches this internally and retries.
    #[error("finality advanced while publishing the resolved snapshot")]
    FinalityAdvanced,
    /// Client-side finality verification is on but there is no usable pinned
    /// validator set yet (none installed, or the installed one is past its
    /// weak-subjectivity window). The resolver refuses to ask the chain at all
    /// in this state, so no name reaches an RPC before trust exists; the caller
    /// waits for the light client to anchor and retries.
    #[error("trust not established: no pinned validator set yet")]
    TrustNotEstablished,
    #[error("malformed chain response: {0}")]
    Malformed(String),
}

impl ChainError {
    /// Whether this outcome is the chain's own answer about the name, as
    /// opposed to a failure to ask it.
    ///
    /// Only [`ChainError::NotFound`] is authoritative: an endpoint was
    /// reached and said the name does not exist. That answer carries NO proof
    /// (the xID tree cannot prove absence), so it is only as good as the
    /// endpoint, and [`xid_signers::resolve_identities_or_cached`] does not
    /// let it override an identity this node already proved. Everything else is an
    /// outage (`Rpc`), a hostile or broken RPC (`MerkleInvalid`,
    /// `DigestMismatch`, `LeafBindingFailed`, `Malformed`), or a trust state
    /// that is not established yet (`NotFinalized`, `FinalityUnverified`,
    /// `FinalityAdvanced`, `TrustNotEstablished`).
    ///
    /// Callers use this to decide whether a verification verdict may be
    /// RECORDED. Treating an outage as "name not found" is how a node that
    /// booted before Tor came up permanently rejected every user's content and
    /// served an empty database for the rest of the process. Deferring instead
    /// is both fail-closed (nothing unverified is admitted) and self-healing.
    /// Non-authoritative deliberately includes the hostile-RPC errors: serving
    /// a bad proof must not let anyone erase a user's content from a node.
    pub fn is_authoritative(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }
}

pub type Result<T> = std::result::Result<T, ChainError>;

/// Cached resolution of an xID name to its linked identity addresses (the
/// content signers for that user), mirroring EpixNet's XidResolver plugin:
/// check the in-memory cache first, else resolve on-chain (Merkle-verified)
/// and cache the result. A rarely-changing mapping that would otherwise cost
/// one RPC per user per resync cycle.
pub mod xid_signers {
    use crate::Identity;
    use std::collections::HashMap;
    use std::future::Future;
    use std::sync::RwLock;
    use std::time::{Duration, Instant};

    /// Authorization data must follow revocation quickly. The underlying
    /// resolver's profile cache is bypassed when this expires.
    const TTL: Duration = Duration::from_secs(3);

    struct Entry {
        identities: Vec<Identity>,
        at: Instant,
        finality_binding: Option<(u64, String)>,
    }

    static CACHE: RwLock<Option<HashMap<String, Entry>>> = RwLock::new(None);

    fn cached(key: &str) -> Option<Vec<Identity>> {
        let guard = CACHE.read().ok()?;
        let map = guard.as_ref()?;
        let entry = map.get(key)?;
        let checkpoint_current = super::xid_cache_binding_current(
            entry.finality_binding.as_ref(),
            super::verify_finality_enabled(),
        );
        (entry.at.elapsed() < TTL && checkpoint_current).then(|| entry.identities.clone())
    }

    fn store(key: String, identities: Vec<Identity>, finality_binding: Option<(u64, String)>) {
        if let Some(binding) = &finality_binding {
            durable_store(&key, &identities, binding);
        }
        if let Ok(mut guard) = CACHE.write() {
            guard.get_or_insert_with(HashMap::new).insert(
                key,
                Entry {
                    identities,
                    at: Instant::now(),
                    finality_binding,
                },
            );
        }
    }

    /// Where finality-proven resolutions persist across restarts, so a boot
    /// before any network exists can still verify user content it verified
    /// last session (see [`resolve_identities_or_cached`]). Unset = no
    /// durable cache (tests, embedded uses).
    static DURABLE_PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    static DURABLE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// One durable entry: the identities plus the finality binding they were
    /// proven against, so reads can gate on the trust lineage.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct DurableEntry {
        identities: Vec<Identity>,
        height: u64,
        digest: String,
    }

    /// Set once at boot, before anything resolves.
    pub fn set_durable_cache_path(path: std::path::PathBuf) {
        let _ = DURABLE_PATH.set(path);
    }

    fn durable_store(key: &str, identities: &[Identity], binding: &(u64, String)) {
        let Some(path) = DURABLE_PATH.get() else { return };
        let Ok(_guard) = DURABLE_LOCK.lock() else { return };
        let mut map: HashMap<String, DurableEntry> = std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        map.insert(
            key.to_string(),
            DurableEntry {
                identities: identities.to_vec(),
                height: binding.0,
                digest: binding.1.clone(),
            },
        );
        if let Ok(bytes) = serde_json::to_vec(&map) {
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    fn durable_cached(key: &str) -> Option<Vec<Identity>> {
        let path = DURABLE_PATH.get()?;
        let _guard = DURABLE_LOCK.lock().ok()?;
        let map: HashMap<String, DurableEntry> =
            serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        let entry = map.get(key)?;
        crate::finality_checkpoint_covers(entry.height).then(|| entry.identities.clone())
    }

    /// [`resolve_identities_checked`], with a durable-cache FALLBACK for
    /// failed lookups: when the chain cannot be asked (boot
    /// before Tor, an RPC outage, an offline mesh node), an identity list
    /// this node chain-proved earlier - still covered by the pinned trust
    /// lineage - answers instead. The bool is true when the answer came from
    /// the cache: the caller must treat the verdict as provisional and
    /// re-verify once the chain is reachable (staleness, not forgery, is the
    /// residual risk - a revocation landed after the entry was stored keeps
    /// being honored until then).
    ///
    /// "Not found" gets the same treatment when it contradicts a proven
    /// entry. It is the one answer an endpoint can give with no proof behind
    /// it (the xID tree has no non-membership proof), and a registered name
    /// is never removed from the chain, so for a name this node already
    /// proved it can only come from a hostile or misrouted endpoint. Letting
    /// it through would hand a single endpoint a way to erase a chosen
    /// user's content from every node that re-verifies it. A name with no
    /// proven entry is still reported not found.
    pub async fn resolve_identities_or_cached(
        name: &str,
        tld: &str,
    ) -> super::Result<(Vec<Identity>, bool)> {
        match resolve_identities_checked(name, tld).await {
            Ok(identities) => Ok((identities, false)),
            Err(error) => match durable_cached(&format!("{name}.{tld}")) {
                Some(identities) => Ok((identities, true)),
                None => Err(error),
            },
        }
    }

    /// Drop every cached signer resolution (see [`super::clear_xid_caches`]),
    /// the durable file included - a trust change invalidates everything it
    /// proved.
    pub fn clear() {
        if let Some(path) = DURABLE_PATH.get() {
            if let Ok(_guard) = DURABLE_LOCK.lock() {
                let _ = std::fs::remove_file(path);
            }
        }
        if let Ok(mut guard) = CACHE.write() {
            *guard = None;
        }
    }

    async fn resolve_identities_checked_with<F, Fut>(
        name: &str,
        tld: &str,
        fetch: F,
    ) -> super::Result<Vec<Identity>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = super::Result<(Vec<Identity>, Option<(u64, String)>)>>,
    {
        let key = format!("{name}.{tld}");
        if let Some(hit) = cached(&key) {
            return Ok(hit);
        }
        let (identities, binding) = fetch().await?;
        store(key, identities.clone(), binding);
        Ok(identities)
    }

    /// Resolve `name.tld` to its full linked identity records - address plus
    /// active/revocation state. Chain-delegated cert verification needs the
    /// revocation data, not just the address list.
    ///
    /// The checked form preserves chain lookup failures so callers can
    /// distinguish an authoritative empty identity list from an RPC, proof,
    /// malformed-response, or not-found error. Only successful resolutions
    /// enter the cache.
    ///
    /// Resolution is fresh and finality-bound: authorization data must not
    /// ride the resolver's 30-minute profile cache past a revocation, and the
    /// cache entry stores the exact checkpoint it was proven against so a
    /// checkpoint advance invalidates it (see `cached`).
    pub async fn resolve_identities_checked(
        name: &str,
        tld: &str,
    ) -> super::Result<Vec<Identity>> {
        resolve_identities_checked_with(name, tld, || async {
            let (domain, binding) = super::shared_resolver()
                .resolve_fresh_bound(name, tld)
                .await?;
            Ok((domain.identities, binding))
        })
        .await
    }

    /// Resolve every identity address allowed to sign `name.tld` user content.
    ///
    /// Unlike [`resolve`], this checked form preserves chain lookup failures
    /// (see [`resolve_identities_checked`]).
    pub async fn resolve_checked(name: &str, tld: &str) -> super::Result<Vec<String>> {
        // Revoked identities stay in the list on purpose: content signed
        // before the revocation (plus grace) must keep verifying, and the
        // per-content cutoff lives in epix-content's verify path, not here.
        Ok(resolve_identities_checked(name, tld)
            .await?
            .into_iter()
            .map(|identity| identity.address)
            .collect())
    }

    /// The addresses that may sign for `name.tld`'s user content: its linked
    /// identity addresses (all of them - a signature matching any is valid,
    /// EpixNet's `resolveUserSigners`). Empty if the name doesn't resolve or
    /// the checked chain lookup fails.
    pub async fn resolve(name: &str, tld: &str) -> Vec<String> {
        resolve_checked(name, tld).await.unwrap_or_default()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::ChainError;
        use std::sync::atomic::{AtomicUsize, Ordering};

        fn identity(address: &str) -> Identity {
            Identity {
                address: address.to_string(),
                label: String::new(),
                active: true,
                revoked_at: 0,
                revoked_at_time: 0,
                rln_commitment: String::new(),
            }
        }

        /// Pin the process-global finality state for one test and restore it
        /// after. These tests assert that a cached entry IS served, and this
        /// cache is gated on `xid_cache_binding_current` - so a concurrent test
        /// that switches verification ON (the xid_identity negative-cache
        /// tests do) turns every entry stored with no finality binding into a
        /// cache MISS here, the closure marked "must not run" runs, and the
        /// unwrap below panics. Sharing the crate-level lock serializes against
        /// those tests instead of racing them.
        struct SignerCacheTestState {
            _finality: tokio::sync::MutexGuard<'static, ()>,
            previous_verify: bool,
        }

        impl Drop for SignerCacheTestState {
            fn drop(&mut self) {
                crate::set_verify_finality(self.previous_verify);
                clear();
            }
        }

        async fn signer_cache_test_state() -> SignerCacheTestState {
            let guard = crate::finality_state_test_guard().await;
            let state = SignerCacheTestState {
                _finality: guard,
                previous_verify: crate::verify_finality_enabled(),
            };
            // Legacy (unverified) mode: bindings are None here by construction.
            crate::set_verify_finality(false);
            clear();
            state
        }

        #[tokio::test]
        async fn checked_resolution_does_not_cache_failures() {
            let _state = signer_cache_test_state().await;
            let attempts = AtomicUsize::new(0);

            let error = resolve_identities_checked_with("retryable", "test", || async {
                attempts.fetch_add(1, Ordering::Relaxed);
                Err(ChainError::Rpc("offline".into()))
            })
            .await;
            assert!(matches!(error, Err(ChainError::Rpc(message)) if message == "offline"));

            let identities = resolve_identities_checked_with("retryable", "test", || async {
                attempts.fetch_add(1, Ordering::Relaxed);
                Ok((vec![identity("epix1signer")], None))
            })
            .await
            .unwrap();
            assert_eq!(identities, [identity("epix1signer")]);
            assert_eq!(attempts.load(Ordering::Relaxed), 2);

            let cached = resolve_identities_checked_with("retryable", "test", || async {
                attempts.fetch_add(1, Ordering::Relaxed);
                Err(ChainError::Malformed("must not run".into()))
            })
            .await
            .unwrap();
            assert_eq!(cached, identities);
            assert_eq!(attempts.load(Ordering::Relaxed), 2);
            clear();
        }

        #[tokio::test]
        async fn checked_resolution_preserves_chain_error_kinds() {
            let _state = signer_cache_test_state().await;
            let rpc = resolve_identities_checked_with("rpc", "test", || async {
                Err(ChainError::Rpc("down".into()))
            })
            .await;
            assert!(matches!(rpc, Err(ChainError::Rpc(_))));

            let proof = resolve_identities_checked_with("proof", "test", || async {
                Err(ChainError::MerkleInvalid)
            })
            .await;
            assert!(matches!(proof, Err(ChainError::MerkleInvalid)));

            let malformed = resolve_identities_checked_with("malformed", "test", || async {
                Err(ChainError::Malformed("bad response".into()))
            })
            .await;
            assert!(matches!(malformed, Err(ChainError::Malformed(_))));

            let missing = resolve_identities_checked_with("missing", "test", || async {
                Err(ChainError::NotFound("missing.test".into()))
            })
            .await;
            assert!(matches!(missing, Err(ChainError::NotFound(_))));
        }
    }
}

/// Cached xID identity lookups, mirroring EpixNet's XidResolver plugin
/// (`resolve_identity_xid` / `_resolve_xid_name_profile`): reverse-resolve a
/// linked identity address to its xID name, or forward-resolve a `name.tld`
/// to its profile. The reverse endpoint only NAMES the domain; the answer is
/// then confirmed through the Merkle-verified forward resolve, so a rogue RPC
/// can't attach an address to someone else's name. Negative answers cache
/// briefly (transient failures don't cache at all), positives cache long -
/// this is what stops xites from hammering the chain once per render.
pub mod xid_identity {
    use std::collections::{HashMap, HashSet};
    use std::sync::RwLock;
    use std::time::{Duration, Instant};

    /// Profile results are cheap to cache briefly, but they also carry device
    /// status and must not retain a revoked identity for a day.
    const POSITIVE_TTL: Duration = Duration::from_secs(30);
    /// Channel authorization gets the shortest TTL and bypasses the resolver's
    /// general snapshot cache when it expires.
    const ACTIVE_STATUS_TTL: Duration = Duration::from_secs(3);
    /// Negatives are usually "not linked (yet)" - recover fast.
    const NEGATIVE_TTL: Duration = Duration::from_secs(30);

    /// A resolved xID identity, the shape EpixNet's plugin returns.
    #[derive(Clone, Debug)]
    pub struct XidInfo {
        pub name: String,
        pub tld: String,
        pub owner: String,
        pub active: bool,
        pub revoked_at: u64,
        pub revoked_at_time: u64,
        pub avatar: String,
        pub bio: String,
    }

    struct Entry {
        info: Option<XidInfo>,
        at: Instant,
        finality_binding: Option<(u64, String)>,
    }

    static CACHE: RwLock<Option<HashMap<String, Entry>>> = RwLock::new(None);

    fn ttl_for(key: &str, info: &Option<XidInfo>) -> Duration {
        if key.starts_with("active?:") {
            ACTIVE_STATUS_TTL
        } else if info.is_some() {
            POSITIVE_TTL
        } else {
            NEGATIVE_TTL
        }
    }

    fn cached(key: &str) -> Option<Option<XidInfo>> {
        let guard = CACHE.read().ok()?;
        let entry = guard.as_ref()?.get(key)?;
        // A POSITIVE answer must stay bound to a finalized checkpoint, so it is
        // dropped the moment its binding is no longer current. A NEGATIVE answer
        // ("address not linked" / "not in the verified domain") carries no
        // binding by construction; gating it on `checkpoint_current` (which is
        // false for a `None` binding under verification) would store it but never
        // serve it, re-issuing the RPC on every call. Serve negatives on their
        // TTL alone so they dedup under verification exactly as in legacy mode -
        // a stale negative can never forge a positive, and NEGATIVE_TTL already
        // bounds how long a freshly-linked identity stays hidden.
        let binding_ok = entry.info.is_none()
            || super::xid_cache_binding_current(
                entry.finality_binding.as_ref(),
                super::verify_finality_enabled(),
            );
        (entry.at.elapsed() < ttl_for(key, &entry.info) && binding_ok).then(|| entry.info.clone())
    }

    fn store(key: String, info: Option<XidInfo>, finality_binding: Option<(u64, String)>) {
        // Write through to disk for the entries that may outlive this process.
        if let (Some(resolved), Some(binding)) = (info.as_ref(), finality_binding.as_ref()) {
            if durable_eligible(&key) {
                durable_store(&key, resolved, binding);
            }
        }
        if let Ok(mut guard) = CACHE.write() {
            guard.get_or_insert_with(HashMap::new).insert(
                key,
                Entry {
                    info,
                    at: Instant::now(),
                    finality_binding,
                },
            );
        }
    }

    // ---- durable profile cache ------------------------------------------
    //
    // The in-memory TTLs above are deliberately short, which means every cold
    // open re-asked the chain for data this node had already proven - one
    // serial round trip per name, and a merger over a busy hub resolves every
    // signer before its database is usable. `xid_signers` already persists
    // finality-proven answers across restarts; profiles did not, so they paid
    // the chain on every boot.
    //
    // Same trust rule as the signer cache: an entry is served only while the
    // pinned checkpoint still covers the height it was proven at, so a restored
    // answer carries the same lineage it was verified under. Nothing here can
    // manufacture a positive that was never chain-proven.
    //
    // What is NOT persisted, on purpose:
    //   * negatives - "no such name" must recover the moment one is registered
    //   * `active?:` entries - that key is the revocation question, and
    //     `name_has_active_identity` documents that callers gate authorization
    //     on it. It stays chain-fresh on its 3 second TTL.
    // So only display data (name, owner, avatar, bio) survives a restart.

    static DURABLE_PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    static DURABLE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// One durable profile, plus the finality binding it was proven against.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct DurableEntry {
        name: String,
        tld: String,
        owner: String,
        active: bool,
        revoked_at: u64,
        revoked_at_time: u64,
        avatar: String,
        bio: String,
        height: u64,
        digest: String,
    }

    /// Set once at boot, before anything resolves. Unset = no durable cache
    /// (tests, embedded uses), and every lookup behaves exactly as before.
    pub fn set_durable_cache_path(path: std::path::PathBuf) {
        let _ = DURABLE_PATH.set(path);
    }

    /// Whether a key may be written to disk. See the note above.
    fn durable_eligible(key: &str) -> bool {
        !key.starts_with("active?:")
    }

    fn durable_store(key: &str, info: &XidInfo, binding: &(u64, String)) {
        let Some(path) = DURABLE_PATH.get() else { return };
        let Ok(_guard) = DURABLE_LOCK.lock() else { return };
        let mut map: HashMap<String, DurableEntry> = std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        map.insert(
            key.to_string(),
            DurableEntry {
                name: info.name.clone(),
                tld: info.tld.clone(),
                owner: info.owner.clone(),
                active: info.active,
                revoked_at: info.revoked_at,
                revoked_at_time: info.revoked_at_time,
                avatar: info.avatar.clone(),
                bio: info.bio.clone(),
                height: binding.0,
                digest: binding.1.clone(),
            },
        );
        if let Ok(bytes) = serde_json::to_vec(&map) {
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    fn durable_cached(key: &str) -> Option<XidInfo> {
        let path = DURABLE_PATH.get()?;
        let _guard = DURABLE_LOCK.lock().ok()?;
        let map: HashMap<String, DurableEntry> =
            serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        let entry = map.get(key)?;
        crate::finality_checkpoint_covers(entry.height).then(|| XidInfo {
            name: entry.name.clone(),
            tld: entry.tld.clone(),
            owner: entry.owner.clone(),
            active: entry.active,
            revoked_at: entry.revoked_at,
            revoked_at_time: entry.revoked_at_time,
            avatar: entry.avatar.clone(),
            bio: entry.bio.clone(),
        })
    }

    /// Drop the durable entries for one address and the name it resolved to.
    /// `forget` exists so the xID xite can poll a freshly linked identity into
    /// view; without this the on-disk answer would keep serving the pre-link
    /// state long after the in-memory one was dropped.
    fn durable_forget(address: &str) {
        let Some(path) = DURABLE_PATH.get() else { return };
        let Ok(_guard) = DURABLE_LOCK.lock() else { return };
        let Ok(bytes) = std::fs::read(path) else { return };
        let Ok(mut map) = serde_json::from_slice::<HashMap<String, DurableEntry>>(&bytes) else {
            return;
        };
        let fqdn = map.get(address).map(|e| format!("{}.{}", e.name, e.tld));
        let mut changed = map.remove(address).is_some();
        if let Some(fqdn) = fqdn {
            changed |= map.remove(&fqdn).is_some();
        }
        if !changed {
            return;
        }
        if let Ok(bytes) = serde_json::to_vec(&map) {
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    /// Keys with a refresh already in flight. Twelve callers asking for the
    /// same name at boot must produce ONE chain fetch, not twelve.
    static REFRESHING: RwLock<Option<HashSet<String>>> = RwLock::new(None);

    fn begin_refresh(key: &str) -> bool {
        let Ok(mut guard) = REFRESHING.write() else { return false };
        guard.get_or_insert_with(HashSet::new).insert(key.to_string())
    }

    fn end_refresh(key: &str) {
        if let Ok(mut guard) = REFRESHING.write() {
            if let Some(set) = guard.as_mut() {
                set.remove(key);
            }
        }
    }

    /// Serve `info` from disk now and re-ask the chain off the critical path,
    /// so the answer is fresh for the next caller without this one waiting.
    /// A no-op outside a Tokio runtime, and deduplicated per key.
    fn refresh_in_background(key: &str) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
        if !begin_refresh(key) {
            return;
        }
        let key = key.to_string();
        handle.spawn(async move {
            // Bypass every cache layer: this call exists to replace them.
            let by_name = key.contains('.');
            if by_name {
                resolve_name_fresh(&key).await;
            } else {
                resolve_identity_fresh(&key).await;
            }
            end_refresh(&key);
        });
    }

    /// Drop every cached identity lookup (see [`super::clear_xid_caches`]),
    /// the durable file included - a trust change invalidates everything it
    /// proved.
    pub fn clear() {
        if let Some(path) = DURABLE_PATH.get() {
            if let Ok(_guard) = DURABLE_LOCK.lock() {
                let _ = std::fs::remove_file(path);
            }
        }
        if let Ok(mut guard) = CACHE.write() {
            *guard = None;
        }
    }

    /// Drop the cached reverse lookup for one address (and the name it
    /// resolved to), so the next resolve asks the chain. The link flow polls
    /// this right after a linking transaction; unlike [`clear`] it touches
    /// nothing else.
    pub fn forget(address: &str) {
        durable_forget(address);
        let Ok(mut guard) = CACHE.write() else { return };
        let Some(map) = guard.as_mut() else { return };
        let fqdn = map
            .get(address)
            .and_then(|entry| entry.info.as_ref())
            .map(|info| format!("{}.{}", info.name, info.tld));
        map.remove(address);
        if let Some(fqdn) = fqdn {
            map.remove(&fqdn);
        }
    }

    /// Reverse-resolve a linked identity address to its xID, or `None` if the
    /// address isn't linked to any name.
    pub async fn resolve_identity(address: &str) -> Option<XidInfo> {
        if let Some(hit) = cached(address) {
            return hit;
        }
        // As in `resolve_name`: serve the proven answer, refresh behind.
        if let Some(info) = durable_cached(address) {
            refresh_in_background(address);
            return Some(info);
        }
        resolve_identity_fresh(address).await
    }

    /// [`resolve_identity`] with every cache layer bypassed.
    async fn resolve_identity_fresh(address: &str) -> Option<XidInfo> {
        // Refuse to egress over clearnet before Tor is ready in Always mode
        // (returns without caching, so the next call retries once Tor is up).
        if super::chain_egress_ok().is_err() {
            return None;
        }
        // Step 1: unverified reverse lookup - names the candidate domain. It
        // goes through the shared resolver so it uses the same configured
        // endpoints (and failover) as the forward resolve in step 2.
        // Transient fetch errors return without caching so the next call retries.
        let data = super::shared_resolver()
            .reverse_identity_record(address)
            .await
            .ok()?;
        let record = match data.get("name_record").filter(|r| !r.is_null()) {
            Some(r) => r,
            None => {
                store(address.to_string(), None, None);
                return None;
            }
        };
        let name = record.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let tld = record.get("tld").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() || tld.is_empty() {
            store(address.to_string(), None, None);
            return None;
        }
        // Step 2: confirm through the Merkle-verified forward resolve.
        let (domain, binding) = super::shared_resolver()
            .resolve_fresh_bound(name, tld)
            .await
            .ok()?;
        let Some(ident) = domain.identities.iter().find(|i| i.address == address) else {
            // Verified domain doesn't actually contain this identity.
            store(address.to_string(), None, binding);
            return None;
        };
        let info = XidInfo {
            name: domain.name.clone(),
            tld: domain.tld.clone(),
            owner: domain.owner.clone(),
            active: ident.active,
            revoked_at: ident.revoked_at,
            revoked_at_time: ident.revoked_at_time,
            avatar: domain.avatar.clone(),
            bio: domain.bio.clone(),
        };
        store(address.to_string(), Some(info.clone()), binding.clone());
        store(domain.fqdn(), Some(info.clone()), binding);
        Some(info)
    }

    /// Forward-resolve `name.tld` to its profile, or `None` if unregistered.
    pub async fn resolve_name(fqdn: &str) -> Option<XidInfo> {
        let (name, tld) = fqdn.rsplit_once('.')?;
        if name.is_empty() || tld.is_empty() {
            return None;
        }
        if let Some(hit) = cached(fqdn) {
            return hit;
        }
        // Proven earlier and still covered by the pinned checkpoint: answer
        // from disk at once and re-ask the chain behind the caller, so a cold
        // open renders immediately instead of waiting on a round trip per name.
        if let Some(info) = durable_cached(fqdn) {
            refresh_in_background(fqdn);
            return Some(info);
        }
        resolve_name_fresh(fqdn).await
    }

    /// [`resolve_name`] with every cache layer bypassed - what the background
    /// refresh runs, and the fall-through when nothing is cached.
    async fn resolve_name_fresh(fqdn: &str) -> Option<XidInfo> {
        let (name, tld) = fqdn.rsplit_once('.')?;
        let (domain, binding) = match super::shared_resolver()
            .resolve_fresh_bound(name, tld)
            .await
        {
            Ok(resolved) => resolved,
            Err(super::ChainError::NotFound(_)) => {
                store(fqdn.to_string(), None, None);
                return None;
            }
            // Transient failure - don't cache, let the next call retry.
            Err(_) => return None,
        };
        let info = XidInfo {
            name: domain.name.clone(),
            tld: domain.tld.clone(),
            owner: domain.owner.clone(),
            active: true,
            revoked_at: 0,
            revoked_at_time: 0,
            avatar: domain.avatar.clone(),
            bio: domain.bio.clone(),
        };
        store(fqdn.to_string(), Some(info.clone()), binding);
        Some(info)
    }

    /// Whether `fqdn` currently has at least one ACTIVE, non-revoked linked
    /// identity, Merkle-verified. `Some(true)` = a valid identity exists;
    /// `Some(false)` = the name is registered but EVERY linked key is
    /// revoked/inactive; `None` = indeterminate (not registered, chain
    /// unreachable, or Tor-not-ready). Callers enforcing revocation should
    /// **fail OPEN on `None`** so channel mail keeps working when the chain is
    /// unavailable — a definite `Some(false)` is what cuts a revoked key off.
    /// (`resolve_name` can't answer this: it hard-codes `active: true`.)
    pub async fn name_has_active_identity(fqdn: &str) -> Option<bool> {
        let (name, tld) = fqdn.rsplit_once('.')?;
        if name.is_empty() || tld.is_empty() {
            return None;
        }
        let ck = format!("active?:{fqdn}");
        if let Some(hit) = cached(&ck) {
            return hit.map(|info| info.active);
        }
        match super::shared_resolver()
            .resolve_fresh_bound(name, tld)
            .await
        {
            Ok((domain, binding)) => {
                let active = domain
                    .identities
                    .iter()
                    .any(|i| i.active && i.revoked_at == 0);
                // Reuse XidInfo.active as the cached bool carrier.
                store(
                    ck,
                    Some(XidInfo {
                        name: name.to_string(),
                        tld: tld.to_string(),
                        owner: String::new(),
                        active,
                        revoked_at: 0,
                        revoked_at_time: 0,
                        avatar: String::new(),
                        bio: String::new(),
                    }),
                    binding,
                );
                Some(active)
            }
            // Not registered: cache a short negative; indeterminate to the caller.
            Err(super::ChainError::NotFound(_)) => {
                store(ck, None, None);
                None
            }
            // Transient/unreachable: don't cache; indeterminate → caller fails open.
            Err(_) => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        static CACHE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        struct VerifyFinalityReset(bool);

        impl Drop for VerifyFinalityReset {
            fn drop(&mut self) {
                crate::set_verify_finality(self.0);
            }
        }

        struct CacheReset;

        impl Drop for CacheReset {
            fn drop(&mut self) {
                clear();
            }
        }

        /// `DURABLE_PATH` is a `OnceLock`, so whichever test sets it first
        /// wins for the rest of the binary. A per-test `TempDir` would be
        /// deleted when that test ended and leave the shared path dangling, so
        /// the directory has to outlive every test. Returns the path actually
        /// in force, and starts each caller from an empty file.
        fn durable_test_path() -> std::path::PathBuf {
            static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
            let dir = DIR.get_or_init(|| tempfile::tempdir().expect("tempdir"));
            set_durable_cache_path(dir.path().join("profiles.json"));
            let path = DURABLE_PATH.get().expect("durable path").clone();
            let _ = std::fs::remove_file(&path);
            path
        }

        fn info(active: bool) -> XidInfo {
            XidInfo {
                name: "x".into(),
                tld: "epix".into(),
                owner: String::new(),
                active,
                revoked_at: 0,
                revoked_at_time: 0,
                avatar: String::new(),
                bio: String::new(),
            }
        }

        /// The revocation question must never be answered from disk: a
        /// persisted "active" would outlive the revocation that cancelled it.
        #[test]
        fn durable_cache_refuses_the_revocation_key() {
            assert!(durable_eligible("alice.epix"));
            assert!(durable_eligible("epix1abc"));
            assert!(!durable_eligible("active?:alice.epix"));
        }

        /// A restored profile is only as trustworthy as the lineage it was
        /// proven under, so with verification off the durable layer must serve
        /// nothing at all - even with an entry sitting in the file.
        #[tokio::test]
        async fn durable_cache_fails_closed_without_finality_verification() {
            let _serialized = CACHE_TEST_LOCK.lock().await;
            let previous = crate::verify_finality_enabled();
            let _restore = VerifyFinalityReset(previous);
            let _cache_reset = CacheReset;

            let path = durable_test_path();

            durable_store("alice.epix", &info(true), &(1, "digest".into()));
            assert!(path.exists(), "the entry was written");

            crate::set_verify_finality(true);
            let covered = crate::finality_checkpoint_covers(1);

            crate::set_verify_finality(false);
            assert!(
                durable_cached("alice.epix").is_none(),
                "verification off must serve nothing, regardless of what is stored \
                 (covered-with-verification-on was {covered})"
            );
        }

        /// The xID xite polls `forget` right after a linking transaction so the
        /// user comes back already linked. A durable copy that survived it
        /// would keep serving the pre-link answer, so the link would look like
        /// it never happened.
        #[tokio::test]
        async fn forget_drops_the_durable_copy_too() {
            let _serialized = CACHE_TEST_LOCK.lock().await;
            let _cache_reset = CacheReset;

            let path = durable_test_path();

            let mut profile = info(true);
            profile.name = "alice".into();
            profile.tld = "epix".into();
            durable_store("epix1alice", &profile, &(1, "digest".into()));
            durable_store("alice.epix", &profile, &(1, "digest".into()));

            let stored: HashMap<String, DurableEntry> =
                serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
            assert!(stored.contains_key("epix1alice") && stored.contains_key("alice.epix"));

            forget("epix1alice");

            let after: HashMap<String, DurableEntry> =
                serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
            assert!(!after.contains_key("epix1alice"), "the address entry is gone");
            assert!(
                !after.contains_key("alice.epix"),
                "and so is the name it resolved to, or the next lookup serves the old link"
            );
        }

        #[test]
        fn authorization_cache_is_short_lived() {
            assert_eq!(
                ttl_for("active?:alice.epix", &Some(info(true))),
                Duration::from_secs(3)
            );
            assert_eq!(
                ttl_for("alice.epix", &Some(info(true))),
                Duration::from_secs(30)
            );
            assert_eq!(ttl_for("alice.epix", &None), Duration::from_secs(30));
        }

        // Pre-seed the resolver cache so no network is touched: the active flag
        // maps through to the three-valued answer the channel gate relies on.
        #[tokio::test]
        async fn name_active_maps_cached_flag_without_network() {
            let _finality_guard = crate::finality_state_test_guard().await;
            let _cache_guard = CACHE_TEST_LOCK.lock().await;
            let _verify_reset = VerifyFinalityReset(crate::verify_finality_enabled());
            let _cache_reset = CacheReset;
            crate::set_verify_finality(false);
            clear();
            store("active?:alice.epix".into(), Some(info(true)), None);
            assert_eq!(
                name_has_active_identity("alice.epix").await,
                Some(true),
                "active → keep"
            );
            store("active?:bob.epix".into(), Some(info(false)), None);
            assert_eq!(
                name_has_active_identity("bob.epix").await,
                Some(false),
                "revoked → cut off"
            );
            store("active?:ghost.epix".into(), None, None);
            assert_eq!(
                name_has_active_identity("ghost.epix").await,
                None,
                "unknown → fail open"
            );
        }

        #[tokio::test]
        async fn verified_mode_serves_negative_cache_and_expires_it() {
            let _finality_guard = crate::finality_state_test_guard().await;
            let _cache_guard = CACHE_TEST_LOCK.lock().await;
            let _verify_reset = VerifyFinalityReset(crate::verify_finality_enabled());
            let _cache_reset = CacheReset;
            crate::set_verify_finality(true);
            clear();

            let missing = "epix1missing";
            store(missing.into(), None, None);
            assert!(
                matches!(cached(missing), Some(None)),
                "a verified-mode negative must be served from cache"
            );

            let unbound = "unbound.epix";
            store(unbound.into(), Some(info(true)), None);
            assert!(
                cached(unbound).is_none(),
                "verified-mode positives must still require a current finality binding"
            );

            let mut guard = CACHE.write().unwrap();
            guard
                .as_mut()
                .unwrap()
                .get_mut(missing)
                .unwrap()
                .at = Instant::now() - NEGATIVE_TTL - Duration::from_millis(1);
            drop(guard);
            assert!(
                cached(missing).is_none(),
                "a negative must stop being served after its short TTL"
            );
        }
    }
}

#[cfg(test)]
mod egress_gate_tests {
    use super::*;

    /// The Tor-always egress gate blocks chain RPC until the SOCKS proxy is
    /// wired, and advancing the proxy setting bumps the client-rebuild
    /// generation. Global state is reset at the end so it doesn't leak to other
    /// tests (no other test touches these globals).
    #[tokio::test]
    async fn egress_gate_blocks_until_socks_then_allows() {
        let _route_guard = chain_route_test_guard().await;
        // Not required (enable/disable modes): always allowed.
        set_chain_require_tor(false);
        set_chain_socks(None);
        assert!(chain_egress_ok().is_ok());

        // Always mode, proxy not wired yet: refused (a direct call would leak).
        set_chain_require_tor(true);
        set_chain_socks(None);
        assert!(chain_egress_ok().is_err());

        // Proxy wired: allowed, and the generation advanced so a cached direct
        // client rebuilds to route through Tor.
        let before = socks_generation();
        set_chain_socks(Some("socks5h://127.0.0.1:43111".into()));
        assert!(chain_egress_ok().is_ok());
        assert!(socks_generation() > before);

        // Reset to defaults for any other test in this binary.
        set_chain_require_tor(false);
        set_chain_socks(None);
    }

    #[tokio::test]
    async fn invalid_proxy_configuration_never_falls_back_to_direct() {
        let _route_guard = chain_route_test_guard().await;
        set_chain_require_tor(true);
        set_chain_socks(Some("socks5h://[::1".into()));

        assert_eq!(chain_socks(), None);
        let error = chain_egress_ok().unwrap_err().to_string();
        assert!(error.contains("invalid chain SOCKS proxy"), "{error}");
        assert!(http_client(std::time::Duration::from_secs(15)).is_err());

        set_chain_socks(None);
        set_chain_require_tor(false);
    }
}
