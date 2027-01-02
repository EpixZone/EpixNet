//! `epix-node` - the embeddable node: resolve a `.epix` name, clone + verify
//! the xite, and serve the UI + peer network. One code path for the server
//! binary, the FFI layer (mobile), and the desktop shell.
//!
//! The caller supplies platform paths and policy through [`NodeOptions`]; the
//! node owns everything else (peer discovery, cloning, the UI server, the
//! background runtime loops, and - when enabled - in-process Tor).

#[cfg(feature = "http-proxy")]
mod http_proxy;
pub mod mobile_sync;
pub mod script;
mod user_sync;

use epix_core::{Address, PeerAddr};
use epix_transport::{TcpTransport, Transport};
use epix_ui::{UiServer, XiteEntry};
use epix_xite::{Xite, XiteStorage};
use std::path::PathBuf;
use std::sync::Arc;

/// Re-export so embedders (FFI, shells) can name the served state without a
/// direct `epix-ui` dependency.
pub use epix_ui::{
    new_nmh_nonce, nmh_request_mac, nmh_request_mac_valid, nmh_response_mac,
    nmh_response_mac_valid, node_client, AppState, NMH_RESOLVE_PATH, NMH_STATUS_PATH,
};

/// The default Epix bootstrap announcers (re-exported from epix-core; the
/// Beacon plugin seeds its book from the same list).
pub use epix_core::DEFAULT_TRACKERS;

/// The default announcer list, parsed. Epix `host:port` entries and
/// BitTorrent tracker URLs; unparseable entries are impossible (epix-core
/// tests them).
pub fn default_trackers() -> Vec<epix_xite::Tracker> {
    DEFAULT_TRACKERS.iter().filter_map(|t| epix_xite::Tracker::parse(t)).collect()
}

#[derive(Debug, Default)]
struct OfflineTransport;

#[async_trait::async_trait]
impl Transport for OfflineTransport {
    fn scheme(&self) -> &'static str {
        "offline"
    }

    async fn dial(&self, _addr: &PeerAddr) -> epix_core::Result<epix_transport::PeerStream> {
        Err(epix_core::Error::Protocol(
            "network access is disabled by offline mode".to_string(),
        ))
    }
}

fn transport_for_network_policy(
    policy: StartupNetworkPolicy,
    direct: Arc<dyn Transport>,
) -> Arc<dyn Transport> {
    match policy {
        StartupNetworkPolicy::Offline => Arc::new(OfflineTransport),
        #[cfg(feature = "tor")]
        StartupNetworkPolicy::TorAlways => epix_runtime::pending_tor_transport(),
        #[cfg(not(feature = "tor"))]
        StartupNetworkPolicy::TorAlways => Arc::new(OfflineTransport),
        StartupNetworkPolicy::TorDisabled | StartupNetworkPolicy::TorEnabled => direct,
    }
}
/// Wall-clock trace of a clone's phase boundaries, on when `EPIX_TRACE_CLONE`
/// is set. A clone is a chain of discovery, dial, fetch, verify and ingest
/// steps, and only a per-phase timeline shows which one is actually costing
/// the seconds - reading the code cannot tell you.
pub(crate) fn trace_clone(t0: std::time::Instant, what: std::fmt::Arguments<'_>) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("EPIX_TRACE_CLONE").is_some()) {
        eprintln!("[clonetrace] {:>7.2}s {what}", t0.elapsed().as_secs_f64());
    }
}

/// [`trace_clone`] with `format!` arguments.
macro_rules! trace_clone {
    ($t0:expr, $($arg:tt)*) => { crate::trace_clone($t0, format_args!($($arg)*)) };
}

/// Epix's default UI port.
pub const DEFAULT_UI_PORT: u16 = 42222;
/// Historical EpixNet UI port, retained for callers supporting older nodes.
pub const LEGACY_UI_PORT: u16 = 43110;
/// The default UI bind (loopback, Epix's port).
pub const DEFAULT_UI_ADDR: &str = "127.0.0.1:42222";
/// Temporary, explicit compatibility switch for the eight-day chain-upgrade
/// window before the real mainnet finality pin can be captured. Official
/// releases must never set this variable.
const ALLOW_INSECURE_XID_LEGACY_ENV: &str = "EPIX_XID_ALLOW_INSECURE_LEGACY";
/// File shared with the native-messaging process. It lives under the private
/// data directory and contains a new random secret for each node run.
pub const NMH_TOKEN_RELATIVE_PATH: &str = "private/nmh-auth-token";

/// How the embedded node should boot and serve.
#[derive(Default)]
pub struct NodeOptions {
    /// The shared data root, laid out like Python EpixNet: node files
    /// (users.json, sites.json) under `<root>/private/`, each xite under
    /// `<root>/data/<address>/`. Tor keeps its state under `<root>/tor`.
    pub data_root: PathBuf,
    /// A raw `epix1…` xite address or a `.epix` name (or bare label) to open.
    pub target: String,
    /// The UI HTTP/WebSocket bind, e.g. `127.0.0.1:42222`.
    pub ui_addr: String,
    /// Tor routing mode: `disable` / `enable` / `always`. Empty means "no
    /// explicit choice": boot uses the Config page's persisted `tor` value,
    /// defaulting to `always` (private routing).
    pub tor_mode: String,
    /// Open the served xite in the OS browser once serving (desktop only;
    /// shells that own their own webview pass `false`).
    pub open_browser: bool,
    /// Optional gzipped GeoIP City db for the dashboard world map; expanded to
    /// `<root>/geoip-city.mmdb` in the background. `None` disables the map.
    pub geoip_gz: Option<Vec<u8>>,
    /// Optional file the node appends its log to (rotated by the caller).
    pub log_file: Option<PathBuf>,
    /// Node version string reported in `serverInfo`.
    pub version: String,
    /// Short git commit of this build, reported in `serverInfo.rev`.
    pub rev: String,
}

impl NodeOptions {
    /// Minimal options: a target and a data root, everything else defaulted.
    pub fn new(data_root: impl Into<PathBuf>, target: impl Into<String>) -> Self {
        Self {
            data_root: data_root.into(),
            target: target.into(),
            ui_addr: DEFAULT_UI_ADDR.to_string(),
            tor_mode: String::new(),
            open_browser: false,
            geoip_gz: None,
            log_file: None,
            version: env!("CARGO_PKG_VERSION").to_string(),
            rev: "0".to_string(),
        }
    }
}

/// A booted, serving node. The UI server future is returned so the caller
/// decides whether to await it (block) or drive it on its own task.
pub struct RunningNode {
    pub state: Arc<AppState>,
    /// The `.epix` display name (or raw address) the node serves under.
    pub display: String,
    /// The served xite address.
    pub address: String,
    /// The UI bind that succeeded.
    pub ui_addr: std::net::SocketAddr,
}

/// Strip a leading `scheme://` from a launch argument. Not just `epix://`:
/// a cold start can receive a full browser URL (`https://talk.epix/?x`) from
/// the command line, an OS protocol handoff, or a shortcut, and treating the
/// scheme as the host made the boot resolver look up `https:.epix` and panic.
/// Only a syntactically valid RFC 3986 scheme is stripped, so a bare name or
/// address (no `://`) passes through untouched.
fn strip_scheme(arg: &str) -> &str {
    match arg.split_once("://") {
        Some((scheme, rest))
            if scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) =>
        {
            rest
        }
        _ => arg,
    }
}

/// Normalize a launch argument into a resolver target: strip the scheme
/// (`epix://`, `https://`, ...) and any path/query so `epix://talk.epix/topic/1`
/// becomes `talk.epix` (the host is the xite; the path is opened inside the
/// wrapper afterwards). Only the host's ASCII case is normalized.
pub fn parse_target(arg: &str) -> String {
    let s = strip_scheme(arg);
    // Host is everything up to the first `/`, `?`, or `#`.
    let host_end = s.find(['/', '?', '#']).unwrap_or(s.len());
    let host = &s[..host_end];
    if host.is_empty() {
        arg.to_string()
    } else {
        normalize_resolve_target(host)
    }
}

/// Validate the original address spelling before folding case. Lowercasing
/// mixed-case Bech32 first would repair an invalid address into a valid one.
fn normalize_resolve_target(host: &str) -> String {
    let (label, _) = host.rsplit_once('.').unwrap_or((host, "epix"));
    if epix_core::classify_label(label) == epix_core::LabelClass::AddressShaped {
        host.to_string()
    } else {
        host.to_ascii_lowercase()
    }
}

/// The in-wrapper path from an `epix://host/path?query` link (everything after
/// the host), or `""` if none. The shell navigates the wrapper here after the
/// xite loads.
pub fn parse_inner_path(arg: &str) -> String {
    let s = strip_scheme(arg);
    match s.find(['/', '?', '#']) {
        Some(i) => s[i..].to_string(),
        None => String::new(),
    }
}

/// The xite the shipped dashboard lives at. The one address the node knows by
/// heart: it may serve it under `dashboard.epix` from the on-disk copy while
/// the chain is unreachable, and it is the only xite that gets the dashboard's
/// ADMIN grant without a prompt (the same trust as the app binary itself).
pub const DASHBOARD_XITE_ADDRESS: &str = epix_ui::DASHBOARD_XITE_ADDRESS;

/// What boot serves for the launch target, decided from LOCAL state only. Boot
/// never asks the chain: a name lookup can block for the length of an RPC
/// timeout and fail for every reason the network can fail, and none of those
/// should keep a node from serving what it already has. A fresh install with
/// nothing on disk defers to the on-demand resolver, which reports its progress
/// to the loading screen; a returning node serves its copy right away and
/// re-verifies the name in the background.
#[derive(Debug)]
enum LaunchSelection {
    /// Serve `address` now. `verified` is false for a provisional mapping: a
    /// finality-bound cache entry that a later checkpoint superseded, whose
    /// xite is already on disk. It serves that copy and nothing else.
    Resolved { address: String, display: String, verified: bool },
    /// Nothing local maps the name to a xite on disk: the on-demand resolver
    /// takes it from here.
    Deferred { display: String },
}

fn select_launch(
    data_root: &std::path::Path,
    target: &str,
    on_disk: impl Fn(&str) -> bool,
) -> Result<LaunchSelection, String> {
    select_launch_from(target, |full| validated_cached_resolution(data_root, full), on_disk)
}

/// [`select_launch`] with the cache lookup injected, so the decision can be
/// tested in both finality modes without touching the process-wide flag.
fn select_launch_from(
    target: &str,
    lookup: impl Fn(&str) -> Option<CachedResolution>,
    on_disk: impl Fn(&str) -> bool,
) -> Result<LaunchSelection, String> {
    let target = normalize_resolve_target(target);
    let target = target.as_str();
    let (name, tld) = target.rsplit_once('.').unwrap_or((target, "epix"));
    match epix_core::classify_label(name) {
        epix_core::LabelClass::Address => {
            return Ok(LaunchSelection::Resolved {
                address: name.to_string(),
                display: name.to_string(),
                verified: true,
            });
        }
        epix_core::LabelClass::AddressShaped => {
            return Err(address_shaped_target_error(name, tld));
        }
        epix_core::LabelClass::Name => {}
    }
    let display = format!("{name}.{tld}");
    Ok(match lookup(&display) {
        // Fresh or stale, a verified mapping serves; a stale one is refreshed
        // in the background once the chain answers.
        Some(cached) if cached.verified => LaunchSelection::Resolved {
            address: cached.address,
            display,
            verified: true,
        },
        Some(cached) if on_disk(&cached.address) => LaunchSelection::Resolved {
            address: cached.address,
            display,
            verified: false,
        },
        // The shipped dashboard needs no name lookup to exist: its address is
        // compiled in (the same trust as the app itself, and what the desktop
        // server launches by), so a fresh install downloads it from peers
        // right away and the name is confirmed against the chain afterwards.
        // Nothing else gets this: any other name with nothing local waits for
        // the registry.
        _ if display == DASHBOARD_XITE_NAME => LaunchSelection::Resolved {
            address: DASHBOARD_XITE_ADDRESS.to_string(),
            display,
            verified: false,
        },
        _ => LaunchSelection::Deferred { display },
    })
}

/// The name the shipped dashboard is registered under.
pub const DASHBOARD_XITE_NAME: &str = "dashboard.epix";

/// Whether a xite's root manifest is on disk under `data_root` - the
/// precondition for serving a provisional (unverified) name mapping.
fn content_on_disk(data_root: &std::path::Path, address: &str) -> bool {
    data_root.join("data").join(address).join("content.json").is_file()
}

/// The shipped dashboard is the node's own control panel: it gets ADMIN
/// without the wrapper's "This xite requests permission" prompt. Only that
/// one address ever does. A name pointing anywhere else keeps the prompt,
/// because ADMIN is the whole node (keys, config, shutdown) and a name record
/// on the chain is not the user's consent. Restricted gateways grant nothing.
async fn grant_dashboard_admin(state: &AppState, address: &str) {
    if address != DASHBOARD_XITE_ADDRESS || state.ui_restrict().await {
        return;
    }
    if !state.xite_has_admin(address).await {
        state.add_permission(address, "ADMIN").await;
    }
}

/// Why a name could not be resolved right now, kept typed so the loading
/// screen can say the right thing instead of "could not resolve".
#[derive(Debug)]
enum ResolveError {
    /// An address-shaped label with a bad checksum: never resolved as a name.
    MistypedAddress(String),
    /// The chain answered for the name, but it carries no xite address (or an
    /// invalid one).
    NoXiteRecord(String),
    Chain(epix_chain::ChainError),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MistypedAddress(text) | Self::NoXiteRecord(text) => f.write_str(text),
            Self::Chain(error) => write!(f, "{error}"),
        }
    }
}

impl ResolveError {
    /// The `resolveStatus` state and reason for this failure, and whether the
    /// resolver should keep trying. Nothing here is a verdict on the name:
    /// even "not found" comes from a single RPC answer with no proof behind
    /// it, so it is retried slowly and never written down.
    fn status(&self) -> (&'static str, &'static str, bool) {
        use epix_chain::ChainError::*;
        match self {
            Self::MistypedAddress(_) => ("failed", "mistyped_address", false),
            Self::NoXiteRecord(_) => ("failed", "not_found", true),
            Self::Chain(NotFound(_)) => ("failed", "not_found", true),
            Self::Chain(TrustNotEstablished)
            | Self::Chain(FinalityUnverified(_))
            | Self::Chain(NotFinalized)
            | Self::Chain(FinalityAdvanced) => ("establishing_trust", "trust_unavailable", true),
            Self::Chain(Rpc(message)) => {
                if rpc_error_means_no_network(message) {
                    ("waiting_network", "no_network", true)
                } else {
                    ("resolving", "rpc_error", true)
                }
            }
            Self::Chain(MerkleInvalid)
            | Self::Chain(DigestMismatch)
            | Self::Chain(LeafBindingFailed(_))
            | Self::Chain(Malformed(_)) => ("resolving", "bad_answer", true),
        }
    }
}

/// Whether an RPC transport error reads as "no network at all" rather than
/// "this server did not answer": a DNS or connect failure on every endpoint,
/// or the light client's last probe reaching none of its sources.
fn rpc_error_means_no_network(message: &str) -> bool {
    let text = message.to_ascii_lowercase();
    let transport = ["dns", "connect", "network is unreachable", "error sending request", "no route"]
        .iter()
        .any(|needle| text.contains(needle));
    let probe = epix_chain::lc_status::snapshot();
    let none_reachable = probe.get("sources_reachable").and_then(serde_json::Value::as_u64) == Some(0)
        && probe.get("sources_total").and_then(serde_json::Value::as_u64).unwrap_or(0) > 0;
    transport || none_reachable
}

fn address_shaped_target_error(name: &str, tld: &str) -> String {
    format!(
        "{name}.{tld} looks like a mistyped epix1 address (bad checksum); refusing to resolve it as a name"
    )
}

fn validated_xite_address(address: &str, source: &str) -> Result<Address, String> {
    Address::parse(address.to_string()).map_err(|_| {
        format!("{source} contains invalid EpixNet xite address `{address}`; refusing to use it")
    })
}

fn validated_cached_resolution(
    data_root: &std::path::Path,
    full: &str,
) -> Option<CachedResolution> {
    let cached = cached_resolution(data_root, full)?;
    let address = Address::parse(cached.address).ok()?;
    Some(CachedResolution { address: address.to_string(), ..cached })
}

async fn try_resolve_on_chain_bound(
    name: &str,
    tld: &str,
) -> Result<(String, Option<(u64, String)>), ResolveError> {
    // Typo-space guard: an exact checksum-valid address is the dotted alias
    // and resolves to itself, never via xID (a registered same-string name is
    // inert). An address-SHAPED label with a bad checksum is a mistyped or
    // forged address and is refused outright - otherwise an attacker could
    // register the typo-space around a real address as names and phish.
    match epix_core::classify_label(name) {
        epix_core::LabelClass::Address => return Ok((name.to_ascii_lowercase(), None)),
        epix_core::LabelClass::AddressShaped => {
            return Err(ResolveError::MistypedAddress(address_shaped_target_error(name, tld)));
        }
        epix_core::LabelClass::Name => {}
    }
    let name = name.to_ascii_lowercase();
    let tld = tld.to_ascii_lowercase();
    // The shared resolver follows the configured endpoint list and rotates
    // to the next endpoint when one fails; a throwaway single-endpoint
    // resolver here made api.epix.zone alone a single point of failure.
    let resolver = epix_chain::shared_resolver();
    let (domain, binding) = resolver
        .resolve_fresh_bound(&name, &tld)
        .await
        .map_err(ResolveError::Chain)?;
    let address = domain.xite_address().ok_or_else(|| {
        ResolveError::NoXiteRecord(format!("{name}.{tld} has no EpixNet xite address record"))
    })?;
    let address = validated_xite_address(address, &format!("{name}.{tld} xID record"))
        .map_err(ResolveError::NoXiteRecord)?;
    Ok((address.to_string(), binding))
}

/// What [`serve`] should bring up as the node's launch xite (its homepage).
enum LaunchTarget {
    /// Resolved to a xite address from local state: register it and serve
    /// whatever is already on disk. `verified` is false for a provisional
    /// mapping (see [`LaunchSelection`]), which the node re-verifies against
    /// the chain in the background.
    Resolved {
        address: String,
        display: String,
        data_dir: PathBuf,
        content: Option<serde_json::Value>,
        verified: bool,
    },
    /// Deferred: nothing local maps the launch name to a xite on disk (a fresh
    /// install, or an uncached name). Only the homepage name is set; the
    /// on-demand resolver resolves and clones it on first open, once the
    /// network and the name registry are reachable.
    Deferred { display: String },
}

/// The default `tracing` filter when neither `EPIX_LOG` nor `RUST_LOG` is set.
/// Global `warn` (so a failing Tor bootstrap's WARN/ERROR from arti is always
/// captured) plus `info` on the transports and arti's bootstrap machinery, so
/// the ordinary "bootstrapping … bootstrapped" story is visible without the
/// per-circuit/per-cell debug flood.
const DEFAULT_LOG_FILTER: &str = "warn,epix_tor=info,epix_runtime=info,epix_node=info,\
arti_client=info,tor_dirmgr=info,tor_guardmgr=info,tor_chanmgr=info,tor_circmgr=info,\
tor_bootstrap=info";

/// Install a process-wide `tracing` subscriber the first time the node boots.
///
/// Without a subscriber every `tracing::{info,warn,error,debug}!` in the tree -
/// crucially arti's Tor bootstrap diagnostics and epix-tor's own warnings - is
/// dropped on the floor. That is why field reports of "Tor is off and there is
/// NO logging whatsoever" (EpixNet#239) were impossible to diagnose: when the
/// bootstrap stalled, the only trace was the two coarse `state.log` lines, and
/// arti's explanation went nowhere.
///
/// Output goes to stdout, which the desktop launcher has already redirected to
/// `<data>/log/epix-browser.log`, so it lands in the same file users already
/// share; the server binary keeps it on the console. The filter comes from
/// `EPIX_LOG` (or `RUST_LOG`), else [`DEFAULT_LOG_FILTER`]. `try_init` never
/// panics if a host shell (or a second `boot`) already installed a subscriber.
fn init_logging() {
    use tracing_subscriber::filter::FilterExt as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    use tracing_subscriber::{fmt, EnvFilter, Layer as _};
    let filter = std::env::var("EPIX_LOG")
        .or_else(|_| std::env::var("RUST_LOG"))
        .ok()
        .filter(|s| !s.is_empty())
        .and_then(|s| EnvFilter::try_new(&s).ok())
        .unwrap_or_else(|| EnvFilter::new(DEFAULT_LOG_FILTER));
    // No ANSI: this stream is usually a file, and colour escapes only litter it.
    let _ = tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_ansi(false)
                .with_filter(filter.and(RepeatedWarningThrottle)),
        )
        .try_init();
}

/// A per-layer filter that tames the one third-party warning known to repeat
/// on a timer for as long as its condition lasts: emissary's "cannot publish
/// lease set, no inbound tunnels", once a second. Every occurrence is handed
/// to [`epix_runtime::i2p_health`], which keeps the streak the I2P status
/// loop turns into a single operator-facing warning; only the first of a
/// streak and a periodic heartbeat reach the output. Everything else passes
/// untouched, so the env filter alone decides what is logged.
struct RepeatedWarningThrottle;

impl<S: tracing::Subscriber> tracing_subscriber::layer::Filter<S> for RepeatedWarningThrottle {
    fn enabled(
        &self,
        _meta: &tracing::Metadata<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        true
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        let target = event.metadata().target();
        if target != epix_runtime::i2p_health::LEASE_SET_BLOCKED_TARGET {
            return true;
        }
        let mut message = EventMessage::default();
        event.record(&mut message);
        if !epix_runtime::i2p_health::is_lease_set_blocked_event(target, &message.0) {
            return true;
        }
        epix_runtime::i2p_health::note_lease_set_blocked()
    }
}

/// Captures an event's `message` field as text (the format string, already
/// rendered) so a filter can match on it; other fields are ignored.
#[derive(Default)]
struct EventMessage(String);

impl tracing::field::Visit for EventMessage {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_string();
        }
    }
}

/// Local startup work reported by [`boot_with_progress`]. Network bootstrap
/// and xite downloads continue in the background after these stages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootStage {
    PreparingData,
    LoadingSettings,
    RestoringXites,
    RebuildingDatabases,
    StartingServices,
    /// The UI listener is owned. The caller must drive [`UiServer::serve`]
    /// before HTTP requests can be handled; no browser readiness is implied.
    Prepared,
}

/// Prepare local xites, the UI listener, and the background runtime. The
/// caller drives the returned [`UiServer`] to accept requests. Network
/// bootstrap and missing-xite downloads do not block local startup.
pub async fn boot(
    opts: NodeOptions,
) -> Result<(UiServer, RunningNode), String> {
    boot_with_progress(opts, |_| {}).await
}

/// Boot with synchronous stage notifications. Work stages are reported before
/// they begin; [`BootStage::Prepared`] is reported only after success. The
/// callback should only enqueue a UI update or log a message: it runs on the
/// boot task and must return promptly without panicking. Errors stop the stage
/// sequence and are returned to the caller.
pub async fn boot_with_progress(
    opts: NodeOptions,
    report: impl Fn(BootStage) + Send + Sync,
) -> Result<(UiServer, RunningNode), String> {
    report(BootStage::PreparingData);
    let lease = epix_ui::data_relocation::DataRootLease::acquire(&opts.data_root)
        .map_err(|e| format!("Cannot open data directory {}: {e}", opts.data_root.display()))?;
    boot_with_data_lease(opts, Arc::new(lease), report).await
}

/// Prepare the desktop-selected root before a shell opens CA/profile data.
/// An embedding app or explicit environment root never applies desktop moves.
pub fn prepare_data_root() -> Result<Arc<epix_ui::data_relocation::DataRootLease>, String> {
    // Desktop shutdown has a bounded wait for blocking work. Keep ownership
    // until process exit even if the last async AppState drops before a writer.
    static PROCESS_LEASES: std::sync::Mutex<Vec<Arc<epix_ui::data_relocation::DataRootLease>>> =
        std::sync::Mutex::new(Vec::new());
    let prepared = if let Some(root) = std::env::var_os("EPIX_DATA_DIR").filter(|v| !v.is_empty()) {
        epix_ui::data_relocation::DataRootLease::acquire(std::path::Path::new(&root))
    } else {
        epix_ui::data_relocation::prepare_startup(
            &epix_ui::paths::default_conf_path(),
            &epix_ui::paths::default_data_root(),
        )
    };
    let lease = Arc::new(prepared.map_err(|e| format!("Cannot prepare the data directory: {e}"))?);
    PROCESS_LEASES.lock().unwrap().push(lease.clone());
    Ok(lease)
}

/// Boot using a root already prepared by the desktop shell. Ownership spans
/// migration, shell setup, node startup and the lifetime of all state writers.
pub async fn boot_with_data_lease(
    mut opts: NodeOptions,
    lease: Arc<epix_ui::data_relocation::DataRootLease>,
    report: impl Fn(BootStage) + Send + Sync,
) -> Result<(UiServer, RunningNode), String> {
    init_logging();
    let selected = opts.data_root.canonicalize()
        .map_err(|e| format!("Cannot resolve the data directory: {e}"))?;
    if selected != lease.root() {
        return Err("The prepared data directory does not match the requested node root".to_string());
    }
    opts.data_root = lease.root().to_path_buf();
    // A restore staged by the Backup & Restore wizard applies now, before
    // anything reads the data dir (users.json, sites.json, config).
    epix_ui::backup::apply_pending_restore(&opts.data_root);
    // Archives written by older builds sit in a umask-mode backups/ folder.
    epix_ui::backup::secure_backups_dir(&opts.data_root);
    // An older build or a hand-made folder may have left the root itself
    // readable by other local users.
    if let Some(note) = epix_ui::backup::secure_data_root(&opts.data_root) {
        tracing::warn!("{note}");
    }
    report(BootStage::LoadingSettings);
    // Carry a Python client's epixnet.conf settings over into config.json before
    // anything reads config (the Tor-Always egress gate below, then AppState).
    migrate_legacy_conf(&opts.data_root);

    // Install the finality root of trust and restore its anti-rollback
    // checkpoint before reading a launch cache entry or contacting chain RPC.
    let xid_finality = initialize_xid_finality(&opts.data_root)?;
    // Durable identity cache: finality-proven name->identity resolutions
    // persist here so the NEXT boot can verify user content before any
    // network exists (gated on the restored trust lineage; see
    // `xid_signers::resolve_identities_or_cached`).
    epix_chain::xid_signers::set_durable_cache_path(
        opts.data_root.join("xid-identity-cache.json"),
    );
    // Display profiles (name, owner, avatar, bio) persist the same way, in
    // their own file. Without this every cold open re-asked the chain for
    // data already proven, one serial round trip per name - which is what a
    // merger over a busy hub pays before its database is usable.
    epix_chain::xid_identity::set_durable_cache_path(
        opts.data_root.join("xid-profile-cache.json"),
    );

    // Parse the startup network policy strictly, arm its egress gate, and only
    // then select the launch target from local state. Boot never touches the
    // chain: a name that has nothing on disk is deferred to the on-demand
    // resolver (which waits for trust and the network and reports progress),
    // and a name whose copy is on disk serves at once, verified later.
    let (launch, startup_network_policy) =
        prepare_startup_launch_with(&opts, arm_startup_network_policy)?;
    #[cfg(not(feature = "tor"))]
    if startup_network_policy == StartupNetworkPolicy::TorAlways {
        return Err("Private routing requires a build with Tor support".into());
    }

    serve(opts, lease, launch, xid_finality, startup_network_policy, &report).await
}


/// Build a [`LaunchTarget::Resolved`] for an address we can serve now: create
/// its data dir and load any content.json already on disk. The UI server must
/// come up immediately and never block startup on a download (EpixNet's model):
///   - a verified content.json loads normally;
///   - a content.json that does not verify (authored, edited, or not yet signed
///     for this address) is parsed and served as-is - a signature is only
///     required when fetching from peers, not for local content;
///   - nothing on disk leaves `content` None, so the xite registers empty and
///     downloads on demand when first opened.
fn resolved_launch(
    opts: &NodeOptions,
    address: String,
    display: String,
    verified: bool,
) -> Result<LaunchTarget, String> {
    let parsed = validated_xite_address(&address, "launch target")?;
    let address = parsed.to_string();
    let data_dir = opts.data_root.join("data").join(parsed.as_str());
    std::fs::create_dir_all(&data_dir).map_err(|e| format!("create data dir: {e}"))?;
    let mut xite = Xite::new(parsed, XiteStorage::new(&data_dir));
            let _ = xite.load_content(); // verified path: sets content when valid
            if xite.content.is_none() {
                xite.load_content_local(); // local unsigned/edited copy: serve as-is
            }
    let content = xite.content.clone();
    Ok(LaunchTarget::Resolved {
        address,
        display,
        data_dir,
        content,
        verified,
    })
}

/// Python `epixnet.conf` keys the Rust node honors by seeding them into
/// `config.json` (paired with the config key they map to), when config.json has
/// no explicit value of its own. All three are read back through `config_get`,
/// so seeding is enough to make them take effect - and the Config page then
/// shows the imported value. `ui_ip`/`ui_port` are honored separately at the
/// server bind (they never route through config); every other key stays ignored
/// - gateway-mode switches (`ui_host`, `ui_trans_proxy`) and resolver URLs are
/// unsafe to lift blindly from a stale Python install.
const LEGACY_CONF_SEED_KEYS: &[&str] = &["tor", "fileserver_port", "language"];

/// Legacy keys the node consumes outside config.json, so they are used - not
/// "ignored" - and must not be warned about. `data_dir` relocates the root;
/// `ui_ip`/`ui_port` feed the server bind.
const LEGACY_CONF_USED_ELSEWHERE: &[&str] = &["data_dir", "ui_ip", "ui_port"];

/// Merge the mapped legacy `conf` values into `cfg` for keys `cfg` does not
/// already have, returning `(seeded_keys, ignored)`: the keys imported, and the
/// present conf keys this version does not support. Pure, so the precedence
/// (config.json always wins) and the ignore-list are unit-testable.
fn apply_legacy_conf(
    conf: &std::collections::BTreeMap<String, String>,
    cfg: &mut serde_json::Map<String, serde_json::Value>,
) -> (Vec<String>, Vec<String>) {
    let mut seeded = Vec::new();
    for &key in LEGACY_CONF_SEED_KEYS {
        if let Some(value) = conf.get(key) {
            if !cfg.contains_key(key) {
                cfg.insert(key.to_string(), serde_json::Value::String(value.clone()));
                seeded.push(key.to_string());
            }
        }
    }
    let ignored = conf
        .keys()
        .filter(|k| {
            !LEGACY_CONF_SEED_KEYS.contains(&k.as_str())
                && !LEGACY_CONF_USED_ELSEWHERE.contains(&k.as_str())
        })
        .cloned()
        .collect();
    (seeded, ignored)
}

/// Carry a Python client's `epixnet.conf` over into this node's `config.json`.
///
/// In Python EpixNet, `epixnet.conf` (INI) is *the* config file; a user coming
/// from it naturally sets `tor=`, `fileserver_port=`, etc. there. The Rust node
/// stores settings in `private/config.json` (written by the Config page) and
/// otherwise reads `epixnet.conf` only for `data_dir` - so those edits silently
/// did nothing (EpixNet#239: "it doesn't start despite the settings in the
/// config file"). Seed the mapped keys once, only where config.json has no value
/// of its own, so a hand-edit is honored while the Config page still wins.
///
/// Writes the file directly (before `AppState` loads it, and before the
/// Tor-Always egress gate reads it). Skipped when `EPIX_DATA_DIR` overrides the
/// layout: the operator is in explicit control, and it keeps tests off the
/// machine's real conf.
fn migrate_legacy_conf(data_root: &std::path::Path) {
    if std::env::var_os("EPIX_DATA_DIR").is_some_and(|v| !v.is_empty()) {
        return;
    }
    let conf_path = epix_ui::paths::default_conf_path();
    let conf = epix_ui::paths::read_conf(&conf_path);
    if conf.is_empty() {
        return;
    }
    let cfg_path = data_root.join("private").join("config.json");
    let mut cfg: serde_json::Map<String, serde_json::Value> = match std::fs::read(&cfg_path) {
        Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(serde_json::Value::Object(config)) => config,
            // Preserve malformed or structurally invalid existing config so
            // the strict startup parser below can reject it. Migration must
            // never replace a bad file with a permissive default object.
            _ => return,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Default::default(),
        // Preserve unreadable files too. Startup reports the I/O failure.
        Err(_) => return,
    };
    let (seeded, ignored) = apply_legacy_conf(&conf, &mut cfg);
    if !seeded.is_empty() {
        if let Some(parent) = cfg_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&cfg) {
            if std::fs::write(&cfg_path, bytes).is_ok() {
                let shown: Vec<String> =
                    seeded.iter().map(|k| format!("{k}={}", conf[k])).collect();
                // Migrate, don't copy: now the values live in config.json, drop
                // them from the INI so the two never disagree and a later edit of
                // a moved key in the INI can't silently do nothing.
                let keys: Vec<&str> = seeded.iter().map(String::as_str).collect();
                let _ = epix_ui::paths::remove_conf_keys(&conf_path, &keys);
                eprintln!(
                    "[INFO] epixnet.conf: moved legacy settings into config.json ({}). \
                     Change them from the Config page from now on.",
                    shown.join(", ")
                );
            }
        }
    }
    if !ignored.is_empty() {
        eprintln!(
            "[WARNING] epixnet.conf: these keys are not supported by this version and were \
             ignored: {}. Set options in the Config page (stored in private/config.json).",
            ignored.join(", ")
        );
    }
}

/// The requested desktop UI listener. Environment overrides the selected data
/// root's JSON port, which overrides the legacy configuration and defaults.
pub fn ui_bind(data_root: &std::path::Path) -> Result<String, String> {
    if let Some(addr) = std::env::var("EPIX_UI_ADDR").ok().filter(|s| !s.is_empty()) {
        return Ok(addr);
    }
    let legacy = legacy_ui_bind().unwrap_or_else(|| DEFAULT_UI_ADDR.to_string());
    configured_ui_bind(data_root, &legacy)
}

fn configured_ui_bind(data_root: &std::path::Path, fallback: &str) -> Result<String, String> {
    let path = data_root.join("private/config.json");
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(fallback.into()),
        Err(error) => return Err(format!("cannot read node config {}: {error}", path.display())),
    };
    let config: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid node config {}: {error}", path.display()))?;
    let object = config.as_object()
        .ok_or_else(|| format!("invalid node config {}: expected a JSON object", path.display()))?;
    let Some(value) = object.get("ui_port") else { return Ok(fallback.into()) };
    let port = epix_ui::config_schema::ui_port(value)
        .ok_or_else(|| format!("invalid node config {}: ui_port must be an integer from 1 to 65535", path.display()))?;
    let mut addr: std::net::SocketAddr = fallback.parse()
        .map_err(|_| format!("invalid UI address '{fallback}'"))?;
    addr.set_port(port);
    Ok(addr.to_string())
}

/// The UI bind address a Python client's `epixnet.conf` asks for (`ui_ip` /
/// `ui_port`), if either is set - so a headless/seedbox carry-over keeps its
/// address. `None` when neither is set or `EPIX_DATA_DIR` overrides the layout.
/// The managed desktop browser additionally requires a loopback address.
pub fn legacy_ui_bind() -> Option<String> {
    if std::env::var_os("EPIX_DATA_DIR").filter(|s| !s.is_empty()).is_some() {
        return None;
    }
    legacy_ui_addr(&epix_ui::paths::read_conf(&epix_ui::paths::default_conf_path()))
}

/// Build a `ip:port` bind from a conf map's `ui_ip`/`ui_port`, defaulting the
/// missing half to the standard loopback / UI port. `None` when neither is set.
/// Pure, so the defaulting is unit-testable.
fn legacy_ui_addr(conf: &std::collections::BTreeMap<String, String>) -> Option<String> {
    let ip = conf.get("ui_ip").map(String::as_str);
    let port = conf.get("ui_port").map(String::as_str);
    if ip.is_none() && port.is_none() {
        return None;
    }
    Some(format!("{}:{}", ip.unwrap_or("127.0.0.1"), port.unwrap_or("42222")))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StartupNetworkPolicy {
    TorDisabled,
    TorEnabled,
    TorAlways,
    Offline,
}

impl StartupNetworkPolicy {
    fn defers_chain_resolution(self) -> bool {
        matches!(self, Self::TorAlways | Self::Offline)
    }

    #[cfg(feature = "tor")]
    fn tor_mode(self) -> epix_runtime::TorMode {
        match self {
            Self::Offline | Self::TorDisabled => epix_runtime::TorMode::Disable,
            Self::TorEnabled => epix_runtime::TorMode::Enable,
            Self::TorAlways => epix_runtime::TorMode::Always,
        }
    }
}

/// Parse the network policy before any launch-name lookup. A missing config is
/// the normal first-run case. Any present but unreadable, invalid, or
/// structurally ambiguous config fails startup instead of silently enabling
/// direct egress.
fn startup_network_policy(
    data_root: &std::path::Path,
    opts: &NodeOptions,
) -> Result<StartupNetworkPolicy, String> {
    let path = data_root.join("private").join("config.json");
    let config = match std::fs::read(&path) {
        Ok(bytes) => {
            let value: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|error| format!("invalid node config {}: {error}", path.display()))?;
            value.as_object().cloned().ok_or_else(|| {
                format!(
                    "invalid node config {}: expected a JSON object",
                    path.display()
                )
            })?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Default::default(),
        Err(error) => {
            return Err(format!(
                "cannot read node config {}: {error}",
                path.display()
            ));
        }
    };

    let offline = match config.get("offline") {
        None => false,
        Some(serde_json::Value::Bool(value)) => *value,
        Some(serde_json::Value::String(value)) if value.eq_ignore_ascii_case("true") => true,
        Some(serde_json::Value::String(value)) if value.eq_ignore_ascii_case("false") => false,
        Some(_) => {
            return Err(format!(
                "invalid node config {}: offline must be true or false",
                path.display()
            ));
}
    };
    // Validate both sources even when offline or an explicit option wins. A
    // malformed persisted policy must never be hidden by another setting.
    let configured_tor = match config.get("tor") {
        None => None,
        Some(serde_json::Value::String(value)) => Some(parse_startup_tor_policy(
            value,
            &format!("node config {}", path.display()),
        )?),
        Some(_) => {
            return Err(format!(
                "invalid node config {}: tor must be a string",
                path.display()
            ));
        }
    };
    let explicit_tor = (!opts.tor_mode.trim().is_empty())
        .then(|| parse_startup_tor_policy(&opts.tor_mode, "node options"))
        .transpose()?;

    if offline {
        Ok(StartupNetworkPolicy::Offline)
    } else {
        Ok(explicit_tor
            .or(configured_tor)
            .unwrap_or(StartupNetworkPolicy::TorAlways))
    }
}

fn parse_startup_tor_policy(value: &str, source: &str) -> Result<StartupNetworkPolicy, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "always" => Ok(StartupNetworkPolicy::TorAlways),
        "disable" | "disabled" | "false" | "off" => Ok(StartupNetworkPolicy::TorDisabled),
        "enable" | "enabled" | "true" | "on" => Ok(StartupNetworkPolicy::TorEnabled),
        _ => Err(format!("invalid Tor mode `{value}` in {source}")),
    }
}

fn arm_startup_network_policy(policy: StartupNetworkPolicy) {
    // Tracker and dial paths can run before the Tor worker starts. Gate
    // direct routes for the entire launch, including bootstrap and recovery.
    epix_core::set_route_all_via_overlay(policy == StartupNetworkPolicy::TorAlways);
    epix_chain::set_chain_route(None, policy.defers_chain_resolution());
    #[cfg(feature = "bittorrent")]
    {
        epix_bt::http::set_socks(None);
        epix_bt::http::set_require_tor(policy.defers_chain_resolution());
    }
}

/// Select the launch target under the armed startup network policy, from local
/// state only (see [`select_launch`]). The policy is armed first so nothing
/// that runs later can egress before the node's final network policy is set.
/// A malformed target (address-shaped typo) still fails boot in every mode; an
/// unreachable chain, missing trust, or an unknown name never does.
fn prepare_startup_launch_with<A>(
    opts: &NodeOptions,
    arm_policy: A,
) -> Result<(LaunchTarget, StartupNetworkPolicy), String>
where
    A: FnOnce(StartupNetworkPolicy),
{
    let policy = startup_network_policy(&opts.data_root, opts)?;
    arm_policy(policy);
    let selection = select_launch(&opts.data_root, &opts.target, |address| {
        content_on_disk(&opts.data_root, address)
    })?;
    let launch = match selection {
        LaunchSelection::Resolved { address, display, verified } => {
            resolved_launch(opts, address, display, verified)?
        }
        LaunchSelection::Deferred { display } => LaunchTarget::Deferred { display },
    };
    Ok((launch, policy))
}

/// Acquire and retain the requested UI listener. When the default port is in
/// use, try successive ports until one binds. Explicit non-default ports stay
/// fixed. Retain the real socket instead of probing before the server starts.
fn bind_ui_listener_with<T>(
    requested: std::net::SocketAddr,
    default_port: u16,
    mut bind: impl FnMut(std::net::SocketAddr) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut candidate = requested;
    loop {
        if requested.port() == default_port && (43110..=43113).contains(&candidate.port()) {
            candidate.set_port(43114);
        }
        match bind(candidate) {
            Ok(listener) => return Ok(listener),
            Err(error)
                if requested.port() == default_port
                    && error.kind() == std::io::ErrorKind::AddrInUse =>
            {
                let Some(port) = candidate.port().checked_add(1) else {
                    return Err(std::io::Error::new(
                        error.kind(),
                        format!(
                            "cannot bind UI: all ports from {requested} through {candidate} are in use"
                        ),
                    ));
                };
                candidate.set_port(port);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Bind first, then run `publish` while the returned listener still owns the
/// selected port. Native-messaging metadata must only be exposed inside this
/// callback, after a different local process can no longer impersonate the
/// node on that port.
fn bind_and_publish_ui_endpoint_with<T>(
    requested: std::net::SocketAddr,
    default_port: u16,
    publish: impl FnOnce(std::net::SocketAddr) -> T,
) -> std::io::Result<(std::net::TcpListener, std::net::SocketAddr, T)> {
    let listener =
        bind_ui_listener_with(requested, default_port, std::net::TcpListener::bind)?;
    listener.set_nonblocking(true)?;
    let bind = listener.local_addr()?;
    let published = publish(bind);
    Ok((listener, bind, published))
}

/// Publish the selected UI port and address before rotating the secret. If
/// either file cannot be updated, retaining the old secret fails native messaging
/// closed instead of sending the new token to a stale, attacker-owned port.
fn publish_nmh_endpoint(
    data_root: &std::path::Path,
    bind: std::net::SocketAddr,
    token: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let port_path = data_root.join("ui_port");
    if let Err(error) = std::fs::write(&port_path, bind.port().to_string()) {
        warnings.push(format!(
            "cannot publish native-messaging UI port {}: {error}; refusing to publish the current token",
            port_path.display()
        ));
        return warnings;
    }
    let address_path = data_root.join("ui_addr");
    if let Err(error) = std::fs::write(&address_path, bind.to_string()) {
        warnings.push(format!(
            "cannot publish native-messaging UI address {}: {error}; refusing to publish the current token",
            address_path.display()
        ));
        return warnings;
    }
    if let Err(error) = write_nmh_auth_token(data_root, token) {
        warnings.push(format!(
            "native-messaging name resolution is unavailable: {error}"
        ));
    }
    warnings
}

/// Boot and then serve forever (blocks). The convenience entry point for the
/// server binary and the FFI background thread.
pub async fn run(opts: NodeOptions) -> Result<(), String> {
    let (server, running) = boot(opts).await?;
    serve_standalone(server, running).await
}

/// Run a desktop server with the ownership retained by `prepare_data_root`.
pub async fn run_with_data_lease(
    opts: NodeOptions,
    lease: Arc<epix_ui::data_relocation::DataRootLease>,
) -> Result<(), String> {
    let (server, running) = boot_with_data_lease(opts, lease, |_| {}).await?;
    serve_standalone(server, running).await
}

async fn serve_standalone(server: UiServer, running: RunningNode) -> Result<(), String> {
    // A standalone binary can relaunch itself for the Config page's restart.
    // Shells that call `boot` directly register their own argv (the desktop
    // browser) or none at all (the mobile apps, where the node is a library
    // and a restart request is a plain shutdown).
    if systemd_service_process(std::env::var("SYSTEMD_EXEC_PID").ok().as_deref(), std::process::id()) {
        running.state.set_supervised_restart();
    } else if let Some(argv) = epix_ui::self_exe()
        .and_then(|exe| standalone_restart_argv(exe, std::env::args_os().skip(1)))
    {
        running.state.set_restart_argv(argv);
    }
    server.serve(running.ui_addr).await.map_err(|e| format!("server: {e}"))
}

fn standalone_restart_argv(
    exe: String,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Option<Vec<String>> {
    // argv[0] comes only from current_exe. Keep the launcher's validated
    // options and target as separate arguments, including --browser system.
    let mut argv = vec![exe];
    for arg in args {
        argv.push(arg.into_string().ok()?);
    }
    Some(argv)
}

/// systemd provides the PID of the process it launched (since v248). Match it
/// exactly: desktop apps can inherit a terminal/session service's environment
/// without themselves being the service manager's main process.
fn systemd_service_process(exec_pid: Option<&str>, current_pid: u32) -> bool {
    cfg!(target_os = "linux")
        && exec_pid.and_then(|value| value.parse::<u32>().ok()) == Some(current_pid)
}

/// The inner paths of up to [`NAME_SAMPLE`] entries, with a `(+N more)` tail
/// when the list was cut. For error text that has to stay one readable line
/// while still naming the file an operator needs to look at.
fn name_sample(files: &[epix_xite::FileEntry]) -> String {
    const NAME_SAMPLE: usize = 10;
    let shown =
        files.iter().take(NAME_SAMPLE).map(|f| f.inner_path.as_str()).collect::<Vec<_>>().join(", ");
    match files.len().checked_sub(NAME_SAMPLE) {
        Some(rest) if rest > 0 => format!("{shown} (+{rest} more)"),
        _ => shown,
    }
}

/// Display counters also see local, deliberately unsigned manifests. Saturate
/// their declared totals so malformed local metadata cannot panic a debug node
/// or wrap the loading-screen byte count in release builds.
fn saturating_size_total(sizes: impl IntoIterator<Item = i64>) -> i64 {
    sizes
        .into_iter()
        .filter(|size| *size >= 0)
        .fold(0i64, i64::saturating_add)
}

type CloneFileProgress = Arc<dyn Fn(&str, usize) + Send + Sync>;

#[cfg(test)]
mod child_peer_fallback_tests;
#[cfg(test)]
mod clone_discovery_tests;

/// A discovery producer accounts for itself before spawning. Its drop guard
/// decrements before waking the receiver, so completion cannot race the
/// producer's sender destructor; cancellation and panics also release it.
struct DiscoverySource {
    tx: tokio::sync::mpsc::UnboundedSender<Option<PeerAddr>>,
    pending: Arc<std::sync::atomic::AtomicUsize>,
}

impl DiscoverySource {
    fn new(
        tx: tokio::sync::mpsc::UnboundedSender<Option<PeerAddr>>,
        pending: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        pending.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self { tx, pending }
    }
}

impl Drop for DiscoverySource {
    fn drop(&mut self) {
        self.pending.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let _ = self.tx.send(None);
    }
}

#[derive(Clone)]
struct PexSpawner {
    found: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    address: String,
    state: Option<Arc<AppState>>,
    membership: Option<u64>,
    budget: Arc<std::sync::atomic::AtomicUsize>,
    pending: Arc<std::sync::atomic::AtomicUsize>,
}

impl PexSpawner {
    fn spawn(&self, peer: PeerAddr, tx: tokio::sync::mpsc::UnboundedSender<Option<PeerAddr>>) {
        use std::sync::atomic::Ordering;

        let Some(state) = self.state.clone() else {
            return;
        };
        if self
            .budget
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |budget| {
                budget.checked_sub(1)
            })
            .is_err()
        {
            return;
        }
        let found = self.found.clone();
        let address = self.address.clone();
        let source = DiscoverySource::new(tx, self.pending.clone());
        tokio::spawn(async move {
            if let Some(Ok(learned)) = state.edx_pex(peer, &address, 10, Vec::new()).await {
                for learned_peer in learned {
                    if found.lock().unwrap().insert(learned_peer.to_string()) {
                        let _ = source.tx.send(Some(learned_peer));
                    }
                }
            }
            drop(source);
        });
    }

    async fn record_peer(&self, peer: PeerAddr, count: usize, t0: Option<std::time::Instant>) -> bool {
        if let Some(state) = &self.state {
            if !state.record_clone_peer(&self.address, self.membership, peer.clone(), count).await {
                return false;
            }
        }
        if let Some(t0) = t0.filter(|_| count <= 3) {
            trace_clone!(t0, "discovery: peer #{count} {peer}");
        }
        true
    }
}

struct CloneDiscovery {
    // None signals that a discovery source finished, including an empty
    // answer. The PEX sender is retained so peers can fan out; it must not
    // make the receiver wait sixty seconds after every real source exited.
    rx: tokio::sync::mpsc::UnboundedReceiver<Option<PeerAddr>>,
    pex_tx: tokio::sync::mpsc::UnboundedSender<Option<PeerAddr>>,
    pex: PexSpawner,
}

impl CloneDiscovery {
    fn forward_late(self, initial_count: usize) {
        let mut rx = self.rx;
        let pex_tx = self.pex_tx;
        let pex = self.pex;
        tokio::spawn(async move {
            let mut count = initial_count;
            loop {
                if pex.pending.load(std::sync::atomic::Ordering::SeqCst) == 0 && rx.is_empty() { break; }
                match tokio::time::timeout(std::time::Duration::from_secs(60), rx.recv()).await {
                    Ok(Some(Some(peer))) => {
                        count += 1;
                        if !pex.record_peer(peer.clone(), count, None).await { break; }
                        pex.spawn(peer, pex_tx.clone());
                    }
                    Ok(Some(None)) => {},
                    _ => break,
                }
            }
            drop(pex_tx);
        });
    }
}

async fn start_clone_discovery(
    address: &str,
    trackers: &[epix_xite::Tracker],
    progress: Option<&Arc<AppState>>,
) -> CloneDiscovery {
    let membership = match progress {
        Some(state) => state.xite_membership_generation(address).await,
        None => None,
    };
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Option<PeerAddr>>();
    let found = Arc::new(std::sync::Mutex::new(
        std::collections::HashSet::<String>::new(),
    ));
    let pending = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for tracker in trackers.iter().cloned() {
        let source = DiscoverySource::new(tx.clone(), pending.clone());
        let found = found.clone();
        let address = address.to_string();
        let state = progress.cloned();
        tokio::spawn(async move {
            let peers = match &state {
                Some(state) => {
                    state
                        .announce_to_trackers(&address, std::slice::from_ref(&tracker))
                        .await
                }
                None => Vec::new(),
            };
            for peer in peers {
                if found.lock().unwrap().insert(peer.to_string()) {
                    let _ = source.tx.send(Some(peer));
                }
            }
            drop(source);
        });
    }
    if let Some(state) = progress {
        let source = DiscoverySource::new(tx.clone(), pending.clone());
        let dht_found = found.clone();
        let dht_address = address.to_string();
        let dht_state = state.clone();
        tokio::spawn(async move {
            for peer in dht_state.find_peers_dht(&dht_address).await {
                if dht_found.lock().unwrap().insert(peer.to_string()) {
                    let _ = source.tx.send(Some(peer));
                }
            }
            drop(source);
        });
        for peer in state.connectable_peers(address, 50).await.into_iter().chain(state.native_mesh_candidates(address).await) {
            if found.lock().unwrap().insert(peer.to_string()) {
                let _ = tx.send(Some(peer));
            }
        }
    }
    let pex_tx = tx.clone();
    drop(tx);
    CloneDiscovery {
        rx,
        pex_tx,
        pex: PexSpawner {
            found,
            address: address.to_string(),
            state: progress.cloned(),
            membership,
            budget: Arc::new(std::sync::atomic::AtomicUsize::new(3)),
            pending,
        },
    }
}

struct RootRace {
    address: String,
    progress: Option<Arc<AppState>>,
    t0: std::time::Instant,
    fetchers: tokio::task::JoinSet<(PeerAddr, Option<Vec<u8>>)>,
    in_flight: [usize; 2],
    untried: std::collections::VecDeque<PeerAddr>,
    channel_open: bool,
    staged: Option<Vec<u8>>,
    peer_count: usize,
}

impl RootRace {
    const SLOTS_PER_CLASS: usize = 4;

    fn new(address: &str, progress: Option<&Arc<AppState>>, t0: std::time::Instant) -> Self {
        Self {
            address: address.to_string(),
            progress: progress.cloned(),
            t0,
            fetchers: tokio::task::JoinSet::new(),
            in_flight: [0, 0],
            untried: std::collections::VecDeque::new(),
            channel_open: true,
            staged: None,
            peer_count: 0,
        }
    }

    fn class(peer: &PeerAddr) -> usize {
        usize::from(!peer.is_overlay())
    }

    fn spawn_or_queue(&mut self, peer: PeerAddr) {
        let class = Self::class(&peer);
        if self.in_flight[class] >= Self::SLOTS_PER_CLASS {
            self.untried.push_back(peer);
            return;
        }
        self.in_flight[class] += 1;
        self.fetchers.spawn(race_content(
            peer,
            self.address.clone(),
            self.progress.clone(),
        ));
    }

    async fn discovered(&mut self, peer: PeerAddr, discovery: &CloneDiscovery) {
        if !discovery.pex.record_peer(peer.clone(), self.peer_count + 1, Some(self.t0)).await {
            self.channel_open = false;
            return;
        }
        self.peer_count += 1;
        discovery.pex.spawn(peer.clone(), discovery.pex_tx.clone());
        self.spawn_or_queue(peer);
    }

    fn finished(
        &mut self,
        result: Result<(PeerAddr, Option<Vec<u8>>), tokio::task::JoinError>,
        xite: &mut Xite,
    ) {
        let Ok((peer, bytes)) = result else {
            self.refill();
            return;
        };
        let class = Self::class(&peer);
        self.in_flight[class] = self.in_flight[class].saturating_sub(1);
        if let Some(bytes) = bytes {
            if xite.stage_content(&bytes).is_ok() {
                trace_clone!(self.t0, "content.json verified + staged from {peer}");
                self.staged = Some(bytes);
                return;
            }
        }
        self.refill();
    }

    fn refill(&mut self) {
        let Some(position) = self
            .untried
            .iter()
            .position(|peer| self.in_flight[Self::class(peer)] < Self::SLOTS_PER_CLASS)
        else {
            return;
        };
        let Some(peer) = self.untried.remove(position) else {
            return;
        };
        self.spawn_or_queue(peer);
    }

    fn exhausted(&self) -> bool {
        !self.channel_open && self.fetchers.is_empty() && self.untried.is_empty()
    }

    fn into_result(mut self) -> Result<(Vec<u8>, usize), String> {
        self.fetchers.abort_all();
        match self.staged {
            Some(bytes) => Ok((bytes, self.peer_count)),
            None if self.peer_count == 0 => {
                Err("no peers found - is the network reachable?".to_string())
            }
            None => Err("content.json was unavailable from the peers tried".to_string()),
        }
    }
}

async fn race_clone_root(
    xite: &mut Xite,
    discovery: &mut CloneDiscovery,
    address: &str,
    progress: Option<&Arc<AppState>>,
    t0: std::time::Instant,
) -> Result<(Vec<u8>, usize), String> {
    let mut race = RootRace::new(address, progress, t0);
    while race.staged.is_none() {
        if discovery.pex.pending.load(std::sync::atomic::Ordering::SeqCst) == 0 && discovery.rx.is_empty() {
            race.channel_open = false;
        }
        if race.exhausted() {
            break;
        }
        tokio::select! {
            next = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                discovery.rx.recv(),
            ), if race.channel_open => {
                match next {
                    Ok(Some(Some(peer))) => race.discovered(peer, discovery).await,
                    Ok(Some(None)) => {},
                    Ok(None) | Err(_) => race.channel_open = false,
                }
            }
            Some(result) = race.fetchers.join_next(), if !race.fetchers.is_empty() => {
                race.finished(result, xite);
            }
            else => break,
        }
    }
    race.into_result()
}

fn emit_root_manifest_progress(
    xite: &Xite,
    progress: Option<&Arc<AppState>>,
    address: &str,
    peer_count: usize,
) {
    let Some(state) = progress else {
        return;
    };
    let needed = xite.files_needed();
    let total = xite.files().len();
    let size_needed = saturating_size_total(needed.iter().map(|file| file.size));
    let (optional_files, size_optional) = xite
        .content
        .as_ref()
        .and_then(|content| content.get("files_optional"))
        .and_then(serde_json::Value::as_object)
        .map(|files| {
            let bytes = saturating_size_total(files.values().filter_map(|metadata| {
                metadata
                    .get("size")
                    .and_then(epix_content::verify::exact_nonnegative_size)
            }));
            (files.len(), bytes)
        })
        .unwrap_or((0, 0));
    let counts = serde_json::json!({
        "peers": peer_count,
        "bad_files": needed.len(),
        "tasks": needed.len(),
        "started_task_num": total,
        "size_needed": size_needed,
        "optional_files": optional_files,
        "size_optional": size_optional,
    });
    state.push_clone_event(
        address,
        serde_json::json!(["file_done", "content.json"]),
        counts.clone(),
    );
    state.push_clone_event(address, serde_json::json!(["file_added", total]), counts);
}

async fn fetch_missing_clone_root(
    xite: &mut Xite,
    discovery: &mut CloneDiscovery,
    address: &str,
    progress: Option<&Arc<AppState>>,
    t0: std::time::Instant,
) -> Result<(Option<Vec<u8>>, usize), String> {
    if xite.content.is_some() {
        return Ok((None, 0));
    }
    let (bytes, peer_count) = race_clone_root(xite, discovery, address, progress, t0).await?;
    emit_root_manifest_progress(xite, progress, address, peer_count);
    Ok((Some(bytes), peer_count))
}

async fn load_clone_xite(
    address: &str,
    data_dir: &std::path::Path,
) -> Result<(Xite, bool), String> {
    tokio::fs::create_dir_all(data_dir)
        .await
        .map_err(|error| format!("create xite dir: {error}"))?;
    let address =
        Address::parse(address.to_string()).map_err(|error| format!("bad address: {error}"))?;
    let storage = XiteStorage::new(data_dir);
    tokio::task::spawn_blocking(move || {
        let mut xite = Xite::new(address, storage);
        let complete = xite.load_content().unwrap_or(false) && xite.files_needed().is_empty();
        (xite, complete)
    })
    .await
    .map_err(|error| format!("completeness check failed: {error}"))
}

async fn begin_clone_root_transaction(
    progress: Option<&Arc<AppState>>,
    address: &str,
    staged: Option<&[u8]>,
) -> Result<Option<epix_ui::state::ManifestTransaction>, String> {
    let Some(signed) = staged else {
        return Ok(None);
    };
    let state = progress.ok_or("network clone has no AppState transaction owner")?;
    state
        .begin_staged_root_transaction(address, signed)
        .await
        .map(Some)
        .map_err(|error| format!("begin staged root transaction: {error}"))
}

fn clone_file_progress(
    xite: &Xite,
    progress: Option<&Arc<AppState>>,
    address: &str,
    peer_count: usize,
) -> Option<CloneFileProgress> {
    let clone_total = xite.files().len();
    let already_complete = clone_total.saturating_sub(xite.files_needed().len());
    progress.map(|state| {
        let state = state.clone();
        let address = address.to_string();
        let peers = peer_count.max(1);
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(already_complete));
        let from_peers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        Arc::new(move |inner: &str, serving: usize| {
            use std::sync::atomic::Ordering;

            let completed = done.fetch_add(1, Ordering::SeqCst) + 1;
            let left = clone_total.saturating_sub(completed);
            from_peers.fetch_max(serving, Ordering::SeqCst);
            // The page can arrive well before its assets. Report the verified
            // file count without announcing that the page is ready to open.
            let event = if inner == "index.html" && left > 0 {
                serde_json::Value::Null
            } else {
                serde_json::json!(["file_done", inner])
            };
            state.push_clone_event(
                &address,
                event,
                serde_json::json!({
                    "peers": peers,
                    "peers_serving": from_peers.load(Ordering::SeqCst),
                    "bad_files": left,
                    "tasks": left,
                    "started_task_num": clone_total,
                }),
            );
        }) as CloneFileProgress
    })
}

#[derive(Default)]
struct CorePassState {
    dry: u32,
    empty_waits: u32,
    number: u32,
}

impl CorePassState {
    fn next(&mut self) -> u32 {
        self.number += 1;
        self.number
    }

    fn wait_for_peers(&mut self) -> bool {
        self.empty_waits += 1;
        self.empty_waits <= 20
    }

    fn peers_found(&mut self) {
        self.empty_waits = 0;
    }

    fn made_progress(&mut self, before: usize, after: usize) -> bool {
        self.dry = if after < before { 0 } else { self.dry + 1 };
        self.dry < 5
    }
}

async fn run_clone_core_pass(
    state: &Arc<AppState>,
    xite: &Xite,
    address: &str,
    before: Vec<epix_xite::FileEntry>,
    peers: Vec<PeerAddr>,
    transaction: Option<&epix_ui::state::ManifestTransaction>,
    emit: Option<CloneFileProgress>,
) {
    let staged = xite.content.clone();
    let edx_progress = emit.map(|emit| {
        Arc::new(move |inner: &str, _bytes: u64, serving: usize| emit(inner, serving))
            as epix_ui::state::EdxBatchProgress
    });
    const PASS_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);
    let _ = tokio::time::timeout(
        PASS_BUDGET,
        state.edx_first(
            address,
            before,
            peers,
            staged.as_ref(),
            transaction,
            edx_progress,
        ),
    )
    .await;
}

async fn download_clone_core(
    xite: &Xite,
    progress: Option<&Arc<AppState>>,
    address: &str,
    transaction: Option<&epix_ui::state::ManifestTransaction>,
    emit: Option<CloneFileProgress>,
    t0: std::time::Instant,
) {
    let Some(state) = progress else {
        return;
    };
    let mut passes = CorePassState::default();
    loop {
        let before = xite.files_needed();
        if before.is_empty() {
            break;
        }
        let pass = passes.next();
        trace_clone!(
            t0,
            "core pass {pass} START, {} file(s) needed",
            before.len()
        );
        let peers = state.fetch_candidate_peers(address, 50).await;
        trace_clone!(t0, "core pass {pass}: {} candidate peer(s)", peers.len());
        if peers.is_empty() {
            if !passes.wait_for_peers() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            continue;
        }
        passes.peers_found();
        run_clone_core_pass(
            state,
            xite,
            address,
            before.clone(),
            peers,
            transaction,
            emit.clone(),
        )
        .await;
        let after = xite.files_needed().len();
        trace_clone!(t0, "core pass {pass} END, {after} file(s) still needed");
        if after == 0 || !passes.made_progress(before.len(), after) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

async fn commit_clone_root(
    xite: &Xite,
    progress: Option<&Arc<AppState>>,
    address: &str,
    staged: Option<&[u8]>,
    transaction: Option<&epix_ui::state::ManifestTransaction>,
) -> Result<(), String> {
    let missing = xite.files_needed();
    if !missing.is_empty() {
        return Err(format!(
            "clone incomplete: {} core file(s) unavailable from current peers: {}",
            missing.len(),
            name_sample(&missing)
        ));
    }
    let Some(_signed) = staged else {
        return Ok(());
    };
    let state = progress.ok_or("network clone has no AppState transaction owner")?;
    let transaction = transaction.ok_or("network clone lost its staged root transaction")?;
    state
        .commit_staged_root(address, transaction)
        .await
        .map_err(|error| format!("commit content.json: {error}"))
}

fn finish_clone_first_paint(progress: Option<&Arc<AppState>>, address: &str, peer_count: usize) {
    let Some(state) = progress else {
        return;
    };
    state.push_clone_event(
        address,
        serde_json::json!(["file_done", "index.html"]),
        serde_json::json!({ "peers": peer_count.max(1), "bad_files": 0, "tasks": 0 }),
    );
    state.spawn_retention_completion(address);
}

async fn sync_clone_children(
    xite: &mut Xite,
    progress: Option<&Arc<AppState>>,
    address: &str,
    t0: std::time::Instant,
) -> (u64, Vec<String>) {
    let peers = state_peers(progress, xite, address).await;
    if peers.is_empty() {
        return (0, Vec::new());
    }
    sync_included_content(xite, &peers, progress, address, t0, None).await
}

/// Clone a xite into `data_dir` from the network (skipping the fetch if it is
/// already complete on disk): discover peers, fetch + verify content.json, and
/// sync every file. Pushes wrapper loading-screen events (`peers_added`,
/// `file_done` for content.json with the pending-file counts) to `progress`
/// as the clone advances - the on-demand path, where a browser is watching
/// the loading screen. Used by the on-demand resolver (initial boot no longer
/// blocks on a download; it serves from disk and lets this run on first open).
///
/// Discovery and download run concurrently: every tracker announce and the
/// DHT lookup stream discovered peers into a channel, content.json is raced
/// against the first peers to respond, and the file download starts the
/// moment content.json verifies - while discovery keeps feeding fresh peers
/// (and replacement workers) into the running download.
async fn clone_xite_with_progress(
    address: &str,
    data_dir: &std::path::Path,
    trackers: &[epix_xite::Tracker],
    progress: Option<&Arc<AppState>>,
) -> Result<(Option<serde_json::Value>, u64, Vec<String>), String> {
    let t0 = std::time::Instant::now();
    trace_clone!(t0, "clone START {address}");
    let (mut xite, complete) = load_clone_xite(address, data_dir).await?;
    if complete {
        return Ok((xite.content.clone(), 0, Vec::new()));
    }
    if let Some(state) = progress {
        state.push_clone_event(address, serde_json::Value::Null, serde_json::json!({}));
    }

    let mut discovery = start_clone_discovery(address, trackers, progress).await;
    let (staged_bytes, peer_count) =
        fetch_missing_clone_root(&mut xite, &mut discovery, address, progress, t0).await?;
    if staged_bytes.is_none() {
        emit_root_manifest_progress(&xite, progress, address, peer_count);
    }
    // The transaction holds the canonical content.json manifest guard for the
    // WHOLE core download below - files materialize into its stage, so the
    // hold is structural. The cost: an inbound Req::Update (or local publish)
    // for this xite blocks on that guard until the clone commits, which can
    // be minutes over Tor, and the pushing peer scores this node down.
    // Shortening the hold means teaching the staged-promotion machinery to
    // release and revalidate the guard around the download - a design change,
    // not a patch. Bounded to a xite's first clone.
    let transaction = match begin_clone_root_transaction(progress, address, staged_bytes.as_deref()).await {
        Ok(transaction) => transaction,
        Err(error) => {
            // A concurrent resync may have committed the root while this
            // clone waited for the manifest lock. Reuse only a complete,
            // verified local copy, just as at clone entry.
            if let Ok((local, true)) = load_clone_xite(address, data_dir).await {
                return Ok((local.content, 0, Vec::new()));
            }
            return Err(error);
        }
    };
    discovery.forward_late(peer_count);

    let emit = clone_file_progress(&xite, progress, address, peer_count);
    download_clone_core(&xite, progress, address, transaction.as_ref(), emit, t0).await;
    commit_clone_root(
        &xite,
        progress,
        address,
        staged_bytes.as_deref(),
        transaction.as_ref(),
    )
    .await?;
    drop(transaction);
    finish_clone_first_paint(progress, address, peer_count);

    trace_clone!(t0, "CORE SET COMPLETE (first paint)");
    // User content streams in on its own task through the same entry the
    // periodic resync uses: the page is already served, each post ingests
    // and pushes its event as it lands, and a slow (or wedged) user fetch
    // can never hold the clone open or die with it. The clone itself is
    // done at first paint.
    if let Some(state) = progress {
        let state = state.clone();
        let spawn_address = address.to_string();
        tokio::spawn(async move {
            state.sync_user_content(&spawn_address).await;
        });
    } else {
        let _ = sync_clone_children(&mut xite, progress, address, t0).await;
    }
    trace_clone!(t0, "clone DONE, user content streaming in the background");
    Ok((xite.content.clone(), 0, Vec::new()))
}

/// The peer set to use for the included-content pass: the live registry when a
/// state is present (accumulated during discovery), else empty.
async fn state_peers(progress: Option<&Arc<AppState>>, _xite: &Xite, address: &str) -> Vec<PeerAddr> {
    match progress {
        Some(state) => state.connectable_peers(address, 20).await,
        None => Vec::new(),
    }
}

/// Apply one network-fetched child manifest through the same guarded update
/// path used by peer pushes. That path verifies the signature, fetches every
/// required file from `peer_fallbacks`, and exposes the child only after those
/// files verify.
async fn apply_fetched_child_manifest(
    state: &Arc<AppState>,
    address: &str,
    inner_path: &str,
    bytes: Vec<u8>,
    peer_fallbacks: Vec<PeerAddr>,
) -> Result<epix_ui::state::InboundUpdate, String> {
    let modified = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|content| content.get("modified").and_then(serde_json::Value::as_f64));
    retry_child_manifest_apply(|| {
        stage_child_manifest(state, address, inner_path, &bytes, modified, &peer_fallbacks)
    })
    .await
}

async fn stage_child_manifest(
    state: &Arc<AppState>,
    address: &str,
    inner_path: &str,
    bytes: &[u8],
    modified: Option<f64>,
    peer_fallbacks: &[PeerAddr],
) -> Result<epix_ui::state::InboundUpdate, String> {
    state
        .apply_inbound_update(
            address,
            inner_path,
            Some(bytes.to_vec()),
            modified,
            None,
            None,
            epix_ui::state::UpdatePayload {
                // The level loop must not stall on one child's slow file
                // fetch: stage the manifest, batch the files afterwards.
                defer_required_fetch: true,
                ..epix_ui::state::UpdatePayload::default()
            },
            peer_fallbacks.to_vec(),
        )
        .await
}

// One page = one GetSigned session round. Applies no longer pull files
// inline (defer_required_fetch), so a page is cheap to consume and a whole
// level should ride a single round instead of serial sessions of 4.
const CHILD_MANIFEST_PAGE_SIZE: usize = 64;
// Straggler bounds for one level's manifest fetch: keep waiting while items
// stream, but once the level is at least GRACE old and the stream has been
// IDLE-quiet, hand the leftovers to the periodic resync.
const CHILD_MANIFEST_FETCH_GRACE: std::time::Duration = std::time::Duration::from_secs(12);
const CHILD_MANIFEST_FETCH_IDLE: std::time::Duration = std::time::Duration::from_secs(6);
const CHILD_MANIFEST_LIMIT: usize = 100_000;
const CHILD_DATA_PAGE_SIZE: usize = 32;
const CHILD_APPLY_CONCURRENCY: usize = 4;
const CHILD_APPLY_ATTEMPTS: usize = 3;

/// Retry only verification failures that fresh parent or xID signer resolution
/// can change. Availability failures already leave guarded completion work with
/// AppState, so starting another apply would duplicate those transfers.
fn should_retry_child_manifest_apply(error: &str) -> bool {
    error.contains("Valid signs:")
        || error.contains("Invalid cert signer")
        || error.contains("No rules")
}

async fn retry_child_manifest_apply<F, Fut>(
    mut apply: F,
) -> Result<epix_ui::state::InboundUpdate, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<epix_ui::state::InboundUpdate, String>>,
{
    for attempt in 0..CHILD_APPLY_ATTEMPTS {
        match apply().await {
            Err(error)
                if attempt + 1 < CHILD_APPLY_ATTEMPTS
                    && should_retry_child_manifest_apply(&error) =>
            {
                // These failures are xID/signer resolution answering empty or
                // stale - mid-clone over Tor that means circuits still
                // building, which takes seconds, not milliseconds. A path
                // that fails all attempts lands in `seen` and is not
                // revisited for the rest of the clone, so the ladder must
                // outlast a cold circuit: 2.5s then 10s.
                let delay_ms = 2_500 * (1u64 << (2 * attempt as u32));
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            result => return result,
        }
    }
    unreachable!("the final child apply attempt always returns")
}

/// Required paths in a child candidate that cannot use EDX because the signed
/// entry has neither a `b3` object id nor a shard descriptor. This is only an
/// error-reporting aid. AppState remains the verifier and availability gate.
fn legacy_required_paths(inner_path: &str, bytes: &[u8]) -> Vec<String> {
    let Ok(content) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Vec::new();
    };
    let dir = inner_path
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or("");
    content
        .get("files")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|files| files.iter())
        .filter(|(path, info)| {
            info.get("b3").and_then(serde_json::Value::as_str).is_none()
                && content
                    .get("files_shard")
                    .and_then(|shards| shards.get(path.as_str()))
                    .is_none()
        })
        .map(|(path, _)| {
            if dir.is_empty() {
                path.clone()
            } else {
                format!("{dir}/{path}")
            }
        })
        .collect()
}

fn path_sample(paths: &[String]) -> String {
    const LIMIT: usize = 10;
    let shown = paths
        .iter()
        .take(LIMIT)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    match paths.len().checked_sub(LIMIT) {
        Some(rest) if rest > 0 => format!("{shown} (+{rest} more)"),
        _ => shown,
    }
}

async fn report_child_manifest_failure(
    state: &Arc<AppState>,
    address: &str,
    inner_path: &str,
    error: &str,
    legacy: &[String],
) {
    let detail = if legacy.is_empty() {
        error.to_string()
    } else {
        format!(
            "{error}; required legacy file(s) have no b3 and need a verified diff or re-sign: {}",
            path_sample(legacy)
        )
    };
    state
        .log(
            "WARNING",
            format!("Could not expose {inner_path}: {detail}"),
        )
        .await;
    // Log only: a per-child hiccup is retried by the resync (and legacy
    // no-b3 files can never arrive), while a `file_failed` clone event paints
    // the loading screen red mid-download - "download failed" over a clone
    // that is succeeding. Red stays reserved for the core set.
    let _ = address;
}

type ChildManifestResult = (Result<epix_ui::state::InboundUpdate, String>, Vec<String>);

async fn consume_bounded_child_callbacks<F, Fut>(
    mut rx: tokio::sync::mpsc::Receiver<(String, Vec<u8>)>,
    apply: F,
) -> (
    std::collections::HashSet<String>,
    Vec<(String, ChildManifestResult)>,
)
where
    F: Fn(String, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ChildManifestResult> + Send + 'static,
{
    use std::collections::HashSet;

    let apply = Arc::new(apply);
    let mut received = HashSet::new();
    let mut outcomes = Vec::new();
    let mut tasks = tokio::task::JoinSet::new();
    while let Some((path, bytes)) = rx.recv().await {
        if !received.insert(path.clone()) {
            continue;
        }
        if tasks.len() >= CHILD_APPLY_CONCURRENCY {
            if let Some(Ok(outcome)) = tasks.join_next().await {
                outcomes.push(outcome);
            }
        }
        let apply = apply.clone();
        let output_path = path.clone();
        tasks.spawn(async move { (output_path, apply(path, bytes).await) });
    }
    while let Some(outcome) = tasks.join_next().await {
        if let Ok(outcome) = outcome {
            outcomes.push(outcome);
        }
    }
    (received, outcomes)
}

async fn fetch_child_manifest_candidates(
    state: &Arc<AppState>,
    address: &str,
    wants: Vec<String>,
    peers: &[PeerAddr],
) -> std::collections::HashMap<String, ChildManifestResult> {
    use std::collections::{HashMap, HashSet};

    if wants.len() > CHILD_MANIFEST_PAGE_SIZE {
        return wants
            .into_iter()
            .map(|path| {
                (
                    path,
                    (
                        Err(format!(
                            "child manifest page exceeds {CHILD_MANIFEST_PAGE_SIZE} paths"
                        )),
                        Vec::new(),
                    ),
                )
            })
            .collect();
    }
    let channel_capacity = wants.len().max(1);
    let (tx, rx) = tokio::sync::mpsc::channel::<(String, Vec<u8>)>(channel_capacity);
    let delivered = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let delivery_failures = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let callback_delivered = delivered.clone();
    let callback_failures = delivery_failures.clone();
    let progress_mark = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
    let callback_progress = progress_mark.clone();
    let on_item: epix_ui::state::EdxSignedProgress = Arc::new(move |path: &str, bytes: &[u8]| {
        if !callback_delivered.lock().unwrap().insert(path.to_string()) {
            return;
        }
        // Progress = a NEW manifest: duplicate re-deliveries from extra peers
        // must not keep the idle-abort from ever firing.
        *callback_progress.lock().unwrap() = std::time::Instant::now();
        if let Err(error) = tx.try_send((path.to_string(), bytes.to_vec())) {
            let (failed_path, _) = error.into_inner();
            callback_failures.lock().unwrap().insert(failed_path);
        }
    });
    // A path no reachable peer serves must not hold the whole level hostage
    // for the fetcher's full background patience: once the stream has been
    // quiet past the idle window (after a cold-session grace), abandon the
    // stragglers - everything streamed so far is already applied, and the
    // periodic resync retries the rest without blocking first paint.
    let fetch_inner = state.edx_fetch_signed_many(address, wants, peers.to_vec(), Some(on_item));
    let fetch = async {
        let started = std::time::Instant::now();
        tokio::pin!(fetch_inner);
        loop {
            tokio::select! {
                fetched = &mut fetch_inner => break fetched,
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                    let idle = progress_mark.lock().unwrap().elapsed();
                    if started.elapsed() >= CHILD_MANIFEST_FETCH_GRACE
                        && idle >= CHILD_MANIFEST_FETCH_IDLE
                    {
                        break None;
                    }
                }
            }
        }
    };
    let consumer_state = state.clone();
    let consumer_address = address.to_string();
    let consumer_peers = peers.to_vec();
    let consume = consume_bounded_child_callbacks(rx, move |path, bytes| {
        let state = consumer_state.clone();
        let address = consumer_address.clone();
        let peers = consumer_peers.clone();
        async move {
            let legacy = legacy_required_paths(&path, &bytes);
            let result = apply_fetched_child_manifest(&state, &address, &path, bytes, peers).await;
            (result, legacy)
        }
    });
    let (fetched, (received, streamed_outcomes)) = tokio::join!(fetch, consume);
    let mut outcomes: HashMap<_, _> = streamed_outcomes.into_iter().collect();
    // The callback is expected for every fetched item. Keep the returned map
    // as a safety net if delivery failed or an apply task terminated.
    if let Some(fetched) = fetched {
        for (path, bytes) in fetched {
            if outcomes.contains_key(&path) {
                continue;
            }
            let legacy = legacy_required_paths(&path, &bytes);
            let result =
                apply_fetched_child_manifest(state, address, &path, bytes, peers.to_vec()).await;
            outcomes.insert(path, (result, legacy));
        }
    }
    // A callback whose worker panicked, or whose bounded channel closed, must
    // not disappear as a fake "not served" result. The returned fetch map has
    // already recovered every path it carried. Make the rest explicit.
    let mut incomplete = received;
    incomplete.extend(delivery_failures.lock().unwrap().iter().cloned());
    for path in incomplete {
        outcomes.entry(path).or_insert_with(|| {
            (
                Err("signed manifest callback delivery or apply failed".to_string()),
                Vec::new(),
            )
        });
    }
    outcomes
}

fn classify_child_level(
    xite: &Xite,
    level: Vec<(String, f64)>,
    seen: &mut std::collections::HashSet<String>,
) -> (Vec<String>, Vec<(String, bool)>) {
    let mut current = Vec::new();
    let mut fetch = Vec::new();
    for (path, peer_modified) in level {
        if !seen.insert(path.clone()) {
            continue;
        }
        let disk = xite.storage().read(&path).ok();
        let disk_modified = disk
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok())
            .and_then(|content| content.get("modified").and_then(|value| value.as_f64()))
            .unwrap_or(-1.0);
        let has_disk = disk.is_some();
        if has_disk && peer_modified <= disk_modified {
            current.push(path);
        } else {
            fetch.push((path, has_disk));
        }
    }
    (current, fetch)
}

async fn apply_child_manifest_results(
    state: &Arc<AppState>,
    address: &str,
    candidates: Vec<(String, bool)>,
    mut outcomes: std::collections::HashMap<String, ChildManifestResult>,
) -> (Vec<String>, Vec<String>, usize) {
    let mut deferred = 0;
    let mut current = Vec::new();
    let mut arrived = Vec::new();
    for (path, has_old_disk) in candidates {
        match outcomes.remove(&path) {
            Some((Ok(epix_ui::state::InboundUpdate::Applied), _)) => {
                arrived.push(path.clone());
                current.push(path);
            }
            Some((Ok(epix_ui::state::InboundUpdate::NotChanged), _)) => current.push(path),
            // Lock contention can also defer a manifest. Only skip a
            // fallback walk if the batch can actually complete the work.
            Some((Ok(epix_ui::state::InboundUpdate::Deferred), _)) => {
                if state.has_staged_child(address, &path) {
                    deferred += 1;
                }
            }
            Some((Err(error), legacy)) => {
                report_child_manifest_failure(state, address, &path, &error, &legacy).await;
                if has_old_disk {
                    current.push(path);
                }
            }
            None => {
                report_child_manifest_failure(
                    state,
                    address,
                    &path,
                    "no peer served the signed manifest",
                    &[],
                )
                .await;
                if has_old_disk {
                    current.push(path);
                }
            }
        }
    }
    (current, arrived, deferred)
}

async fn verify_current_child_manifests(
    xite: &Xite,
    progress: Option<&Arc<AppState>>,
    mut paths: Vec<String>,
    walk: &mut epix_xite::xite::VerifiedManifestWalk,
) -> (Vec<epix_xite::FileEntry>, Vec<String>) {
    let mut files = Vec::new();
    let mut includes = Vec::new();
    paths.sort_by(|left, right| {
        left.matches('/')
            .count()
            .cmp(&right.matches('/').count())
            .then_with(|| left.cmp(right))
    });
    if let Err(error) = xite.enqueue_verified_manifest_paths(walk, paths.clone()) {
        if let Some(state) = progress {
            state
                .log("WARNING", format!("Stored child walk refused paths: {error}"))
                .await;
        }
        return (files, includes);
    }
    for path in paths {
        let Some(parent) = stored_child_parent(xite, progress, walk, &path).await else {
            trace_clone!(std::time::Instant::now(), "stored child {path}: no verified parent, skipped");
            continue;
        };
        let child: Option<serde_json::Value> = xite
            .storage()
            .read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let (xid_map, unresolved, stale) =
            resolve_user_signers(&parent, &path, child.as_ref()).await;
        match xite.verify_next_stored_manifest(walk, &path, &xid_map) {
            Ok(Some(manifest)) => {
                // Verified against CACHED identities: the verdict stands (the
                // cache is chain-proven), but mark the xite so the retry
                // re-verifies live once the chain answers - a revocation that
                // landed after the cache entry must not be honored forever.
                if stale {
                    if let Some(state) = progress {
                        state.mark_xid_deferred(xite.address.as_str());
                    }
                }
                let declared = manifest.files();
                trace_clone!(
                    std::time::Instant::now(),
                    "stored child {path}: verified, {} declared file(s) queued",
                    declared.len()
                );
                files.extend(declared);
                includes.extend(manifest.includes());
            }
            Ok(None) => {
                trace_clone!(std::time::Instant::now(), "stored child {path}: skipped by the walk");
            }
            Err(error) => {
                trace_clone!(
                    std::time::Instant::now(),
                    "stored child {path}: verification failed (unresolved={unresolved}): {error}"
                );
                log_child_verification_failure(xite, progress, &path, &error, unresolved).await;
            }
        }
    }
    (files, includes)
}

/// The verified governing parent of one stored child, parsed. `None` after
/// SKIPPING the child in the walk: no verified governing parent, or the
/// parent is unreadable/unparsable.
async fn stored_child_parent(
    xite: &Xite,
    progress: Option<&Arc<AppState>>,
    walk: &mut epix_xite::xite::VerifiedManifestWalk,
    path: &str,
) -> Option<serde_json::Value> {
    let governing = match xite.next_stored_manifest_governing_path(walk, path) {
        Ok(Some(governing)) => governing,
        Ok(None) => {
            let _ = xite.skip_next_stored_manifest(walk, path);
            return None;
        }
        Err(error) => {
            if let Some(state) = progress {
                state
                    .log(
                        "WARNING",
                        format!("Stored child {path} has no verified governing parent: {error}"),
                    )
                    .await;
            }
            let _ = xite.skip_next_stored_manifest(walk, path);
            return None;
        }
    };
    let parent: Option<serde_json::Value> = xite
        .storage()
        .read(&governing)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    if parent.is_none() {
        let _ = xite.skip_next_stored_manifest(walk, path);
    }
    parent
}

/// Record one stored child's verification failure. Verified with whatever
/// resolved, an unresolved name only matters when it could explain the
/// failure: then record NO verdict and mark the xite for the trust-anchored
/// retry - rejecting here is what turned a Tor-window outage into a permanent
/// "xID name 'x' not found on chain" for a name that is registered and
/// active. With every name resolved, the failure is the chain's answer.
async fn log_child_verification_failure(
    xite: &Xite,
    progress: Option<&Arc<AppState>>,
    path: &str,
    error: &impl std::fmt::Display,
    unresolved: bool,
) {
    let Some(state) = progress else { return };
    if unresolved {
        state.mark_xid_deferred(xite.address.as_str());
        state
            .log(
                "DEBUG",
                format!(
                    "Stored child {path}: xID lookup unavailable, \
                     deferring verification ({error})"
                ),
            )
            .await;
    } else {
        state
            .log(
                "WARNING",
                format!("Stored child {path} failed verification: {error}"),
            )
            .await;
    }
}

/// In a normal discovery pass the signed listing already supplied versions.
/// Selective sites do not request a listing, so they refresh explicit public
/// includes by exact path and leave user directories to targeted lookups.
enum ChildScope {
    All,
    Public,
}

impl ChildScope {
    fn include(&self, path: String) -> Option<(String, f64)> {
        match self {
            Self::All => Some((path, 0.0)),
            Self::Public if path.starts_with(epix_content::user_sync::USERS) => None,
            Self::Public => Some((path, f64::INFINITY)),
        }
    }
}

async fn sync_child_manifest_levels(
    xite: &mut Xite,
    peers: &[PeerAddr],
    progress: Option<&Arc<AppState>>,
    address: &str,
    ordered: Vec<(String, f64)>,
    t0: std::time::Instant,
    scope: ChildScope,
) -> (Vec<epix_xite::FileEntry>, Vec<String>, usize) {
    use std::collections::{BTreeMap, HashSet};

    let mut child_files = Vec::new();
    let mut deferred = 0;
    let mut arrived = Vec::new();
    let mut seen = HashSet::new();
    let mut walk = match xite.begin_verified_manifest_walk(Vec::new(), CHILD_MANIFEST_LIMIT) {
        Ok(Some(walk)) => walk,
        Ok(None) => return (child_files, arrived, deferred),
        Err(error) => {
            if let Some(state) = progress {
                state
                    .log("WARNING", format!("Stored child walk refused root: {error}"))
                    .await;
            }
            return (child_files, arrived, deferred);
        }
    };
    let mut pending: BTreeMap<usize, Vec<(String, f64)>> = BTreeMap::new();
    for (path, modified) in ordered {
        pending
            .entry(path.matches('/').count())
            .or_default()
            .push((path, modified));
    }
    while let Some((depth, level)) = pending.pop_first() {
        trace_clone!(t0, "level depth={depth} START, {} path(s)", level.len());
        let (mut current, candidates) = classify_child_level(xite, level, &mut seen);
        if !candidates.is_empty() {
            match progress {
                Some(state) => {
                    let mut fetched = 0usize;
                    for page in candidates.chunks(CHILD_MANIFEST_PAGE_SIZE) {
                        let page = page.to_vec();
                        let wants = page
                            .iter()
                            .map(|(path, _)| path.clone())
                            .collect::<Vec<_>>();
                        state.push_clone_event(
                            address,
                            serde_json::json!(["file_added", wants[0].clone()]),
                            serde_json::json!({}),
                        );
                        let outcomes =
                            fetch_child_manifest_candidates(state, address, wants, peers).await;
                        fetched += outcomes.len();
                        let (mut resolved, mut page_arrived, page_deferred) =
                            apply_child_manifest_results(state, address, page, outcomes).await;
                        deferred += page_deferred;
                        current.append(&mut resolved);
                        arrived.append(&mut page_arrived);
                    }
                    trace_clone!(t0, "level depth={depth} manifests done, {fetched} fetched");
                }
                None => current.extend(
                    candidates
                        .into_iter()
                        .filter_map(|(path, has_disk)| has_disk.then_some(path)),
                ),
            }
        }
        let (mut files, includes) =
            verify_current_child_manifests(xite, progress, current, &mut walk).await;
        child_files.append(&mut files);
        for (include, modified) in includes.into_iter().filter_map(|path| scope.include(path)) {
            if !seen.contains(&include) {
                pending
                    .entry(include.matches('/').count())
                    .or_default()
                    .push((include, modified));
            }
        }
    }
    (child_files, arrived, deferred)
}

#[derive(Default)]
struct UnavailableChildFiles {
    count: usize,
    sample: Vec<String>,
    legacy_count: usize,
    legacy_sample: Vec<String>,
}

impl UnavailableChildFiles {
    async fn record(&mut self, state: &Arc<AppState>, address: &str, file: epix_xite::FileEntry) {
        const SAMPLE_LIMIT: usize = 10;
        self.count += 1;
        if self.sample.len() < SAMPLE_LIMIT {
            self.sample.push(file.inner_path.clone());
        }
        if !state.file_has_b3(address, &file.inner_path).await {
            // Nothing serves this version until its author re-signs it: keep
            // it out of the hint-driven passes for a while.
            state.defer_legacy_unavailable(address, &file.inner_path, &file.sha512);
            self.legacy_count += 1;
            if self.legacy_sample.len() < SAMPLE_LIMIT {
                self.legacy_sample.push(file.inner_path);
            }
        }
    }
}

fn counted_path_sample(count: usize, sample: &[String]) -> String {
    let shown = sample.join(", ");
    match count.checked_sub(sample.len()) {
        Some(rest) if rest > 0 => format!("{shown} (+{rest} more)"),
        _ => shown,
    }
}

async fn report_unavailable_child_files(
    state: &Arc<AppState>,
    address: &str,
    files: &UnavailableChildFiles,
) {
    let legacy_note = if files.legacy_count == 0 {
        String::new()
    } else {
        format!(
            "; legacy path(s) without b3 require a verified diff or re-sign: {}",
            counted_path_sample(files.legacy_count, &files.legacy_sample)
        )
    };
    let error = format!(
        "{} user-content file(s) remain unavailable: {}{legacy_note}",
        files.count,
        counted_path_sample(files.count, &files.sample)
    );
    state.log("WARNING", format!("{address}: {error}")).await;
    // Log only, same reasoning as report_child_manifest_failure: user content
    // is best-effort streaming, and most of these are legacy files that can
    // never arrive until their owner re-signs. Painting the loading screen
    // red for them misreported every clone of a xite with legacy users.
}

async fn fetch_child_data_page(
    xite: &Xite,
    state: &Arc<AppState>,
    address: &str,
    peers: &[PeerAddr],
    page: Vec<epix_xite::FileEntry>,
) -> (Vec<String>, Vec<epix_xite::FileEntry>) {
    use std::collections::HashSet;

    let expected = page.clone();
    let expected_paths: HashSet<_> = expected.iter().map(|file| file.inner_path.clone()).collect();
    let callback_paths = Arc::new(expected_paths);
    let delivered = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let delivery_failures = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let callback_delivered = delivered.clone();
    let callback_failures = delivery_failures.clone();
    let channel_capacity = page.len().clamp(1, CHILD_DATA_PAGE_SIZE);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(channel_capacity);
    let on_file: epix_ui::state::EdxBatchProgress =
        Arc::new(move |inner: &str, _bytes: u64, _serving: usize| {
            if !callback_paths.contains(inner)
                || !callback_delivered.lock().unwrap().insert(inner.to_string())
            {
                return;
            }
            if let Err(error) = tx.try_send(inner.to_string()) {
                callback_failures.lock().unwrap().insert(error.into_inner());
            }
        });
    let fetch = state.edx_first(address, page, peers.to_vec(), None, None, Some(on_file));
    let ingest_state = state.clone();
    let ingest_address = address.to_string();
    let ingest = async move {
        let mut ingested = HashSet::new();
        while let Some(path) = rx.recv().await {
            ingest_state.ingest_file(&ingest_address, &path).await;
            ingested.insert(path);
        }
        ingested
    };
    let (missed, ingested) = tokio::join!(fetch, ingest);
    let delivery_failures = delivery_failures.lock().unwrap().clone();
    let returned_missed: HashSet<_> =
        missed.into_iter().map(|file| file.inner_path).collect();
    let mut arrived = Vec::new();
    let mut unavailable = Vec::new();
    for file in expected {
        if returned_missed.contains(&file.inner_path)
            || !xite.storage().verify(&file.inner_path, &file.sha512)
        {
            unavailable.push(file);
            continue;
        }
        // Callback delivery is an optimization. Final verification is the
        // source of truth, and explicitly ingests every landed callback miss.
        if delivery_failures.contains(&file.inner_path) || !ingested.contains(&file.inner_path) {
            state.ingest_file(address, &file.inner_path).await;
        }
        arrived.push(file.inner_path);
    }
    (arrived, unavailable)
}

fn next_child_data_page(
    needed: &mut std::vec::IntoIter<epix_xite::FileEntry>,
) -> Vec<epix_xite::FileEntry> {
    needed.by_ref().take(CHILD_DATA_PAGE_SIZE).collect()
}

async fn fetch_child_data_files(
    xite: &Xite,
    state: &Arc<AppState>,
    address: &str,
    peers: &[PeerAddr],
    needed: Vec<epix_xite::FileEntry>,
) -> Vec<String> {
    let total = needed.len();
    state
        .log(
            "INFO",
            format!("Fetching {total} user-content file(s) for {address}"),
        )
        .await;
    let mut arrived = Vec::new();
    let mut unavailable = UnavailableChildFiles::default();
    let mut needed = needed.into_iter();
    let mut announced = false;
    loop {
        let page = next_child_data_page(&mut needed);
        if page.is_empty() {
            break;
        }
        if !announced {
            state.push_clone_event(
                address,
                serde_json::json!(["file_added", page[0].inner_path.clone()]),
                serde_json::json!({}),
            );
            announced = true;
        }
        let (mut page_arrived, page_unavailable) =
            fetch_child_data_page(xite, state, address, peers, page).await;
        arrived.append(&mut page_arrived);
        for file in page_unavailable {
            unavailable.record(state, address, file).await;
        }
    }
    if unavailable.count > 0 {
        report_unavailable_child_files(state, address, &unavailable).await;
    }
    arrived
}

const CHILD_LIST_PROBES: usize = 8;
type ChildListProbes = tokio::task::JoinSet<(PeerAddr, Option<Vec<(String, f64)>>)>;
type ChildListing = (Option<PeerAddr>, Vec<(String, f64)>);

fn start_child_list_probes(
    peers: &[PeerAddr],
    progress: Option<&Arc<AppState>>,
    address: &str,
) -> ChildListProbes {
    let mut probes = tokio::task::JoinSet::new();
    for peer in peers.iter().take(CHILD_LIST_PROBES).cloned() {
        let state = progress.cloned();
        let address = address.to_string();
        probes.spawn(async move {
            // A probe that can hang (a Tor circuit that neither answers nor
            // errors) must not stall the whole user-content pass; observed
            // live on Android.
            let list = match state {
                Some(state) => tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    fetch_list_modified(&state, &peer, &address),
                )
                .await
                .ok()
                .flatten(),
                None => None,
            };
            (peer, list)
        });
    }
    probes
}

/// A fast peer may have just the root, the directory rules, or yesterday's
/// posts. Briefly collect the other in-flight listings before choosing a
/// source. The timestamps only guide fetching. The normal manifest walk
/// still verifies every child against its parent.
async fn child_manifest_listing(mut probes: ChildListProbes) -> ChildListing {
    use std::collections::HashMap;
    use tokio::time::{timeout_at, Duration, Instant};

    let mut deadline = Instant::now() + Duration::from_secs(20);
    let mut sources = Vec::new();
    // One bit for each of the eight probes that advertised the newest
    // version of a path. Duplicate paths do not eat the aggregate budget.
    const _: () = assert!(CHILD_LIST_PROBES <= u8::BITS as usize);
    let mut latest: HashMap<String, (f64, u8)> = HashMap::new();
    while let Ok(Some(result)) = timeout_at(deadline, probes.join_next()).await {
        let Ok((peer, Some(list))) = result else {
            continue;
        };
        if list.is_empty() {
            continue;
        }
        let source = 1u8 << sources.len();
        sources.push(peer);
        let mut wait = Duration::from_secs(2);
        for (path, modified) in list {
            if !path.ends_with("/content.json") {
                continue;
            }
            if path != "data/users/content.json" {
                wait = Duration::from_millis(500);
            }
            if latest.len() == CHILD_MANIFEST_LIMIT && !latest.contains_key(&path) {
                continue;
            }
            let (newest, holders) = latest.entry(path).or_default();
            if modified > *newest {
                *newest = modified;
                *holders = source;
            } else if modified == *newest {
                *holders |= source;
            }
        }
        deadline = deadline.min(Instant::now() + wait);
    }
    // Keep the warm single-link optimization only if one responder listed
    // every latest child. Disjoint replies need the whole swarm.
    let holders = latest.values().fold(u8::MAX, |common, (_, peers)| common & peers);
    let single = if latest.is_empty() {
        None
    } else {
        sources.get(holders.trailing_zeros() as usize).cloned()
    };
    (single, latest.into_iter().map(|(path, (modified, _))| (path, modified)).collect())
}

/// A peer with just the root and user-content rules must not win the race
/// against a phone holding profiles. After an author appears, briefly collect
/// other replies without waiting out a stalled peer's full dial timeout.
async fn nearby_child_listing(mut probes: ChildListProbes) -> ChildListing {
    use tokio::time::{timeout_at, Duration, Instant};
    // Keep the aggregate within the existing EDX ListSigned entry bound.
    const MAX_ENTRIES: usize = 100_000;
    let mut entries = Vec::new();
    let mut sources = Vec::new();
    let mut deadline = Instant::now() + Duration::from_secs(20);
    while let Ok(Some(reply)) = timeout_at(deadline, probes.join_next()).await {
        let Ok((peer, Some(list))) = reply else {
            continue;
        };
        if list.is_empty() {
            continue;
        }
        if list.iter().any(|(path, _)| {
            path.strip_prefix("data/users/")
                .and_then(|tail| tail.strip_suffix("/content.json"))
                .is_some_and(|author| Address::parse(author).is_ok_and(|a| a.is_account()))
        }) {
            deadline = deadline.min(Instant::now() + Duration::from_millis(500));
        }
        sources.push(peer);
        entries.extend(list.into_iter().take(MAX_ENTRIES - entries.len()));
    }
    // Multiple sources may hold disjoint authors. Let the manifest walk
    // use the swarm instead of pinning every path to a single responder.
    let single = if sources.len() == 1 {
        sources.pop()
    } else {
        None
    };
    (single, entries)
}

async fn user_content_sources(
    mut nearby: Vec<PeerAddr>,
    registered: Vec<PeerAddr>,
    probe: impl Fn(&[PeerAddr]) -> ChildListProbes,
    fallback: impl std::future::Future<Output = Vec<PeerAddr>>,
) -> (Vec<PeerAddr>, Option<ChildListing>) {
    if nearby.is_empty() {
        let mut peers = if registered.is_empty() {
            fallback.await
        } else {
            registered
        };
        peers.truncate(20);
        return (peers, None);
    }
    let has_registry = !registered.is_empty();
    for peer in registered {
        if !nearby.contains(&peer) {
            nearby.push(peer);
        }
    }
    nearby.truncate(20);
    let listing = nearby_child_listing(probe(&nearby)).await;
    if has_registry || !listing.1.is_empty() {
        return (nearby, Some(listing));
    }
    // Announcements identify nearby nodes, not holders of this xite. If
    // none served a listing, retain the ordinary discovery fallback and
    // spend only the probe slots left over from the nearby attempt.
    let mut peers = fallback.await;
    peers.retain(|peer| !nearby.contains(peer));
    peers.truncate(20usize.saturating_sub(nearby.len()));
    let remaining = CHILD_LIST_PROBES.saturating_sub(nearby.len());
    let probes = probe(&peers[..remaining.min(peers.len())]);
    (peers, Some(child_manifest_listing(probes).await))
}

fn merge_child_manifest_listing(
    paths: &mut std::collections::HashMap<String, f64>,
    list: Vec<(String, f64)>,
) {
    for (path, modified) in list {
        if !path.ends_with("content.json") || path == "content.json" {
            continue;
        }
        let current = paths.entry(path).or_insert(0.0);
        if modified > *current {
            *current = modified;
        }
    }
}

async fn discover_child_manifest_paths(
    xite: &Xite,
    peers: &[PeerAddr],
    progress: Option<&Arc<AppState>>,
    address: &str,
    t0: std::time::Instant,
    listing: Option<ChildListing>,
) -> (std::collections::HashMap<String, f64>, Option<PeerAddr>) {
    let mut paths: std::collections::HashMap<String, f64> = xite
        .includes()
        .into_iter()
        .map(|path| (path, 0.0))
        .collect();
    for path in walk_disk_content_json(xite.storage().root()) {
        paths.entry(path).or_insert(0.0);
    }
    let (live_peer, list) = match listing {
        Some(list) => list,
        None => {
            child_manifest_listing(start_child_list_probes(peers, progress, address)).await
        }
    };
    merge_child_manifest_listing(&mut paths, list);
    // A signed optional page is resolved by fileNeed or a bulk opt-in.
    // A peer listing must not force it into a cold clone.
    if let Some(root) = &xite.content {
        paths.retain(|path, _| !epix_ui::state::is_optional_page(root, path));
    }
    trace_clone!(t0, "listModified race done, {} path(s) known", paths.len());
    (paths, live_peer)
}

fn prioritize_child_peer(peers: &[PeerAddr], live_peer: Option<&PeerAddr>) -> Vec<PeerAddr> {
    let mut prioritized = peers.to_vec();
    let Some(live_peer) = live_peer else {
        return prioritized;
    };
    let Some(position) = prioritized
        .iter()
        .position(|peer| peer.to_string() == live_peer.to_string())
    else {
        return prioritized;
    };
    let peer = prioritized.remove(position);
    prioritized.insert(0, peer);
    prioritized
}

fn order_child_manifest_paths(
    paths: std::collections::HashMap<String, f64>,
    feed_order: Option<epix_blob::policy::FeedOrder>,
) -> Vec<(String, f64)> {
    let mut ordered: Vec<_> = paths.into_iter().collect();
    if let Some(order) = feed_order {
        ordered.sort_by(|left, right| {
            if order.newest_first() {
                right.1.total_cmp(&left.1)
            } else {
                left.1.total_cmp(&right.1)
            }
        });
    }
    ordered.sort_by_key(|(path, _)| path.matches('/').count());
    ordered
}

async fn prewarm_child_signers(ordered: &[(String, f64)], t0: std::time::Instant) {
    let mut warm = tokio::task::JoinSet::new();
    for (path, _) in ordered {
        let Some(name) = user_dir_name(path) else {
            continue;
        };
        if !name.contains('.') {
            continue;
        }
        let name = name.to_string();
        warm.spawn(async move {
            let (label, tld) = name.rsplit_once('.').unwrap_or((&name, "epix"));
            epix_chain::xid_signers::resolve(label, tld).await;
        });
    }
    let count = warm.len();
    while warm.join_next().await.is_some() {}
    trace_clone!(t0, "xID signer pre-warm done for {count} user(s)");
}

async fn fetch_changed_child_merges(
    progress: Option<&Arc<AppState>>,
    address: &str,
    arrived: &[String],
    peers: &[PeerAddr],
) {
    let Some(state) = progress else {
        return;
    };
    state.fetch_merge_for_changed(address, arrived, peers).await;
}

async fn sync_declared_child_data(
    xite: &Xite,
    progress: Option<&Arc<AppState>>,
    address: &str,
    peers: &[PeerAddr],
    mut child_files: Vec<epix_xite::FileEntry>,
    mut arrived: Vec<String>,
) -> Vec<String> {
    use std::collections::HashSet;

    let mut unique = HashSet::new();
    child_files.retain(|file| unique.insert(file.inner_path.clone()));
    let Some(state) = progress else {
        return arrived;
    };
    // Legacy files a recent pass could not get are left to the slow tick:
    // with only those outstanding there is no fetch, no warning and no
    // `file_added` event for this pass.
    let needed = child_files
        .into_iter()
        .filter(|file| !xite.storage().verify(&file.inner_path, &file.sha512))
        .filter(|file| !state.legacy_deferred(address, &file.inner_path, &file.sha512))
        .collect::<Vec<_>>();
    if needed.is_empty() {
        return arrived;
    }
    let mut data_arrived = fetch_child_data_files(xite, state, address, peers, needed).await;
    arrived.append(&mut data_arrived);
    arrived
}

/// Download every included / per-user content.json (and the data files they
/// declare) for a user_contents xite, parent-first so each verifies against
/// its parent's rules. Returns the bytes downloaded and the inner paths of
/// the files that arrived from peers (for `file_done` events after the db
/// rebuild).
async fn sync_included_content(
    xite: &mut Xite,
    peers: &[PeerAddr],
    progress: Option<&Arc<AppState>>,
    address: &str,
    t0: std::time::Instant,
    listing: Option<ChildListing>,
) -> (u64, Vec<String>) {
    let feed_order = xite
        .content
        .as_ref()
        .and_then(|content| epix_blob::policy::OrderPolicy::from_content(content).feed_order);
    let (paths, live_peer) =
        discover_child_manifest_paths(xite, peers, progress, address, t0, listing).await;
    if paths.is_empty() {
        return (0, Vec::new());
    }
    let swarm = prioritize_child_peer(peers, live_peer.as_ref());
    let ordered = order_child_manifest_paths(paths, feed_order);
    // A warm listing peer can serve a small manifest walk on one link.
    // Payloads may live elsewhere, even when that walk succeeds. Give those
    // batches the whole ranked peer set so EDX can try other holders within
    // this sync pass.
    const SWARM_FANOUT_CHILDREN: usize = 40;
    let single_live = live_peer.is_some() && ordered.len() <= SWARM_FANOUT_CHILDREN;
    let manifest_peers = match &live_peer {
        Some(peer) if single_live => std::slice::from_ref(peer),
        _ => {
            if live_peer.is_some() {
                trace_clone!(
                    t0,
                    "{} children, fanning out over {} swarm peer(s)",
                    ordered.len(),
                    swarm.len()
                );
            }
            &swarm
        }
    };
    prewarm_child_signers(&ordered, t0).await;

    // While the levels run, inbound pushes for this xite's children defer
    // instead of fetching inline (see active_child_syncs): a push holding a
    // child's manifest guard across a slow pull would stall the level pass.
    let _sync = match progress {
        Some(state) => Some(state.begin_child_sync(address).await),
        None => None,
    };
    let (child_files, arrived, deferred) =
        sync_child_manifest_levels(
            xite, manifest_peers, progress, address, ordered.clone(), t0, ChildScope::All,
        ).await;
    let (mut child_files, arrived, deferred) = if arrived.is_empty()
        && deferred == 0
        && child_files.is_empty()
        && single_live
        && swarm.len() > 1
    {
        trace_clone!(t0, "live-peer pass served nothing, retrying over the swarm");
        sync_child_manifest_levels(xite, &swarm, progress, address, ordered, t0, ChildScope::All).await
    } else {
        (child_files, arrived, deferred)
    };
    trace_clone!(t0, "all levels done, {} manifest(s) arrived, {deferred} staged", arrived.len());
    // The levels above cover only the manifests the peer listed, so a
    // committed child's missing or mismatched file is retried only when some
    // peer happens to list that child. Re-check the manifests already on
    // disk and queue what does not match (see `stale_verified_child_files`).
    if let Some(state) = progress {
        let stale = state.stale_verified_child_files(address).await;
        if !stale.is_empty() {
            trace_clone!(t0, "{} stale/missing declared file(s) re-queued from disk", stale.len());
            child_files.extend(stale);
        }
    }
    // The merge sweep is best-effort freshness, not correctness: committed
    // children's merge files ride the declared-data batch below, deferred
    // children carry their merge payloads into the promote, and the periodic
    // anti-entropy pass (resync_merge_files) unions records on its own
    // schedule. When manifests just arrived, the sweep re-fetches what this
    // pass already carries - and its union fetch can hang (observed live:
    // 10 seconds of a 26 second clone burned on a sweep that delivered
    // nothing). Run it only on quiet passes, still bounded.
    if arrived.is_empty() && deferred == 0 {
        if tokio::time::timeout(
            std::time::Duration::from_secs(10),
            fetch_changed_child_merges(progress, address, &arrived, &swarm),
        )
        .await
        .is_err()
        {
            trace_clone!(t0, "merge sweep timed out, continuing");
        } else {
            trace_clone!(t0, "merge sweep done");
        }
    } else {
        trace_clone!(t0, "merge sweep skipped, {} fresh manifest(s)", arrived.len() + deferred);
    }
    // A slow repair of an older file must not delay fresh authors.
    let (arrived, ()) = tokio::join!(
        sync_declared_child_data(xite, progress, address, &swarm, child_files, arrived),
        sync_deferred_children(progress, address, &swarm, t0),
    );
    if let Some(state) = progress {
        state.clear_bad_files(address, &arrived).await;
        let pruned = state.prune_verified_bad_files(address).await;
        if !pruned.is_empty() {
            trace_clone!(t0, "{} bad-file counter(s) pruned: files verify", pruned.len());
        }
    }
    trace_clone!(t0, "declared data done");
    (0, arrived)
}

async fn sync_deferred_children(
    progress: Option<&Arc<AppState>>,
    address: &str,
    peers: &[PeerAddr],
    t0: std::time::Instant,
) {
    let Some(state) = progress else {
        return;
    };
    trace_clone!(t0, "prefetching deferred children for {address}");
    let count = state.prefetch_deferred_children(address, peers).await;
    trace_clone!(t0, "prefetch finished for {address}, {count} requested");
    state.promote_deferred_children(address).await;
    trace_clone!(t0, "deferred children promoted for {address}");
}

/// Every non-root `content.json` under `root` (per-user / included content
/// already on disk), as inner paths.
fn walk_disk_content_json(root: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(std::ffi::OsStr::to_str) == Some("content.json") {
                if let Ok(rel) = path.strip_prefix(root) {
                    let rel = rel.to_string_lossy().replace('\\', "/");
                    if rel != "content.json" {
                        out.push(rel);
                    }
                }
            }
        }
    }
    out
}

/// The user-directory name in `data/users/<name>/content.json`, if the path has
/// that shape (else `None`).
fn user_dir_name(inner_path: &str) -> Option<&str> {
    let parts: Vec<&str> = inner_path.split('/').collect();
    if parts.len() >= 3 && parts[0] == "data" && parts[1] == "users" {
        Some(parts[2])
    } else {
        None
    }
}

/// Resolve every xID name that verifying `inner_path` may need to its
/// chain-linked identity records (the user directory's own name plus any
/// chain-delegated cert name on the child), reporting whether any of them
/// could not be ASKED about (as opposed to answered).
///
/// The first bool is true when at least one lookup failed non-authoritatively
/// - a chain outage, a Tor hiccup mid-sync, a hostile proof. The caller must
/// then withhold its verdict instead of verifying against a map it knows is
/// incomplete: doing that turns a temporary outage into
/// "xID name 'x' not found on chain" and rejects the user permanently, even
/// though the name is registered with active identities.
///
/// The second bool is true when at least one answer came from the DURABLE
/// cache (chain unreachable, entry proven in an earlier session): verdicts
/// built on it stand but are provisional - the caller marks the xite so the
/// retry re-proves them live.
async fn resolve_user_signers(
    parent: &serde_json::Value,
    inner_path: &str,
    child: Option<&serde_json::Value>,
) -> (epix_content::XidMap, bool, bool) {
    let mut names = epix_content::verify::content_xid_names(parent, inner_path);
    // A chain-delegated cert on the child itself must resolve too, so the
    // cert check can match its signer against the name's linked identities.
    if let Some(child) = child {
        names.extend(epix_content::verify::chain_cert_xid_name(parent, child));
    }
    let mut map = epix_content::XidMap::new();
    let mut deferred = false;
    let mut stale = false;
    for name in names {
        let (label, tld) = name.rsplit_once('.').unwrap_or((name.as_str(), "epix"));
        match epix_chain::xid_signers::resolve_identities_or_cached(label, tld).await {
            Ok((identities, from_cache)) => {
                stale |= from_cache;
                if !identities.is_empty() {
                    map.insert(name, chain_xid_identities(identities));
                }
                // Empty and live: the chain answered - no identities linked.
            }
            Err(error) if error.is_authoritative() => {}
            Err(_) => deferred = true,
        }
    }
    (map, deferred, stale)
}

/// The chain's identity records in the shape verification consumes.
fn chain_xid_identities(identities: Vec<epix_chain::Identity>) -> Vec<epix_content::XidIdentity> {
    identities
        .into_iter()
        .map(|identity| epix_content::XidIdentity {
            address: identity.address,
            active: identity.active,
            revoked_at_time: identity.revoked_at_time,
        })
        .collect()
}

/// Ask a peer for its signed files changed since 0 (EDX `ListSigned`): the
/// inner_paths of every content.json it serves, including per-user ones.
/// `None` when the peer could not be reached or served no list.
async fn fetch_list_modified(
    state: &Arc<AppState>,
    peer: &PeerAddr,
    address: &str,
) -> Option<Vec<(String, f64)>> {
    let entries = state.edx_list_signed(peer.clone(), address, 0).await?.ok()??;
    Some(entries.into_iter().map(|(path, modified, _size)| (path, modified as f64)).collect())
}

/// One bounded attempt to pull content.json from a peer (phase 1 of a clone).
/// [`fetch_content`] that hands its peer back with the result, so the
/// content.json race can free that peer's network-class slot when it settles.
async fn race_content(
    peer: PeerAddr,
    address: String,
    state: Option<Arc<AppState>>,
) -> (PeerAddr, Option<Vec<u8>>) {
    let bytes = fetch_content(peer.clone(), address, state).await;
    (peer, bytes)
}

async fn fetch_content(
    peer: PeerAddr,
    address: String,
    state: Option<Arc<AppState>>,
) -> Option<Vec<u8>> {
    // Overlay-aware budget: an Ip peer is dialed through an exit circuit in
    // Tor-always mode, so the clearnet 10s cut off every attempt before the
    // circuit finished building and the clone never got content.json.
    // connect_timeout() already folds in route_all_via_overlay.
    let budget = peer.connect_timeout();
    // EDX manifest channel: GetSigned returns the signed content.json over an
    // EDX link, and works for ANY xite (the signed bytes are served independent
    // of per-file `b3`). With no state there is no fetcher, so nothing to do.
    let state = state?;
    match tokio::time::timeout(budget, state.edx_fetch_signed(peer, &address, "content.json")).await
    {
        Ok(Some(Ok(Some(bytes)))) => Some(bytes),
        _ => None,
    }
}

/// The on-demand resolver the browser proxy path uses: given a `.epix` host not
/// yet served, resolve it on-chain, clone it, and add it as a served xite keyed
/// by its bech32 address (the name is display metadata), so typing any
/// `talk.epix` opens it live.
/// One running on-demand clone: when it started (for staleness), its task
/// handle (so a stale one can be killed), and its token (see
/// `in_flight_token`).
struct InflightClone {
    token: u64,
    started: std::time::Instant,
    abort: Option<tokio::task::AbortHandle>,
}

/// A clone that has held its slot this long without ever registering the
/// xite is treated as wedged: it is aborted and a fresh attempt takes over.
/// A healthy clone registers within seconds (the entry is created before any
/// network work), so only a stuck task or one whose xite was deleted out
/// from under it can trip this.
const STALE_CLONE_STEAL: std::time::Duration = std::time::Duration::from_secs(90);

struct OnDemand {
    state: Arc<AppState>,
    data_root: PathBuf,
    trackers: Vec<epix_xite::Tracker>,
    /// Fixed startup policy. When true, only xites already complete on disk
    /// may be opened. Resolution, announce, dialing, and resume work all fail
    /// closed without touching the network.
    network_disabled: bool,
    /// Self-handle so `ensure` can detach the clone onto its own task: the
    /// caller is an HTTP request future, and a browser that gives up on the
    /// blocked request must not cancel the clone mid-download.
    me: std::sync::Weak<OnDemand>,
    /// Clones currently running, so concurrent requests coalesce - and so a
    /// wedged one can be recognized and replaced instead of squatting its
    /// address forever (the delete-then-redownload hang: the fresh attempt
    /// waited eternally on a stuck predecessor's slot).
    in_flight: tokio::sync::Mutex<std::collections::HashMap<String, InflightClone>>,
    /// Distinguishes an entry from its replacement after a steal, so a stuck
    /// task that finally dies cannot remove the slot of the clone that took
    /// over from it.
    in_flight_token: std::sync::atomic::AtomicU64,
    user_cursors: user_sync::Cursors,
    /// Whether to wait for Tor at startup on an optional, direct-capable node.
    tor_expected: std::sync::atomic::AtomicBool,
    /// Private routing. Clones can use Tor or I2P. Chain RPC needs Tor.
    tor_always: std::sync::atomic::AtomicBool,
    /// Hosts whose name is being resolved right now (before an address is
    /// known, so `in_flight` cannot key them). The wrapper, its inner-file
    /// gate, and a reload can all ask for the same name while it waits on
    /// trust or the network: one of them does the work, the rest wait.
    resolving: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    /// Wakes the launch-name verifier (trust anchored, network back).
    verifier_wake: tokio::sync::Notify,
}

/// Holds a host's slot in [`OnDemand::resolving`]; releases it on drop, so an
/// aborted resolve cannot squat the name.
struct ResolveSlot {
    set: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    host: String,
}

impl Drop for ResolveSlot {
    fn drop(&mut self) {
        if let Ok(mut set) = self.set.lock() {
            set.remove(&self.host);
        }
    }
}

/// How long an on-demand resolve keeps trying before its caller gives up.
/// The status it publishes stays on screen either way; a Retry or a network
/// change starts a fresh attempt.
const RESOLVE_BUDGET: std::time::Duration = std::time::Duration::from_secs(10 * 60);

#[async_trait::async_trait]
impl epix_ui::OnDemandResolver for OnDemand {
    async fn ensure(&self, host: &str) -> Result<(), String> {
        // Served already? (name -> address via display metadata / resolve cache)
        // A registered xite whose core files are still missing (an interrupted
        // clone - the periodic resync only fetches files when a NEWER
        // content.json shows up, so it never heals one) falls through and
        // resumes its download. Never for owned xites: their local edits must
        // not be overwritten with the signed versions from peers.
        let key = self.state.canonical_key(host).await;
        if self.state.xite_update_phase(&key) == Some("deleting") {
            return Err("xite is being deleted".into());
        }
        if self.state.has_xite(&key).await
            && (self.state.xite_owned(&key).await || self.state.xite_core_complete(&key).await)
        {
            return Ok(());
        }
        // Preserve the complete local-entry fast path, including old serving
        // keys. Only an actual resolve uses the normalized host spelling.
        let normalized = normalize_resolve_target(host);
        let host = normalized.as_str();
        let key = self.state.canonical_key(host).await;
        if self.network_disabled {
            self.state.set_clone_status(&key, "paused", Some("offline_policy"), None);
            self.state
                .resolve_status_set(host, "failed", Some("offline_policy"), None)
                .await;
            return Err(format!(
                "offline mode cannot resolve or fetch incomplete site {host}"
            ));
        }
        if self.state.clone_retry_deadline(&key).is_some_and(|at| at > now_secs() as i64) {
            // Repeated iframe requests observe the existing attempt's wait.
            // Only networkRetry/new peers explicitly clear this deadline.
            return Ok(());
        }
        // One resolve per host at a time; later askers wait for its outcome.
        let Some(slot) = self.claim_resolve_slot(host) else {
            return self.wait_for_resolve(host).await;
        };
        let resolved = self.resolve_with_status(host).await;
        drop(slot);
        let Resolved { address, verified } = resolved?;
        // The homepage's name just resolved: record what it points to, and
        // whether the chain said so, for serverInfo and the verifier.
        if self.state.homepage().await.as_deref().is_some_and(|name| name.eq_ignore_ascii_case(host)) {
            self.state.set_launch_status(host, Some(&address), verified).await;
        }
        // Coalesce concurrent clones on the RESOLVED address: the first does
        // the work, the rest wait briefly for it to land. Keying on the raw
        // host string let a clone opened as `name.epix` and one opened as its
        // epix1… address run twice in parallel, interleaving two independent
        // progress streams on the loading screen - the N/M file counter
        // visibly bounced and each stream's completion reset the bar.
        let served = self.state.has_xite(&address).await;
        let Some(token) = self.claim_clone_slot(&address, served).await else {
            // A live clone is working on it (it registers the xite within
            // seconds, and re-registration after a delete restarts the clock
            // via a fresh entry): coalesce.
            return self.wait_for_inflight(&address).await;
        };
        // Run the clone on its OWN task. This future belongs to the HTTP
        // request that hit the missing xite; a browser that times out or
        // retries that request drops the future, and an inline clone died
        // with it mid-download (leaving the in-flight entry stuck, so every
        // later attempt waited on a corpse). Detached, the clone always runs
        // to completion and clears its slot; this caller just waits for the
        // xite to register, which is safe to cancel.
        let Some(this) = self.me.upgrade() else {
            self.in_flight.lock().await.remove(&address);
            return Err("node is shutting down".into());
        };
        let spawn_host = host.to_string();
        let spawn_address = address.clone();
        let handle = tokio::spawn(async move {
            let result = this.do_ensure(&spawn_host, &spawn_address, verified).await;
            if let Err(error) = result {
                this.state
                    .log(
                        "WARNING",
                        format!("On-demand clone of {spawn_host} failed: {error}"),
                    )
                    .await;
            }
            // Only clear OUR slot: a stolen entry belongs to the replacement.
            let mut inflight = this.in_flight.lock().await;
            if inflight.get(&spawn_address).is_some_and(|entry| entry.token == token) {
                inflight.remove(&spawn_address);
            }
        });
        {
            let mut inflight = self.in_flight.lock().await;
            match inflight.get_mut(&address) {
                Some(entry) if entry.token == token => entry.abort = Some(handle.abort_handle()),
                _ => handle.abort(),
            }
        }
        self.wait_for_inflight(&address).await
    }

    fn is_resolving(&self, host: &str) -> bool {
        let host = normalize_resolve_target(host);
        self.resolving.lock().map(|hosts| hosts.contains(&host)).unwrap_or(true)
    }

    async fn cancel(&self, address: &str) {
        let mut inflight = self.in_flight.lock().await;
        if let Some(entry) = inflight.remove(address) {
            if let Some(abort) = entry.abort {
                abort.abort();
                while !abort.is_finished() {
                    tokio::task::yield_now().await;
                }
            }
        }
        self.state.end_clone(address);
    }

    async fn resolve(&self, host: &str) -> Option<epix_ui::ResolvedHost> {
        let resolved = if self.network_disabled {
            self.resolve_host_cached_only(host).await
        } else {
            self.resolve_host(host).await.ok()
        }?;
        Some(epix_ui::ResolvedHost { address: resolved.address, verified: resolved.verified })
    }

    async fn resolve_verified_name(&self, host: &str) -> Option<epix_ui::ResolvedHost> {
        if self.network_disabled {
            return None;
        }
        let normalized = normalize_resolve_target(host);
        let host = normalized.as_str();
        let name = host.strip_suffix(".epix")?;
        if name.is_empty()
            || name.len() > 63
            || !name.as_bytes().first()?.is_ascii_alphanumeric()
            || !name.as_bytes().last()?.is_ascii_alphanumeric()
            || !name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
            })
            || epix_core::classify_label(name) != epix_core::LabelClass::Name
        {
            return None;
        }
        // This path only checks a proposed alias. Unlike ordinary serving,
        // it cannot fall back to a saved disk mapping when current verification
        // fails. Reuse the shared resolver's still-current proof cache; any new
        // request enforces trust and the current Tor route before egress.
        let (domain, binding) = epix_chain::shared_resolver()
            .resolve_bound(name, "epix")
            .await.ok()?;
        let address = validated_xite_address(domain.xite_address()?, "verified xID record")
            .ok()?
            .to_string();
        let outcome =
            publish_resolve_cache_bound(&self.data_root, host, &address, binding.as_ref()).ok()?;
        if outcome != ResolveCacheWriteOutcome::Published {
            return None;
        }
        // Publication and this read may be separated by a newer checkpoint.
        // Only expose the exact mapping that is still current in the UI cache.
        let (cached, verified) = self.state.resolve_name_verified(host).await?;
        (cached == address && verified).then_some(epix_ui::ResolvedHost {
            address,
            verified: true,
        })
    }

    async fn reverse_xite(&self, address: &str) -> Option<String> {
        if self.network_disabled || Address::parse(address.to_string()).is_err() {
            return None;
        }
        let lookup = async {
            let mut tried = Vec::new();
            // Bound proof work as well as pagination. Exclusions apply only
            // to this attempt, so a transient forward failure is not cached.
            while tried.len() < 64 {
                let candidates = epix_chain::shared_resolver()
                    .xite_name_candidates_excluding(address, &tried)
                    .await
                    .ok()?;
                if candidates.is_empty() {
                    break;
                }
                for name in candidates {
                    if self.resolve_verified_name(&name)
                        .await
                        .is_some_and(|resolved| resolved.verified && resolved.address == address)
                    {
                        return Some(name);
                    }
                    tried.push(name);
                }
            }
            None
        };
        tokio::time::timeout(std::time::Duration::from_secs(40), lookup)
            .await
            .ok()
            .flatten()
    }

    fn network_changed(&self) {
        let Some(this) = self.me.upgrade() else { return };
        // Anything parked on the network or the registry goes again now
        // instead of waiting out its backoff: the resolve loops and the trust
        // wait listen on the light client's wake, the verifier on its own.
        this.verifier_wake.notify_one();
        tokio::spawn(async move {
            for host in this.state.parked_resolve_hosts().await {
                let state = this.state.clone();
                tokio::spawn(async move {
                    state.ensure_xite(&host).await;
                });
            }
        });
    }
}

/// A name-to-address answer from the on-demand resolver.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Resolved {
    address: String,
    /// False for a saved mapping the chain has not confirmed this session: it
    /// serves a xite already on this node and never drives a clone.
    verified: bool,
}

impl OnDemand {
    /// Resolve without any chain access: raw addresses pass through, cached
    /// names use their verified mapping (fresh or stale), and an unverified
    /// (superseded) mapping only when the xite is already registered.
    async fn resolve_host_cached_only(&self, host: &str) -> Option<Resolved> {
        let normalized = normalize_resolve_target(host);
        let host = normalized.as_str();
        let (name, tld) = host.rsplit_once('.').unwrap_or((host, "epix"));
        match epix_core::classify_label(name) {
            epix_core::LabelClass::Address => {
                Some(Resolved { address: name.to_string(), verified: true })
            }
            epix_core::LabelClass::AddressShaped => None,
            epix_core::LabelClass::Name => {
                let cached = validated_cached_resolution(&self.data_root, &format!("{name}.{tld}"))?;
                if cached.verified || self.state.has_xite(&cached.address).await {
                    Some(Resolved { address: cached.address, verified: cached.verified })
                } else {
                    None
                }
            }
        }
    }

    /// Resolve `host` (a `.epix` name or an `epix1…` address) to a xite
    /// address: the on-disk cache first, the chain on a miss or expiry, and
    /// the saved mapping when the chain does not answer. A successful chain
    /// lookup is written back to the cache. Never clones.
    async fn resolve_host(&self, host: &str) -> Result<Resolved, ResolveError> {
        let normalized = normalize_resolve_target(host);
        let host = normalized.as_str();
        let (name, tld) = host.rsplit_once('.').unwrap_or((host, "epix"));
        // Every label classifies against the address space, including dotless
        // inputs. Short `epix1…` branding names remain names; checksum-valid
        // addresses pass through; address-shaped bad checksums fail closed.
        match epix_core::classify_label(name) {
            epix_core::LabelClass::Address => {
                return Ok(Resolved { address: name.to_string(), verified: true });
            }
            epix_core::LabelClass::AddressShaped => {
                return Err(ResolveError::MistypedAddress(address_shaped_target_error(name, tld)));
            }
            epix_core::LabelClass::Name => {}
        }
        let full = format!("{name}.{tld}");
        let cached = validated_cached_resolution(&self.data_root, &full);
        if let Some(cached) = &cached {
            if cached.verified && cached.fresh {
                return Ok(Resolved { address: cached.address.clone(), verified: true });
            }
        }
        match try_resolve_on_chain_bound(name, tld).await {
            Ok((address, binding)) => {
                // The chain proved a name: refused proofs are over.
                REFUSED_PROOFS_CLOCK_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
                write_resolve_cache_bound(&self.data_root, &full, &address, binding.as_ref());
                Ok(Resolved { address, verified: true })
            }
            Err(error) => match cached {
                // Stale but verified: the mapping keeps serving, like before.
                Some(cached) if cached.verified => {
                    Ok(Resolved { address: cached.address, verified: true })
                }
                // Superseded: only for a xite that is already here.
                Some(cached) if self.state.has_xite(&cached.address).await => {
                    Ok(Resolved { address: cached.address, verified: false })
                }
                _ => Err(error),
            },
        }
    }
}

/// Whether resolving `host` must reach the chain: a `.epix` name (not a raw
/// `epix1…` address) with no VERIFIED cache entry. A verified entry, fresh or
/// stale, serves without the chain (a stale one is refreshed when the chain
/// answers and kept when it does not); a superseded or missing entry needs
/// the chain, so in Always mode the resolve waits for Tor first.
fn needs_chain_resolve(data_root: &std::path::Path, host: &str) -> bool {
    let (name, tld) = host.rsplit_once('.').unwrap_or((host, "epix"));
    // Only a real NAME can hit the chain. Valid addresses resolve to themselves
    // and address-shaped bad checksums are rejected without egress.
    if epix_core::classify_label(name) != epix_core::LabelClass::Name {
        return false;
    }
    !validated_cached_resolution(data_root, &format!("{name}.{tld}"))
        .is_some_and(|cached| cached.verified)
}

#[async_trait::async_trait]
impl epix_ui::ContentSyncer for OnDemand {
    async fn sync_user_directories(&self, address: &str, users: &[String]) -> Result<(), String> {
        self.pull_users(address, users).await
    }

    async fn sync_user_content(&self, address: &str) -> (u64, Vec<String>) {
        if self.network_disabled {
            return (0, Vec::new());
        }
        let Ok(addr) = validated_xite_address(address, "user-content sync target") else {
            return (0, Vec::new());
        };
        let dir = self.data_root.join("data").join(addr.as_str());
        let mut xite = Xite::new(addr, XiteStorage::new(dir));
        // Only user_contents xites (with includes) have out-of-tree content.
        if !xite.load_content().unwrap_or(false) || xite.includes().is_empty() {
            return (0, Vec::new());
        }
        // Never race a population listing against a selective sync. A root
        // change can briefly leave the loaded and installed policies out of
        // step. Wait for the next pass before switching modes in either direction.
        let opted_in = xite.content.as_ref().is_some_and(epix_content::user_sync::opted_in);
        if self.state.uses_user_sync(address).await {
            if opted_in || self.state.is_xid_directory(address).await {
                self.refresh_users(&mut xite).await;
            }
            return (0, Vec::new());
        }
        if opted_in {
            return (0, Vec::new());
        }
        let nearby = self.state.nearby_profile_candidates(address).await;
        let mut candidates = self.state.update_candidate_peers(address, 20).await;
        if !nearby.is_empty() {
            // Keep local chat discovery scoped to nearby and registered
            // peers. An unconfirmed mesh address or tracker seed must not
            // count as a registered source and suppress discovery fallback.
            let registered = self.state.connectable_peers(address, 20).await;
            candidates.retain(|peer| registered.contains(peer));
        }
        let (peers, listing) = user_content_sources(
            nearby,
            candidates,
            |peers| start_child_list_probes(peers, Some(&self.state), address),
            self.discover_content_peers(address),
        )
        .await;
        if peers.is_empty() {
            return (0, Vec::new());
        }
        sync_included_content(
            &mut xite,
            &peers,
            Some(&self.state),
            address,
            std::time::Instant::now(),
            listing,
        )
        .await
    }
}

impl OnDemand {
    async fn discover_content_peers(&self, address: &str) -> Vec<PeerAddr> {
        let trackers = self.state.all_trackers(&self.trackers).await;
        let peers = self.state.announce_to_trackers(address, &trackers).await;
        if peers.is_empty() {
            self.state.find_peers_dht(address).await
        } else {
            peers
        }
    }

    /// Claim the in-flight slot for `address`, stealing it from a wedged
    /// predecessor (one that never registered its xite inside
    /// `STALE_CLONE_STEAL`, or whose xite was deleted out from under it -
    /// the delete-then-redownload hang). Returns the claim token, or `None`
    /// when a live clone already owns the slot and the caller should
    /// coalesce onto it.
    async fn claim_clone_slot(&self, address: &str, served: bool) -> Option<u64> {
        let mut inflight = self.in_flight.lock().await;
        if self.state.xite_update_phase(address) == Some("deleting") {
            return None;
        }
        if let Some(entry) = inflight.get(address) {
            if served || entry.started.elapsed() < STALE_CLONE_STEAL {
                return None;
            }
            self.state
                .log(
                    "WARNING",
                    format!(
                        "Replacing a stuck clone of {address} ({}s old)",
                        entry.started.elapsed().as_secs()
                    ),
                )
                .await;
            if let Some(abort) = &entry.abort {
                abort.abort();
            }
            inflight.remove(address);
        }
        let token = self
            .in_flight_token
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        inflight.insert(
            address.to_string(),
            InflightClone {
                token,
                started: std::time::Instant::now(),
                abort: None,
            },
        );
        Some(token)
    }

    /// Wait up to two minutes for a usable route. A clone has a signed
    /// address and can use either private network. A chain lookup (None)
    /// needs the Tor exit route even when I2P peers are already reachable.
    async fn wait_for_route(&self, clone: Option<&str>) -> bool {
        use std::sync::atomic::Ordering;
        if self.network_disabled {
            return false;
        }
        let private = self.tor_always.load(Ordering::Relaxed);
        if !private && !self.tor_expected.load(Ordering::Relaxed) {
            return true;
        }
        let mut last_status = String::new();
        for tick in 0..240 {
            let (up, status) = self.state.tor_status().await;
            if up && (!private || status == "Always") {
                return true;
            }
            if private {
                if let Some(ready) = self.private_route_status(clone, &status, tick).await {
                    return ready;
                }
            } else if let Some(address) = clone {
                // Direct-capable nodes can finish a clone from the LAN
                // while waiting for onion peers on a cold start.
                if self.state.xite_file_exists(address, "content.json").await
                    && self.state.xite_core_complete(address).await
                {
                    return true;
                }
                if status != last_status || tick % 10 == 0 {
                    self.tell_tor(address, "waiting_tor", &status);
                }
                last_status = status;
                if last_status == "Failed" {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        if !private {
            if let Some(address) = clone {
                self.tell_tor(address, "tor_skipped", &last_status);
            }
        }
        !private
    }

    /// Called while Tor is unavailable. A pending route needs another poll.
    async fn private_route_status(&self, clone: Option<&str>, tor: &str, tick: usize) -> Option<bool> {
        let Some(address) = clone else {
            // A chain lookup cannot fall back to I2P.
            return (tor == "Failed").then_some(false);
        };
        // The runtime publishes Starting before launching the router.
        // A Tor failure must not cut that startup short.
        let starting = tor == "Failed"
            && self.state.i2p_status().await["phase"]
                .as_str()
                .is_some_and(|phase| phase.starts_with("Starting"));
        if self.state.dialable_networks().await.i2p {
            return Some(true);
        }
        if tor == "Failed" && !starting {
            return Some(false);
        }
        if tick == 0 {
            self.state.set_clone_status(
                address, "waiting", Some("private_bootstrapping"), None,
            );
        }
        None
    }

    /// Preserve the optional Tor progress events on direct-capable nodes.
    fn tell_tor(&self, address: &str, event: &str, status: &str) {
        self.state.push_clone_event(
            address,
            serde_json::json!([event, status]),
            serde_json::json!({ "tor_status": status }),
        );
    }

    /// Wait for the clone another caller is already running for `address` to
    /// register the xite (or give up).
    async fn wait_for_inflight(&self, address: &str) -> Result<(), String> {
        // The wrapper's inner file request blocks on this while the
        // loading screen shows, so wait as long as a clone can take.
        for _ in 0..600 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            if self.state.has_xite(address).await {
                return Ok(());
            }
            if !self.in_flight.lock().await.contains_key(address) {
                break; // the working clone finished (or failed)
            }
        }
        if self.state.has_xite(address).await {
            return Ok(());
        }
        Err("timed out waiting for a concurrent clone".into())
    }

    /// The clone/resume work behind [`Self::ensure`], which resolved `host`
    /// to `address` (`verified` says whether the chain confirmed that) and
    /// holds the in-flight slot for it.
    async fn do_ensure(&self, host: &str, address: &str, verified: bool) -> Result<(), String> {
        if self.network_disabled {
            return Err(format!(
                "offline mode cannot resolve or fetch incomplete site {host}"
            ));
        }
        let parsed = validated_xite_address(address, "on-demand clone target")?;
        let data_dir = self.data_root.join("data").join(parsed.as_str());
        // Clone when the address isn't served yet, or resume when it is served
        // but its core files are incomplete (an interrupted earlier clone).
        // Owned xites never re-clone: local edits stay.
        let was_registered = self.state.has_xite(address).await;
        // The `.epix` name is display metadata on the address-keyed entry -
        // written only for a chain-verified mapping, so a saved (superseded)
        // mapping never launders itself into the registry as if it were.
        if was_registered && host != address && verified {
            self.state.set_display(address, host).await;
        }
        let resume = was_registered
            && !self.state.xite_owned(address).await
            && !self.state.xite_core_complete(address).await;
        if !was_registered || resume {
            // ContentFilter, on the resolved address: a `.epix` name that maps
            // to a blocked xite must not clone it either.
            if self.state.siteblock_reason(address).await.is_some() {
                return Err(format!("xite {address} is blocked"));
            }
            self.clone_or_resume(host, address, &data_dir, was_registered, verified).await?;
        }
        if host != address && verified {
            self.state.set_display(address, host).await;
        }
        self.state.log("INFO", format!("On-demand cloned {host} -> {address}")).await;
        Ok(())
    }

    /// Claim the resolve slot for `host`, or `None` if another caller holds it.
    fn claim_resolve_slot(&self, host: &str) -> Option<ResolveSlot> {
        let host = normalize_resolve_target(host);
        let mut set = self.resolving.lock().ok()?;
        if !set.insert(host.clone()) {
            return None;
        }
        Some(ResolveSlot { set: self.resolving.clone(), host })
    }

    /// Wait for the resolve (and clone) another caller is running for `host`.
    async fn wait_for_resolve(&self, host: &str) -> Result<(), String> {
        let normalized = normalize_resolve_target(host);
        let host = normalized.as_str();
        for _ in 0..600 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let key = self.state.canonical_key(host).await;
            if key != host && self.state.has_xite(&key).await {
                return Ok(());
            }
            let still_resolving = self.resolving.lock().map(|set| set.contains(host)).unwrap_or(false);
            if !still_resolving && key == host {
                return Err(format!("could not resolve {host}"));
            }
        }
        Err("timed out waiting for a concurrent resolve".into())
    }

    /// Resolve `host` while telling the loading screen what is being waited
    /// on, retrying on everything that is not a verdict: no network, trust
    /// still establishing, a name server that did not answer or answered
    /// nonsense. "Not found" is retried slowly too - it comes from one RPC
    /// answer with no proof behind it. Gives up after [`RESOLVE_BUDGET`]; the
    /// published status stays, and a Retry or a network change starts over.
    async fn resolve_with_status(&self, host: &str) -> Result<Resolved, String> {
        let normalized = normalize_resolve_target(host);
        let host = normalized.as_str();
        let (name, _tld) = host.rsplit_once('.').unwrap_or((host, "epix"));
        let is_name = epix_core::classify_label(name) == epix_core::LabelClass::Name;
        let needs_chain = is_name && needs_chain_resolve(&self.data_root, host);
        self.state.resolve_status_set(host, "resolving", None, None).await;
        if needs_chain {
            if let Some(resolved) = self.saved_mapping_for_registered(host).await {
                return Ok(resolved);
            }
            self.await_tor_for_resolve(host).await?;
            self.await_trust(host).await?;
        }
        self.resolve_until_budget(host, needs_chain).await
    }

    /// A name whose xite is already registered under a saved mapping (the
    /// shipped dashboard on a fresh install, a superseded cache entry) resumes
    /// its download from that address right away: the files are signed by the
    /// address either way, and the launch verifier confirms the name in the
    /// background. Waiting for the registry here would hold the first screen
    /// hostage to the RPCs.
    async fn saved_mapping_for_registered(&self, host: &str) -> Option<Resolved> {
        let (address, verified) = self.state.resolve_name_verified(host).await?;
        if verified || !self.state.has_xite(&address).await {
            return None;
        }
        self.state.resolve_status_resolved(host, &address, false).await;
        Some(Resolved { address, verified: false })
    }

    /// The chain RPC for a deferred name needs a Tor exit in Private mode.
    async fn await_tor_for_resolve(&self, host: &str) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        let (up, mode) = self.state.tor_status().await;
        if !self.tor_always.load(Ordering::Relaxed) || (up && mode == "Always") {
            return Ok(());
        }
        self.state
            .resolve_status_set(host, "failed", Some("tor_required"), None)
            .await;
        if !self.wait_for_route(None).await {
            return Err("Private mode needs Tor to look up this name. Tor is unavailable.".into());
        }
        self.state.resolve_status_set(host, "resolving", None, None).await;
        Ok(())
    }

    /// The resolve attempts themselves, with backoff, until [`RESOLVE_BUDGET`]
    /// runs out. A network change or a newly anchored pin wakes every sleeper.
    async fn resolve_until_budget(
        &self,
        host: &str,
        needs_chain: bool,
    ) -> Result<Resolved, String> {
        let deadline = std::time::Instant::now() + RESOLVE_BUDGET;
        let mut backoff = std::time::Duration::from_secs(2);
        loop {
            self.state.resolve_status_attempt(host).await;
            let error = match self.resolve_host(host).await {
                Ok(resolved) => {
                    self.state
                        .resolve_status_resolved(host, &resolved.address, resolved.verified)
                        .await;
                    return Ok(resolved);
                }
                Err(error) => error,
            };
            let (state, reason, retry) = error.status();
            self.state
                .resolve_status_set(host, state, Some(reason), Some(error.to_string()))
                .await;
            if reason == "trust_unavailable" {
                self.note_refused_proofs().await;
            }
            if !retry || std::time::Instant::now() >= deadline {
                return Err(error.to_string());
            }
            let nap = if reason == "not_found" { std::time::Duration::from_secs(30) } else { backoff };
            tokio::select! {
                _ = tokio::time::sleep(nap) => {}
                _ = epix_chain::light_client_wake().notified() => {}
            }
            backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
            if needs_chain {
                self.await_trust(host).await?;
            }
        }
    }

    /// Name proofs are being refused although a pin is in force. The clock
    /// measurement behind the screen's explanation may be up to an hour old
    /// (the light client's cadence once trusted), so have it taken again,
    /// at most once a minute. And say in the log, once, when a measurement
    /// from a finished attempt of the last minute explains the refusals: a
    /// clock that is ahead establishes trust and then fails every proof as
    /// stale, which used to leave no line at all. An older measurement is
    /// not logged; the retry after the new one is.
    async fn note_refused_proofs(&self) {
        use std::sync::atomic::Ordering;
        if !epix_chain::trust_ready() {
            return;
        }
        let status = epix_chain::lc_status::get();
        let age = (now_secs() as i64).saturating_sub(status.last_attempt_unix);
        // Older than a minute, or stamped before the clock was moved back.
        if !(0..=60).contains(&age) {
            epix_chain::light_client_kick().notify_one();
            return;
        }
        let Some(line) = refused_proofs_clock_log(&status) else {
            return;
        };
        if !REFUSED_PROOFS_CLOCK_WARNED.swap(true, Ordering::Relaxed) {
            self.state.log("WARN", line).await;
        }
    }

    /// Block until the name registry can be trusted (the light client has a
    /// usable pin), publishing what the wait is about: the registry itself,
    /// or the network under it when the last probe reached no name server.
    async fn await_trust(&self, host: &str) -> Result<(), String> {
        if epix_chain::trust_ready() {
            return Ok(());
        }
        kick_light_client_if_idle();
        let started = std::time::Instant::now();
        loop {
            let probe = epix_chain::lc_status::snapshot();
            let reachable = probe.get("sources_reachable").and_then(serde_json::Value::as_u64);
            let total = probe.get("sources_total").and_then(serde_json::Value::as_u64).unwrap_or(0);
            let detail = probe
                .get("last_error")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            if reachable == Some(0) && total > 0 {
                self.state
                    .resolve_status_set(host, "waiting_network", Some("no_network"), detail)
                    .await;
            } else {
                self.state
                    .resolve_status_set(host, "establishing_trust", None, detail)
                    .await;
            }
            if started.elapsed() >= RESOLVE_BUDGET {
                return Err("the Epix name registry could not be verified yet".into());
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                _ = epix_chain::light_client_wake().notified() => {}
            }
            if epix_chain::trust_ready() {
                return Ok(());
            }
        }
    }

    /// Re-check the homepage name against the chain whenever it is being
    /// served from a saved (unverified) mapping, as soon as trust and the
    /// network allow. Only a proven answer changes anything: a different
    /// address moves the name (and clears it off the old xite) and the new
    /// xite downloads on the next open; every error just waits for the next
    /// chance. "Not found" is an error here too - one RPC's word is not proof.
    fn spawn_launch_verifier(self: &Arc<Self>) {
        let this = self.clone();
        tokio::spawn(async move {
            let mut backoff = std::time::Duration::from_secs(5);
            loop {
                let launch = this.state.launch_status().await;
                let (label, tld) = launch.display.rsplit_once('.').unwrap_or((&launch.display, "epix"));
                let pending = !this.network_disabled
                    && launch.address.is_some()
                    && !launch.verified
                    && epix_core::classify_label(label) == epix_core::LabelClass::Name;
                let mut verified_now = false;
                if pending && epix_chain::trust_ready() {
                    let full = format!("{label}.{tld}");
                    match try_resolve_on_chain_bound(label, tld).await {
                        Ok((address, binding)) => {
                            write_resolve_cache_bound(&this.data_root, &full, &address, binding.as_ref());
                            this.adopt_verified_launch(&full, launch.address.as_deref(), &address).await;
                            verified_now = true;
                        }
                        Err(error) => {
                            this.state
                                .log("DEBUG", format!("Homepage name check for {full} deferred: {error}"))
                                .await;
                        }
                    }
                }
                if verified_now || !pending {
                    backoff = std::time::Duration::from_secs(5);
                }
                let nap = if pending && !verified_now { backoff } else { std::time::Duration::from_secs(3600) };
                tokio::select! {
                    _ = tokio::time::sleep(nap) => {}
                    _ = this.verifier_wake.notified() => {}
                    _ = epix_chain::light_client_wake().notified() => {}
                }
                backoff = (backoff * 2).min(std::time::Duration::from_secs(60));
            }
        });
    }

    /// The chain confirmed where the homepage name points.
    async fn adopt_verified_launch(&self, display: &str, current: Option<&str>, address: &str) {
        match current {
            Some(current) if current == address => {
                self.state.set_display(address, display).await;
                self.state.log("INFO", format!("{display} verified: {address}")).await;
            }
            _ => {
                if let Some(current) = current {
                    // The name moved. The old xite stays served under its
                    // address, but it no longer answers to the name.
                    self.state.clear_display(current).await;
                    self.state
                        .log("WARN", format!("{display} now points to {address} (was {current})"))
                        .await;
                    self.state.push_notification(
                        "info",
                        &format!(
                            "{} has been updated to a new version. It will download the \
                             next time you open it.",
                            epix_ui::state::html_escape(display)
                        ),
                        0,
                    );
                }
                if self.state.has_xite(address).await {
                    self.state.set_display(address, display).await;
                }
            }
        }
        self.state.set_launch_status(display, Some(address), true).await;
        grant_dashboard_admin(&self.state, address).await;
    }

    /// Run the actual download for [`Self::do_ensure`]: register the entry,
    /// wait for a peer route, clone with retries, and settle the db/user-content state.
    async fn clone_or_resume(
        &self,
        host: &str,
        address: &str,
        data_dir: &std::path::Path,
        was_registered: bool,
        verified: bool,
    ) -> Result<(), String> {
        if !was_registered {
            // Register the xite empty BEFORE the download (EpixNet's
            // SiteManager.need): siteInfo/dbQuery/permissions are real for the
            // page the moment it renders progressively, peers accumulate on
            // the live entry, and the dashboard shows the row mid-clone.
            self.state
                .add_xite(
                    address,
                    XiteEntry { storage: XiteStorage::new(data_dir), content: None },
                )
                .await;
            if host != address && verified {
                self.state.set_display(address, host).await;
            }
            grant_dashboard_admin(&self.state, address).await;
        }
        // The resolver returns once the entry is registered. Keep the
        // document request attached to this clone during transport startup
        // too, or it can receive a 503 and wait 30s to reload.
        self.state.begin_clone(address);
        if !self.wait_for_route(Some(address)).await {
            self.state.end_clone(address);
            self.state.push_clone_event(
                address,
                serde_json::json!(["file_failed", "index.html"]),
                serde_json::json!({ "reason": "private_unavailable", "peers": 0 }),
            );
            return Err("Private mode needs a working Tor or I2P connection to fetch this Xite.".into());
        }
        // begin_clone already announced discovery unless a route wait
        // replaced it. Resume the same attempt without restarting progress.
        if self.state.clone_status(address)["state"] == "waiting" {
            self.state.set_clone_status(address, "discovering", None, None);
        }
        let cloned = self.clone_with_retries(address, data_dir).await;
        self.state.end_clone(address);
        let (content, bytes, user_files) = match cloned {
            Ok(r) => r,
            Err(e) => {
                // Tell the loading screen why, so it can say "no one is
                // sharing this xite" or "the files could not be downloaded"
                // instead of guessing. Keep the xite registered even on a
                // first-load failure: add_xite already persisted it to
                // sites.json, so it survives a restart and resumes on a later
                // visit (the resume path re-attempts an incomplete clone).
                // Dropping it here used to lose a freshly-added xite whose
                // first load failed - e.g. no peers online yet.
                let peers = self.state.peer_counts(address).await.total;
                let (_, tor_status) = self.state.tor_status().await;
                let reason = if e.contains("verif") {
                    "content_unverified"
                } else if peers == 0 {
                    "no_peers"
                } else {
                    "files_unavailable"
                };
                self.state.push_clone_event(
                    address,
                    serde_json::json!(["file_failed", "index.html"]),
                    serde_json::json!({
                        "reason": reason,
                        "tor_status": tor_status,
                        "peers": peers,
                        "detail": e,
                    }),
                );
                return Err(e);
            }
        };
        self.state.update_content(address, content.clone()).await;
        self.state.set_clone_status(address, "complete", None, None);
        // A resumed clone whose root was already on disk never staged that
        // root, so nothing else marks it downloaded (see `mark_downloaded`).
        self.state.mark_downloaded(address).await;
        self.state.add_transfer(address, bytes, 0).await;
        // Rebuild the db now that the included / per-user data files are on
        // disk, so a user_contents xite's topics/comments are queryable.
        self.state.rebuild_xite_db(address).await;
        // A merged xite (e.g. a Git Epix repo) also feeds its merger's db.
        if content.as_ref().and_then(|c| c.get("merged_type")).is_some() {
            self.state.rebuild_merger_dbs().await;
        }
        self.state.push_xite_info(address).await;
        // file_done per user-content file already fired as each file
        // landed (ingest_file), with the db updated first - the page,
        // served progressively, re-queried and showed each one live.
        //
        // A complete-on-disk core short-circuits the clone WITHOUT the
        // user-content pass - but "core complete" says nothing about the
        // per-user files. An interrupted earlier clone (crash, restart)
        // leaves exactly that state, and waiting for the next resync tick
        // (minutes) shows a working page with an empty forum. Backfill in
        // the background right away; it is one listModified when nothing
        // is missing.
        //
        // Only when the clone brought NO user content: one that did has
        // already pulled those dirs' merge files inline, newest-first as
        // each verified, and repeating the sweep here would refetch every
        // record a second time.
        if user_files.is_empty() {
            let state = self.state.clone();
            let addr = address.to_string();
            let backfill = bytes == 0;
            tokio::spawn(async move {
                if backfill {
                    state.sync_user_content(&addr).await;
                }
                state.resync_merge_files_for(&addr).await;
            });
        }
        Ok(())
    }

    /// Announce and clone, retrying a few times.
    ///
    /// content.json discovery is best-effort per attempt: a single announce
    /// round can return only dead/unreachable peers this second while the
    /// node's background announce loop keeps turning up live seeders. Each
    /// attempt re-announces and re-seeds from the node's grown peer set, so a
    /// thinly seeded xite (the dashboard has few seeders) isn't doomed by one
    /// unlucky round. Cheap when it works: a live peer makes the first try
    /// land. Announces go to the full tracker set (shared +
    /// Beacon-discovered), not just the bootstrap list, so a peer registered
    /// only on a shared tracker (e.g. an onion-only seeder) is discovered.
    async fn clone_with_retries(
        &self,
        address: &str,
        data_dir: &std::path::Path,
    ) -> Result<(Option<serde_json::Value>, u64, Vec<String>), String> {
        const CLONE_ATTEMPTS: usize = 4;
        let trackers = self.state.all_trackers(&self.trackers).await;
        let mut cloned =
            clone_xite_with_progress(address, data_dir, &trackers, Some(&self.state)).await;
        for attempt in 1..CLONE_ATTEMPTS {
            if cloned.is_ok() {
                break;
            }
            self.state
                .log(
                    "INFO",
                    format!(
                        "content.json fetch failed for {address}; \
                         retry {attempt}/{} after finding more peers",
                        CLONE_ATTEMPTS - 1
                    ),
                )
                .await;
            let reason = if self.state.peer_counts(address).await.total == 0 {
                "no_peers"
            } else { "files_unavailable" };
            self.state.set_clone_status(address, "waiting", Some(reason), Some(now_secs() as i64 + 8));
            let wake = self.state.clone_retry_notify(address);
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(8)) => {},
                _ = wake.notified() => {},
            }
            self.state.advance_clone_attempt(address);
            // New trackers may have been learned while this attempt waited.
            let trackers = self.state.all_trackers(&self.trackers).await;
            cloned =
                clone_xite_with_progress(address, data_dir, &trackers, Some(&self.state)).await;
        }
        cloned
    }
}

/// Read the xID finality pin without silently treating an arbitrary I/O error as
/// "not installed". A missing pin is accepted only through the explicit,
/// pre-upgrade compatibility switch passed by the caller.
fn read_xid_finality_pin(pin_path: &std::path::Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(pin_path) {
        Ok(bytes) => Ok(Some(bytes)),
        // No local pin is the NORMAL fresh-install state: the light client
        // network-quorum-bootstraps trust on its own. A pin file remains
        // supported as an explicit trusted anchor (stronger splice).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "cannot read xID finality pin {}: {e}. Refusing to downgrade to RPC-trusted resolution.",
            pin_path.display()
        )),
    }
}

#[derive(Clone, Debug)]
enum XidFinalityBoot {
    Verified {
        validator_count: usize,
        restored_height: Option<u64>,
    },
    /// No operator pin, but the light client's persisted pin from a previous
    /// run re-anchored trust at boot with no network.
    RestoredFromLightClient {
        validator_count: usize,
        restored_height: Option<u64>,
    },
    /// The operator pin, which the light client has since verified forward:
    /// trust resumes from the newer pin it recorded as descending from it,
    /// the pin the checkpoint is bound to.
    AdvancedFromPin {
        validator_count: usize,
        pin_height: u64,
        advanced_height: u64,
        restored_height: Option<u64>,
    },
    /// No local pin: verification is ON and fails closed until the light
    /// client establishes trust from network-quorum agreement (seconds after
    /// the first successful chain contact). `restore_warning` carries why a
    /// persisted light-client pin could not be restored, for the boot log.
    NetworkBootstrap { restore_warning: Option<String> },
    InsecureLegacy,
}

/// Install xID finality before any launch-name cache or RPC lookup is allowed.
/// Keeping this in `boot`, rather than `serve`, closes the cold-start window in
/// which an unverified mapping could choose the xite the node serves.
fn initialize_xid_finality(data_root: &std::path::Path) -> Result<XidFinalityBoot, String> {
    let pin_path = data_root.join("xid_pin.json");
    let allow_insecure_legacy =
        std::env::var_os(ALLOW_INSECURE_XID_LEGACY_ENV).is_some_and(|value| value == "1");
    match read_xid_finality_pin(&pin_path)? {
        Some(bytes) => {
            let validator_count = epix_chain::install_finality_pin(&bytes).map_err(|e| {
                format!(
                    "xID finality pin {} is present but invalid: {e}. Refusing to start with finality verification disabled; replace it with a trusted pin (or delete it to network-bootstrap).",
                    pin_path.display()
                )
            })?;
            let operator = epix_chain::pinned_validators()
                .ok_or("xID finality pin vanished right after it was installed")?;
            let operator_root = epix_chain::finality_pin_fingerprint(&operator);
            let checkpoint_path = data_root.join("xid_finality_checkpoint.json");
            match epix_chain::configure_finality_checkpoint(&checkpoint_path) {
                Ok(restored) => {
                    epix_chain::set_finality_pin_anchor(Some(operator_root));
                    Ok(XidFinalityBoot::Verified {
                        validator_count,
                        restored_height: restored.map(|checkpoint| checkpoint.height),
                    })
                }
                Err(error) => {
                    // Once the light client advanced, the checkpoint is bound
                    // to its newer pin. Trust resumes from that pin, as a run
                    // without the operator pin resumes from it, only when the
                    // light client recorded it as verified forward from
                    // exactly this pin AND the checkpoint is already bound to
                    // exactly it (the light client rebinds the checkpoint
                    // before it records a pin). The record alone is public
                    // data, so the pin never supersedes the checkpoint here.
                    // Anything else fails closed, as before.
                    let auto_pin_path = data_root.join("xid_lc_pin.json");
                    let advanced = read_xid_finality_pin(&auto_pin_path)
                        .ok()
                        .flatten()
                        .and_then(|bytes| {
                            epix_chain::operator_pin_successor(&operator, &bytes).ok()
                        });
                    let Some(advanced) = advanced else {
                        return Err(format!(
                            "xID finality checkpoint {} could not be restored: {error}. If the \
                             light client advanced from another trust root, delete xid_pin.json \
                             to continue from the light client's verified pin, or delete \
                             xid_lc_pin.json and xid_finality_checkpoint.json to start over \
                             from xid_pin.json.",
                            checkpoint_path.display()
                        ));
                    };
                    let pin_height = operator.pinned_at_height;
                    let advanced_height = advanced.pinned_at_height;
                    let advanced_count = advanced.validators.len();
                    epix_chain::set_pinned_validators(Some(advanced));
                    match epix_chain::resume_finality_checkpoint(&checkpoint_path) {
                        Ok(restored) => {
                            epix_chain::set_finality_pin_anchor(Some(operator_root));
                            Ok(XidFinalityBoot::AdvancedFromPin {
                                validator_count: advanced_count,
                                pin_height,
                                advanced_height,
                                restored_height: restored.map(|checkpoint| checkpoint.height),
                            })
                        }
                        Err(second) => {
                            // A pin the checkpoint was never bound to: a
                            // write the light client did not finish, or a
                            // file someone else wrote. Only starting over
                            // from xid_pin.json is safe in both cases.
                            epix_chain::set_pinned_validators(Some(operator));
                            Err(format!(
                                "xID finality checkpoint {} could not be restored: {error} \
                                 (nor from the light client's pin: {second}). Delete \
                                 xid_lc_pin.json and xid_finality_checkpoint.json to start \
                                 over from xid_pin.json.",
                                checkpoint_path.display()
                            ))
                        }
                    }
                }
            }
        }
        None if allow_insecure_legacy => {
            epix_chain::set_pinned_validators(None);
            epix_chain::set_verify_finality(false);
            Ok(XidFinalityBoot::InsecureLegacy)
        }
        None => {
            // No operator pin - but a node that has run before has the light
            // client's last VERIFIED set persisted (written on every advance).
            // Re-anchoring from it needs no network, so cached resolutions
            // can verify at boot instead of failing closed until Tor is up;
            // the light client then advances it as usual once online. Its
            // weak-subjectivity clock still applies: a pin older than the
            // window fails resolution closed exactly like a stale xid_pin.
            let auto_pin_path = data_root.join("xid_lc_pin.json");
            let mut restore_warning = None;
            match read_xid_finality_pin(&auto_pin_path) {
                Ok(Some(bytes)) => match epix_chain::install_finality_pin(&bytes) {
                    Ok(validator_count) => {
                        let checkpoint_path = data_root.join("xid_finality_checkpoint.json");
                        match epix_chain::configure_finality_checkpoint(&checkpoint_path) {
                            Ok(restored) => {
                                // Keep the lineage the light client recorded,
                                // so an operator pin put back later is still
                                // recognised as this trust's root.
                                epix_chain::set_finality_pin_anchor(
                                    epix_chain::parse_finality_pin_anchor(&bytes),
                                );
                                return Ok(XidFinalityBoot::RestoredFromLightClient {
                                    validator_count,
                                    restored_height: restored
                                        .map(|checkpoint| checkpoint.height),
                                });
                            }
                            Err(error) => {
                                // Fail back to the network bootstrap rather
                                // than bricking boot: unlike an operator pin,
                                // this file is node-written state.
                                epix_chain::set_pinned_validators(None);
                                restore_warning = Some(format!(
                                    "light-client pin restore: checkpoint: {error}"
                                ));
                            }
                        }
                    }
                    Err(error) => {
                        restore_warning =
                            Some(format!("light-client pin restore: {error}"));
                    }
                },
                Ok(None) => {}
                Err(error) => {
                    restore_warning = Some(format!("light-client pin restore: {error}"));
                }
            }
            // Fail closed until the light client bootstraps: verification is
            // ON with no pin, so every resolve refuses rather than trusting
            // the RPC while trust is not yet established.
            epix_chain::set_pinned_validators(None);
            epix_chain::set_verify_finality(true);
            Ok(XidFinalityBoot::NetworkBootstrap { restore_warning })
        }
    }
}

/// Keep the xID finality pin tracking the LIVE validator set: a CometBFT light
/// client (`epix_chain::lightclient`) skip-verifies signed headers from the
/// shipped pin forward and republishes the verified set as the active pin. So
/// validator churn/maintenance never strands resolution, and no re-pin release
/// is ever needed while the node connects at least once per trusting period
/// (~14 days). Fail-closed: any error leaves the current pin in force, and the
/// loop simply retries — errors are expected while Tor is still bootstrapping
/// in Tor-Always mode (chain egress is blocked until it is ready).
fn spawn_xid_lightclient(state: std::sync::Arc<AppState>, data_root: std::path::PathBuf) {
    tokio::spawn(async move {
        if !state.config_bool("xid_lc_enabled", true).await {
            state
                .log(
                    "INFO",
                    "xID finality: light client disabled (xid_lc_enabled=false); \
                     the static pin will expire on its weak-subjectivity clock",
                )
                .await;
            return;
        }
        // Hourly is deliberately lazy: the pin only needs to advance often
        // enough to stay inside the 7-day weak-subjectivity window, and voting
        // power cannot shift meaningfully in under the 21-day unbonding
        // period. One advance is 3 small JSON GETs to a single RPC, so this
        // is ~72 requests/day - less than one web page load.
        let interval_secs = state
            .config_get("xid_lc_interval_secs")
            .await
            .and_then(|v| v.as_u64())
            .filter(|&s| s >= 60)
            .unwrap_or(3600);
        // The URL that answered last time goes first next cycle (see
        // rpc_candidates_for). The list is re-read from config on every cycle:
        // a user stuck on "checking the name registry" can change the RPC
        // endpoints on the Config page and tap Retry, with no restart (which
        // the phone apps cannot do anyway).
        let mut preferred: Option<String> = None;
        // Until first trust is established (fresh install, or back after a
        // long offline stretch), retry quickly with backoff — a user opening
        // the app should not wait 15 minutes for names to resolve. Once
        // trusted, settle into the regular cadence.
        let mut fast_retry_secs = 5u64;
        // What this failure streak has already said in the log (see
        // log_xid_lightclient_outcome).
        let mut streak = LightClientLogStreak::default();
        // The cold-bootstrap request timeout: raised after a cycle in which
        // sources ran out of time (see next_probe_timeout).
        let mut probe_timeout = epix_chain::PROBE_TIMEOUT;
        loop {
            let mut cfg = xid_lightclient_config(&state, &data_root).await;
            cfg.probe_timeout = probe_timeout;
            let mut rpc_candidates = rpc_candidates_for(&cfg, preferred.as_deref());
            let before = epix_chain::pinned_validators();
            let started = std::time::Instant::now();
            let outcome =
                advance_with_rpc_rotation(&state, &mut cfg, &mut rpc_candidates).await;
            let advanced_ok = outcome.is_ok();
            let ran_out = started.elapsed() >= probe_timeout;
            probe_timeout = next_probe_timeout(probe_timeout, &outcome, ran_out);
            if advanced_ok {
                // The rotation moved the URL that answered to the front.
                preferred = rpc_candidates.first().cloned();
            }
            // Beacon proofs read blocks from the same endpoints.
            epix_chain::set_cmt_rpc_urls(rpc_candidates.clone());
            record_light_client_outcome(&outcome);
            // A xite whose user content could not be xID-verified is waiting on
            // exactly this: the trusted set going from nothing to something.
            // Only that transition retries - not every tick, or an hourly
            // UpToDate would re-index the whole deferred set forever.
            let anchored_now = before.is_none() && epix_chain::pinned_validators().is_some();
            log_xid_lightclient_outcome(&state, before, outcome, &mut streak).await;
            if anchored_now {
                on_trust_anchored(&state).await;
            }
            let delay =
                light_client_delay(&state, advanced_ok, &mut fast_retry_secs, interval_secs).await;
            epix_chain::lc_status::set_next_retry_unix(now_secs() as i64 + delay as i64);
            // A network change (the shell, or the Retry button), the chain
            // route opening, or a page that started waiting on trust wakes the
            // loop early and resets the backoff.
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(delay)) => {}
                _ = epix_chain::light_client_kick().notified() => {
                    fast_retry_secs = 5;
                }
            }
        }
    });
}

/// The RPCs one light-client cycle rotates across: the configured primary
/// plus the bootstrap sources (the set of independent operators fit for the
/// job), with the URL that answered last time first. The pin must keep
/// advancing inside its weak-subjectivity window even when the first
/// endpoint dies for good.
fn rpc_candidates_for(
    cfg: &epix_chain::LightClientConfig,
    preferred: Option<&str>,
) -> Vec<String> {
    let mut candidates: Vec<String> = std::iter::once(cfg.rpc_url.clone())
        .chain(cfg.bootstrap_sources.iter().cloned())
        .collect();
    candidates.dedup();
    if let Some(index) =
        preferred.and_then(|url| candidates.iter().position(|candidate| candidate == url))
    {
        candidates.swap(0, index);
    }
    candidates
}

/// Mirror one cycle's outcome into the status cell the UI reads.
fn record_light_client_outcome(outcome: &Result<epix_chain::Advance, epix_chain::AdvanceError>) {
    match outcome {
        Ok(_) => {
            epix_chain::lc_status::set_last_error(None);
            epix_chain::lc_status::mark_success();
        }
        Err(error) => {
            epix_chain::lc_status::set_phase("failed");
            epix_chain::lc_status::set_last_error(Some(error.message.clone()));
        }
    }
}

/// The longest a cold-bootstrap request may take once the timeout has been
/// raised. Three steps of this, with one source hanging, is two minutes: past
/// that a longer wait helps nobody.
const MAX_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(40);

/// The cold-bootstrap request timeout for the next cycle. A cycle in which
/// sources did not answer, and which lasted at least the timeout (`ran_out`),
/// doubles it, up to [`MAX_PROBE_TIMEOUT`]: on a slow route (Tor through a
/// bridge) the first timeout can be too short for every source, every time,
/// and retrying with the same one never gets there. A success goes back to
/// the short default, which keeps a dead source from holding up a healthy
/// bootstrap. Every other failure keeps the value: sources that refused at
/// once (no connection, an error page) were not short of time, no route says
/// nothing about them, and a failure past the sources (the clock, a
/// disagreement) shows that the current timeout was enough to hear them.
fn next_probe_timeout(
    current: std::time::Duration,
    outcome: &Result<epix_chain::Advance, epix_chain::AdvanceError>,
    ran_out: bool,
) -> std::time::Duration {
    match outcome {
        Ok(_) => epix_chain::PROBE_TIMEOUT,
        Err(error) if error.cause == epix_chain::TrustCause::Sources && ran_out => {
            (current * 2).min(MAX_PROBE_TIMEOUT)
        }
        Err(_) => current,
    }
}

/// A resolve just parked on trust. When the light client is in a long sleep
/// (it backs off towards its hourly cadence while nothing is waiting, for
/// example through a slow Tor start), start its next attempt now instead of
/// leaving the page on "Checking the Epix name registry" until the timer
/// runs out. A sleep that ends within half a minute anyway is left alone, so
/// a page that re-asks every few seconds cannot keep the loop spinning.
fn kick_light_client_if_idle() {
    let status = epix_chain::lc_status::get();
    if status.next_retry_unix.saturating_sub(now_secs() as i64) > 30 {
        epix_chain::light_client_kick().notify_one();
    }
}

/// The trusted set just went from nothing to something: re-index the xites
/// whose user content was withheld for lack of trust, start the download of
/// a deferred homepage (a fresh install) without waiting for the page to ask
/// again, and wake every resolve parked on trust.
async fn on_trust_anchored(state: &Arc<AppState>) {
    let retry_state = state.clone();
    tokio::spawn(async move {
        retry_state.retry_deferred_xid_xites().await;
    });
    let launch = state.launch_status().await;
    if launch.address.is_none() && !launch.display.is_empty() {
        let ensure_state = state.clone();
        let home = launch.display.clone();
        tokio::spawn(async move {
            ensure_state.ensure_xite(&home).await;
        });
    }
    epix_chain::wake_light_client();
}

/// How long to sleep before the next light-client cycle. The lazy hourly
/// cadence applies only after a SUCCESSFUL cycle. A failed one retries with
/// backoff even when a pin is active: boot restores the pin before any
/// network exists, so the first cycles routinely fail while Tor bootstraps -
/// sleeping an hour on that failure would leave the trusted height stale
/// (and the validator-set-change trigger unfired) for no reason. While
/// something is waiting on trust (a fresh install's first page), the backoff
/// never passes half a minute: the wait is on screen, and a network that
/// comes back should be noticed.
async fn light_client_delay(
    state: &AppState,
    advanced_ok: bool,
    fast_retry_secs: &mut u64,
    interval_secs: u64,
) -> u64 {
    if advanced_ok && epix_chain::pinned_validators().is_some() {
        *fast_retry_secs = 5;
        return interval_secs;
    }
    let delay = *fast_retry_secs;
    let cap = if state.parked_resolve_hosts().await.is_empty() { interval_secs } else { 30 };
    *fast_retry_secs = (*fast_retry_secs * 2).min(cap);
    delay.min(cap)
}

/// Build the light-client configuration from node config, falling back to the
/// built-in defaults for anything unset or out of range.
async fn xid_lightclient_config(
    state: &AppState,
    data_root: &std::path::Path,
) -> epix_chain::LightClientConfig {
    let mut cfg = epix_chain::LightClientConfig::new();
    cfg.checkpoint_path = Some(data_root.join("xid_finality_checkpoint.json"));
    cfg.auto_pin_path = Some(data_root.join("xid_lc_pin.json"));
    if let Some(secs) = state
        .config_get("xid_trusting_period_secs")
        .await
        .and_then(|v| v.as_u64())
        .filter(|&s| s >= 3600)
    {
        cfg.trusting_period_secs = secs;
    }
    // The Config page stores the list as textarea text (one URL per line,
    // commas also accepted, same as `trackers`); a JSON array works too.
    // Blank keeps the built-in independent-operator defaults.
    if let Some(value) = state.config_get("xid_bootstrap_rpcs").await {
        let sources = parse_bootstrap_sources(&value);
        if !sources.is_empty() {
            cfg.bootstrap_sources = sources;
        }
    }
    // The Config page's dropdown stores a string; an older config a number.
    // Never more than the configured endpoints, or no cold start could ever
    // reach agreement.
    if let Some(quorum) = state.config_get("xid_bootstrap_quorum").await.and_then(|v| {
        v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
    }) {
        cfg.bootstrap_quorum = (quorum as usize).clamp(1, cfg.bootstrap_sources.len().max(1));
    }
    cfg
}

/// Parse the configured bootstrap RPC list: a JSON array of URLs, or textarea
/// text split on newlines/commas. Entries are trimmed (trailing `/` dropped);
/// blanks are skipped.
fn parse_bootstrap_sources(value: &serde_json::Value) -> Vec<String> {
    let clean = |s: &str| {
        let s = s.trim().trim_end_matches('/');
        (!s.is_empty()).then(|| s.to_string())
    };
    match value {
        serde_json::Value::Array(list) => {
            list.iter().filter_map(|s| s.as_str()).filter_map(clean).collect()
        }
        other => other
            .as_str()
            .unwrap_or_default()
            .split([',', '\n'])
            .filter_map(clean)
            .collect(),
    }
}

/// Whether the active pinned set differs from `old` in membership, keys, or
/// voting power (drives INFO-vs-DEBUG logging of light-client advances).
fn pinned_set_changed(old: &epix_chain::PinnedSet, new: &epix_chain::PinnedSet) -> bool {
    old.validators.len() != new.validators.len()
        || old.total_power != new.total_power
        || new.validators.iter().any(|(valcons, v)| {
            old.validators
                .get(valcons)
                .is_none_or(|o| o.pubkey != v.pubkey || o.voting_power != v.voting_power)
        })
}

/// One light-client advance cycle, rotating across the candidate RPCs on
/// failure. The URL that answers moves to the front, so the next cycle starts
/// on the endpoint that actually works - the pin must keep advancing inside
/// its weak-subjectivity window even when the primary endpoint dies for good.
async fn advance_with_rpc_rotation(
    state: &Arc<AppState>,
    cfg: &mut epix_chain::LightClientConfig,
    candidates: &mut [String],
) -> Result<epix_chain::Advance, epix_chain::AdvanceError> {
    let mut outcome = Err(epix_chain::AdvanceError {
        message: "no chain RPC endpoints configured".to_string(),
        cause: epix_chain::TrustCause::Other,
        endpoint_specific: false,
    });
    for index in 0..candidates.len() {
        cfg.rpc_url = candidates[index].clone();
        outcome = epix_chain::advance_trusted_set(cfg).await;
        match &outcome {
            Ok(_) => {
                if index != 0 {
                    state
                        .log(
                            "INFO",
                            format!("xID finality: light client rotated to {}", cfg.rpc_url),
                        )
                        .await;
                    candidates.swap(0, index);
                }
                break;
            }
            // The cold bootstrap asks every source itself, and the clock,
            // the first pin's checkpoint and a missing route are the same
            // whichever endpoint is followed. Trying the next one would only
            // repeat the whole bootstrap, once per endpoint, for the same
            // answer.
            Err(error) if !error.endpoint_specific => break,
            Err(_) => {}
        }
    }
    outcome
}

/// What one failure streak of the light client has already put in the log.
#[derive(Default)]
struct LightClientLogStreak {
    /// Failures in a row that were not a missing route.
    failures: u32,
    /// The causes already raised to WARN in this streak.
    warned: Vec<epix_chain::TrustCause>,
}

/// A failure this many cycles in a row is no longer a hiccup.
const LIGHT_CLIENT_WARN_AFTER: u32 = 3;

/// Log one light-client advance outcome at the right level: set changes at
/// INFO, routine advances at DEBUG, an unextendable anchor at WARN, transient
/// errors (RPC hiccup, Tor not up yet) at DEBUG — the active pin is untouched
/// in every non-advanced case and the next tick retries.
///
/// Two kinds of error are not left at DEBUG, each raised to WARN once per
/// failure streak so a default INFO log shows the cause instead of only the
/// downstream "trust not established" symptoms:
/// - a failed clock check. No retry can succeed until the clock is fixed, so
///   it is raised at once, with the fix spelled out;
/// - any other failure that has repeated [`LIGHT_CLIENT_WARN_AFTER`] times.
///   A missing route (Tor still starting) is expected and does not count.
async fn log_xid_lightclient_outcome(
    state: &AppState,
    before: Option<epix_chain::PinnedSet>,
    outcome: Result<epix_chain::Advance, epix_chain::AdvanceError>,
    streak: &mut LightClientLogStreak,
) {
    if outcome.is_ok() {
        *streak = LightClientLogStreak::default();
    }
    match outcome {
        Ok(epix_chain::Advance::Advanced { height, validators }) => {
            let set_changed = match (&before, epix_chain::pinned_validators()) {
                (Some(old), Some(new)) => pinned_set_changed(old, &new),
                _ => true,
            };
            let level = if set_changed { "INFO" } else { "DEBUG" };
            state
                .log(
                    level,
                    format!(
                        "xID finality: light client advanced the trusted set to \
                         {validators} validators at height {height}"
                    ),
                )
                .await;
        }
        Ok(epix_chain::Advance::UpToDate { .. }) => {}
        Ok(epix_chain::Advance::AnchorExpired { trusted_unix }) => {
            state
                .log(
                    "WARN",
                    format!(
                        "xID finality: the light-client trust anchor (unix {trusted_unix}) \
                         is older than the trusting period; a fresh xid_pin.json is needed \
                         to resume verified resolution"
                    ),
                )
                .await;
        }
        Err(e) => {
            let (level, line) = light_client_failure_log(&e, streak, epix_chain::trust_ready());
            state.log(level, line).await;
        }
    }
}

/// The level and text for one failed light-client cycle (see
/// [`log_xid_lightclient_outcome`]). `trusted`: a usable pin is in force, so
/// names still resolve and only the refresh of the trusted set failed.
fn light_client_failure_log(
    error: &epix_chain::AdvanceError,
    streak: &mut LightClientLogStreak,
    trusted: bool,
) -> (&'static str, String) {
    let debug = || ("DEBUG", format!("xID finality: light client: {error}"));
    if error.cause == epix_chain::TrustCause::Route {
        return debug();
    }
    streak.failures += 1;
    let hint = light_client_clock_skew_hint(error, trusted);
    let persistent = streak.failures >= LIGHT_CLIENT_WARN_AFTER;
    if (hint.is_none() && !persistent) || streak.warned.contains(&error.cause) {
        return debug();
    }
    streak.warned.push(error.cause);
    let line = hint.unwrap_or_else(|| {
        let what = match trusted {
            true => "the trusted validator set could not be refreshed",
            false => "the name registry could not be verified",
        };
        let effect = match trusted {
            true => "names keep resolving with the current set",
            false => "so .epix names do not open yet",
        };
        format!(
            "xID finality: {what} in {} attempts in a row, {effect} ({error}). The light client \
             keeps retrying on its own",
            streak.failures
        )
    });
    ("WARN", line)
}

/// How to put a wrong system clock right, for the log.
const CLOCK_FIX_ADVICE: &str = "turn on automatic date and time, or re-sync it with NTP \
    (Windows: `w32tm /resync`, Linux: `sudo chronyc makestep`, WSL2: restart WSL)";

/// How far a slow clock is behind, for the log: "is about 700s behind the
/// chain", or "at least" when the offset is only a lower bound
/// ([`epix_chain::lc_status::LightClientStatus::clock_offset_floor`]).
fn clock_behind_text(status: &epix_chain::lc_status::LightClientStatus, secs: i64) -> String {
    let bound = if status.clock_offset_floor { "at least" } else { "about" };
    format!("is {bound} {secs}s behind the chain")
}

/// Whether the log already says that the clock explains refused name proofs
/// (see `OnDemand::note_refused_proofs`). Cleared when the chain proves a
/// name.
static REFUSED_PROOFS_CLOCK_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The log line for name proofs that are refused while the measured clock
/// offset explains it, by the same rule the loading screen uses
/// ([`epix_chain::lc_status::clock_verdict`]). `None` when the clock is not
/// what the evidence points at, or while an attempt is still running (its
/// measurement is not in yet).
fn refused_proofs_clock_log(status: &epix_chain::lc_status::LightClientStatus) -> Option<String> {
    if !matches!(status.phase.as_str(), "anchored" | "failed") {
        return None;
    }
    let verdict = epix_chain::lc_status::clock_verdict(status, true)?;
    let secs = status.clock_offset_secs?.saturating_abs();
    // Servers that lag make a clock look fast, never slow.
    let clock = match verdict {
        "fast" => format!(
            "looks about {secs}s ahead of the chain (or the name servers are that far behind)"
        ),
        _ => clock_behind_text(status, secs),
    };
    Some(format!(
        "xID finality: name proofs are being refused, and this machine's clock {clock}. If the \
         clock is wrong: {CLOCK_FIX_ADVICE}. Names open again on their own once the clock is \
         right"
    ))
}

/// The operator-facing explanation when a light-client error is really a
/// local clock problem. The light client rejects a signed block time that is
/// more than its allowed drift ahead of the local clock; on a live chain that
/// only happens when THIS machine's clock is behind (a classic after
/// sleep/hibernate, on WSL2, and on a PC whose time sync is off). It also
/// refuses an agreed validator set whose signatures are more than an hour
/// old, which is what a clock that is ahead looks like. Everything
/// downstream then fails closed with "trust not established", which points
/// nowhere near the cause, so name the cause and the fix.
fn light_client_clock_skew_hint(error: &epix_chain::AdvanceError, trusted: bool) -> Option<String> {
    if error.cause != epix_chain::TrustCause::Clock {
        return None;
    }
    let status = epix_chain::lc_status::get();
    let direction = match status.clock_offset_secs {
        Some(secs) if secs > 0 => format!(
            "this machine's clock looks about {secs}s ahead of the chain (or the name servers \
             are that far behind)"
        ),
        Some(secs) => {
            format!("this machine's clock {}", clock_behind_text(&status, secs.saturating_abs()))
        }
        None => "this machine's clock does not match the chain".to_string(),
    };
    // With a pin in force names resolve for as long as their proofs pass the
    // resolver's own, wider clock check.
    let effect = match trusted {
        true => "xID names may stop resolving until the system clock is corrected",
        false => "xID names cannot resolve until the system clock is corrected",
    };
    Some(format!(
        "xID finality: the light client could not verify the name registry because {direction} \
         ({error}). {effect}: {CLOCK_FIX_ADVICE}; the light client retries on its own once the \
         clock is right"
    ))
}

/// Only an absent setting opts into the first-run default. Offline launches
/// leave the saved preference untouched, even on a new installation.
#[cfg(feature = "i2p")]
async fn i2p_boot_mode(state: &AppState) -> String {
    if state.offline_by_policy() {
        return "disable".into();
    }
    match state.config_get("i2p").await {
        Some(serde_json::Value::String(mode)) => mode,
        None if cfg!(feature = "i2p-autostart") => {
            state.config_set("i2p", serde_json::json!("embedded")).await;
            "embedded".into()
        }
        _ => "disable".into(),
    }
}

/// Wire up the [`AppState`], plugins, background runtime, and UI server for a
/// launch target. Returns the server future + handle.
async fn serve(
    opts: NodeOptions,
    lease: Arc<epix_ui::data_relocation::DataRootLease>,
    launch: LaunchTarget,
    xid_finality: XidFinalityBoot,
    startup_network_policy: StartupNetworkPolicy,
    report: &(dyn Fn(BootStage) + Send + Sync),
) -> Result<(UiServer, RunningNode), String> {
    let state = AppState::with_data_dir_leased(&opts.version, lease);
    // Set BEFORE any xite is restored: a node that is offline by policy will
    // never anchor chain trust, so a withheld xID verdict there is terminal
    // rather than something to retry. Deciding this later (the chain route is
    // configured well after restore_xites) would be too late for the boot pass.
    state.set_offline_by_policy(startup_network_policy == StartupNetworkPolicy::Offline);
    // Armed before the UI can serve a page: the dashboard's first feedQuery
    // otherwise races restore_xites, gets an honest-but-empty merge from
    // half-built in-memory DBs, and freezes that empty feed on screen until
    // some unrelated event re-queries. restore_xites clears it.
    state.set_boot_restore_pending(true);
    // Install the configured chain REST endpoints so the shared resolver
    // fails over across them (and serverInfo hands xites the live one).
    epix_chain::set_chain_rpc_urls(&state.chain_rpc_urls().await);
    state
        .initialize_security_tokens()
        .map_err(|error| format!("cannot initialize UI security tokens: {error}"))?;
    state.set_rev(&opts.rev).await;
    if let Some(log_file) = &opts.log_file {
        state.set_log_file(log_file);
    }
    match xid_finality {
        XidFinalityBoot::Verified {
            validator_count,
            restored_height,
        } => {
            let checkpoint_note = restored_height
                .map(|height| format!("; restored height {height}"))
                .unwrap_or_default();
            state
                .log(
                    "INFO",
                    format!(
                        "xID finality: pinned {validator_count} validators; resolution now requires >2/3 attestation{checkpoint_note}"
                    ),
                )
                .await;
            spawn_xid_lightclient(state.clone(), opts.data_root.clone());
        }
        XidFinalityBoot::RestoredFromLightClient {
            validator_count,
            restored_height,
        } => {
            let checkpoint_note = restored_height
                .map(|height| format!("; restored height {height}"))
                .unwrap_or_default();
            state
                .log(
                    "INFO",
                    format!(
                        "xID finality: re-anchored {validator_count} validators from the \
                         light client's persisted pin (no network needed){checkpoint_note}"
                    ),
                )
                .await;
            spawn_xid_lightclient(state.clone(), opts.data_root.clone());
        }
        XidFinalityBoot::AdvancedFromPin {
            validator_count,
            pin_height,
            advanced_height,
            restored_height,
        } => {
            let checkpoint_note = restored_height
                .map(|height| format!("; restored height {height}"))
                .unwrap_or_default();
            state
                .log(
                    "INFO",
                    format!(
                        "xID finality: resumed from the light client's pin at height \
                         {advanced_height} ({validator_count} validators), recorded as descending \
                         from xid_pin.json (height {pin_height}){checkpoint_note}"
                    ),
                )
                .await;
            spawn_xid_lightclient(state.clone(), opts.data_root.clone());
        }
        XidFinalityBoot::NetworkBootstrap { restore_warning } => {
            if let Some(warning) = restore_warning {
                state
                    .log(
                        "WARN",
                        format!("xID finality: {warning}; falling back to network bootstrap"),
                    )
                    .await;
            }
            state
                .log(
                    "INFO",
                    "xID finality: no local pin; bootstrapping trust from network-quorum \
                     agreement (resolution fails closed until it completes)",
                )
                .await;
            spawn_xid_lightclient(state.clone(), opts.data_root.clone());
        }
        XidFinalityBoot::InsecureLegacy => {
            state
                .log(
                    "WARN",
                    format!(
                        "xID finality: {ALLOW_INSECURE_XID_LEGACY_ENV}=1 explicitly enabled insecure pre-upgrade RPC-trusted resolution"
                    ),
                )
                .await;
        }
    }
    // The Config page's "Data directory" works only when the root is the
    // user-relocatable desktop one (not pinned by EPIX_DATA_DIR or set
    // programmatically by an embedding shell). The choice persists as
    // `data_dir` in the default location's epixnet.conf, Python-style.
    // Read as an OS string, like the launch: a folder name need not be Unicode.
    let env_pinned = std::env::var_os("EPIX_DATA_DIR").is_some_and(|v| !v.is_empty());
    if !env_pinned && epix_ui::paths::data_root().canonicalize().ok().as_ref() == Some(&opts.data_root) {
        state.set_data_dir_conf(epix_ui::paths::default_data_root().join("epixnet.conf"));
    }

    // Expand the GeoIP db off the startup path (first run unzips ~62MB).
    if let Some(gz) = opts.geoip_gz.clone() {
        let state = state.clone();
        let mmdb = opts.data_root.join("geoip-city.mmdb");
        tokio::spawn(async move {
            let geoip = tokio::task::spawn_blocking(move || {
                epix_ui::geoip::GeoIp::ensure(&gz, &mmdb)
            })
            .await
            .ok()
            .flatten();
            if let Some(geoip) = geoip {
                state.set_geoip(geoip).await;
            }
        });
    }

    // Restore xites served in a previous run (from sites.json).
    report(BootStage::RestoringXites);
    let restored = state.restore_xites().await;
    if restored > 0 {
        state.log("INFO", format!("Restored {restored} xite(s) from sites.json")).await;
    }

    // Register the launch xite (keyed by the bech32 address; the `.epix` name is
    // display metadata) and mark it the homepage. A deferred launch (Always
    // mode, name not yet resolvable without leaking over clearnet) registers
    // nothing - the on-demand resolver clones it on first open once Tor is up -
    // but still records the homepage so the wrapper knows where to send the
    // browser. `address` is empty in that case.
    let (address, display, launch_verified) = match launch {
        LaunchTarget::Resolved { address, display, data_dir, content, verified } => {
            state
                .add_xite(&address, XiteEntry { storage: XiteStorage::new(&data_dir), content })
                .await;
            if display != address {
                state.set_display(&address, &display).await;
            }
            (address, display, verified)
        }
        LaunchTarget::Deferred { display } => (String::new(), display, false),
    };
    // The launch xite is the homepage: the wrapper's corner home button and
    // the admin pages' back link return here from any other xite.
    state.set_homepage(&display);
    // A deferred name may still have its copy on disk under the registry's
    // display alias (the resolve cache was lost, or the entry was never bound):
    // the shipped dashboard is served from that copy while the chain is
    // unreachable. Only the well-known dashboard address qualifies - a display
    // alias alone is not proof of anything for any other xite.
    let launch_address = if address.is_empty() {
        match state.address_for_display(&display).await {
            Some(alias) if alias == DASHBOARD_XITE_ADDRESS && state.content(&alias).await.is_some() => {
                Some(alias)
            }
            _ => None,
        }
    } else {
        Some(address.clone())
    };
    let launch_verified = launch_verified && !address.is_empty();
    state
        .set_launch_status(&display, launch_address.as_deref(), launch_verified)
        .await;
    if let Some(launch_address) = &launch_address {
        grant_dashboard_admin(&state, launch_address).await;
    }
    if let Some(launch_address) = launch_address.as_deref().filter(|_| !launch_verified) {
        let source = if state.content(launch_address).await.is_some() {
            "from the saved copy"
        } else {
            "from its built-in address"
        };
        state
            .log(
                "INFO",
                format!("Serving {display} {source}; the name is confirmed once the Epix chain answers"),
            )
            .await;
    }

    // Reconcile persistent merger indexes after restoration and default-xite
    // registration. Unchanged projections are reused after source validation;
    // ordinary xite databases are still warmed separately below.
    report(BootStage::RebuildingDatabases);
    state.rebuild_merger_dbs().await;
    // Per-xite dbs are just as boot-empty: warm them in the background so
    // the dashboard's first feedQuery finds real rows instead of racing
    // every lazy rebuild against its 10s per-feed deadline.
    state.spawn_db_warmup();

    let offline = startup_network_policy == StartupNetworkPolicy::Offline;
    // Use the same validated decision for the first dial and the runtime.
    // Re-reading config here could silently drop the startup route.
    #[cfg(feature = "tor")]
    let tor_mode = startup_network_policy.tor_mode();
    let transport = transport_for_network_policy(startup_network_policy, Arc::new(TcpTransport));
    state.set_transport(transport).await;

    // Trackers: configured list, else the built-in defaults. Either way this
    // is only the bootstrap set - the Beacon plugin folds in everything it
    // discovers from peers (and the optional trackers_xite list) each cycle.
    let trackers: Vec<epix_xite::Tracker> = match state
        .config_get("trackers")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
    {
        Some(list) if !list.trim().is_empty() => {
            list.split([',', '\n']).filter_map(epix_xite::Tracker::parse).collect()
        }
        _ => default_trackers(),
    };
    // State-initiated announces (ensure_optional_peers) build the same full
    // tracker set the announce loop uses - including this bootstrap list.
    state.set_bootstrap_trackers(trackers.clone()).await;
    // Retry selected files independently of whole-Xite and directory
    // prefetch. On-demand permission alone never selects other files.
    // Resume at startup and when peers arrive, with backoff. Registered
    // after the bootstrap trackers so its on-demand announces have the full
    // tracker set.
    if !offline {
        state.spawn_optional_retry_loop();
    }

    // Liveness watchdog: probe the central xites lock and abort a wedged
    // process rather than let it squat the port looking alive.
    state.spawn_lock_watchdog();

    // On-demand resolve + clone: typing any `talk.epix` in the browser clones
    // and serves it live.
    let on_demand = Arc::new_cyclic(|me| OnDemand {
        state: state.clone(),
        data_root: opts.data_root.clone(),
        trackers: trackers.clone(),
        network_disabled: offline,
        me: me.clone(),
        in_flight: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        in_flight_token: std::sync::atomic::AtomicU64::new(0),
        user_cursors: Default::default(),
        tor_expected: std::sync::atomic::AtomicBool::new(cfg!(feature = "tor") && matches!(
            startup_network_policy, StartupNetworkPolicy::TorEnabled | StartupNetworkPolicy::TorAlways
        )),
        tor_always: std::sync::atomic::AtomicBool::new(
            startup_network_policy == StartupNetworkPolicy::TorAlways,
        ),
        resolving: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        verifier_wake: tokio::sync::Notify::new(),
    });
    state.set_on_demand(on_demand.clone()).await;
    // A homepage served from its saved copy (or deferred) gets its name
    // checked against the chain as soon as trust and the network allow.
    on_demand.spawn_launch_verifier();
    // The same component syncs included/user content for existing xites
    // (called by the resync loop, so EpixTalk-style posts stay fresh).
    state.set_content_syncer(on_demand.clone()).await;

    // A deferred launch has no address yet; the on-demand clone adds its
    // transfer row when it registers the xite.
    if !address.is_empty() {
        state.add_transfer(&address, 0, 0).await;
    }
    state.rebuild_merger_dbs().await;

    report(BootStage::StartingServices);
    // Seeding + offline policy. The Config page persists values as STRINGS
    // (like i2p_sam_port below), so accept both forms - reading only the
    // number form made a configured port silently fall back to the default.
    const DEFAULT_FILESERVER_PORT: u16 = 26552;
    let configured_port = state
        .config_get("fileserver_port")
        .await
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())));
    let fileserver_port = match configured_port {
        Some(0) => None,
        Some(p) => Some(p as u16),
        None => Some(DEFAULT_FILESERVER_PORT),
    };

    // I2P config from the node config (Config page): mode + external SAM port.
    #[cfg(feature = "i2p")]
    let (i2p_mode, i2p_sam_port) = {
        let mode = i2p_boot_mode(&state).await;
        let port = state
            .config_get("i2p_sam_port")
            .await
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(7656) as u16;
        (mode, port)
    };

    // LAN discovery from the node config (Config page). Opt-in: answering a
    // discovery request discloses which xites we serve to anyone on the
    // network, so it stays off until the operator asks for it (an isolated LAN,
    // an air-gapped test). Forced off in offline mode like every other loop.
    #[cfg(feature = "local-discovery")]
    let local_discovery = !offline && state.config_bool("local_discovery", false).await;

    // Mesh config from the node config (Config page): enable + TCP interfaces.
    #[cfg(feature = "mesh")]
    let (mesh_enabled, mesh_peers, mesh_listen) = {
        let enabled = !offline
            && state
                .config_get("mesh")
                .await
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "disable".to_string())
                == "enable";
        let peers: Vec<String> = state
            .config_get("mesh_peers")
            .await
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        let listen = state
            .config_get("mesh_listen")
            .await
            .and_then(|v| v.as_str().map(str::to_string))
            .filter(|s| !s.trim().is_empty());
        (enabled, peers, listen)
    };

    // Route Tor through an in-process Snowflake bridge when the operator opts in
    // (Config page "Use Tor bridges"), for networks that block direct Tor.
    #[cfg(feature = "bridges")]
    let tor_use_bridges = !offline && state.config_bool("tor_use_bridges", false).await;

    // Reserve UI before starting network tasks, so a rejected explicit bind
    // cannot leave a failed boot's proxies or background runtime behind.
    let requested: std::net::SocketAddr = opts
        .ui_addr
        .parse()
        .map_err(|_| format!("invalid ui_addr '{}'", opts.ui_addr))?;
    let (ui_listener, bind, nmh_warnings) =
        bind_and_publish_ui_endpoint_with(requested, DEFAULT_UI_PORT, |bind| {
            publish_nmh_endpoint(&opts.data_root, bind, state.nmh_token())
        })
        .map_err(|error| format!("bind UI endpoint: {error}"))?;
    if bind.port() != requested.port() {
        state
            .log("INFO", format!("UI port {} in use; using {}", requested.port(), bind.port()))
            .await;
    }
    state.set_ui_port(bind.port()).await;
    for warning in nmh_warnings {
        state.log("WARN", warning).await;
    }

    let runtime_config = epix_runtime::RuntimeConfig {
        fileserver_port: if offline { None } else { fileserver_port },
        offline,
        #[cfg(feature = "tor")]
        tor_mode,
        tor_socks_port: Some(epix_core::ports::DEFAULT_TOR_SOCKS_PORT),
        #[cfg(feature = "bridges")]
        tor_use_bridges,
        #[cfg(feature = "i2p")]
        i2p_mode,
        #[cfg(feature = "i2p")]
        i2p_sam_port,
        #[cfg(feature = "local-discovery")]
        local_discovery,
        #[cfg(feature = "mesh")]
        mesh_enabled,
        #[cfg(feature = "mesh")]
        mesh_peers,
        #[cfg(feature = "mesh")]
        mesh_listen,
        ..Default::default()
    };
    let mut runtime =
        epix_runtime::NodeRuntime::with_config(state.clone(), trackers, runtime_config);
    #[cfg(any(feature = "tor", feature = "i2p", feature = "mesh"))]
    {
        runtime = runtime.with_data_dir(opts.data_root.clone());
    }
    runtime.start().await.map_err(|error| format!("start node runtime: {error}"))?;
    let socks_port = state.tor_socks_port().await
        .ok_or_else(|| "node runtime did not reserve its SOCKS endpoint".to_string())?;
    state.log("INFO", format!("Local Tor SOCKS endpoint: 127.0.0.1:{socks_port}")).await;

    // Tor-always: once Arti can route SOCKS traffic (tor_status == "Always"),
    // route all chain RPC through it, so name resolution never exposes the
    // node's IP or which `.epix` names it looks up. Peer routes are independent.
    //
    // Startup policy blocks chain requests until this proxy is installed.
    // The endpoint stays owned during recovery and rejects requests until
    // the next Tor generation is ready.
    #[cfg(feature = "tor")]
    if tor_mode == epix_runtime::TorMode::Always {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                if state.tor_status().await.1 == "Always" {
                    epix_chain::set_chain_socks(Some(format!("socks5h://127.0.0.1:{socks_port}")));
                    // Route BT web-seed / .torrent fetches through the same proxy.
                    #[cfg(feature = "bittorrent")]
                    epix_bt::http::set_socks(Some(format!("socks5h://127.0.0.1:{socks_port}")));
                    state.log("INFO", "Chain RPC now routed through Tor".to_string()).await;
                    // The light client has been failing for want of a route,
                    // backing off further each time. Start it now.
                    epix_chain::wake_light_client();
                    // Chain egress just opened. Every xite whose user content
                    // could not be xID-verified during the Tor-bootstrap
                    // window is still holding a withheld verdict; re-index
                    // those now so a node that booted before Tor heals without
                    // a restart. No-op when nothing was deferred.
                    let state = state.clone();
                    tokio::spawn(async move {
                        state.retry_deferred_xid_xites().await;
                    });
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        });
    }

    // BitTorrent swarm peer routing. Whenever Tor is on (enable OR always) - not
    // just always mode - route peer-wire connections through the Tor SOCKS proxy
    // once it is up. The mainline DHT that discovers peers is UDP and can't be
    // tunneled, so it stays on clearnet (and the whole swarm is disabled in
    // always mode via set_require_tor above); but the actual peer connection and
    // data transfer then ride Tor, hiding the node's IP from the seeders.
    #[cfg(all(feature = "tor", feature = "bittorrent"))]
    if tor_mode != epix_runtime::TorMode::Disable {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                if state.tor_status().await.0 {
                    epix_bt::http::set_peer_socks(Some(format!("127.0.0.1:{socks_port}")));
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        });
    }
    // The runtime's loops are owned by their spawned tasks; leak the handle so
    // they run for the process lifetime (the caller serves forever).
    std::mem::forget(runtime);

    // Plugins + media.
    let mut plugins = epix_plugin::PluginRegistry::new();
    plugins.register(Arc::new(epix_plugins::SidebarPlugin));
    plugins.register(Arc::new(epix_plugins::BeaconPlugin));
    plugins.register(Arc::new(epix_plugins::ChannelPlugin));
    // Desktop and mobile share the command and scheduling policy. The
    // selected EVX crate has exactly one host implementation on phones.
    #[cfg(all(feature = "evx", any(target_os = "macos", target_os = "linux", windows, target_os = "ios", target_os = "android"), not(all(target_os = "macos", feature = "apple-xpc"))))]
    plugins.register(Arc::new(epix_evx::EvxPlugin::default()));
    #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
    match epix_evx::EvxPlugin::from_signed_apple_package() {
        Ok(plugin) => plugins.register(Arc::new(plugin)),
        Err(error) => state.log("ERROR", format!("EVX signed package unavailable: {error}")).await,
    }
    let mut plugin_names: Vec<String> = plugins.names().iter().map(|s| s.to_string()).collect();
    plugin_names.extend(epix_ui::builtin_plugins().into_iter().map(String::from));
    plugin_names.sort();
    plugin_names.dedup();
    state.set_plugins(plugin_names).await;
    plugins.start_all(&state);

    state.log("INFO", format!("Serving {display}")).await;

    if opts.open_browser {
        open_in_browser(&format!("http://{bind}/{display}/"));
    }

    // Boot has applied (and possibly written) every restart-only config key by
    // now; snapshot them so the Config page can tell a saved-but-not-yet-live
    // change apart and offer a restart.
    state.snapshot_boot_config().await;

    #[cfg(feature = "http-proxy")]
    if let Err(error) = http_proxy::start(state.clone(), startup_network_policy).await {
        state.log("WARN", format!("Could not start the .epix HTTP proxy: {error}")).await;
    }

    let server = UiServer::with_registry_and_media(
        state.clone(),
        plugins.command_registry(),
        plugins.media_bundle(),
    )
    .with_bound_listener(ui_listener);
    #[cfg(unix)]
    if let Some(path) = admin_socket_path(&opts.data_root, std::env::consts::OS) {
        server.spawn_admin_socket(path);
    }
    report(BootStage::Prepared);
    Ok((server, RunningNode { state, display, address, ui_addr: bind }))
}

// The sandboxed mobile apps have no operator CLI. Skip its trusted listener
// entirely: even the fallback path can exceed the Unix socket limit on iOS.
#[cfg(unix)]
fn admin_socket_path(data_root: &std::path::Path, target_os: &str) -> Option<PathBuf> {
    match target_os {
        "ios" | "android" => None,
        _ => Some(data_root.join("admin.sock")),
    }
}

fn resolve_cache_path(data_root: &std::path::Path) -> PathBuf {
    data_root.join("resolve-cache.json")
}

type ResolveCachePathLocks =
    std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Weak<std::sync::Mutex<()>>>>;

fn canonical_resolve_cache_path(path: &std::path::Path) -> PathBuf {
    // `data_root` is normally absolute. Canonicalizing the parent also makes
    // syntactically different paths to a not-yet-created cache share a lock.
    path.canonicalize().unwrap_or_else(|_| {
        path.parent()
            .and_then(|parent| parent.canonicalize().ok())
            .and_then(|parent| path.file_name().map(|name| parent.join(name)))
            .unwrap_or_else(|| {
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    std::env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                        .join(path)
                }
            })
    })
}

fn resolve_cache_lock(path: &std::path::Path) -> Arc<std::sync::Mutex<()>> {
    static LOCKS: std::sync::OnceLock<ResolveCachePathLocks> = std::sync::OnceLock::new();

    let key = canonical_resolve_cache_path(path);
    let locks = LOCKS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut locks = locks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(lock) = locks.get(&key).and_then(std::sync::Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(std::sync::Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    lock
}

fn resolve_cache_process_lock(
    path: &std::path::Path,
) -> std::io::Result<fslock_guard::LockFileGuard> {
    let canonical = canonical_resolve_cache_path(path);
    let file_name = canonical.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "resolve cache path has no file name: {}",
                canonical.display()
            ),
        )
    })?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".lock");
    fslock_guard::LockFileGuard::lock(canonical.with_file_name(lock_name))
}

/// How long a cached xID resolution stays fresh. Within this window the chain
/// is never consulted for that name; after it, the next lookup re-resolves
/// (falling back to the stale entry if the chain is unreachable).
pub const RESOLVE_CACHE_TTL_SECS: u64 = 24 * 60 * 60;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A resolve-cache entry as the cache-only paths see it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedResolution {
    address: String,
    /// The mapping is chain-verified: a finality-bound entry whose binding is
    /// still the current checkpoint, or any entry while verification is off.
    /// An unverified entry is this node's own earlier finality-bound answer
    /// that a later checkpoint superseded (a light-client advance, a resolve
    /// of another name, the pin aging out). It may only ever serve a xite that
    /// is already on disk under that address, never drive a clone, and it is
    /// re-verified as soon as the chain answers.
    verified: bool,
    /// Within [`RESOLVE_CACHE_TTL_SECS`]. A stale entry is re-resolved when the
    /// chain is reachable and kept when it is not.
    fresh: bool,
}

/// Look up a name in the resolve cache. When finality is active, an entry is
/// verified only if it carries the exact height and digest of the current
/// durable checkpoint; a bound entry that no longer matches is unverified.
/// Legacy unbound entries (written trusting the RPC alone, before finality
/// binding existed) are cache misses in finality mode - they are the one kind
/// an attacker could have planted, so they resolve fresh, once.
fn cached_resolution(data_root: &std::path::Path, full: &str) -> Option<CachedResolution> {
    let cache = read_resolve_cache(data_root);
    let canonical = normalize_resolve_target(full);
    // Prefer current lowercase keys, but keep caches written by older builds
    // usable without rewriting their finality bindings or timestamps.
    let entry = cache.get(&canonical).or_else(|| {
        cache.iter().find(|(key, _)| key.eq_ignore_ascii_case(&canonical)).map(|(_, value)| value)
    })?;
    let finality_required =
        epix_chain::verify_finality_enabled() && cache_target_requires_finality(full);
    parse_cached_resolution(entry, finality_required, |height, digest| {
        epix_chain::finality_checkpoint_matches(height, digest)
    })
}

fn cache_target_requires_finality(full: &str) -> bool {
    let (label, tld) = full.rsplit_once('.').unwrap_or((full, "epix"));
    !(tld.eq_ignore_ascii_case("epix") && epix_core::classify_label(label) == epix_core::LabelClass::Address)
}

fn parse_cached_resolution(
    value: &serde_json::Value,
    finality_required: bool,
    binding_current: impl Fn(u64, &str) -> bool,
) -> Option<CachedResolution> {
    match value {
        // Legacy plain-string entries: with verification off they are the
        // compatibility cache, treated as expired; with it on they are a miss.
        serde_json::Value::String(address) if !finality_required => Some(CachedResolution {
            address: address.clone(),
            verified: true,
            fresh: false,
        }),
        serde_json::Value::String(_) => None,
        serde_json::Value::Object(entry) => {
            let address = entry.get("address")?.as_str()?.to_string();
            let resolved_at = entry.get("resolved_at").and_then(|v| v.as_u64()).unwrap_or(0);
            let fresh = now_secs().saturating_sub(resolved_at) < RESOLVE_CACHE_TTL_SECS;
            if !finality_required {
                return Some(CachedResolution { address, verified: true, fresh });
            }
            // Unbound objects have the same provenance as legacy strings.
            let height = entry.get("finality_height")?.as_u64()?;
            let digest = entry.get("finality_digest")?.as_str()?;
            if binding_current(height, digest) {
                Some(CachedResolution { address, verified: true, fresh })
            } else {
                Some(CachedResolution { address, verified: false, fresh: false })
            }
        }
        _ => None,
    }
}

fn read_resolve_cache(data_root: &std::path::Path) -> serde_json::Map<String, serde_json::Value> {
    read_resolve_cache_for_update(&resolve_cache_path(data_root)).unwrap_or_default()
}

fn read_resolve_cache_for_update(
    path: &std::path::Path,
) -> std::io::Result<serde_json::Map<String, serde_json::Value>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(error) => return Err(error),
    };
    serde_json::from_slice(&bytes).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid resolve cache {}: {error}", path.display()),
        )
    })
}

static RESOLVE_CACHE_TEMP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct ResolveCacheTemp {
    path: PathBuf,
}

impl Drop for ResolveCacheTemp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn create_resolve_cache_temp(
    destination: &std::path::Path,
) -> std::io::Result<(ResolveCacheTemp, std::fs::File)> {
    let parent = destination.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "resolve cache path has no parent: {}",
                destination.display()
            ),
        )
    })?;
    let name = destination
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("resolve-cache.json");
    for _ in 0..128 {
        let id = RESOLVE_CACHE_TEMP_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = parent.join(format!(".{name}.tmp-{}-{id}", std::process::id()));
        match std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
        {
            Ok(file) => return Ok((ResolveCacheTemp { path }, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "could not allocate a temporary resolve cache beside {}",
            destination.display()
        ),
    ))
}

#[cfg(windows)]
fn replace_resolve_cache_durable(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(
            existing_file_name: *const u16,
            new_file_name: *const u16,
            flags: u32,
        ) -> i32;
    }

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    // SAFETY: both buffers are NUL-terminated and live for the duration of the
    // call. The flags request an atomic replacement with write-through.
    if unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), flags) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_resolve_cache_durable(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> std::io::Result<()> {
    std::fs::rename(source, destination)
}

fn persist_resolve_cache_atomic(
    destination: &std::path::Path,
    bytes: &[u8],
    publish: impl FnOnce(&std::path::Path, &std::path::Path) -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    use std::io::Write as _;

    let (temporary, mut file) = create_resolve_cache_temp(destination)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    // For finality-bound writes this callback holds the durable checkpoint lock
    // across `publish_resolve_cache_temp`, closing the check-to-rename gap.
    publish(&temporary.path, destination)
}

fn publish_resolve_cache_temp(
    temporary: &std::path::Path,
    destination: &std::path::Path,
) -> std::io::Result<()> {
    replace_resolve_cache_durable(temporary, destination)?;

    #[cfg(unix)]
    {
        let parent = destination.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "resolve cache path has no parent: {}",
                    destination.display()
                ),
            )
        })?;
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Record a fresh chain resolution: `{"address": …, "resolved_at": now}`.
/// Unbound writes remain available for explicit legacy-mode callers. They are
/// never accepted for a name after client-side finality is enabled.
#[cfg(test)]
fn write_resolve_cache(data_root: &std::path::Path, full: &str, address: &str) {
    write_resolve_cache_bound(data_root, full, address, None);
}

#[derive(Debug, Eq, PartialEq)]
enum ResolveCacheWriteOutcome {
    Published,
    Superseded,
}

fn write_resolve_cache_bound(
    data_root: &std::path::Path,
    full: &str,
    address: &str,
    binding: Option<&(u64, String)>,
) {
    let _ = publish_resolve_cache_bound(data_root, full, address, binding);
}

fn publish_resolve_cache_bound(
    data_root: &std::path::Path,
    full: &str,
    address: &str,
    binding: Option<&(u64, String)>,
) -> std::io::Result<ResolveCacheWriteOutcome> {
    let finality_required =
        epix_chain::verify_finality_enabled() && cache_target_requires_finality(full);
    write_resolve_cache_bound_checked(
        data_root,
        full,
        address,
        binding,
        finality_required,
        |height, digest, temporary, destination| {
            match epix_chain::publish_if_finality_checkpoint_current(height, digest, || {
                publish_resolve_cache_temp(temporary, destination)
            }) {
                Some(result) => {
                    result?;
                    Ok(true)
                }
                None => Ok(false),
            }
        },
    )
}

fn write_resolve_cache_bound_checked(
    data_root: &std::path::Path,
    full: &str,
    address: &str,
    binding: Option<&(u64, String)>,
    finality_required: bool,
    publish_if_current: impl FnOnce(
        u64,
        &str,
        &std::path::Path,
        &std::path::Path,
    ) -> std::io::Result<bool>,
) -> std::io::Result<ResolveCacheWriteOutcome> {
    let full = normalize_resolve_target(full);
    let path = resolve_cache_path(data_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if finality_required && binding.is_none() {
        return Ok(ResolveCacheWriteOutcome::Superseded);
    }

    let lock = resolve_cache_lock(&path);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // The Arc mutex serializes tasks in this process. The lock file extends the
    // same read-modify-write critical section across separate node processes
    // that share a data root.
    let _process_guard = resolve_cache_process_lock(&path)?;
    let mut cache = read_resolve_cache_for_update(&path)?;

    // A delayed writer must never downgrade a newer binding already published
    // for the same name in any casing, even if its caller supplies a faulty
    // current-binding predicate.
    if let Some((height, _)) = binding {
        let existing_height = cache
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(&full))
            .filter_map(|(_, entry)| entry.get("finality_height").and_then(serde_json::Value::as_u64))
            .max();
        if existing_height.is_some_and(|existing| existing > *height) {
            return Ok(ResolveCacheWriteOutcome::Superseded);
        }
    }

    let mut entry = serde_json::json!({
        "address": address,
        "resolved_at": now_secs(),
    });
    if let Some((height, digest)) = binding {
        entry["finality_height"] = serde_json::json!(height);
        entry["finality_digest"] = serde_json::json!(digest);
    }
    cache.insert(full, entry);
    let bytes = serde_json::to_vec_pretty(&cache).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("cannot serialize resolve cache {}: {error}", path.display()),
        )
    })?;
    let published = persist_resolve_cache_atomic(&path, &bytes, |temporary, destination| {
        if let Some((height, digest)) = binding {
            publish_if_current(*height, digest, temporary, destination)
        } else {
            publish_resolve_cache_temp(temporary, destination)?;
            Ok(true)
        }
    })?;
    Ok(if published {
        ResolveCacheWriteOutcome::Published
    } else {
        ResolveCacheWriteOutcome::Superseded
    })
}

/// Read the private per-run native-messaging token written by the node.
pub fn read_nmh_auth_token(data_root: &std::path::Path) -> Result<String, String> {
    let path = data_root.join(NMH_TOKEN_RELATIVE_PATH);
    let encoded = std::fs::read(&path)
        .map_err(|e| format!("cannot read native-messaging token {}: {e}", path.display()))?;
    let token = decode_nmh_token(&encoded)?;
    let token = token.trim().to_string();
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "native-messaging token {} is malformed",
            path.display()
        ));
    }
    Ok(token)
}

fn write_nmh_auth_token(data_root: &std::path::Path, token: &str) -> Result<(), String> {
    use std::io::Write as _;

    let path = data_root.join(NMH_TOKEN_RELATIVE_PATH);
    let parent = path.parent().ok_or_else(|| {
        format!(
            "native-messaging token path has no parent: {}",
            path.display()
        )
    })?;
    std::fs::create_dir_all(parent).map_err(|e| {
        format!(
            "cannot create native-messaging token directory {}: {e}",
            parent.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "cannot secure native-messaging token directory {}: {e}",
                parent.display()
            )
        })?;
    }

    // DPAPI can fail. Encode before opening the live file so a protection
    // failure cannot truncate the previous run's still-usable credential.
    let encoded = encode_nmh_token(token)?;

    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|e| {
        format!(
            "cannot write native-messaging token {}: {e}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "cannot secure native-messaging token {}: {e}",
                    path.display()
                )
            })?;
    }
    file.write_all(&encoded)
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            format!(
                "cannot persist native-messaging token {}: {e}",
                path.display()
            )
        })
}

#[cfg(not(windows))]
fn encode_nmh_token(token: &str) -> Result<Vec<u8>, String> {
    Ok(token.as_bytes().to_vec())
}

#[cfg(not(windows))]
fn decode_nmh_token(encoded: &[u8]) -> Result<String, String> {
    String::from_utf8(encoded.to_vec())
        .map_err(|_| "native-messaging token is not valid UTF-8".to_string())
}

/// Protect the bearer token with Windows DPAPI in the current-user scope. A
/// permissive inherited ACL then reveals only ciphertext to another account.
#[cfg(windows)]
struct LocalAllocGuard(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        // SAFETY: this guard is constructed only from a non-null DPAPI output
        // allocation, which the API requires callers to release with LocalFree.
        unsafe {
            windows_sys::Win32::Foundation::LocalFree(self.0);
        }
    }
}

#[cfg(windows)]
fn copy_dpapi_output(
    output: windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
    operation: &str,
) -> Result<Vec<u8>, String> {
    if output.pbData.is_null() || output.cbData == 0 {
        if !output.pbData.is_null() {
            drop(LocalAllocGuard(output.pbData.cast()));
        }
        return Err(format!(
            "{operation} returned an empty native-messaging token buffer"
        ));
    }
    let _allocation = LocalAllocGuard(output.pbData.cast());
    // SAFETY: the non-null DPAPI output remains owned by `_allocation` and is
    // valid for exactly `cbData` bytes until the copy completes.
    Ok(unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec())
}

#[cfg(windows)]
fn encode_nmh_token(token: &str) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input_len = u32::try_from(token.len())
        .map_err(|_| "native-messaging token is too large".to_string())?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: input_len,
        pbData: token.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input points to `token` for this call. DPAPI allocates the
    // output with LocalAlloc; it is copied before LocalFree.
    if unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    } == 0
    {
        return Err(format!(
            "cannot protect native-messaging token: {}",
            std::io::Error::last_os_error()
        ));
    }
    copy_dpapi_output(output, "CryptProtectData")
}

#[cfg(windows)]
fn decode_nmh_token(encoded: &[u8]) -> Result<String, String> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input_len = u32::try_from(encoded.len())
        .map_err(|_| "protected native-messaging token is too large".to_string())?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: input_len,
        pbData: encoded.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input points to `encoded` for this call. No UI or optional
    // entropy is used. Output is copied and released with LocalFree.
    if unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    } == 0
    {
        return Err(format!(
            "cannot unprotect native-messaging token for this Windows user: {}",
            std::io::Error::last_os_error()
        ));
    }
    let bytes = copy_dpapi_output(output, "CryptUnprotectData")?;
    String::from_utf8(bytes)
        .map_err(|_| "unprotected native-messaging token is not valid UTF-8".to_string())
}

/// The shared data root: `EPIX_DATA_DIR` if set, else the `data_dir`
/// configured in the default location's `epixnet.conf`, else the conventional
/// per-OS application-data location (`~/Library/Application Support/EpixNet`
/// on macOS, `%APPDATA%\EpixNet` on Windows, `$XDG_DATA_HOME/EpixNet` or
/// `~/.local/share/EpixNet` on Linux). Shared by the server binary and the
/// desktop browser so they use one identity, xite set, and Tor state.
pub fn data_root() -> PathBuf {
    epix_ui::paths::data_root()
}

/// Open `url` in the default browser (best effort, platform-specific).
pub fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let (cmd, args): (&str, &[&str]) = ("open", &[]);
    #[cfg(target_os = "windows")]
    let (cmd, args): (&str, &[&str]) = ("cmd", &["/C", "start", ""]);
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let (cmd, args): (&str, &[&str]) = ("xdg-open", &[]);
    let _ = std::process::Command::new(cmd).args(args).arg(url).spawn();
}

#[cfg(test)]
#[path = "tests/navigation.rs"]
mod navigation_tests;

#[cfg(test)]
#[path = "tests/standalone_launch.rs"]
mod standalone_launch_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "i2p")]
    #[tokio::test]
    async fn i2p_first_online_boot_matches_config_and_honors_saved_choices() {
        let state = AppState::new("test");
        state.set_offline_by_policy(true);
        assert_eq!(i2p_boot_mode(&state).await, "disable");
        assert_eq!(state.config_get("i2p").await, None);

        state.set_offline_by_policy(false);
        let default = if cfg!(feature = "i2p-autostart") { "embedded" } else { "disable" };
        assert_eq!(state.config_list().await["i2p"]["default"], default);
        assert_eq!(i2p_boot_mode(&state).await, default);
        for mode in ["disable", "external", "embedded"] {
            state.config_set("i2p", serde_json::json!(mode)).await;
            state.set_offline_by_policy(true);
            assert_eq!(i2p_boot_mode(&state).await, "disable");
            state.set_offline_by_policy(false);
            assert_eq!(i2p_boot_mode(&state).await, mode);
        }
        state.config_set("i2p", serde_json::json!(false)).await;
        assert_eq!(i2p_boot_mode(&state).await, "disable");
    }

    #[cfg(unix)]
    #[test]
    fn admin_socket_skips_mobile_apps_and_preserves_unix_cli_path() {
        let root = std::path::Path::new("/data/epix");
        for os in ["ios", "android"] {
            assert_eq!(admin_socket_path(root, os), None, "{os}");
        }
        for os in ["macos", "linux", "freebsd"] {
            assert_eq!(
                admin_socket_path(root, os),
                Some(root.join("admin.sock")),
                "{os}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_restart_only_applies_to_its_main_process() {
        assert!(systemd_service_process(Some("42"), 42));
        for pid in [None, Some(""), Some("invalid"), Some("41"), Some("4294967296")] {
            assert!(!systemd_service_process(pid, 42), "{pid:?}");
        }
    }

    fn light_client_error(
        cause: epix_chain::TrustCause,
        message: &str,
    ) -> epix_chain::AdvanceError {
        epix_chain::AdvanceError {
            message: message.to_string(),
            cause,
            endpoint_specific: cause == epix_chain::TrustCause::Other,
        }
    }

    #[test]
    fn clock_skew_hint_names_the_clock_for_a_future_block_time() {
        let error = light_client_error(
            epix_chain::TrustCause::Clock,
            "light client: validator set handover at 6212615 REJECTED: the signed block \
             time (unix 1792874905) is ahead of this node's clock (leaving current pin \
             untouched)",
        );
        let hint =
            light_client_clock_skew_hint(&error, false).expect("a future block time is clock skew");
        assert!(hint.contains("cannot resolve until"), "{hint}");
        let with_pin = light_client_clock_skew_hint(&error, true).expect("the same with a pin");
        assert!(with_pin.contains("may stop resolving until"), "{with_pin}");
        assert!(hint.contains("clock"), "{hint}");
        assert!(hint.contains("NTP"), "{hint}");
        assert!(hint.contains("w32tm /resync"), "names the Windows fix: {hint}");
        assert!(
            hint.contains("handover at 6212615"),
            "keeps the verifier detail: {hint}"
        );
        // A stale agreed set is the same problem from the other side.
        let error = light_client_error(
            epix_chain::TrustCause::Clock,
            "network bootstrap: the agreed validator set at height 9 signed 7200s ago; refusing \
             a stale snapshot (or this node's clock is ahead)",
        );
        assert!(light_client_clock_skew_hint(&error, false).is_some());
    }

    #[test]
    fn clock_skew_hint_leaves_other_light_client_errors_alone() {
        use epix_chain::TrustCause::{Other, Route, Sources};
        for (cause, message) in [
            (Route, "light client: rpc request failed: Tor-always mode: chain RPC blocked until Tor is ready"),
            (Sources, "network bootstrap: only 1/4 sources reachable (need 2)"),
            (Other, "light client: cannot bridge trust from 5 to 900"),
        ] {
            let error = light_client_error(cause, message);
            assert!(light_client_clock_skew_hint(&error, false).is_none(), "{message}");
        }
    }

    /// A default INFO log must show why names do not open: the clock at
    /// once, anything else once it has repeated, a missing route never.
    #[test]
    fn a_light_client_failure_streak_reaches_the_log_once() {
        use epix_chain::TrustCause::{Clock, Route, Sources};
        let mut streak = LightClientLogStreak::default();
        let route = light_client_error(Route, "light client: no route yet");
        for _ in 0..5 {
            assert_eq!(light_client_failure_log(&route, &mut streak, false).0, "DEBUG");
        }
        let sources = light_client_error(Sources, "network bootstrap: only 1/4 sources reachable");
        let levels: Vec<&str> =
            (0..5).map(|_| light_client_failure_log(&sources, &mut streak, false).0).collect();
        assert_eq!(levels, ["DEBUG", "DEBUG", "WARN", "DEBUG", "DEBUG"]);
        let warned = {
            let mut fresh = LightClientLogStreak { failures: 2, warned: Vec::new() };
            light_client_failure_log(&sources, &mut fresh, false).1
        };
        assert!(warned.contains("only 1/4 sources reachable"), "{warned}");
        assert!(warned.contains("3 attempts in a row"), "{warned}");
        assert!(warned.contains("names do not open yet"), "{warned}");
        // With a usable pin names still open, and the line says so.
        let refresh = {
            let mut fresh = LightClientLogStreak { failures: 2, warned: Vec::new() };
            light_client_failure_log(&sources, &mut fresh, true).1
        };
        assert!(refresh.contains("3 attempts in a row"), "{refresh}");
        assert!(refresh.contains("names keep resolving"), "{refresh}");
        assert!(!refresh.contains("do not open"), "{refresh}");

        // The clock is named on its first failure, once.
        let clock = light_client_error(Clock, "the signed block time is ahead of this node's clock");
        let mut streak = LightClientLogStreak::default();
        assert_eq!(light_client_failure_log(&clock, &mut streak, false).0, "WARN");
        assert_eq!(light_client_failure_log(&clock, &mut streak, false).0, "DEBUG");
    }

    /// A clock that is ahead establishes trust and then fails every name
    /// proof as stale. The log names it, by the rule the screen uses, and
    /// stays quiet when the measured clock does not explain the refusals.
    #[test]
    fn refused_proofs_are_put_down_to_the_clock_only_on_evidence() {
        let reading = |cause: Option<&str>, offset: Option<i64>| {
            let mut status = epix_chain::lc_status::get();
            status.phase = "anchored".to_string();
            status.cause = cause.map(str::to_string);
            status.clock_offset_secs = offset;
            status.clock_offset_floor = false;
            status
        };
        let fast = refused_proofs_clock_log(&reading(None, Some(325))).expect("five minutes fast");
        assert!(fast.contains("325s ahead of the chain"), "{fast}");
        assert!(fast.contains("name servers are that far behind"), "{fast}");
        assert!(fast.contains("w32tm /resync"), "{fast}");
        // A cycle that is still running has not measured yet.
        let mut running = reading(None, Some(325));
        running.phase = "verifying".to_string();
        assert!(refused_proofs_clock_log(&running).is_none());
        assert!(refused_proofs_clock_log(&reading(None, Some(24))).is_none());
        assert!(refused_proofs_clock_log(&reading(None, Some(-75))).is_none());
        assert!(refused_proofs_clock_log(&reading(None, None)).is_none());
        let slow = refused_proofs_clock_log(&reading(Some("clock"), Some(-700))).expect("behind");
        assert!(slow.contains("is about 700s behind the chain"), "{slow}");
        // Measured against the stored pin, the gap is only a lower bound.
        let mut bound = reading(Some("clock"), Some(-700));
        bound.clock_offset_floor = true;
        let bound = refused_proofs_clock_log(&bound).expect("behind by at least that much");
        assert!(bound.contains("is at least 700s behind the chain"), "{bound}");
        assert!(!slow.contains("name servers"), "lagging servers cannot make a clock slow: {slow}");
    }

    /// A bootstrap that ran out of time gets more of it on the next cycle,
    /// up to a bound. Only a success goes back to the short default: a
    /// failure past the sources shows the current timeout was enough.
    #[test]
    fn the_probe_timeout_grows_only_while_sources_run_out_of_time() {
        use epix_chain::TrustCause::{Clock, Disagreement, Route, Sources};
        let short = epix_chain::PROBE_TIMEOUT;
        let failed = |cause| Err(light_client_error(cause, "failed"));
        assert_eq!(next_probe_timeout(short, &failed(Sources), true), short * 2);
        assert_eq!(next_probe_timeout(short * 2, &failed(Sources), true), short * 4);
        assert_eq!(next_probe_timeout(short * 4, &failed(Sources), true), MAX_PROBE_TIMEOUT);
        assert_eq!(
            next_probe_timeout(MAX_PROBE_TIMEOUT, &failed(Sources), true),
            MAX_PROBE_TIMEOUT
        );
        // Sources that refused at once were not short of time.
        assert_eq!(next_probe_timeout(short, &failed(Sources), false), short);
        assert_eq!(next_probe_timeout(short * 4, &failed(Route), false), short * 4, "no route");
        assert_eq!(next_probe_timeout(short * 4, &failed(Clock), true), short * 4);
        assert_eq!(next_probe_timeout(short * 4, &failed(Disagreement), true), short * 4);
        let advanced = Ok(epix_chain::Advance::UpToDate { height: 7 });
        assert_eq!(next_probe_timeout(short * 4, &advanced, true), short);
    }

    /// A failure that does not depend on the followed endpoint is not
    /// repeated once per endpoint: with nothing to bootstrap from, the cycle
    /// ends after the first try.
    #[tokio::test]
    async fn a_failed_bootstrap_is_not_repeated_for_every_endpoint() {
        use std::io::{Read as _, Write as _};
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Two "sources" that answer every request with an error page.
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let counted = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        // No test in this crate installs a pin, so the cycle below takes the
        // cold-bootstrap path and changes no trust state when it fails.
        let state = Arc::new(AppState::new("test"));
        let mut cfg = epix_chain::LightClientConfig::new();
        cfg.bootstrap_sources = vec![url.clone(), format!("{url}/second")];
        cfg.probe_timeout = std::time::Duration::from_secs(5);
        let mut candidates = vec![url.clone(), format!("{url}/b"), format!("{url}/c"), format!("{url}/d")];

        let outcome = advance_with_rpc_rotation(&state, &mut cfg, &mut candidates).await;

        let error = outcome.expect_err("nothing answered");
        assert_eq!(error.cause, epix_chain::TrustCause::Sources, "{error}");
        assert!(error.message.contains("HTTP 503"), "the status is in the error: {error}");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "one probe per source, not one per endpoint");
    }

    /// A layer that counts the events the throttle lets through to it.
    struct CountEvents(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountEvents {
        fn on_event(
            &self,
            _event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    #[test]
    fn repeated_warning_throttle_drops_only_emissarys_lease_set_repeats() {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::Layer as _;
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry()
            .with(CountEvents(seen.clone()).with_filter(RepeatedWarningThrottle));
        tracing::subscriber::with_default(subscriber, || {
            // The per-second repeat: the first of the streak passes, the
            // next ones (same second, same streak) are swallowed.
            for _ in 0..5 {
                tracing::warn!(
                    target: "emissary::destination::lease-set",
                    local = %"oLt8E42s",
                    "cannot publish lease set, no inbound tunnels",
                );
            }
            // Other warnings from that target, and from anywhere else, pass.
            tracing::warn!(
                target: "emissary::destination::lease-set",
                "non-existent inbound tunnel about to expire",
            );
            tracing::warn!(target: "emissary::tunnel::pool", "tunnel build failed");
            tracing::info!("unrelated");
        });
        assert_eq!(seen.load(std::sync::atomic::Ordering::Acquire), 1 + 3);
        assert!(
            epix_runtime::i2p_health::inbound_tunnels_missing().is_some(),
            "the streak was recorded for the I2P status loop"
        );
    }

    #[tokio::test]
    async fn boot_progress_reports_data_failure_without_prepared() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("not-a-directory");
        tokio::fs::write(&root, b"existing file").await.unwrap();
        let stages = std::sync::Mutex::new(Vec::new());
        let result = boot_with_progress(NodeOptions::new(&root, "dashboard.epix"), |stage| {
            stages.lock().unwrap().push(stage);
        })
        .await;
        assert!(matches!(result, Err(error) if error.contains("Cannot open data directory")));
        assert_eq!(*stages.lock().unwrap(), vec![BootStage::PreparingData]);
        assert_eq!(tokio::fs::read(&root).await.unwrap(), b"existing file");
    }

    #[test]
    fn desktop_data_ownership_outlives_returned_state_handles() {
        const WORKER: &str = "EPIX_DESKTOP_LEASE_WORKER";
        if std::env::var_os(WORKER).is_some() {
            let lease = prepare_data_root().unwrap();
            let root = lease.root().to_path_buf();
            drop(lease);
            assert!(epix_ui::data_relocation::DataRootLease::acquire(&root).is_err(),
                "bounded runtime shutdown must not release desktop ownership early");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::desktop_data_ownership_outlives_returned_state_handles"])
            .env(WORKER, "1")
            .env("EPIX_DATA_DIR", root.path())
            .status().unwrap();
        assert!(status.success());
        assert!(epix_ui::data_relocation::DataRootLease::acquire(root.path()).is_ok(),
            "process exit releases ownership");
    }

    #[tokio::test]
    async fn boot_refuses_a_busy_data_root_before_opening_state() {
        let dir = tempfile::tempdir().unwrap();
        let lease = epix_ui::data_relocation::DataRootLease::acquire(dir.path()).unwrap();
        let result = boot(NodeOptions::new(dir.path(), "dashboard.epix")).await;
        assert!(result.is_err());
        assert!(!dir.path().join("private/users.json").exists());
        assert!(!dir.path().join("xid_lc_pin.json").exists());
        drop(lease);
    }

    #[tokio::test]
    async fn boot_rejects_a_prepared_lease_for_another_root() {
        let held = tempfile::tempdir().unwrap();
        let requested = tempfile::tempdir().unwrap();
        let lease = epix_ui::data_relocation::DataRootLease::acquire(held.path()).unwrap();
        let result = boot_with_data_lease(
            NodeOptions::new(requested.path(), "dashboard.epix"), Arc::new(lease), |_| {},
        ).await;
        assert!(matches!(result, Err(error) if error.contains("does not match")));
        assert!(!requested.path().join("private").exists());
    }

    #[test]
    fn boot_progress_reports_offline_stages_before_serving() {
        const WORKER_ENV: &str = "EPIX_BOOT_PROGRESS_WORKER";
        if std::env::var_os(WORKER_ENV).is_some() {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(verify_offline_boot_progress());
            return;
        }
        // Boot installs process-wide chain trust and routing. Run the real
        // offline node in its own process so parallel tests stay independent.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::boot_progress_reports_offline_stages_before_serving",
                "--nocapture",
            ])
            .env(WORKER_ENV, "1")
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "offline boot progress child failed: {status}");
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("offline boot progress child timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    async fn verify_offline_boot_progress() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::create_dir(dir.path().join("private")).await.unwrap();
        tokio::fs::write(
            dir.path().join("private/config.json"),
            br#"{"offline":true,"xid_lc_enabled":false}"#,
        )
        .await
        .unwrap();
        let stages = std::sync::Mutex::new(Vec::new());
        let mut opts = NodeOptions::new(dir.path(), DASHBOARD_XITE_ADDRESS);
        opts.ui_addr = "127.0.0.1:0".to_string();
        let (server, running) = boot_with_progress(opts, |stage| {
            if stage == BootStage::Prepared {
                let port: u16 = std::fs::read_to_string(dir.path().join("ui_port"))
                    .unwrap()
                    .parse()
                    .unwrap();
                assert!(
                    std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_err(),
                    "Prepared must retain the UI listener before notifying the caller"
                );
            }
            stages.lock().unwrap().push(stage);
        })
        .await
        .unwrap();
        assert_eq!(
            *stages.lock().unwrap(),
            vec![
                BootStage::PreparingData,
                BootStage::LoadingSettings,
                BootStage::RestoringXites,
                BootStage::RebuildingDatabases,
                BootStage::StartingServices,
                BootStage::Prepared,
            ]
        );
        assert!(running.state.offline_by_policy());
        assert_eq!(running.address, DASHBOARD_XITE_ADDRESS);
        assert!(epix_ui::data_relocation::DataRootLease::acquire(dir.path()).is_err(),
            "node state must retain exclusive ownership after boot returns");
        drop(server);
    }

    #[test]
    fn missing_finality_pin_is_the_normal_network_bootstrap_state() {
        // No pin file is a fresh install, not an error: the light client
        // network-quorum-bootstraps trust (initialize_xid_finality keeps
        // verification ON and failing closed until it completes).
        let dir = tempfile::tempdir().unwrap();
        let pin = dir.path().join("xid_pin.json");
        assert_eq!(read_xid_finality_pin(&pin).unwrap(), None);
    }

    #[test]
    fn finality_pin_read_errors_never_downgrade() {
        let dir = tempfile::tempdir().unwrap();
        let pin = dir.path().join("xid_pin.json");
        std::fs::create_dir(&pin).unwrap();
        let err = read_xid_finality_pin(&pin).unwrap_err();
        assert!(err.contains("Refusing to downgrade"));
    }

    #[test]
    fn present_finality_pin_is_returned() {
        let dir = tempfile::tempdir().unwrap();
        let pin = dir.path().join("xid_pin.json");
        std::fs::write(&pin, b"trusted bytes").unwrap();
        assert_eq!(
            read_xid_finality_pin(&pin).unwrap(),
            Some(b"trusted bytes".to_vec())
        );
    }

    fn entries(names: &[&str]) -> Vec<epix_xite::FileEntry> {
        names
            .iter()
            .map(|n| epix_xite::FileEntry {
                inner_path: (*n).to_string(),
                size: 0,
                sha512: String::new(),
            })
            .collect()
    }

    fn signed_manifest(mut content: serde_json::Value, privatekey: &str) -> Vec<u8> {
        epix_content::sign(&mut content, privatekey).unwrap();
        serde_json::to_vec(&content).unwrap()
    }

    fn address_for_privatekey(privatekey: &str) -> String {
        let signed = signed_manifest(serde_json::json!({}), privatekey);
        let content: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        content["signs"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone()
    }

    #[test]
    fn skipped_level_name_signed_child_uses_verified_root_governor() {
        let owner_key = "01".repeat(32);
        let address = address_for_privatekey(&owner_key);
        let admin_key = "02".repeat(32);
        let admin = address_for_privatekey(&admin_key);
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        storage
            .write(
                "content.json",
                &signed_manifest(
                    serde_json::json!({
                        "address": address,
                        "modified": 1,
                        "files": {},
                        "includes": {
                            "deep/path/content.json": {
                                "signers": ["admin.epix"],
                                "signers_required": 1
                            }
                        }
                    }),
                    &owner_key,
                ),
            )
            .unwrap();
        let child = signed_manifest(
            serde_json::json!({
                "address": address,
                "inner_path": "deep/path/content.json",
                "modified": 2,
                "files": {}
            }),
            &admin_key,
        );
        storage.write("deep/path/content.json", &child).unwrap();
        storage
            .write(
                "deep/content.json",
                br#"{"inner_path":"deep/content.json","user_contents":{}}"#,
            )
            .unwrap();

        let mut xite = Xite::new(Address::parse(address).unwrap(), storage);
        assert!(xite.load_content().unwrap());
        assert_eq!(
            xite.governing_content_path("deep/path/content.json").as_deref(),
            Some("deep/content.json"),
            "the corrupt closer manifest shadows a disk-backed parent lookup"
        );
        let mut walk = xite
            .begin_verified_manifest_walk(vec!["deep/path/content.json".to_string()], 2)
            .unwrap()
            .unwrap();
        let governing = xite
            .next_stored_manifest_governing_path(&walk, "deep/path/content.json")
            .unwrap()
            .unwrap();
        assert_eq!(governing, "content.json");
        let parent: serde_json::Value =
            serde_json::from_slice(&xite.storage().read(&governing).unwrap()).unwrap();
        assert_eq!(
            epix_content::verify::content_xid_names(&parent, "deep/path/content.json"),
            vec!["admin.epix".to_string()]
        );
        let xid_map = std::collections::HashMap::from([(
            "admin.epix".to_string(),
            vec![epix_content::XidIdentity {
                address: admin,
                active: true,
                revoked_at_time: 0,
            }],
        )]);
        let verified = xite
            .verify_next_stored_manifest(&mut walk, "deep/path/content.json", &xid_map)
            .unwrap()
            .unwrap();
        assert_eq!(verified.governing_path(), "content.json");
    }

    /// A failed clone has to name the file that blocked it: a bare count left
    /// no way to tell an unreachable seeder from a file no peer can ever
    /// serve, which is what made a single empty file so hard to track down.
    #[test]
    fn a_missing_file_error_names_the_files() {
        assert_eq!(name_sample(&entries(&["index.html"])), "index.html");
        assert_eq!(name_sample(&entries(&["a.js", "b.css"])), "a.js, b.css");
    }

    /// Bounded, so a xite missing its whole file set does not put hundreds of
    /// paths in one error line.
    #[test]
    fn a_long_missing_list_is_truncated_with_a_count() {
        let many: Vec<String> = (0..13).map(|i| format!("f{i}.bin")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let out = name_sample(&entries(&refs));
        assert!(out.starts_with("f0.bin, f1.bin, "), "keeps the first entries: {out}");
        assert!(out.ends_with("f9.bin (+3 more)"), "cuts at 10 and counts the rest: {out}");
        assert!(!out.contains("f10.bin"), "the truncated entries are not listed");
    }

    #[test]
    fn clone_display_size_totals_saturate() {
        assert_eq!(saturating_size_total([i64::MAX, 1]), i64::MAX);
        assert_eq!(saturating_size_total([-1, 2, 3]), 5);
    }

    #[tokio::test]
    async fn child_apply_retries_signer_failures_but_not_guarded_availability() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let outcome = retry_child_manifest_apply(|| {
            let attempt = observed.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt < 2 {
                    Err("File child invalid: Valid signs: 0/1".to_string())
                } else {
                    Ok(epix_ui::state::InboundUpdate::Applied)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(outcome, epix_ui::state::InboundUpdate::Applied);
        assert_eq!(attempts.load(Ordering::SeqCst), CHILD_APPLY_ATTEMPTS);

        let guarded_attempts = Arc::new(AtomicUsize::new(0));
        let guarded_observed = guarded_attempts.clone();
        let error = retry_child_manifest_apply(|| {
            guarded_observed.fetch_add(1, Ordering::SeqCst);
            async { Err("Child update is not yet fully available".to_string()) }
        })
        .await
        .unwrap_err();
        assert!(error.contains("not yet fully available"));
        assert_eq!(guarded_attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn child_callback_work_is_bounded_and_complete() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        const ITEMS: usize = 12;
        let (tx, rx) = tokio::sync::mpsc::channel(CHILD_MANIFEST_PAGE_SIZE);
        assert_eq!(tx.capacity(), CHILD_MANIFEST_PAGE_SIZE);
        let producer = tokio::spawn(async move {
            for item in 0..ITEMS {
                tx.send((format!("child-{item}"), Vec::new()))
                    .await
                    .unwrap();
            }
        });
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let task_active = active.clone();
        let task_max = max_active.clone();
        let (received, outcomes) = consume_bounded_child_callbacks(rx, move |_path, _bytes| {
            let active = task_active.clone();
            let max_active = task_max.clone();
            async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                (Ok(epix_ui::state::InboundUpdate::NotChanged), Vec::new())
            }
        })
        .await;
        producer.await.unwrap();

        assert_eq!(received.len(), ITEMS);
        assert_eq!(outcomes.len(), ITEMS);
        assert!(max_active.load(Ordering::SeqCst) <= CHILD_APPLY_CONCURRENCY);

        let names = (0..CHILD_DATA_PAGE_SIZE * 2 + 1)
            .map(|index| format!("data-{index}"))
            .collect::<Vec<_>>();
        let refs = names.iter().map(String::as_str).collect::<Vec<_>>();
        let mut data = entries(&refs).into_iter();
        let mut page_sizes = Vec::new();
        loop {
            let page = next_child_data_page(&mut data);
            if page.is_empty() {
                break;
            }
            page_sizes.push(page.len());
        }
        assert_eq!(
            page_sizes,
            vec![CHILD_DATA_PAGE_SIZE, CHILD_DATA_PAGE_SIZE, 1]
        );

        let (data_tx, mut data_rx) = tokio::sync::mpsc::channel(CHILD_DATA_PAGE_SIZE);
        for index in 0..CHILD_DATA_PAGE_SIZE {
            data_tx.try_send(format!("landed-{index}")).unwrap();
        }
        let fallback = data_tx
            .try_send("verify-and-ingest".to_string())
            .unwrap_err()
            .into_inner();
        assert_eq!(fallback, "verify-and-ingest");
        assert_eq!(data_rx.len(), CHILD_DATA_PAGE_SIZE);
        drop(data_tx);
        while data_rx.recv().await.is_some() {}
    }

    #[test]
    fn legacy_child_paths_only_report_required_files_without_edx_authority() {
        let manifest = serde_json::to_vec(&serde_json::json!({
            "files": {
                "legacy.bin": { "sha512": "old", "size": 3 },
                "object.bin": { "sha512": "new", "size": 3, "b3": "abc" },
                "sharded.bin": { "sha512": "shard", "size": 3 }
            },
            "files_optional": {
                "optional.bin": { "sha512": "optional", "size": 3 }
            },
            "files_shard": {
                "sharded.bin": { "chunks": [] }
            }
        }))
        .unwrap();

        assert_eq!(
            legacy_required_paths("data/users/alice/content.json", &manifest),
            vec!["data/users/alice/legacy.bin"]
        );
        assert!(legacy_required_paths("content.json", b"not json").is_empty());
    }

    #[test]
    fn configured_ui_port_is_validated_and_preserves_bind_host() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("private")).unwrap();
        let path = dir.path().join("private/config.json");
        assert_eq!(configured_ui_bind(dir.path(), DEFAULT_UI_ADDR).unwrap(), DEFAULT_UI_ADDR);
        for value in [serde_json::json!(44990), serde_json::json!("44990")] {
            std::fs::write(&path, serde_json::json!({"ui_port":value}).to_string()).unwrap();
            assert_eq!(configured_ui_bind(dir.path(), DEFAULT_UI_ADDR).unwrap(), "127.0.0.1:44990");
            assert_eq!(configured_ui_bind(dir.path(), "[::1]:42222").unwrap(), "[::1]:44990");
        }
        for value in [serde_json::json!(0), serde_json::json!(65536), serde_json::json!(-1), serde_json::json!(true), serde_json::json!("customnumberhere"), serde_json::json!(null)] {
            std::fs::write(&path, serde_json::json!({"ui_port":value}).to_string()).unwrap();
            assert!(configured_ui_bind(dir.path(), DEFAULT_UI_ADDR).unwrap_err().contains("ui_port"));
        }
        std::fs::write(&path, "[]").unwrap();
        assert!(configured_ui_bind(dir.path(), DEFAULT_UI_ADDR).is_err());
        std::fs::write(&path, "{").unwrap();
        assert!(configured_ui_bind(dir.path(), DEFAULT_UI_ADDR).is_err());
    }

    #[test]
    fn default_ui_scan_skips_legacy_service_ports() {
        let requested = "127.0.0.1:43109".parse().unwrap();
        let mut ports = Vec::new();
        let selected = bind_ui_listener_with(requested, 43109, |address| {
            ports.push(address.port());
            if address.port() == 43109 { Err(std::io::Error::from(std::io::ErrorKind::AddrInUse)) }
            else { Ok(address) }
        }).unwrap();
        assert_eq!(ports, [43109, 43114]);
        assert_eq!(selected.port(), 43114);
    }

    #[test]
    fn ui_bind_uses_first_available_port_without_skipping() {
        for ip in [std::net::Ipv4Addr::LOCALHOST.into(), std::net::Ipv6Addr::LOCALHOST.into()] {
            for occupied in [0, 1, 9] {
                let requested = std::net::SocketAddr::new(ip, DEFAULT_UI_PORT);
                let available = DEFAULT_UI_PORT + occupied;
                let mut attempts = Vec::new();
                let bound = bind_ui_listener_with(requested, DEFAULT_UI_PORT, |candidate| {
                    attempts.push(candidate);
                    if candidate.port() < available {
                        Err(std::io::Error::from(std::io::ErrorKind::AddrInUse))
                    } else {
                        Ok(candidate)
                    }
                })
                .unwrap();
                assert_eq!(bound, std::net::SocketAddr::new(ip, available));
                assert_eq!(
                    attempts,
                    (DEFAULT_UI_PORT..=available)
                        .map(|port| std::net::SocketAddr::new(ip, port))
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn ui_bind_does_not_retry_explicit_ports_or_other_errors() {
        use std::io::ErrorKind::{AddrInUse, AddrNotAvailable, PermissionDenied};

        for (port, kind, busy_first) in [
            (9999, AddrInUse, false),
            (0, AddrInUse, false),
            (DEFAULT_UI_PORT, PermissionDenied, false),
            (DEFAULT_UI_PORT, AddrNotAvailable, false),
            (DEFAULT_UI_PORT, PermissionDenied, true),
        ] {
            let requested = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let mut attempts = Vec::new();
            let error = bind_ui_listener_with(requested, DEFAULT_UI_PORT, |candidate| {
                attempts.push(candidate.port());
                let error_kind = if busy_first && candidate == requested { AddrInUse } else { kind };
                Err::<(), _>(std::io::Error::from(error_kind))
            })
            .unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(attempts, if busy_first { vec![port, port + 1] } else { vec![port] });
        }
    }

    #[test]
    fn ui_bind_stops_at_port_limit_without_wrapping() {
        let requested = std::net::SocketAddr::from(([127, 0, 0, 1], u16::MAX - 1));
        let mut attempts = Vec::new();
        let error = bind_ui_listener_with(requested, requested.port(), |candidate| {
            attempts.push(candidate.port());
            Err::<(), _>(std::io::Error::from(std::io::ErrorKind::AddrInUse))
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert_eq!(attempts, vec![u16::MAX - 1, u16::MAX]);
    }

    fn ui_test_listener_with_headroom() -> std::net::TcpListener {
        (30_000..60_000)
            .find_map(|port| {
                std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).ok()
            })
            .expect("a free loopback port with room for subsequent listeners")
    }

    #[test]
    fn ui_bind_retains_ports_for_ten_instances() {
        let first = ui_test_listener_with_headroom();
        let requested = first.local_addr().unwrap();
        let mut listeners = vec![first];
        for _ in 1..10 {
            let listener = bind_ui_listener_with(
                requested,
                requested.port(),
                std::net::TcpListener::bind,
            )
            .unwrap();
            assert!(listener.local_addr().unwrap().port() > requested.port());
            listeners.push(listener);
        }
        let ports: std::collections::HashSet<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        assert_eq!(ports.len(), 10);
        for listener in &listeners {
            assert!(std::net::TcpListener::bind(listener.local_addr().unwrap()).is_err());
        }
    }

    #[test]
    fn native_messaging_metadata_is_published_only_after_listener_ownership() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let hijacker = ui_test_listener_with_headroom();
        let requested = hijacker.local_addr().unwrap();
        std::fs::write(dir.path().join("ui_port"), requested.port().to_string()).unwrap();
        write_nmh_auth_token(dir.path(), &"11".repeat(32)).unwrap();

        let published = Cell::new(false);
        let token = "22".repeat(32);
        let (listener, bound, warnings) =
            bind_and_publish_ui_endpoint_with(requested, requested.port(), |bound| {
                assert!(bound.port() > requested.port(), "the occupied port must increment");
                assert!(
                    std::net::TcpListener::bind(bound).is_err(),
                    "publication must run only while the node owns the selected port"
                );
                published.set(true);
                publish_nmh_endpoint(dir.path(), bound, &token)
            })
            .unwrap();

        assert!(published.get());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("ui_port")).unwrap(),
            bound.port().to_string()
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("ui_addr")).unwrap(),
            bound.to_string()
        );
        assert_eq!(read_nmh_auth_token(dir.path()).unwrap(), token);
        assert!(
            std::net::TcpListener::bind(bound).is_err(),
            "UiServer must receive a retained listener, not a probe result"
        );
        drop(listener);
    }

    #[test]
    fn failed_endpoint_metadata_does_not_rotate_native_messaging_secret() {
        for field in ["ui_port", "ui_addr"] {
            let dir = tempfile::tempdir().unwrap();
            let token = "11".repeat(32);
            write_nmh_auth_token(dir.path(), &token).unwrap();
            std::fs::create_dir(dir.path().join(field)).unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let warnings = publish_nmh_endpoint(dir.path(), listener.local_addr().unwrap(), &"22".repeat(32));
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("refusing to publish"));
            assert_eq!(read_nmh_auth_token(dir.path()).unwrap(), token);
        }
    }

    #[test]
    fn parse_target_strips_scheme_and_path() {
        assert_eq!(parse_target("epix://talk.epix/topic/1"), "talk.epix");
        assert_eq!(parse_target("epix://talk.epix"), "talk.epix");
        assert_eq!(parse_target("talk.epix"), "talk.epix");
        assert_eq!(parse_target("epix1abcdef"), "epix1abcdef");
        assert_eq!(parse_target("epix://dashboard.epix/?x=1#frag"), "dashboard.epix");
        // A bare scheme with no host falls back to the raw arg.
        assert_eq!(parse_target("epix://"), "epix://");
        // Full browser URLs (cold start with a URL argument, OS handoffs):
        // the scheme must never be mistaken for the host.
        assert_eq!(parse_target("https://talk.epix/?Topic:123_mud.epix"), "talk.epix");
        assert_eq!(parse_target("http://talk.epix/topic/1"), "talk.epix");
        assert_eq!(
            parse_target("https://epix1frc9dzz7paj0wqhdjc3rh9vl7zhdy3t6dcm647.epix/"),
            "epix1frc9dzz7paj0wqhdjc3rh9vl7zhdy3t6dcm647.epix"
        );
        // `://` mid-arg without a valid scheme in front is not a scheme.
        assert_eq!(parse_target("1://x"), "1:");
    }

    #[test]
    fn parse_inner_path_keeps_path_and_query() {
        assert_eq!(parse_inner_path("epix://talk.epix/topic/1"), "/topic/1");
        assert_eq!(parse_inner_path("epix://talk.epix/?q=2"), "/?q=2");
        assert_eq!(parse_inner_path("epix://talk.epix"), "");
        assert_eq!(parse_inner_path("talk.epix/a"), "/a");
        assert_eq!(parse_inner_path("https://talk.epix/?Topic:123_mud.epix"), "/?Topic:123_mud.epix");
    }

    #[test]
    fn domain_case_launch_normalizes_only_valid_targets_and_keeps_inner_url() {
        let suffix = "/Docs/Mixed%23Name.html?Token=AbC%2FZ#KeepCase";
        let url = format!("https://TaLk.EPIX{suffix}");
        assert_eq!(parse_target(&url), "talk.epix");
        assert_eq!(parse_inner_path(&url), suffix);
        for target in ["TaLk.EPIX", "TALK", "Epix1Shop.EpIx"] {
            let expected = if target.contains('.') {
                target.to_ascii_lowercase()
            } else {
                format!("{}.epix", target.to_ascii_lowercase())
            };
            assert!(matches!(
                select_launch_from(target, |key| {
                    assert_eq!(key, expected);
                    None
                }, |_| false).unwrap(),
                LaunchSelection::Deferred { display } if display == expected
            ));
        }
        let uppercase = DASHBOARD_XITE_ADDRESS.to_ascii_uppercase();
        for target in [uppercase.clone(), format!("{uppercase}.EpIx")] {
            assert!(matches!(
                select_launch_from(&parse_target(&target), |_| panic!("address must not use cache"), |_| false).unwrap(),
                LaunchSelection::Resolved { address, verified: true, .. }
                    if address == DASHBOARD_XITE_ADDRESS
            ));
        }
        let mixed = format!("E{}", &DASHBOARD_XITE_ADDRESS[1..]);
        let typo = format!("{}q", &DASHBOARD_XITE_ADDRESS[..DASHBOARD_XITE_ADDRESS.len() - 1]);
        for label in [mixed, typo.to_ascii_uppercase()] {
            for target in [label.clone(), format!("{label}.EPIX")] {
                assert_eq!(parse_target(&target), target, "invalid spelling must not be repaired");
                assert!(select_launch_from(&target, |_| panic!("invalid address must not use cache"), |_| false).is_err());
                assert!(cache_target_requires_finality(&target));
            }
        }
    }

    #[test]
    fn domain_case_cache_reads_legacy_keys_and_prefers_canonical_key() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let other = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";
        let cache = serde_json::json!({
            "TaLk.EPIX": { "address": other, "resolved_at": now_secs() },
            "LEGACY.EPIX": DASHBOARD_XITE_ADDRESS,
        });
        std::fs::write(resolve_cache_path(root), serde_json::to_vec(&cache).unwrap()).unwrap();
        for name in ["talk.epix", "Talk.EPIX", "TALK.EPIX"] {
            assert_eq!(validated_cached_resolution(root, name).unwrap().address, other);
            assert!(!needs_chain_resolve(root, name));
        }
        let legacy = validated_cached_resolution(root, "Legacy.epix").unwrap();
        assert_eq!(legacy.address, DASHBOARD_XITE_ADDRESS);
        assert!(legacy.verified);
        assert!(!legacy.fresh, "a legacy string keeps its expired-cache semantics");

        write_resolve_cache(root, "TALK.EPIX", DASHBOARD_XITE_ADDRESS);
        let saved = read_resolve_cache(root);
        assert_eq!(saved["talk.epix"]["address"], DASHBOARD_XITE_ADDRESS);
        assert!(saved.contains_key("TaLk.EPIX"), "reading must not rewrite old entries");
        for name in ["talk.epix", "TaLk.EPIX", "TALK.EPIX"] {
            assert_eq!(validated_cached_resolution(root, name).unwrap().address, DASHBOARD_XITE_ADDRESS);
        }
    }

    #[test]
    fn domain_case_cache_writer_cannot_downgrade_a_legacy_binding() {
        let dir = tempfile::tempdir().unwrap();
        let path = resolve_cache_path(dir.path());
        let initial = serde_json::to_vec(&serde_json::json!({
            "TaLk.EPIX": {
                "address": DASHBOARD_XITE_ADDRESS, "resolved_at": now_secs(),
                "finality_height": 42, "finality_digest": "42".repeat(32),
            }
        })).unwrap();
        std::fs::write(&path, &initial).unwrap();
        let stale = (41, "41".repeat(32));
        let outcome = write_resolve_cache_bound_checked(
            dir.path(), "TALK.EPIX", "older", Some(&stale), true,
            |_, _, _, _| panic!("a stale spelling must fail before publication"),
        ).unwrap();
        assert_eq!(outcome, ResolveCacheWriteOutcome::Superseded);
        assert_eq!(std::fs::read(&path).unwrap(), initial);

        let current = (43, "43".repeat(32));
        let outcome = write_resolve_cache_bound_checked(
            dir.path(), "TALK.EPIX", DASHBOARD_XITE_ADDRESS, Some(&current), true,
            |height, digest, temporary, destination| {
                assert_eq!((height, digest), (43, current.1.as_str()));
                publish_resolve_cache_temp(temporary, destination)?;
                Ok(true)
            },
        ).unwrap();
        assert_eq!(outcome, ResolveCacheWriteOutcome::Published);
        let saved = read_resolve_cache(dir.path());
        assert_eq!(saved["talk.epix"]["finality_height"], 43);
        assert_eq!(saved["TaLk.EPIX"]["finality_height"], 42);
    }

    #[tokio::test]
    async fn domain_case_on_demand_shares_slots_and_rejects_invalid_addresses() {
        use epix_ui::OnDemandResolver as _;
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let resolver = OnDemand {
            state: state.clone(), data_root: dir.path().to_path_buf(), trackers: vec![],
            network_disabled: false, me: std::sync::Weak::new(),
            in_flight: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            in_flight_token: std::sync::atomic::AtomicU64::new(0),
            user_cursors: Default::default(),
            tor_expected: std::sync::atomic::AtomicBool::new(false),
            tor_always: std::sync::atomic::AtomicBool::new(false),
            resolving: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            verifier_wake: tokio::sync::Notify::new(),
        };
        let slot = resolver.claim_resolve_slot("Talk.EPIX").unwrap();
        assert!(resolver.is_resolving("tAlK.ePiX"));
        assert!(resolver.claim_resolve_slot("talk.epix").is_none());
        drop(slot);
        assert!(!resolver.is_resolving("TALK.EPIX"));
        assert!(resolver.claim_resolve_slot("TALK.EPIX").is_some());

        write_resolve_cache(dir.path(), "talk.epix", DASHBOARD_XITE_ADDRESS);
        let expected = Resolved { address: DASHBOARD_XITE_ADDRESS.into(), verified: true };
        for name in ["Talk.EPIX", "TALK.epix", "tAlK.ePiX"] {
            assert_eq!(resolver.resolve_host_cached_only(name).await, Some(expected.clone()));
            assert_eq!(resolver.resolve_host(name).await.unwrap(), expected);
            assert_eq!(resolver.resolve_with_status(name).await.unwrap(), expected);
            let status = state.resolve_status("talk.epix").await.unwrap();
            assert_eq!(status.state, "resolved");
            assert_eq!(status.address.as_deref(), Some(DASHBOARD_XITE_ADDRESS));
        }
        let uppercase = DASHBOARD_XITE_ADDRESS.to_ascii_uppercase();
        assert_eq!(resolver.resolve_host(&format!("{uppercase}.EPIX")).await.unwrap(), expected);
        assert_eq!(resolver.resolve_host_cached_only(&uppercase).await, Some(expected));
        let mixed = format!("E{}", &DASHBOARD_XITE_ADDRESS[1..]);
        let typo = format!("{}q", &DASHBOARD_XITE_ADDRESS[..DASHBOARD_XITE_ADDRESS.len() - 1]);
        for label in [mixed, typo.to_ascii_uppercase()] {
            let host = format!("{label}.EPIX");
            write_resolve_cache(dir.path(), &host, DASHBOARD_XITE_ADDRESS);
            write_resolve_cache(dir.path(), &host.to_ascii_lowercase(), DASHBOARD_XITE_ADDRESS);
            assert!(!needs_chain_resolve(dir.path(), &host));
            assert_eq!(resolver.resolve_host_cached_only(&host).await, None);
            assert!(matches!(resolver.resolve_host(&host).await, Err(ResolveError::MistypedAddress(_))));
            assert!(matches!(try_resolve_on_chain_bound(&label, "EPIX").await, Err(ResolveError::MistypedAddress(_))));
        }
        // Old registered keys still use their exact spelling for the local
        // owned-xite shortcut; they are not necessarily domain names.
        let legacy = "LegacyLocalKey";
        state.add_xite(legacy, XiteEntry {
            storage: XiteStorage::new(dir.path().join("legacy")), content: None,
        }).await;
        state.set_owned(legacy, true).await;
        resolver.ensure(legacy).await.unwrap();
    }

    #[test]
    fn resolve_cache_ttl_fresh_expired_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cached = |address: &str, verified: bool, fresh: bool| {
            Some(CachedResolution { address: address.into(), verified, fresh })
        };

        // Miss.
        assert_eq!(cached_resolution(root, "talk.epix"), None);

        // A fresh write is fresh (and, with verification off, verified).
        write_resolve_cache(root, "talk.epix", "epix1talk");
        assert_eq!(cached_resolution(root, "talk.epix"), cached("epix1talk", true, true));

        // An entry past the TTL reports expired (address still returned, so
        // callers can fall back to it when the chain is unreachable).
        let old = now_secs() - RESOLVE_CACHE_TTL_SECS - 1;
        let cache = serde_json::json!({
            "old.epix": { "address": "epix1old", "resolved_at": old },
            "legacy.epix": "epix1legacy",
        });
        std::fs::write(resolve_cache_path(root), serde_json::to_vec(&cache).unwrap()).unwrap();
        assert_eq!(cached_resolution(root, "old.epix"), cached("epix1old", true, false));

        // Legacy plain-string entries: address known, treated as expired.
        assert_eq!(cached_resolution(root, "legacy.epix"), cached("epix1legacy", true, false));

        // Re-writing upgrades a legacy entry to the timestamped form.
        write_resolve_cache(root, "legacy.epix", "epix1legacy");
        assert_eq!(cached_resolution(root, "legacy.epix"), cached("epix1legacy", true, true));
    }

    #[test]
    fn finality_mode_drops_unbound_entries_and_marks_superseded_ones_unverified() {
        let cached = |address: &str, verified: bool, fresh: bool| {
            Some(CachedResolution { address: address.into(), verified, fresh })
        };
        let unbound = serde_json::json!({
            "address": "epix1forged",
            "resolved_at": now_secs(),
        });
        assert_eq!(
            parse_cached_resolution(&unbound, true, |_height, _digest| true),
            None,
            "a fresh legacy cache entry must not bypass finality"
        );
        assert_eq!(
            parse_cached_resolution(&serde_json::json!("epix1forged"), true, |_h, _d| true),
            None,
            "a legacy string entry is a miss in finality mode"
        );
        assert_eq!(
            parse_cached_resolution(&unbound, false, |_height, _digest| false),
            cached("epix1forged", true, true),
            "explicit legacy mode keeps the compatibility cache"
        );

        let bound = serde_json::json!({
            "address": "epix1verified",
            "resolved_at": now_secs(),
            "finality_height": 42,
            "finality_digest": "11".repeat(32),
        });
        assert_eq!(
            parse_cached_resolution(&bound, true, |height, digest| {
                height == 42 && digest == "11".repeat(32)
            }),
            cached("epix1verified", true, true)
        );
        // Superseded: the answer stays known but unverified - it may serve a
        // xite already on disk, never drive a clone - and never counts as fresh.
        assert_eq!(
            parse_cached_resolution(&bound, true, |_height, _digest| false),
            cached("epix1verified", false, false),
            "a cache binding stops being verified when the checkpoint advances"
        );

        let pinned_at = 1_000_000_i64;
        let ws_period = 7 * 24 * 3600;
        let pin_current_at = |now: i64| now.saturating_sub(pinned_at) <= ws_period;
        assert_eq!(
            parse_cached_resolution(&bound, true, |_height, _digest| {
                pin_current_at(pinned_at + ws_period)
            }),
            cached("epix1verified", true, true),
            "the exact weak-subjectivity boundary is still usable"
        );
        assert_eq!(
            parse_cached_resolution(&bound, true, |_height, _digest| {
                pin_current_at(pinned_at + ws_period + 1)
            }),
            cached("epix1verified", false, false),
            "after pin expiry a disk entry is unverified, not gone"
        );
        assert_eq!(
            parse_cached_resolution(&bound, true, |height, _digest| height >= 43),
            cached("epix1verified", false, false),
            "a height-42 cache is unverified after a trusted repin at height 43"
        );
    }

    #[test]
    fn cross_process_resolve_cache_writer_worker() {
        if std::env::var_os("EPIX_RESOLVE_CACHE_WORKER").is_none() {
            return;
        }
        let root = PathBuf::from(std::env::var_os("EPIX_RESOLVE_CACHE_ROOT").unwrap());
        let ready = PathBuf::from(std::env::var_os("EPIX_RESOLVE_CACHE_READY").unwrap());
        let release = PathBuf::from(std::env::var_os("EPIX_RESOLVE_CACHE_RELEASE").unwrap());
        let binding = (41, "41".repeat(32));

        let outcome = write_resolve_cache_bound_checked(
            &root,
            "child.epix",
            "epix1child",
            Some(&binding),
            true,
            |_height, _digest, temporary, destination| {
                std::fs::write(&ready, b"ready")?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
                while !release.exists() {
                    if std::time::Instant::now() >= deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "parent never released resolve-cache writer",
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                publish_resolve_cache_temp(temporary, destination)?;
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(outcome, ResolveCacheWriteOutcome::Published);
    }

    #[test]
    fn child_process_cache_writer_cannot_clobber_a_concurrent_update() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("child-ready");
        let release = dir.path().join("release-child");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("tests::cross_process_resolve_cache_writer_worker")
            .arg("--nocapture")
            .env("EPIX_RESOLVE_CACHE_WORKER", "1")
            .env("EPIX_RESOLVE_CACHE_ROOT", dir.path())
            .env("EPIX_RESOLVE_CACHE_READY", &ready)
            .env("EPIX_RESOLVE_CACHE_RELEASE", &release)
            .spawn()
            .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "cache child did not become ready"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        let root = dir.path().to_path_buf();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let parent_writer = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let result = write_resolve_cache_bound_checked(
                &root,
                "parent.epix",
                "epix1parent",
                None,
                false,
                |_height, _digest, _temporary, _destination| Ok(false),
            );
            finished_tx.send(()).unwrap();
            result
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(15))
            .unwrap();
        assert!(
            finished_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "a second process must not pass the cache read-modify-write lock"
        );

        std::fs::write(&release, b"go").unwrap();
        assert!(child.wait().unwrap().success());
        finished_rx
            .recv_timeout(std::time::Duration::from_secs(15))
            .unwrap();
        assert_eq!(
            parent_writer.join().unwrap().unwrap(),
            ResolveCacheWriteOutcome::Published
        );

        let cache = read_resolve_cache_for_update(&resolve_cache_path(dir.path())).unwrap();
        assert_eq!(cache["child.epix"]["address"], "epix1child");
        assert_eq!(cache["parent.epix"]["address"], "epix1parent");
    }

    #[test]
    fn concurrent_resolve_cache_writers_do_not_lose_names_or_publish_partial_json() {
        let different = tempfile::tempdir().unwrap();
        let mut writers = Vec::new();
        for index in 0..24 {
            let root = different.path().to_path_buf();
            writers.push(std::thread::spawn(move || {
                write_resolve_cache_bound_checked(
                    &root,
                    &format!("name-{index}.epix"),
                    &format!("epix1address{index}"),
                    None,
                    false,
                    |_height, _digest, _temporary, _destination| Ok(false),
                )
                .unwrap()
            }));
        }
        for writer in writers {
            assert_eq!(writer.join().unwrap(), ResolveCacheWriteOutcome::Published);
        }
        let cache = read_resolve_cache_for_update(&resolve_cache_path(different.path())).unwrap();
        assert_eq!(cache.len(), 24, "read-modify-write must retain every name");
        for index in 0..24 {
            assert_eq!(
                cache[&format!("name-{index}.epix")]["address"],
                format!("epix1address{index}")
            );
        }

        let same = tempfile::tempdir().unwrap();
        let mut writers = Vec::new();
        for index in 0..24 {
            let root = same.path().to_path_buf();
            writers.push(std::thread::spawn(move || {
                write_resolve_cache_bound_checked(
                    &root,
                    "shared.epix",
                    &format!("epix1address{index}"),
                    None,
                    false,
                    |_height, _digest, _temporary, _destination| Ok(false),
                )
                .unwrap()
            }));
        }
        for writer in writers {
            assert_eq!(writer.join().unwrap(), ResolveCacheWriteOutcome::Published);
        }
        let bytes = std::fs::read(resolve_cache_path(same.path())).unwrap();
        let cache: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cache.len(), 1);
        let address = cache["shared.epix"]["address"].as_str().unwrap();
        assert!(address.starts_with("epix1address"));
    }

    #[test]
    fn superseded_resolve_cache_writer_cannot_overwrite_newer_binding() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let current_height = Arc::new(AtomicU64::new(41));
        let reached_final_check = Arc::new(std::sync::Barrier::new(2));
        let release_final_check = Arc::new(std::sync::Barrier::new(2));

        let stale_root = dir.path().to_path_buf();
        let stale_height = Arc::clone(&current_height);
        let stale_reached = Arc::clone(&reached_final_check);
        let stale_release = Arc::clone(&release_final_check);
        let stale = std::thread::spawn(move || {
            let binding = (41, "41".repeat(32));
            write_resolve_cache_bound_checked(
                &stale_root,
                "talk.epix",
                "epix1stale",
                Some(&binding),
                true,
                move |height, digest, temporary, destination| {
                    stale_reached.wait();
                    stale_release.wait();
                    if stale_height.load(Ordering::SeqCst) != height || digest != "41".repeat(32) {
                        return Ok(false);
                    }
                    publish_resolve_cache_temp(temporary, destination)?;
                    Ok(true)
                },
            )
            .unwrap()
        });

        reached_final_check.wait();
        current_height.store(42, Ordering::SeqCst);
        let fresh_root = dir.path().to_path_buf();
        let fresh_height = Arc::clone(&current_height);
        let fresh = std::thread::spawn(move || {
            let binding = (42, "42".repeat(32));
            write_resolve_cache_bound_checked(
                &fresh_root,
                "talk.epix",
                "epix1fresh",
                Some(&binding),
                true,
                move |height, digest, temporary, destination| {
                    if fresh_height.load(Ordering::SeqCst) != height || digest != "42".repeat(32) {
                        return Ok(false);
                    }
                    publish_resolve_cache_temp(temporary, destination)?;
                    Ok(true)
                },
            )
            .unwrap()
        });
        release_final_check.wait();

        assert_eq!(stale.join().unwrap(), ResolveCacheWriteOutcome::Superseded);
        assert_eq!(fresh.join().unwrap(), ResolveCacheWriteOutcome::Published);

        // The on-disk height check is a second line of defense. Even a faulty
        // caller that claims height 41 is current cannot downgrade height 42.
        let stale_binding = (41, "41".repeat(32));
        assert_eq!(
            write_resolve_cache_bound_checked(
                dir.path(),
                "talk.epix",
                "epix1late-stale",
                Some(&stale_binding),
                true,
                |_height, _digest, temporary, destination| {
                    publish_resolve_cache_temp(temporary, destination)?;
                    Ok(true)
                },
            )
            .unwrap(),
            ResolveCacheWriteOutcome::Superseded
        );
        let cache = read_resolve_cache_for_update(&resolve_cache_path(dir.path())).unwrap();
        assert_eq!(cache["talk.epix"]["address"], "epix1fresh");
        assert_eq!(cache["talk.epix"]["finality_height"], 42);
    }

    #[test]
    fn failed_or_truncated_resolve_cache_publication_retains_prior_file() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let path = resolve_cache_path(dir.path());
        assert_eq!(
            write_resolve_cache_bound_checked(
                dir.path(),
                "talk.epix",
                "epix1prior",
                None,
                false,
                |_height, _digest, _temporary, _destination| Ok(false),
            )
            .unwrap(),
            ResolveCacheWriteOutcome::Published
        );
        let prior = std::fs::read(&path).unwrap();

        let replacement = serde_json::to_vec(&serde_json::json!({
            "talk.epix": { "address": "epix1replacement", "resolved_at": now_secs() }
        }))
        .unwrap();
        let error = persist_resolve_cache_atomic(&path, &replacement, |temporary, _destination| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(temporary)?;
            file.write_all(b"{")?;
            file.sync_all()?;
            Err(std::io::Error::other("injected publication failure"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert_eq!(std::fs::read(&path).unwrap(), prior);
        assert_eq!(
            read_resolve_cache_for_update(&path).unwrap()["talk.epix"]["address"],
            "epix1prior"
        );

        // A corrupt visible cache is a miss and is not silently replaced from
        // an empty map by a later read-modify-write.
        std::fs::write(&path, b"{").unwrap();
        assert_eq!(cached_resolution(dir.path(), "talk.epix"), None);
        assert!(write_resolve_cache_bound_checked(
            dir.path(),
            "other.epix",
            "epix1other",
            None,
            false,
            |_height, _digest, _temporary, _destination| Ok(false),
        )
        .is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{");
    }

    #[test]
    fn native_messaging_token_is_private_and_validated() {
        let dir = tempfile::tempdir().unwrap();
        let token = "ab".repeat(32);
        write_nmh_auth_token(dir.path(), &token).unwrap();
        assert_eq!(read_nmh_auth_token(dir.path()).unwrap(), token);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let path = dir.path().join(NMH_TOKEN_RELATIVE_PATH);
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(dir.path().join("private"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }

        let rotated = "cd".repeat(32);
        write_nmh_auth_token(dir.path(), &rotated).unwrap();
        assert_eq!(read_nmh_auth_token(dir.path()).unwrap(), rotated);

        std::fs::write(dir.path().join(NMH_TOKEN_RELATIVE_PATH), "not-a-token").unwrap();
        assert!(read_nmh_auth_token(dir.path()).is_err());
    }

    #[test]
    fn select_launch_uses_local_state_only_and_defers_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let resolved = |selection: LaunchSelection| match selection {
            LaunchSelection::Resolved { address, display, verified } => (address, display, verified),
            LaunchSelection::Deferred { display } => panic!("{display} must be resolved"),
        };
        let nothing_on_disk = |_: &str| false;

        // A checksum-valid address passes straight through in either form.
        assert_eq!(
            resolved(select_launch(root, DASH, nothing_on_disk).unwrap()),
            (DASH.into(), DASH.into(), true)
        );
        assert_eq!(
            resolved(select_launch(root, &format!("{DASH}.epix"), nothing_on_disk).unwrap()),
            (DASH.into(), DASH.into(), true)
        );

        // An uncached name is deferred: boot never asks the chain.
        assert!(matches!(
            select_launch(root, "talk.epix", nothing_on_disk).unwrap(),
            LaunchSelection::Deferred { display } if display == "talk.epix"
        ));
        assert!(matches!(
            select_launch(root, "epix1shop", nothing_on_disk).unwrap(),
            LaunchSelection::Deferred { display } if display == "epix1shop.epix"
        ));

        // Once cached it resolves from disk, keyed by the full name.
        write_resolve_cache(root, "talk.epix", DASH);
        assert_eq!(
            resolved(select_launch(root, "talk.epix", nothing_on_disk).unwrap()),
            (DASH.into(), "talk.epix".into(), true)
        );

        // A bare label defaults to the epix TLD for both lookup and display.
        write_resolve_cache(root, "blog.epix", DASH);
        assert_eq!(
            resolved(select_launch(root, "blog", nothing_on_disk).unwrap()),
            (DASH.into(), "blog.epix".into(), true)
        );

        // A bad-checksum address shape is rejected before a forged cache entry
        // can turn it into a name.
        let typo = format!("{}q", &DASH[..DASH.len() - 1]);
        write_resolve_cache(root, &format!("{typo}.epix"), "epix1forged");
        let error = select_launch(root, &typo, nothing_on_disk).unwrap_err();
        assert!(error.contains("bad checksum"), "{error}");
    }

    #[test]
    fn superseded_launch_mapping_serves_only_what_is_on_disk() {
        const TALK: &str = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";
        let superseded = |_: &str| {
            Some(CachedResolution { address: TALK.into(), verified: false, fresh: false })
        };
        let verified = |_: &str| {
            Some(CachedResolution { address: TALK.into(), verified: true, fresh: false })
        };

        // The copy is on disk: serve it now, flagged for re-verification.
        assert!(matches!(
            select_launch_from("talk.epix", superseded, |address| address == TALK).unwrap(),
            LaunchSelection::Resolved { address, display, verified: false }
                if address == TALK && display == "talk.epix"
        ));
        // Nothing on disk: an unverified mapping must not drive a clone.
        assert!(matches!(
            select_launch_from("talk.epix", superseded, |_| false).unwrap(),
            LaunchSelection::Deferred { display } if display == "talk.epix"
        ));
        // A verified mapping serves regardless (the clone is on demand).
        assert!(matches!(
            select_launch_from("talk.epix", verified, |_| false).unwrap(),
            LaunchSelection::Resolved { verified: true, .. }
        ));
    }

    #[test]
    fn needs_chain_resolve_only_on_a_total_cache_miss() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Either alias of a real address never queries the chain, and an
        // address-shaped label (bad checksum, the typo-space around real
        // addresses) is refused - neither waits on Tor.
        const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        assert!(!needs_chain_resolve(root, DASH));
        assert!(!needs_chain_resolve(root, &format!("{DASH}.epix")));
        let typo = format!("{}q", &DASH[..DASH.len() - 1]);
        assert!(!needs_chain_resolve(root, &typo));
        assert!(!needs_chain_resolve(root, &format!("{typo}.epix")));

        // A short `epix1…` branding label is an ordinary NAME: with no cache
        // entry it must hit the chain (the old prefix-only check shadowed it).
        assert!(needs_chain_resolve(root, "epix1shop"));
        assert!(needs_chain_resolve(root, "epix1shop.epix"));

        // A name with no cache entry must hit the chain (and can't fall back),
        // so Always mode waits for Tor first.
        assert!(needs_chain_resolve(root, "talk.epix"));

        // A fresh entry resolves from cache - no wait.
        write_resolve_cache(root, "talk.epix", DASH);
        assert!(!needs_chain_resolve(root, "talk.epix"));

        // A stale entry still serves its stale mapping if the chain is
        // unreachable, so it needs no Tor wait either.
        let old = now_secs() - RESOLVE_CACHE_TTL_SECS - 1;
        let cache = serde_json::json!({
            "old.epix": { "address": DASH, "resolved_at": old }
        });
        std::fs::write(
            resolve_cache_path(root),
            serde_json::to_vec(&cache).unwrap(),
        )
        .unwrap();
        assert!(!needs_chain_resolve(root, "old.epix"));
    }

    #[test]
    fn select_launch_rejects_bad_checksum_and_resolves_bare_epix1_name() {
        const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let typo = format!("{}q", &DASH[..DASH.len() - 1]);

        write_resolve_cache(root, &format!("{typo}.epix"), "epix1forged");
        let error = select_launch(root, &typo, |_| false).unwrap_err();
        assert!(error.contains("bad checksum"), "{error}");

        // A short epix1 branding name is a name, resolved through the cache.
        write_resolve_cache(root, "epix1shop.epix", DASH);
        assert!(matches!(
            select_launch(root, "epix1shop", |_| false).unwrap(),
            LaunchSelection::Resolved { address, display, verified: true }
                if address == DASH && display == "epix1shop.epix"
        ));
        assert!(matches!(
            select_launch(root, DASH, |_| false).unwrap(),
            LaunchSelection::Resolved { address, display, verified: true }
                if address == DASH && display == DASH
        ));
    }

    #[test]
    fn untrusted_xid_addresses_never_escape_data_root_or_survive_cache() {
        const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let container = tempfile::tempdir().unwrap();
        let data_root = container.path().join("node");
        std::fs::create_dir_all(&data_root).unwrap();
        let opts = NodeOptions::new(&data_root, DASH);
        let absolute_escape = container.path().join("absolute-escape");
        let traversal_escape = container.path().join("traversal-escape");
        let absolute = absolute_escape.to_string_lossy().into_owned();
        let traversal = "../../traversal-escape".to_string();
        let invalid_bech32 = "epix1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".to_string();

        for invalid in [&absolute, &traversal, &invalid_bech32] {
            assert!(validated_xite_address(invalid, "test xID record").is_err());
            assert!(resolved_launch(&opts, invalid.clone(), "evil.epix".into(), true).is_err());
        }
        assert!(!absolute_escape.exists());
        assert!(!traversal_escape.exists());
        assert!(
            !data_root.join("data").exists(),
            "validation must run before any address-derived directory is created"
        );

        let cache = serde_json::json!({
            "absolute.epix": { "address": absolute, "resolved_at": now_secs() },
            "traversal.epix": { "address": traversal, "resolved_at": now_secs() },
            "invalid.epix": { "address": invalid_bech32, "resolved_at": now_secs() },
        });
        std::fs::write(
            resolve_cache_path(&data_root),
            serde_json::to_vec(&cache).unwrap(),
        )
        .unwrap();
        for name in ["absolute.epix", "traversal.epix", "invalid.epix"] {
            assert_eq!(validated_cached_resolution(&data_root, name), None);
            assert!(matches!(
                select_launch(&data_root, name, |_| true).unwrap(),
                LaunchSelection::Deferred { .. }
            ));
        }

        let launch = resolved_launch(&opts, DASH.into(), "safe.epix".into(), true).unwrap();
        let LaunchTarget::Resolved { data_dir, .. } = launch else {
            panic!("valid address must produce a resolved launch");
        };
        assert_eq!(data_dir, data_root.join("data").join(DASH));
        assert!(data_dir.is_dir());
    }

    #[test]
    fn startup_network_policy_is_strict_and_preserves_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("private")).unwrap();
        let opts = |tor: &str| NodeOptions { tor_mode: tor.to_string(), ..Default::default() };
        let write_config = |v: serde_json::Value| {
            std::fs::write(root.join("private").join("config.json"), serde_json::to_vec(&v).unwrap())
                .unwrap();
        };

        // Unconfigured nodes, including empty mobile shell overrides, stay private.
        assert_eq!(
            startup_network_policy(root, &opts("")).unwrap(),
            StartupNetworkPolicy::TorAlways
        );
        assert_eq!(startup_network_policy(root, &opts("  ")).unwrap(), StartupNetworkPolicy::TorAlways);

        write_config(serde_json::json!({ "tor": "enable" }));
        assert_eq!(startup_network_policy(root, &opts("")).unwrap(), StartupNetworkPolicy::TorEnabled);
        write_config(serde_json::json!({ "tor": "off" }));
        assert_eq!(startup_network_policy(root, &opts("")).unwrap(), StartupNetworkPolicy::TorDisabled);

        // An explicit option wins over config.
        assert_eq!(
            startup_network_policy(root, &opts(" ALWAYS ")).unwrap(),
            StartupNetworkPolicy::TorAlways
        );

        // Config chooses Always when no option is given.
        write_config(serde_json::json!({ "tor": "always" }));
        assert_eq!(startup_network_policy(root, &opts("on")).unwrap(), StartupNetworkPolicy::TorEnabled);
        assert_eq!(
            startup_network_policy(root, &opts("")).unwrap(),
            StartupNetworkPolicy::TorAlways
        );

        // Offline forces the no-egress policy regardless of the Tor choice.
        write_config(serde_json::json!({ "tor": "always", "offline": true }));
        assert_eq!(
            startup_network_policy(root, &opts("")).unwrap(),
            StartupNetworkPolicy::Offline
        );

        // A malformed field is rejected even if offline would otherwise hide it.
        write_config(serde_json::json!({ "tor": 1, "offline": true }));
        assert!(startup_network_policy(root, &opts("")).is_err());
        write_config(serde_json::json!({ "tor": "mystery" }));
        assert!(startup_network_policy(root, &opts("")).is_err());

        let config_path = root.join("private").join("config.json");
        std::fs::remove_file(&config_path).unwrap();
        std::fs::create_dir(&config_path).unwrap();
        let error = startup_network_policy(root, &opts("")).unwrap_err();
        assert!(error.contains("cannot read node config"), "{error}");
    }

    #[test]
    fn offline_uncached_launch_arms_no_egress_and_defers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("private")).unwrap();
        std::fs::write(
            root.join("private").join("config.json"),
            serde_json::to_vec(&serde_json::json!({ "offline": true })).unwrap(),
        )
        .unwrap();
        let opts = NodeOptions::new(root, "uncached.epix");
        let armed = Arc::new(std::sync::Mutex::new(None));

        let armed_for_hook = armed.clone();
        let (launch, policy) = prepare_startup_launch_with(&opts, move |policy| {
            *armed_for_hook.lock().unwrap() = Some(policy)
        })
        .unwrap();

        assert_eq!(policy, StartupNetworkPolicy::Offline);
        assert_eq!(*armed.lock().unwrap(), Some(StartupNetworkPolicy::Offline));
        let LaunchTarget::Deferred { display } = launch else {
            panic!("an uncached offline launch must remain deferred");
        };
        assert_eq!(display, "uncached.epix");
    }

    /// A fresh install: nothing on disk maps the homepage name. Boot defers
    /// it to the on-demand resolver (which waits for trust and the network
    /// and reports progress) instead of asking the chain itself - the v0.5.0
    /// deadlock was a boot-time resolve failing closed before the light client
    /// that would have made it succeed ever ran.
    #[test]
    fn uncached_launch_name_is_deferred_without_touching_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let opts = NodeOptions::new(root, "talk.epix");

        let (launch, policy) = prepare_startup_launch_with(&opts, |policy| {
            assert!(policy.defers_chain_resolution());
        }).unwrap();

        assert_eq!(policy, StartupNetworkPolicy::TorAlways);
        let LaunchTarget::Deferred { display } = launch else {
            panic!("an uncached launch name must be deferred");
        };
        assert_eq!(display, "talk.epix");
    }

    /// The shipped dashboard is the one name that needs no registry to
    /// exist: a fresh install serves it from its compiled-in address at once
    /// (unverified until the chain confirms the name), so the first screen
    /// never depends on an RPC being reachable.
    #[test]
    fn dashboard_launch_serves_from_the_compiled_in_address_on_a_fresh_install() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let opts = NodeOptions::new(root, "dashboard.epix");

        let (launch, _policy) = prepare_startup_launch_with(&opts, |_policy| {}).unwrap();

        let LaunchTarget::Resolved { address, display, verified, content, .. } = launch else {
            panic!("the dashboard must be resolved on a fresh install");
        };
        assert_eq!(address, DASHBOARD_XITE_ADDRESS);
        assert_eq!(display, "dashboard.epix");
        assert!(!verified, "nothing confirmed the name yet");
        assert!(content.is_none(), "nothing is on disk yet; the clone is on demand");
        // A verified cache entry takes precedence over the compiled-in address.
        write_resolve_cache(root, "dashboard.epix", "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu");
        let (launch, _policy) = prepare_startup_launch_with(&opts, |_policy| {}).unwrap();
        assert!(matches!(
            launch,
            LaunchTarget::Resolved { verified: true, address, .. }
                if address == "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu"
        ));
    }

    /// The deferral never hides a malformed target: an address-shaped typo is
    /// a phishing guard and still fails boot.
    #[test]
    fn address_shaped_typo_still_fails_boot() {
        const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let typo = format!("{}q", &DASH[..DASH.len() - 1]);
        let opts = NodeOptions::new(root, &typo);

        let error = match prepare_startup_launch_with(&opts, |_policy| {}) {
            Ok(_) => panic!("an address-shaped typo must stop startup"),
            Err(error) => error,
        };

        assert!(error.contains("bad checksum"), "{error}");
    }

    /// A cached launch name whose copy is on disk serves at boot; the chain
    /// is never consulted, so no outage can fail boot any more.
    #[test]
    fn cached_launch_name_serves_at_boot() {
        const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let opts = NodeOptions::new(root, "dashboard.epix");
        write_resolve_cache(root, "dashboard.epix", DASH);

        let (launch, _policy) = prepare_startup_launch_with(&opts, |_policy| {}).unwrap();

        let LaunchTarget::Resolved { address, display, verified, .. } = launch else {
            panic!("a cached launch name must serve at boot");
        };
        assert_eq!((address.as_str(), display.as_str(), verified), (DASH, "dashboard.epix", true));
    }

    #[test]
    fn malformed_config_stops_before_route_is_armed() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("private")).unwrap();
        std::fs::write(root.join("private").join("config.json"), b"{").unwrap();
        let opts = NodeOptions::new(root, "uncached.epix");
        let route_armed = Arc::new(AtomicBool::new(false));

        let armed_for_hook = route_armed.clone();
        let error = match prepare_startup_launch_with(&opts, move |_policy| {
            armed_for_hook.store(true, Ordering::SeqCst)
        }) {
            Ok(_) => panic!("malformed config must stop startup"),
            Err(error) => error,
        };

        assert!(error.contains("invalid node config"), "{error}");
        assert!(!route_armed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn private_clone_waits_for_a_ready_i2p_transport_when_tor_fails() {
        use std::sync::atomic::Ordering;
        use tokio::time::{timeout, Duration};

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let resolver = clone_discovery_tests::resolver(&dir, &state);
        resolver.tor_expected.store(true, Ordering::Relaxed);
        resolver.tor_always.store(true, Ordering::Relaxed);
        let address = DASHBOARD_XITE_ADDRESS;
        state.set_tor_status(false, "Failed").await;
        state.set_i2p_status(serde_json::json!({"phase":"Starting…"})).await;
        state.begin_clone(address);
        let waiting = resolver.wait_for_route(Some(address));
        tokio::pin!(waiting);
        assert!(timeout(Duration::from_millis(100), &mut waiting).await.is_err());
        let status = state.clone_status(address);
        assert_eq!(status["reason"], "private_bootstrapping");
        assert_eq!(status["attempt"], 1);
        assert!(status["next_retry_at"].is_null());

        // A download-only I2P session has no published inbound address.
        state.set_i2p_transport(Arc::new(OfflineTransport)).await;
        state.set_i2p_status(serde_json::json!({"phase":"Ready"})).await;
        assert!(timeout(Duration::from_secs(3), &mut waiting).await.unwrap());
        state.end_clone(address);

        // I2P cannot carry a chain RPC. Only a working Tor exit can
        // release the name lookup, even with an I2P peer route.
        assert!(resolver.await_tor_for_resolve("dashboard.epix").await.is_err());
        for phase in ["Bootstrapping", "Recovering"] {
            state.set_tor_status(false, phase).await;
            assert!(timeout(Duration::from_secs(1), resolver.wait_for_route(Some(address)))
                .await.unwrap());
            assert!(timeout(Duration::from_millis(50), resolver.wait_for_route(None)).await.is_err());
        }
        state.set_i2p_status(serde_json::json!({"phase":"Failed: router stopped"})).await;
        state.set_tor_status(true, "Always").await;
        assert!(resolver.wait_for_route(Some(address)).await);
        assert!(resolver.await_tor_for_resolve("dashboard.epix").await.is_ok());
    }

    #[tokio::test]
    async fn private_clone_rejects_direct_routes_and_stale_i2p_status() {
        use std::sync::atomic::Ordering;
        use tokio::time::{timeout, Duration};

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let resolver = clone_discovery_tests::resolver(&dir, &state);
        resolver.tor_expected.store(true, Ordering::Relaxed);
        resolver.tor_always.store(true, Ordering::Relaxed);
        state.set_transport(Arc::new(TcpTransport)).await;
        state.set_tor_status(false, "Failed").await;
        // A stale status without a matching I2P transport cannot open the gate.
        for phase in ["Off", "Failed: reseed failed", "Ready"] {
            state.set_i2p_status(serde_json::json!({"phase":phase})).await;
            let wait = resolver.wait_for_route(Some(DASHBOARD_XITE_ADDRESS));
            assert!(!timeout(Duration::from_secs(1), wait).await.unwrap(), "{phase}");
        }
    }

    #[tokio::test]
    async fn clone_retry_local_core_finishes_during_tor_startup_unless_always_required() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use tokio::time::{timeout, Duration};

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let key = "01".repeat(32);
        let address = address_for_privatekey(&key);
        let path = dir.path().join("data").join(&address);
        let storage = XiteStorage::new(&path);
        state.add_xite(&address, XiteEntry {
            storage: storage.clone(), content: None,
        }).await;
        let resolver = OnDemand {
            state: state.clone(), data_root: dir.path().to_path_buf(), trackers: vec![],
            network_disabled: false, me: std::sync::Weak::new(),
            in_flight: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            in_flight_token: AtomicU64::new(0),
            user_cursors: Default::default(),
            tor_expected: AtomicBool::new(true),
            tor_always: AtomicBool::new(false),
            resolving: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            verifier_wake: tokio::sync::Notify::new(),
        };
        state.set_tor_status(false, "Bootstrapping").await;
        let root = signed_manifest(serde_json::json!({
            "address": address, "modified": 1,
            "files": {"index.html": {"size": 5, "sha512": XiteStorage::hash_bytes(b"ready")}}
        }), &key);
        storage.write("content.json", &root).unwrap();
        let clone = resolver.clone_or_resume(&address, &address, &path, true, true);
        tokio::pin!(clone);
        assert!(timeout(Duration::from_millis(100), &mut clone).await.is_err());
        assert!(state.is_cloning(&address), "the document must wait for the active attempt");
        storage.write("index.html", b"ready").unwrap();
        timeout(Duration::from_secs(3), &mut clone).await.unwrap().unwrap();
        assert!(!state.is_cloning(&address));
        assert_eq!(state.clone_status(&address)["state"], "complete");
        assert!(state.content(&address).await.is_some());

        resolver.tor_always.store(true, Ordering::Relaxed);
        state.set_tor_status(false, "Failed").await;
        let result = resolver.clone_or_resume(&address, &address, &path, true, true).await;
        assert!(result.unwrap_err().contains("Private mode"));
        assert_eq!(state.clone_status(&address)["reason"], "private_unavailable");
        assert!(!state.is_cloning(&address), "failed transport startup must release the attempt");
    }

    #[tokio::test]
    async fn clone_retry_automatic_ensure_obeys_failed_attempt_deadline() {
        use epix_ui::OnDemandResolver as _;
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let address = DASHBOARD_XITE_ADDRESS;
        let path = dir.path().join("data").join(address);
        std::fs::create_dir_all(&path).unwrap();
        state.add_xite(address, XiteEntry {
            storage: XiteStorage::new(path), content: None,
        }).await;
        let resolver = Arc::new_cyclic(|me| OnDemand {
            state: state.clone(), data_root: dir.path().to_path_buf(), trackers: vec![],
            network_disabled: false, me: me.clone(),
            in_flight: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            in_flight_token: std::sync::atomic::AtomicU64::new(0),
            user_cursors: Default::default(),
            tor_expected: std::sync::atomic::AtomicBool::new(false),
            tor_always: std::sync::atomic::AtomicBool::new(false),
            resolving: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            verifier_wake: tokio::sync::Notify::new(),
        });
        state.begin_clone(address);
        state.push_clone_event(address, serde_json::json!(["file_failed", "index.html"]),
            serde_json::json!({"reason":"no_peers", "peers":0}));
        state.end_clone(address);
        resolver.ensure(address).await.unwrap();
        let mut inflight = resolver.in_flight.lock().await;
        let started_again = inflight.contains_key(address);
        for (_, entry) in inflight.drain() {
            if let Some(task) = entry.abort { task.abort(); }
        }
        assert!(!started_again, "ordinary page polling must not bypass the announced retry deadline");
    }

    #[test]
    fn clone_retry_unreachable_peers_are_not_a_signature_failure() {
        let mut race = RootRace::new("epix1test", None, std::time::Instant::now());
        race.peer_count = 1;
        let error = race.into_result().unwrap_err();
        assert!(!error.contains("verif"), "no reply says nothing about signature validity: {error}");
    }

    #[tokio::test]
    async fn clone_counts_an_early_index_without_announcing_page_readiness() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let address = DASHBOARD_XITE_ADDRESS;
        let mut xite = Xite::new(
            validated_xite_address(address, "test").unwrap(),
            XiteStorage::new(dir.path()),
        );
        xite.content = Some(serde_json::json!({"files": {
            "index.html": {"size": 4, "sha512": XiteStorage::hash_bytes(b"page")},
            "style.css": {"size": 3, "sha512": XiteStorage::hash_bytes(b"css")},
        }}));
        let mut events = state.subscribe_events();
        let emit = clone_file_progress(&xite, Some(&state), address, 2).unwrap();
        emit("index.html", 1);
        let early: serde_json::Value = serde_json::from_str(&events.try_recv().unwrap().payload).unwrap();
        assert_eq!(early["cmd"], "setSiteInfo");
        assert!(early["params"]["event"].is_null());
        assert_eq!(early["params"]["started_task_num"], 2);
        assert_eq!(early["params"]["tasks"], 1);
        assert_eq!(early["params"]["bad_files"], 1);
        assert_eq!(early["params"]["peers_serving"], 1);
        emit("style.css", 2);
        let last: serde_json::Value = serde_json::from_str(&events.try_recv().unwrap().payload).unwrap();
        assert_eq!(last["params"]["event"], serde_json::json!(["file_done", "style.css"]));
        assert_eq!(last["params"]["tasks"], 0);
    }

    #[tokio::test]
    async fn clone_retry_progress_keeps_already_verified_core_files_in_total() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let address = DASHBOARD_XITE_ADDRESS;
        let storage = XiteStorage::new(dir.path());
        storage.write("ready.css", b"ready").unwrap();
        let mut xite = Xite::new(validated_xite_address(address, "test").unwrap(), storage);
        xite.content = Some(serde_json::json!({ "files": {
            "ready.css": {"size":5, "sha512":XiteStorage::hash_bytes(b"ready")},
            "index.html": {"size":7, "sha512":XiteStorage::hash_bytes(b"missing")},
        }}));
        assert_eq!(xite.files_needed().len(), 1);
        let mut events = state.subscribe_events();
        clone_file_progress(&xite, Some(&state), address, 1).unwrap()("index.html", 1);
        let event: serde_json::Value = serde_json::from_str(&events.try_recv().unwrap().payload).unwrap();
        assert_eq!(event["params"]["started_task_num"], 2,
            "resuming preserves the whole manifest's file count");
        assert_eq!(event["params"]["tasks"], 0);
    }

    #[tokio::test]
    async fn clone_retry_resume_cannot_report_complete_with_missing_core_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut xite = Xite::new(
            validated_xite_address(DASHBOARD_XITE_ADDRESS, "test").unwrap(),
            XiteStorage::new(dir.path()),
        );
        xite.content = Some(serde_json::json!({ "files": {
            "index.html": { "size": 10, "sha512": "00".repeat(32) },
        }}));
        assert_eq!(xite.files_needed().len(), 1);
        let result = commit_clone_root(&xite, None, DASHBOARD_XITE_ADDRESS, None, None).await;
        assert!(result.is_err(), "a resumed manifest still requires every core file before first paint");
    }

    #[tokio::test]
    async fn clone_retry_finished_empty_discovery_does_not_wait_for_itself() {
        let dir = tempfile::tempdir().unwrap();
        let mut xite = Xite::new(
            validated_xite_address(DASHBOARD_XITE_ADDRESS, "test").unwrap(),
            XiteStorage::new(dir.path()),
        );
        let mut discovery = start_clone_discovery(DASHBOARD_XITE_ADDRESS, &[], None).await;
        let result = tokio::time::timeout(std::time::Duration::from_millis(200),
            race_clone_root(&mut xite, &mut discovery, DASHBOARD_XITE_ADDRESS, None,
                std::time::Instant::now())).await;
        assert!(result.is_ok(), "all discovery sources finished; no sender may keep its own receive alive");
        assert!(result.unwrap().unwrap_err().contains("no peers"));
    }

    #[tokio::test]
    async fn offline_on_demand_never_dials_tracker_for_raw_or_incomplete_target() {
        use epix_ui::OnDemandResolver as _;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingTransport(Arc<AtomicUsize>);

        #[async_trait::async_trait]
        impl Transport for CountingTransport {
            fn scheme(&self) -> &'static str {
                "tcp"
            }

            async fn dial(
                &self,
                _addr: &PeerAddr,
            ) -> epix_core::Result<epix_transport::PeerStream> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(epix_core::Error::Other("counting transport dial".into()))
            }
        }

        const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let dials = Arc::new(AtomicUsize::new(0));
        state
            .set_transport(Arc::new(CountingTransport(dials.clone())))
            .await;
        let tracker = epix_xite::Tracker::Epix(PeerAddr::Ip("127.0.0.1:48333".parse().unwrap()));
        let on_demand = OnDemand {
            state: state.clone(),
            data_root: dir.path().to_path_buf(),
            trackers: vec![tracker],
            network_disabled: true,
            // Offline mode fails closed before any clone detaches, so the
            // test never needs a live self-handle.
            me: std::sync::Weak::new(),
            in_flight: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            in_flight_token: std::sync::atomic::AtomicU64::new(0),
            user_cursors: Default::default(),
            tor_expected: std::sync::atomic::AtomicBool::new(false),
            tor_always: std::sync::atomic::AtomicBool::new(false),
            resolving: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            verifier_wake: tokio::sync::Notify::new(),
        };

        // A raw address that is not local would normally announce to the Epix
        // tracker through the counting transport and then clone from peers.
        let error = on_demand.ensure(DASH).await.unwrap_err();
        assert!(error.contains("offline mode"), "{error}");
        assert!(!state.has_xite(DASH).await);

        // A registered but interrupted xite would normally resume the same
        // network flow. Offline mode must leave it untouched too.
        let data_dir = dir.path().join("data").join(DASH);
        std::fs::create_dir_all(&data_dir).unwrap();
        state
            .add_xite(
                DASH,
                XiteEntry {
                    storage: XiteStorage::new(&data_dir),
                    content: None,
                },
            )
            .await;
        assert!(!state.xite_core_complete(DASH).await);
        let error = on_demand.ensure(DASH).await.unwrap_err();
        assert!(error.contains("offline mode"), "{error}");

        // A complete local working copy still opens without networking.
        std::fs::write(data_dir.join("content.json"), br#"{"files":{}}"#).unwrap();
        assert!(state.xite_core_complete(DASH).await);
        on_demand.ensure(DASH).await.unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn offline_and_private_boot_block_restored_peers_before_any_direct_dial() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingTransport(Arc<AtomicUsize>);

        #[async_trait::async_trait]
        impl Transport for CountingTransport {
            fn scheme(&self) -> &'static str {
                "tcp"
            }

            async fn dial(
                &self,
                _addr: &PeerAddr,
            ) -> epix_core::Result<epix_transport::PeerStream> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(epix_core::Error::Other("counting transport dial".into()))
            }
        }

        const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data").join(DASH);
        std::fs::create_dir_all(&data_dir).unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        state
            .add_xite(
                DASH,
                XiteEntry {
                    storage: XiteStorage::new(data_dir),
                    content: None,
                },
            )
            .await;
        let peer = PeerAddr::Ip("127.0.0.1:48333".parse().unwrap());
        state.add_peers(DASH, [peer.clone()]).await;

        let dials = Arc::new(AtomicUsize::new(0));
        for policy in [StartupNetworkPolicy::Offline, StartupNetworkPolicy::TorAlways] {
            let direct = Arc::new(CountingTransport(dials.clone()));
            state.set_transport(transport_for_network_policy(policy, direct)).await;
            let transport = state.transport().await.unwrap();
            assert!(transport.dial(&peer).await.is_err());
            assert!(transport.dial_lane(&peer, 1).await.is_err());
            let result = state.edx_get_trackers(peer.clone()).await;
            assert!(!matches!(result, Some(Ok(_))));
        }
        assert_eq!(
            dials.load(Ordering::SeqCst),
            0,
            "private and offline startup must reject before the direct transport"
        );
    }

    #[test]
    fn apply_legacy_conf_seeds_missing_keys_and_reports_ignored() {
        use std::collections::BTreeMap;
        let conf: BTreeMap<String, String> = [
            ("tor", "always"),
            ("fileserver_port", "48333"),
            ("language", "fr"),
            ("data_dir", "/somewhere"), // used elsewhere, never "ignored"
            ("ui_port", "42222"),       // used elsewhere (server bind)
            ("ui_host", "gateway.epixnet.io"), // gateway-mode: unsupported
            ("chain_rpc_url", "https://api.epix.zone"), // resolver URL: unsupported
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

        // config.json already pins `tor`: the Config page's choice must win.
        let mut cfg = serde_json::Map::new();
        cfg.insert("tor".into(), serde_json::json!("disable"));

        let (mut seeded, mut ignored) = apply_legacy_conf(&conf, &mut cfg);
        seeded.sort();
        ignored.sort();

        // `tor` was present, so it is not reseeded; the other two mapped keys are.
        assert_eq!(seeded, vec!["fileserver_port".to_string(), "language".to_string()]);
        assert_eq!(cfg.get("tor").unwrap(), &serde_json::json!("disable"), "config.json wins");
        assert_eq!(cfg.get("fileserver_port").unwrap(), &serde_json::json!("48333"));
        assert_eq!(cfg.get("language").unwrap(), &serde_json::json!("fr"));
        // Only unsupported keys are reported ignored - not data_dir / ui_port.
        assert_eq!(ignored, vec!["chain_rpc_url".to_string(), "ui_host".to_string()]);
    }

    #[test]
    fn legacy_ui_addr_defaults_the_missing_half() {
        use std::collections::BTreeMap;
        let map = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
        };
        assert_eq!(legacy_ui_addr(&map(&[])), None);
        assert_eq!(legacy_ui_addr(&map(&[("ui_port", "8080")])).as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(legacy_ui_addr(&map(&[("ui_ip", "0.0.0.0")])).as_deref(), Some("0.0.0.0:42222"));
        assert_eq!(
            legacy_ui_addr(&map(&[("ui_ip", "0.0.0.0"), ("ui_port", "80")])).as_deref(),
            Some("0.0.0.0:80")
        );
    }
}
