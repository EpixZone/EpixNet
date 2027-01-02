//! `epix-ffi` - the UniFFI surface the mobile shells embed in-process.
//!
//! Kotlin (Android) and Swift (iOS) construct one [`EpixNode`], `start()` it
//! with a [`NodeConfig`], point their WebView/GeckoView at `ui_url()`, and use
//! `resolve()` for the address bar. The node owns its own multi-thread tokio
//! runtime, so the shell calls are ordinary blocking method calls - no async
//! FFI, no event loop on the shell side.
//!
//! The bindings are generated at mobile-build time by `uniffi-bindgen` from
//! this crate's exported types (proc-macro mode - no UDL).

use epix_browser_net::{ca::LocalCa, proxy};
#[cfg(any(target_os = "android", target_os = "ios"))]
mod evx;
mod addons;
mod native_radio;
pub use native_radio::*;
pub use addons::*;
use epix_node::{boot_with_progress, AppState, NodeOptions, RunningNode};
#[cfg(unix)]
extern "C" { #[link_name = "dup2"] fn libc_dup2(oldfd: i32, newfd: i32) -> i32; }
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc, Mutex,
};
use tokio::runtime::Runtime;

uniffi::setup_scaffolding!();

/// How the shell wants the node to boot. Mirrors [`epix_node::NodeOptions`],
/// minus the desktop-only concerns (GeoIP asset, browser open, log file).
#[derive(uniffi::Record, Clone)]
pub struct NodeConfig {
    /// The app's data directory (from the platform: `filesDir` on Android,
    /// the app group container on iOS).
    pub data_dir: String,
    /// The xite to open: a raw `epix1…` address, a `.epix` name, or an
    /// `epix://…` deep link.
    pub target: String,
    /// UI bind. Loopback on desktop; the shells request `127.0.0.1:42222`
    /// and point their web view at it.
    pub ui_addr: String,
    /// Leave empty for the saved mode or the private default. An explicit
    /// `disable`, `enable` or `always` overrides the saved choice.
    pub tor_mode: String,
    /// App version string reported in `serverInfo`.
    pub version: String,
}

/// The node's lifecycle state, polled by the shell to drive its UI.
#[derive(uniffi::Enum, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    Idle,
    Starting,
    Serving,
    Failed,
}

/// Current local startup work. Prepared means the UI listener is owned;
/// mobile shells still wait for their first page before completing the bar.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupStage {
    PreparingData,
    LoadingSettings,
    RestoringXites,
    RebuildingDatabases,
    StartingServices,
    Prepared,
}

impl From<epix_node::BootStage> for StartupStage {
    fn from(stage: epix_node::BootStage) -> Self {
        match stage {
            epix_node::BootStage::PreparingData => Self::PreparingData,
            epix_node::BootStage::LoadingSettings => Self::LoadingSettings,
            epix_node::BootStage::RestoringXites => Self::RestoringXites,
            epix_node::BootStage::RebuildingDatabases => Self::RebuildingDatabases,
            epix_node::BootStage::StartingServices => Self::StartingServices,
            epix_node::BootStage::Prepared => Self::Prepared,
        }
    }
}

/// A failure crossing the FFI boundary.
#[derive(uniffi::Error, Debug, thiserror::Error)]
pub enum EpixError {
    #[error("{msg}")]
    Message { msg: String },
}

impl EpixError {
    fn msg(m: impl Into<String>) -> Self {
        EpixError::Message { msg: m.into() }
    }
}

/// Shared, mutable node state behind the FFI object.
struct Inner {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    foreground: bool,
    state: NodeState,
    /// Set once the node boots; drives status/resolve queries.
    node: Option<Arc<AppState>>,
    error: Option<String>,
    /// The UI bind that actually succeeded (from the running node, so it is
    /// right even when the requested port was 0 or taken).
    ui_addr: Option<std::net::SocketAddr>,
    /// The display name (`dashboard.epix` or the raw address) the node opened.
    display: Option<String>,
    browser_proxy: Option<BrowserProxy>,
}

/// Loopback TLS proxy and public trust anchor. Only the in-app browser trusts
/// this certificate; it is never installed in the device trust store.
#[derive(uniffi::Record, Clone)]
pub struct BrowserProxy {
    pub port: u16,
    pub ca_der: Vec<u8>,
}

/// The embedded Epix node. One per app; `start()` boots it on its own runtime.
#[derive(uniffi::Object)]
pub struct EpixNode {
    rt: Runtime,
    inner: Mutex<Inner>,
    // A shell can read progress while start() is blocked, without waiting on
    // the state mutex. Zero means no boot has been attempted.
    startup_stage: AtomicU8,
    #[cfg(any(target_os = "android", target_os = "ios"))]
    background: Mutex<evx::Background>,
}

#[uniffi::export]
impl EpixNode {
    /// Create an idle node. Call [`EpixNode::start`] to boot it.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        // Two workers starved the whole node on phones: the embedded I2P
        // router keeps one busy with tunnel crypto, leaving a single thread
        // to run every fetch, timer, and commit - a fresh clone's user
        // content took minutes because the runtime, not the network, was the
        // bottleneck. Scale with the device, floor of 4.
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .clamp(4, 8);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(workers)
            .build()
            .expect("build tokio runtime");
        Arc::new(Self {
            rt,
            startup_stage: AtomicU8::new(0),
            #[cfg(any(target_os = "android", target_os = "ios"))]
            background: Mutex::new(evx::Background::default()),
            inner: Mutex::new(Inner {
                #[cfg(any(target_os = "android", target_os = "ios"))]
                foreground: false,
                state: NodeState::Idle,
                node: None,
                error: None,
                ui_addr: None,
                display: None,
                browser_proxy: None,
            }),
        })
    }

    /// Boot the node: resolve + clone the target xite (from disk if cached,
    /// else the network), then serve the UI + peer network in the background.
    /// Blocks until serving has started (or fails). Safe to call once.
    pub fn start(self: Arc<Self>, config: NodeConfig) -> Result<(), EpixError> {
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.state == NodeState::Serving || inner.state == NodeState::Starting {
                return Ok(());
            }
            inner.state = NodeState::Starting;
            inner.error = None;
            self.startup_stage.store(1, Ordering::Relaxed);
        }
        // GeoIP city DB for the sidebar globe's peer-location dots. Bundled the
        // same way the standalone server ships it; without it the node disables
        // the map and no dots render (the mobile shells used to pass None here).
        const GEOIP_CITY_GZ: &[u8] =
            include_bytes!("../../epix-server/assets/dbip-city-lite.mmdb.gz");
        // Capture native output next to the node's data: mirror this
        // process's stderr (panics, native library output) into
        // native-stderr.log. The file must stay open for the process
        // lifetime - stderr writes through it from here on - so ownership of
        // the descriptor is released instead of letting drop close it.
        let log_dir = std::path::PathBuf::from(&config.data_dir);
        // The phones are Unix; the descriptor dance is gated so the crate
        // still builds in a Windows workspace check.
        #[cfg(unix)]
        if let Ok(file) = std::fs::File::create(log_dir.join("native-stderr.log")) {
            use std::os::unix::io::IntoRawFd;
            unsafe { libc_dup2(file.into_raw_fd(), 2) };
        }
        let ca_dir = log_dir.join("browser-ca");
        let opts = NodeOptions {
            data_root: config.data_dir.into(),
            target: config.target,
            ui_addr: config.ui_addr,
            tor_mode: config.tor_mode,
            open_browser: false,
            geoip_gz: Some(GEOIP_CITY_GZ.to_vec()),
            log_file: Some(log_dir.join("epix.log")),
            version: config.version,
            rev: env!("EPIX_GIT_REV").to_string(),
        };
        // Boot synchronously so the shell knows the UI listener is already
        // owned before it points a web view at ui_url. Boot retains that
        // listener inside UiServer; the background task only starts accepting.
        let booted: Result<(RunningNode, BrowserProxy), String> = self.rt.block_on(async {
            let (server, running) = boot_with_progress(opts, |stage| {
                self.startup_stage
                    .store(StartupStage::from(stage) as u8 + 1, Ordering::Relaxed);
            })
            .await?;
            let ui_addr = running.ui_addr;
            running.state.set_browser_host(epix_ui::state::BrowserHost::Mobile);
            let ca = Arc::new(LocalCa::load_or_create(&ca_dir)?);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await.map_err(|e| format!("browser proxy: {e}"))?;
            let browser_proxy = BrowserProxy {
                port: listener.local_addr().map_err(|e| e.to_string())?.port(),
                ca_der: ca.cert_der().to_vec(),
            };
            let app = tower::ServiceExt::<axum::extract::Request>::map_request(
                server.router(), epix_ui::rewrite_proxy_host);
            #[cfg(target_os = "ios")]
            let listener = epix_ui::ios_listener::IosListener::new(listener, running.state.listener_wake())
                .map_err(|e| format!("browser proxy: {e}"))?;
            tokio::spawn(proxy::serve(listener, app, ca,
                Arc::new(std::sync::atomic::AtomicBool::new(true))));
            tokio::spawn(async move {
                let _ = server.serve(ui_addr).await;
            });
            Ok((running, browser_proxy))
        });
        let mut inner = self.inner.lock().unwrap();
        match booted {
            Ok((running, browser_proxy)) => {
                inner.browser_proxy = Some(browser_proxy);
                inner.ui_addr = Some(running.ui_addr);
                inner.display = Some(running.display.clone());
                #[cfg(any(target_os = "android", target_os = "ios"))]
                if let Some(service) = running.state.capability::<epix_evx::EvxService>(epix_evx::CAPABILITY_KEY) {
                    service.set_foreground(inner.foreground);
                }
                inner.node = Some(running.state);
                inner.state = NodeState::Serving;
                Ok(())
            }
            Err(e) => {
                inner.state = NodeState::Failed;
                inner.error = Some(e.clone());
                Err(EpixError::msg(e))
            }
        }
    }

    /// The node's current lifecycle state.
    pub fn state(&self) -> NodeState {
        self.inner.lock().unwrap().state
    }

    /// A nonblocking snapshot for startup UI polling. Reset for each actual
    /// start attempt; failures retain the last stage reached.
    pub fn startup_stage(&self) -> Option<StartupStage> {
        match self.startup_stage.load(Ordering::Relaxed) {
            1 => Some(StartupStage::PreparingData),
            2 => Some(StartupStage::LoadingSettings),
            3 => Some(StartupStage::RestoringXites),
            4 => Some(StartupStage::RebuildingDatabases),
            5 => Some(StartupStage::StartingServices),
            6 => Some(StartupStage::Prepared),
            _ => None,
        }
    }

    /// The last error, if the node failed to start.
    pub fn last_error(&self) -> Option<String> {
        self.inner.lock().unwrap().error.clone()
    }

    /// The local UI URL the shell should load once [`NodeState::Serving`], e.g.
    /// `http://127.0.0.1:42222/dashboard.epix/`. `None` until serving.
    pub fn ui_url(&self) -> Option<String> {
        let inner = self.inner.lock().unwrap();
        if inner.state != NodeState::Serving {
            return None;
        }
        // The bind and display recorded from the RUNNING node - correct even
        // when the shell asked for port 0 or a non-default bind. (This used to
        // return the compile-time default port regardless of config, sending
        // shells to a port nothing listened on.)
        let addr = inner.ui_addr?;
        let display = inner.display.as_deref()?;
        Some(format!("http://{addr}/{display}/"))
    }

    /// HTTPS proxy for distinct `.epix` origins, available after boot.
    pub fn browser_proxy(&self) -> Option<BrowserProxy> {
        self.inner.lock().unwrap().browser_proxy.clone()
    }

    /// The owned loopback SOCKS endpoint. Available once Serving, including
    /// offline/no-Tor builds, where the listener rejects rather than forwards.
    /// Never substitute a guessed port when this is absent during startup.
    pub fn tor_socks_port(&self) -> Option<u16> {
        let node = self.inner.lock().unwrap().node.clone()?;
        self.rt.block_on(async move { node.tor_socks_port().await })
    }

    /// Our onion address (no `.onion` suffix), once the onion service has
    /// published. `None` if Tor is off or not yet ready.
    pub fn onion_address(&self) -> Option<String> {
        let node = self.inner.lock().unwrap().node.clone()?;
        self.rt.block_on(async move { node.onion_address().await })
    }

    /// The OS reported the network came back (or the user asked for a retry):
    /// the node retries everything parked on it right away - the name
    /// registry check, a homepage name waiting to resolve - instead of
    /// waiting out its backoff timers. No-op before the node is up.
    pub fn network_changed(&self) {
        let Some(node) = self.inner.lock().unwrap().node.clone() else { return };
        self.rt.spawn(async move { node.network_changed().await });
    }

    /// `(tor_enabled, tor_status)` for the shell's status UI.
    pub fn tor_status(&self) -> TorStatus {
        match self.inner.lock().unwrap().node.clone() {
            Some(node) => {
                let (enabled, status) = self.rt.block_on(async move { node.tor_status().await });
                TorStatus { enabled, status }
            }
            None => TorStatus { enabled: false, status: "Disabled".into() },
        }
    }

    /// Resolve a `.epix` name (or `epix://…` link) to its xite address on the
    /// chain, for the address bar. Blocks on the network.
    pub fn resolve(&self, name: String) -> Result<String, EpixError> {
        let target = epix_node::parse_target(&name);
        let (label, tld) = target.rsplit_once('.').unwrap_or((target.as_str(), "epix"));
        // Same typo-space rule as the node's serving paths: a checksum-valid
        // address resolves to itself (never via xID); an address-shaped label
        // with a bad checksum is a mistyped or forged address and is refused;
        // a plain epix1 branding name falls through to the chain (the old
        // prefix-only check wrongly shadowed those).
        match epix_core::classify_label(label) {
            epix_core::LabelClass::Address => return Ok(label.to_string()),
            epix_core::LabelClass::AddressShaped => {
                return Err(EpixError::msg(format!(
                    "{label} looks like a mistyped epix1 address (bad checksum)"
                )));
            }
            epix_core::LabelClass::Name => {}
        }
        let node = self
            .inner
            .lock()
            .unwrap()
            .node
            .clone()
            .ok_or_else(|| EpixError::msg("start the node before resolving an xID name"))?;
        let full = format!("{label}.{tld}");
        self.rt
            .block_on(node.resolve_on_demand(&full))
            .map(|resolved| resolved.address)
            .ok_or_else(|| EpixError::msg(format!("could not resolve {full}")))
    }
}

/// `(tor_enabled, tor_status)` for the shell.
#[derive(uniffi::Record, Clone)]
pub struct TorStatus {
    pub enabled: bool,
    pub status: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_progress_tracks_failure_retry_and_real_offline_boot() {
        const WORKER: &str = "EPIX_FFI_STARTUP_PROGRESS_TEST";
        if std::env::var_os(WORKER).is_some() {
            verify_mobile_progress();
            return;
        }
        // start() redirects native stderr and installs global routing state.
        // Keep this real boot isolated from the parent test runner.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::mobile_progress_tracks_failure_retry_and_real_offline_boot",
                "--nocapture",
            ])
            .env(WORKER, "1")
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "mobile startup progress worker failed: {status}"
                );
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("mobile startup progress worker timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn verify_mobile_progress() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(data.join("private")).unwrap();
        std::fs::write(data.join("private/config.json"), b"{invalid json").unwrap();
        let config = |root: &std::path::Path| NodeConfig {
            data_dir: root.to_string_lossy().into_owned(),
            target: epix_node::DASHBOARD_XITE_ADDRESS.into(),
            ui_addr: "127.0.0.1:0".into(),
            tor_mode: "disable".into(),
            version: "startup-progress-test".into(),
        };
        let node = EpixNode::new();
        assert_eq!(node.startup_stage(), None);
        assert!(node.clone().start(config(&data)).is_err());
        assert_eq!(node.startup_stage(), Some(StartupStage::LoadingSettings));
        assert!(node.state() == NodeState::Failed);

        let invalid_root = dir.path().join("file");
        std::fs::write(&invalid_root, b"existing file").unwrap();
        assert!(node.clone().start(config(&invalid_root)).is_err());
        assert_eq!(node.startup_stage(), Some(StartupStage::PreparingData));

        std::fs::write(
            data.join("private/config.json"),
            br#"{"offline":true,"xid_lc_enabled":false}"#,
        )
        .unwrap();
        node.clone().start(config(&data)).unwrap();
        assert!(node.state() == NodeState::Serving);
        assert_eq!(node.startup_stage(), Some(StartupStage::Prepared));
        assert!(node.ui_url().unwrap().starts_with("http://127.0.0.1:"));
        // A duplicate start leaves the already-running node's progress intact.
        node.clone().start(config(&invalid_root)).unwrap();
        assert_eq!(node.startup_stage(), Some(StartupStage::Prepared));
    }

    #[test]
    fn xid_names_cannot_resolve_before_node_finality_initializes() {
        let node = EpixNode::new();
        let error = node.resolve("talk.epix".to_string()).unwrap_err();
        assert!(error.to_string().contains("start the node"));
    }
}
