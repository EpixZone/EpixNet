//! `epix-runtime` - the persistent node runtime.
//!
//! Turns a served [`AppState`] into a live node by running supervised background
//! loops, replacing EpixNet's gevent greenlets with `tokio::spawn` tasks whose
//! handles the runtime owns:
//!
//! - **announce** - periodically re-announce to trackers and fold the results
//!   into each xite's peer registry, so peer lists stay fresh.
//! - **re-sync** - periodically check each xite for a newer content.json among
//!   its peers and, if found, verify + download the changed files (updating the
//!   live worker stats the sidebar shows).
//! - **propagation** - poll peers for store-and-forward update hints on a short
//!   interval and resync the hinted xites at once, so a freshly published post
//!   appears in seconds instead of waiting for the next re-sync tick.
//!
//! [`NodeRuntime::shutdown`] signals every loop and awaits them, so the node
//! stops cleanly.

pub mod mobile_sweep;

use epix_core::PeerAddr;
use epix_ui::conn_pool::LinkOpener;
use epix_ui::{AppState, UpdateOutcome, UPDATE_PHASE_CHECKING};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{interval, MissedTickBehavior};

pub mod edx;
pub mod i2p_health;
#[cfg(feature = "local-discovery")]
pub mod local;
pub mod xfer;
mod socks;
#[cfg(feature = "inbound-seeding")]
mod portcheck;
#[cfg(all(test, feature = "inbound-seeding", target_os = "linux"))]
mod upnp_lab;

// Hello reads the process-wide advert when each connection is accepted.
// Keep version-setting fixtures isolated until their assertions finish.
#[cfg(test)]
static TEST_ADVERT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Re-export of the Tor routing mode so callers configure it without a direct
/// `epix-tor` dependency. Only present with the `tor` feature.
#[cfg(feature = "tor")]
pub use epix_tor::TorMode;

/// The private route before Arti is ready. Use this for any work scheduled
/// before runtime startup as well as for standalone runtime callers.
#[cfg(feature = "tor")]
pub fn pending_tor_transport() -> Arc<dyn epix_transport::Transport> {
    Arc::new(epix_tor::MixedTransport::new(None, TorMode::Always))
}

/// How often the loops run.
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub announce_interval: Duration,
    pub resync_interval: Duration,
    /// How often to poll propagation peers for update hints and resync the
    /// hinted xites. Much shorter than `resync_interval`: this is the fast path
    /// that makes a freshly published post/upvote appear in seconds instead of
    /// waiting for the next full resync tick.
    pub propagation_interval: Duration,
    pub chart_interval: Duration,
    pub connection_interval: Duration,
    /// First TCP port to try for the inbound file server (seeding). Occupied
    /// ports are skipped one at a time. `None` disables it (the node stays
    /// download-only). Ignored without the `inbound-seeding` feature.
    pub fileserver_port: Option<u16>,
    /// Offline mode: skip every peer-networking loop (announce, connections,
    /// re-sync, seeding). Only the local chart collector keeps running.
    pub offline: bool,
    /// Tor routing mode. Ignored without the `tor` feature.
    #[cfg(feature = "tor")]
    pub tor_mode: epix_tor::TorMode,
    /// First loopback SOCKS port to try. The listener stays owned even while
    /// Tor is disabled, unavailable or bootstrapping, rejecting requests then.
    /// `None` disables this local endpoint, independent of the Tor feature.
    pub tor_socks_port: Option<u16>,
    /// Route Tor's guard channel through an in-process Snowflake bridge (for
    /// censored networks). Always present so the field never has to be
    /// cfg-forked at call sites; only acted on under the `bridges` feature.
    pub tor_use_bridges: bool,
    /// I2P mode (`disable`/`embedded`/`external`). Ignored without `i2p`.
    #[cfg(feature = "i2p")]
    pub i2p_mode: String,
    /// External I2P router's SAM TCP port (only used in `external` mode).
    #[cfg(feature = "i2p")]
    pub i2p_sam_port: u16,
    /// LAN peer discovery over UDP broadcast (AnnounceLocal). Off by default:
    /// the node answers discovery requests with the hashes of every xite it
    /// serves, so participating is a presence disclosure to everyone on the
    /// network - an opt-in, not a background default. Ignored without the
    /// `local-discovery` feature.
    #[cfg(feature = "local-discovery")]
    pub local_discovery: bool,
    /// Reticulum mesh enable. Ignored without the `mesh` feature.
    #[cfg(feature = "mesh")]
    pub mesh_enabled: bool,
    /// Mesh TCP interfaces to dial (`host:port` hubs/peers).
    #[cfg(feature = "mesh")]
    pub mesh_peers: Vec<String>,
    /// Mesh TCP interface to listen on (`ip:port`), if any.
    #[cfg(feature = "mesh")]
    pub mesh_listen: Option<String>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            announce_interval: Duration::from_secs(20 * 60),
            resync_interval: Duration::from_secs(5 * 60),
            propagation_interval: Duration::from_secs(30),
            chart_interval: Duration::from_secs(5 * 60),
            connection_interval: Duration::from_secs(60),
            fileserver_port: None,
            offline: false,
            #[cfg(feature = "tor")]
            tor_mode: epix_tor::TorMode::default(),
            tor_socks_port: None,
            tor_use_bridges: false,
            #[cfg(feature = "i2p")]
            i2p_mode: "disable".to_string(),
            #[cfg(feature = "i2p")]
            i2p_sam_port: 7656,
            #[cfg(feature = "local-discovery")]
            local_discovery: false,
            #[cfg(feature = "mesh")]
            mesh_enabled: false,
            #[cfg(feature = "mesh")]
            mesh_peers: Vec::new(),
            #[cfg(feature = "mesh")]
            mesh_listen: None,
        }
    }
}

/// Owns the node's background loops. The announce/re-sync work uses the
/// transport already set on the [`AppState`].
pub struct NodeRuntime {
    state: Arc<AppState>,
    trackers: Vec<epix_xite::Tracker>,
    config: RuntimeConfig,
    shutdown: Arc<Notify>,
    handles: Vec<JoinHandle<()>>,
    socks: Option<socks::SocksControl>,
    /// The node's DHT participant (serves `kad` RPCs + drives lookups). Shared
    /// with the inbound handler so peers can query us as a DHT node.
    dht: Arc<epix_dht::Node>,
    /// Store-and-forward propagation store peers announce updates into (served
    /// by the propagation handler so offline peers can catch up later).
    prop_store: Arc<tokio::sync::Mutex<epix_propagation::PropagationStore>>,
    /// Data root for Tor/I2P state (`<root>/tor`, `<root>/i2p`). Set via
    /// [`NodeRuntime::with_data_dir`] before `start()`.
    #[cfg(any(feature = "tor", feature = "i2p", feature = "mesh"))]
    data_dir: Option<std::path::PathBuf>,
}

impl NodeRuntime {
    pub fn new(state: Arc<AppState>, trackers: Vec<epix_xite::Tracker>) -> Self {
        Self::with_config(state, trackers, RuntimeConfig::default())
    }

    pub fn with_config(
        state: Arc<AppState>,
        trackers: Vec<epix_xite::Tracker>,
        config: RuntimeConfig,
    ) -> Self {
        // A per-process DHT node id (ties to this run; a stable identity-derived
        // id is a later Sybil-resistance refinement).
        let seed = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dht = Arc::new(epix_dht::Node::new(epix_dht::NodeId::hash(seed.as_bytes())));
        let prop_store =
            Arc::new(tokio::sync::Mutex::new(epix_propagation::PropagationStore::new()));
        Self {
            state,
            trackers,
            config,
            shutdown: Arc::new(Notify::new()),
            handles: Vec::new(),
            socks: None,
            dht,
            prop_store,
            #[cfg(any(feature = "tor", feature = "i2p", feature = "mesh"))]
            data_dir: None,
        }
    }

    /// Set the data root Tor/I2P keep their state under.
    #[cfg(any(feature = "tor", feature = "i2p", feature = "mesh"))]
    pub fn with_data_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

    /// Bind the file server and spawn the background loops. Call once per
    /// instance. The local chart collector always runs; peer-networking loops
    /// are skipped in offline mode. A requested local SOCKS endpoint must be
    /// owned first; its allocation failure returns before any task starts.
    pub async fn start(&mut self) -> std::io::Result<()> {
        // Reserve before returning, including offline and no-Tor builds. No
        // shell can accidentally send traffic to somebody else's fixed port.
        if let Some(port) = self.config.tor_socks_port {
            let (control, task) = socks::SocksControl::bind(
                port,
                self.shutdown.clone(),
                #[cfg(target_os = "ios")]
                self.state.listener_wake(),
            )?;
            self.state.set_tor_socks_port(Some(control.port())).await;
            self.socks = Some(control);
            self.handles.push(task);
        }
        // Share the propagation hint store with the app state, so a received
        // EDX update records a gossip hint into the same book the EDX control
        // plane serves and `propagation_loop` polls.
        self.state.set_prop_store(self.prop_store.clone());
        self.handles.push(tokio::spawn(chart_loop(
            self.state.clone(),
            self.shutdown.clone(),
            self.config.chart_interval,
        )));
        #[cfg(feature = "tor")]
        let tor_always = self.config.tor_mode == TorMode::Always;
        #[cfg(not(feature = "tor"))]
        let tor_always = false;
        // A stored mesh preference must not open a TCP hub or listener in
        // private mode, including through the live mobile radio controls.
        self.state.configure_native_mesh(cfg!(feature = "mesh"), self.config.offline || tor_always, {
            #[cfg(feature = "mesh")] { self.config.mesh_enabled }
            #[cfg(not(feature = "mesh"))] { false }
        });
        if self.config.offline {
            return Ok(());
        }
        // Arm before any listener or outbound peer session can serve data.
        self.state.hold_cached_files_until_sync().await;
        // The loops wait for the routed transport. Reject early manual and
        // on-demand dials too, even if an embedder supplied a TCP transport.
        #[cfg(feature = "tor")]
        if tor_always {
            self.state.set_transport(pending_tor_transport()).await;
        }
        // Bind before starting port consumers so every advertisement, onion
        // service and router mapping uses the same port, including port 0.
        #[cfg(feature = "inbound-seeding")]
        let seed_listener = if let Some(port) = self.config.fileserver_port {
            match bind_seed_listener(port, !tor_always).await.and_then(|listener| {
                let bound = listener.local_addr()?;
                Ok((listener, bound))
            }) {
                Ok(listener) => Some(listener),
                Err(e) => {
                    self.state
                        .log("ERROR", format!("File server bind starting at port {port} failed: {e}"))
                        .await;
                    None
                }
            }
        } else {
            None
        };
        #[cfg(feature = "inbound-seeding")]
        let tcp_port = seed_listener.as_ref().map(|(_, bound)| bound.port());
        #[cfg(not(feature = "inbound-seeding"))]
        let tcp_port = None::<u16>;
        // Overlays can still serve if TCP binding fails or is compiled out.
        let fileserver_port = tcp_port.or(self.config.fileserver_port);
        self.state.set_fileserver_port(fileserver_port.unwrap_or(0)).await;
        // Seed the self-advertisement (Phase 6): an outbound EDX Hello offers
        // our dial-back address so an inbound overlay peer becomes
        // dialable at first contact instead of waiting on PEX/trackers. The
        // overlay loops fill in each address below as it comes up; port_opened
        // flips when an inbound public peer confirms the port (seed_loop).
        epix_protocol::set_self_advert(epix_protocol::SelfAdvert {
            version: self.state.version.clone(),
            fileserver_port: fileserver_port.unwrap_or(0),
            port_opened: false,
            tor_always,
            onion: None,
            i2p: None,
            rns: None,
        });
        self.handles.push(spawn_after_startup_hold(&self.shutdown, announce_loop(
            self.state.clone(),
            self.trackers.clone(),
            tor_always,
            self.shutdown.clone(),
            self.config.announce_interval,
        )));
        let coordinator = self.state.register_update_coordinator();
        let updates = resync_loop(
            self.state.clone(), tor_always, self.shutdown.clone(), self.config.resync_interval,
        );
        self.handles.push(spawn_after_startup_hold(&self.shutdown, async move {
            let _coordinator = coordinator;
            updates.await;
        }));
        // Author retries belong to the node. No tab, wallet or signing key
        // is needed to deliver an already signed revision after a restart.
        let publisher = self.state.clone();
        let shutdown = self.shutdown.clone();
        self.handles.push(spawn_after_startup_hold(&self.shutdown, async move {
            if await_peer_route(&publisher, tor_always, &shutdown).await {
                tokio::select! {
                    _ = shutdown.notified() => {}
                    _ = publisher.publish_retry_loop() => {}
                }
            }
        }));
        // Client half of store-and-forward propagation: poll peers for update
        // hints and resync the hinted xites right away, so a published post
        // appears in seconds instead of waiting for the full resync tick.
        self.handles.push(spawn_after_startup_hold(&self.shutdown, propagation_loop(
            self.state.clone(),
            tor_always,
            self.shutdown.clone(),
            self.config.propagation_interval,
        )));
        self.handles.push(spawn_after_startup_hold(&self.shutdown, live_view_loop(
            self.state.clone(),
            tor_always,
            self.shutdown.clone(),
        )));
        self.handles.push(spawn_after_startup_hold(
            &self.shutdown, self.state.clone().monitor_live_peers(self.shutdown.clone()),
        ));
        self.handles.push(spawn_after_startup_hold(&self.shutdown, connection_loop(
            self.state.clone(),
            tor_always,
            self.shutdown.clone(),
            self.config.connection_interval,
        )));
        // Health prober: re-check benched (backed-off) peers off the streaming
        // path, so a temporarily-down peer is reinstated the moment it answers
        // instead of waiting out a full dial backoff. See peer_probe_loop.
        self.handles.push(spawn_after_startup_hold(&self.shutdown, peer_probe_loop(
            self.state.clone(),
            tor_always,
            self.shutdown.clone(),
        )));
        // DHT: probe known peers into the routing table, announce every served
        // xite, and look up extra peers - a tracker-independent discovery path
        // (works for rare xites and if the trackers go down). Also installs the
        // PeerFinder hook so on-demand clones can query the DHT.
        //
        // The DHT can start on either private network. A phone
        // without an inbound service can still find peers without advertising
        // itself as a listener.
        self.handles.push(spawn_after_startup_hold(&self.shutdown, dht_loop(
            self.state.clone(),
            self.dht.clone(),
            fileserver_port,
            tcp_port.is_some(),
            tor_always,
            self.shutdown.clone(),
            self.config.announce_interval,
        )));
        // One shared EDX serve context (store + identity key + reciprocity
        // governor), initialized on demand by whichever transport's accept
        // loop comes up first and reused by all of them (clearnet + overlays),
        // so credit and storage are unified across transports. It also carries
        // the control-plane handles every accept loop serves `Kad` and
        // `UpdatesSince` from - one DHT node and one hint log for the whole
        // node, whichever transport a peer arrives on.
        let edx_cell = edx::new_serve_cell(edx::ControlHandles {
            dht: Arc::new(epix_dht_net::DhtService::new(self.dht.clone())),
            prop: self.prop_store.clone(),
        });
        // Bring the serve context up right away rather than waiting for an
        // accept loop. The same call installs the outbound EDX fetcher, and
        // every peer path goes through it: announce, fetch, publish and the DHT
        // client. A download-only node (fileserver_port = None) runs no accept
        // loop, so leaving the install to one would leave it with no peer I/O
        // at all. Inbound serving stays gated on the port below; the cell keeps
        // this idempotent for the seed/tor/i2p/mesh callers.
        self.handles.push(spawn_after_startup_hold(&self.shutdown, {
            let cell = edx_cell.clone();
            let state = self.state.clone();
            async move {
                if edx::ensure_edx_serve(&cell, &state).await.is_none() {
                    state
                        .log("INFO", "No EDX object store: peer transfers disabled".to_string())
                        .await;
                }
            }
        }));
        // Inbound file server: let peers pull our files (seeding), and try to
        // open that port through the home router with UPnP so it's reachable.
        #[cfg(feature = "inbound-seeding")]
        if let Some((listener, bound)) = seed_listener {
            // Tor-always binds the fileserver to loopback, so clearnet is
            // deliberately closed - don't report a public port in that mode,
            // whether from a public interface IP or an inbound peer.
            let clearnet_seeding = !tor_always;
            self.handles.push(spawn_after_startup_hold(&self.shutdown, seed_loop(
                self.state.clone(),
                listener,
                bound,
                clearnet_seeding,
                edx_cell.clone(),
                self.shutdown.clone(),
            )));
            self.handles.push(spawn_after_startup_hold(&self.shutdown, upnp_loop(
                self.state.clone(),
                bound.port(),
                clearnet_seeding,
                self.shutdown.clone(),
            )));
        }
        // In-process I2P: bring up the router (embedded or external) on its own
        // task so clearnet keeps working while it reseeds/builds tunnels, layer
        // .b32.i2p dialing onto the transport, feed inbound I2P streams to the
        // node handler, and poll live status for the Stats page.
        #[cfg(feature = "i2p")]
        if epix_i2p::I2pMode::parse(&self.config.i2p_mode) != epix_i2p::I2pMode::Disable {
            if let Some(dir) = self.data_dir.clone() {
                // A concurrent clone can now distinguish a pending I2P router
                // from a disabled one even if Tor fails immediately.
                self.state.set_i2p_status(serde_json::json!({
                    "mode": self.config.i2p_mode,
                    "phase": epix_i2p::I2pPhase::Starting.label(),
                })).await;
                self.handles.push(spawn_after_startup_hold(&self.shutdown, i2p_loop(
                    self.state.clone(),
                    dir.join("i2p"),
                    self.config.i2p_mode.clone(),
                    self.config.i2p_sam_port,
                    fileserver_port,
                    edx_cell.clone(),
                    self.shutdown.clone(),
                )));
            }
        }
        // Reticulum mesh: join the configured mesh interfaces, layer `rns:`
        // dialing onto the transport, serve the wire protocol to peers that
        // link to us, and announce our destination so they can.
        #[cfg(feature = "mesh")]
        {
            let identity_path =
                self.data_dir.clone().map(|d| d.join("mesh").join("identity"));
            self.handles.push(spawn_after_startup_hold(&self.shutdown, native_mesh::supervise(
                self.state.clone(),
                identity_path,
                self.config.mesh_peers.clone(),
                self.config.mesh_listen.clone(),
                edx_cell.clone(),
                self.shutdown.clone(),
            )));
        }
        // In-process Tor: bootstrap Arti, set the peer transport (onion dials,
        // plus IP destinations in Private mode), host an onion service that feeds the
        // same inbound handler, and run the SOCKS listener for the browser
        // shells. All best-effort and off the startup path.
        #[cfg(feature = "tor")]
        if self.config.tor_mode != epix_tor::TorMode::Disable {
            if let Some(dir) = self.data_dir.clone() {
                // The browser reads status before the startup hold is released.
                // A pending Tor startup must never look like a direct-route opt-out.
                self.state.set_tor_status(false, "Bootstrapping").await;
                self.handles.push(spawn_after_startup_hold(&self.shutdown, tor_loop(
                    self.state.clone(),
                    dir,
                    self.config.tor_mode,
                    fileserver_port,
                    self.socks.clone(),
                    self.config.tor_use_bridges,
                    edx_cell.clone(),
                    self.shutdown.clone(),
                )));
            } else {
                tokio::spawn({
                    let state = self.state.clone();
                    async move {
                        state
                            .log("WARNING", "Tor enabled but no data dir set; skipping".to_string())
                            .await;
                    }
                });
            }
        }
        // Wakeup watcher: detect a wall-clock jump (the machine slept) and
        // force a fresh announce + connection sweep on resume, like EpixNet's
        // FileServer.wakeupWatcher. Cheap: a 30s self-check.
        self.handles.push(spawn_after_startup_hold(&self.shutdown, wakeup_loop(
            self.state.clone(),
            tor_always,
            self.shutdown.clone(),
        )));
        // AnnounceLocal: discover peers on the LAN over UDP broadcast. When the
        // file server is up, advertise its port so discovered peers can reach us.
        // Opt-in (`local_discovery`): with it off nothing is spawned and no
        // socket is bound, so the node is silent on the LAN rather than merely
        // quiet - answering a stranger's discovery request would disclose which
        // xites we serve.
        #[cfg(feature = "local-discovery")]
        if self.config.local_discovery && !tor_always {
            self.handles.push(spawn_after_startup_hold(&self.shutdown, local::local_discovery_loop(
                self.state.clone(),
                tcp_port.unwrap_or(0),
                self.shutdown.clone(),
                Duration::from_secs(5 * 60),
            )));
        }
        Ok(())
    }

    /// Signal the loops to stop and wait for them.
    pub async fn shutdown(self) {
        if let Some(socks) = &self.socks {
            socks.stop();
        }
        self.state.set_tor_socks_port(None).await;
        self.shutdown.notify_waiters();
        for handle in self.handles {
            // `notify_waiters` wakes only the loops parked on `notified()` at the
            // instant it fires. A loop busy inside its tick body (e.g. the resync
            // loop mid-fetch when its interval is short and the machine is loaded)
            // misses that one-shot wakeup and, if its next tick is already due,
            // hot-spins without ever re-parking to see it - so a plain
            // `handle.await` here can block teardown forever. Give each loop a
            // short grace window to wind down cleanly, then abort so shutdown
            // always completes.
            let abort = handle.abort_handle();
            if tokio::time::timeout(Duration::from_secs(2), handle).await.is_err() {
                abort.abort();
            }
        }
    }
}

/// Spawn a network task that starts once any shell's startup hold is over.
///
/// A desktop launch opens its browser at the moment the node is prepared.
/// Starting Tor, I2P, the object store and every peer loop at that same
/// moment doubled the time the browser needed to show its window. Shells that
/// open no window never ask for a hold, so their tasks start at once. A
/// shutdown during the hold ends the task before it starts.
fn spawn_after_startup_hold<F>(shutdown: &Arc<Notify>, task: F) -> JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let shutdown = shutdown.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = epix_ui::startup_hold::released() => {}
            _ = shutdown.notified() => return,
        }
        task.await
    })
}

/// Wait for the routed transport before probing peers in private mode.
/// Charging failed attempts against saved peers during bootstrap would
/// delay the first real check. Stop waiting if the runtime shuts down.
async fn await_peer_route(state: &AppState, private: bool, shutdown: &Notify) -> bool {
    if !private {
        return true;
    }
    let stopped = shutdown.notified();
    tokio::pin!(stopped);
    loop {
        // Subscribe before sampling. A ready route wakes all the workers
        // without making the first one consume the signal for the rest.
        let changed = state.peer_routes_changed().notified();
        let routes = state.private_peer_routes().await;
        if routes.onion || routes.i2p {
            return true;
        }
        tokio::select! {
            _ = &mut stopped => return false,
            _ = changed => {}
        }
    }
}

#[cfg(feature = "bittorrent")]
async fn announce_bittorrent_trackers(state: &AppState) {
    let Some(trackers) = state.config_get("bt_trackers").await else { return };
    let Some(urls) = trackers.as_array() else { return };
    for url in urls.iter().filter_map(serde_json::Value::as_str) {
        for address in state.xite_addresses().await {
            let Ok(peers) = epix_discovery::announce_bittorrent(url, &address, 0).await else { continue };
            if !peers.is_empty() {
                state.add_peers(&address, peers).await;
            }
        }
    }
}

async fn announce_loop(
    state: Arc<AppState>,
    trackers: Vec<epix_xite::Tracker>,
    tor_always: bool,
    shutdown: Arc<Notify>,
    period: Duration,
) {
    let announce = || async {
        // AnnounceShare: announce to the configured trackers plus any remembered
        // from previous runs, plus the runtime-contributed list (Syncronite's
        // live bootstrap) - re-read every pass, like EpixNet's loadTrackersFile
        // in its announce loop.
        let all = std::sync::Arc::new(state.all_trackers(&trackers).await);
        if all.is_empty() {
            return;
        }
        // Bounded-concurrent per-xite announces. Strictly serial passes made
        // a cold start unusable: each xite's announce waits out its slowest
        // tracker (75s ceiling), so a boot pass over dozens of xites with the
        // usual dead trackers ground on for tens of minutes - during which
        // the loop could not react to Tor coming up either. Four at a time
        // keeps the dial pressure modest while cutting the pass to a quarter.
        let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
        let mut passes = tokio::task::JoinSet::new();
        for address in state.xite_addresses().await {
            let state = state.clone();
            let all = all.clone();
            let gate = gate.clone();
            passes.spawn(async move {
                let Ok(_permit) = gate.acquire_owned().await else { return };
                state.announce_to_trackers(&address, &all).await;
            });
        }
        while passes.join_next().await.is_some() {}
        // AnnounceBitTorrent: also announce to any configured HTTP(S) BT
        // trackers and fold their peers in.
        #[cfg(feature = "bittorrent")]
        if !tor_always {
            announce_bittorrent_trackers(&state).await;
        }
        // Persist the freshly discovered peers so they survive a restart.
        state.persist_peers().await;
        // Persist the served-xite list (settings/size may have changed).
        state.persist_xites().await;
        // Drop tracker peers other nodes announced that have gone stale.
        state.tracker_expire().await;
    };
    // Each tracker is also checked against its own route before the dial.
    if !await_peer_route(&state, tor_always, &shutdown).await {
        return;
    }
    announce().await;
    let mut tick = interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await; // consume the immediate first tick
    // Re-announce early when the tracker set changes (Beacon loading its book
    // or a xite list right after boot) - otherwise fresh announcers would sit
    // unused until the next 20-minute pass.
    let trackers_changed = state.trackers_changed();
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = tick.tick() => announce().await,
            _ = trackers_changed.notified() => announce().await,
        }
    }
}

/// A [`epix_ui::PeerFinder`] backed by the runtime's DHT node, so the
/// on-demand clone path can look up peers for xites the trackers don't know.
struct DhtPeerFinder {
    dht: Arc<epix_dht::Node>,
    rpc: Arc<epix_dht_net::WireRpcClient>,
}

#[async_trait::async_trait]
impl epix_ui::PeerFinder for DhtPeerFinder {
    async fn find(&self, address: &str) -> Vec<PeerAddr> {
        let mut peers = self.dht.get_peers(epix_dht::xite_key(address), self.rpc.as_ref()).await;
        peers.retain(dialable_dht_peer);
        peers
    }
}

/// Whether a DHT lookup result is a usable dial target. A NAT'd announcer
/// stores its own `0.0.0.0:port` claim locally, and `GetPeers` returns store
/// contents verbatim (only `Announce` claims get the source-IP rewrite), so an
/// unspecified-IP claim leaks back through lookups and must be dropped before
/// anyone tries to dial it. The wire test `overlay_..._round_trip` pins that
/// this raw claim really is present in responses, so this filter stays load
/// bearing.
fn dialable_dht_peer(p: &PeerAddr) -> bool {
    if !p.is_wellformed() || p.is_private() {
        return false;
    }
    if let PeerAddr::Ip(s) = p {
        let ip = s.ip().to_canonical();
        return s.port() != 0
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[0] == 0)
            && !PeerAddr::Ip(std::net::SocketAddr::new(ip, s.port())).is_private();
    }
    true
}

/// Probe at most eight distinct public peers. Take one per Xite before
/// filling spare slots, and sample a different window on the next pass.
async fn dht_probe_targets(state: &AppState, addresses: &[String], pass: usize) -> Vec<PeerAddr> {
    const SLOTS: usize = 8;
    let nets = state.dialable_networks().await;
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    let mut backups = Vec::new();
    for address in addresses {
        let mut peers = state.connectable_peers(address, 2 * SLOTS).await;
        peers.retain(|peer| nets.can_dial(peer) && dialable_dht_peer(peer));
        if peers.is_empty() {
            continue;
        }
        // Alternate halves and advance within them, even when many Xites
        // share the budget and only one candidate per registry gets a slot.
        let offset = if peers.len() > SLOTS {
            pass / 2 + (pass % 2) * SLOTS
        } else {
            pass
        } % peers.len();
        peers.rotate_left(offset);
        let mut peers = peers.into_iter();
        if let Some(peer) = peers.find(|peer| seen.insert(peer.clone())) {
            targets.push(peer);
            if targets.len() == SLOTS {
                return targets;
            }
            backups.extend(peers);
        }
    }
    let spare = SLOTS - targets.len();
    targets.extend(backups.into_iter().filter(|p| seen.insert(p.clone())).take(spare));
    targets
}

/// The addresses this node claims to host xites at when announcing to the
/// DHT. Clearnet is claimed as `0.0.0.0:port` (a NAT'd node doesn't know its
/// public IP; the serving side substitutes the connection's source IP - see
/// `DhtService`). Overlay self-addresses pass through `rewrite_claimed_addr`
/// verbatim, which is what makes a Tor-only or I2P-only publisher
/// discoverable through the DHT at all. `onion` comes without its `.onion`
/// suffix, `i2p` without `.i2p` (as AppState stores them), `rns` as the hex
/// destination hash. Everything is gated on a real fileserver port: the port
/// doubles as the onion/i2p virtual port, so a portless node has no inbound
/// service to claim on any network.
///
/// `include_clearnet` is false without a TCP listener and in Tor-Always mode:
/// our announce reaches peers from a Tor exit, so a `0.0.0.0` claim would be
/// rewritten to the exit IP. In either case we claim overlays only.
fn dht_self_claims(
    port: u16,
    include_clearnet: bool,
    onion: Option<String>,
    i2p: Option<String>,
    rns: Option<String>,
) -> Vec<PeerAddr> {
    let mut claims = Vec::new();
    if port == 0 {
        return claims;
    }
    if include_clearnet {
        claims.push(PeerAddr::parse(&format!("0.0.0.0:{port}")).expect("addr"));
    }
    if let Some(host) = onion.filter(|h| !h.is_empty()) {
        claims.extend(PeerAddr::parse(&format!("{host}.onion:{port}")));
    }
    if let Some(dest) = i2p.filter(|d| !d.is_empty()) {
        claims.extend(PeerAddr::parse(&format!("{dest}.i2p:{port}")));
    }
    if let Some(hash) = rns.filter(|h| !h.is_empty()) {
        claims.extend(PeerAddr::parse(&format!("rns:{hash}")));
    }
    claims
}

/// Allow time for an overlay handshake even for IP peers using a Tor exit.
fn dht_dial_timeout(peer: &PeerAddr, tor_always: bool) -> Duration {
    if tor_always {
        Duration::from_secs(45)
    } else {
        peer.connect_timeout()
    }
}

/// Announce our self-claims for one xite to the DHT and fold any peers the DHT
/// returns into the xite's registry. Returns how many usable peers it found.
/// dht_loop spawns this per xite (bounded concurrency) so a pass stays roughly
/// one lookup deep instead of summing every xite's round trips serially.
async fn dht_announce_xite(
    state: Arc<AppState>,
    dht: Arc<epix_dht::Node>,
    rpc: Arc<epix_dht_net::WireRpcClient>,
    claims: Arc<Vec<PeerAddr>>,
    address: String,
) -> usize {
    let key = epix_dht::xite_key(&address);
    // Directory readers always discover peers. Only announce replicas
    // and public caches that can answer exact requests.
    if !claims.is_empty() && state.advertise_user_store(&address).await {
        dht.announce_all(key, claims.as_slice(), rpc.as_ref()).await;
    }
    let mut peers = dht.get_peers(key, rpc.as_ref()).await;
    // Drop unusable claims (a NAT'd announcer's own 0.0.0.0 entry).
    peers.retain(dialable_dht_peer);
    let found = peers.len();
    if found > 0 {
        state.add_peers(&address, peers).await;
    }
    found
}

/// Tracker-independent discovery: a rare xite findable from any peer that
/// serves it, even with every tracker down. Runs on the announce cadence.
async fn dht_loop(
    state: Arc<AppState>,
    dht: Arc<epix_dht::Node>,
    fileserver_port: Option<u16>,
    tcp_listening: bool,
    tor_always: bool,
    shutdown: Arc<Notify>,
    period: Duration,
) {
    let port = fileserver_port.unwrap_or(0);

    // Lookup needs an outbound route, even on a node with no inbound service.
    if !await_peer_route(&state, tor_always, &shutdown).await {
        return;
    }
    while state.transport().await.is_none() {
        tokio::select! {
            _ = shutdown.notified() => return,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
    let sender = Arc::new(edx::EdxKadSender::with_tor_mode(&state, tor_always));
    let install = async || {
        let claims = dht_self_claims(
            port,
            !tor_always && tcp_listening,
            state.onion_address().await,
            state.i2p_address().await,
            state.rns_address().await,
        );
        let rpc = Arc::new(epix_dht_net::WireRpcClient::with_addresses(
            dht.id, claims.clone(), sender.clone(),
        ));
        state
            .set_peer_finder(Arc::new(DhtPeerFinder { dht: dht.clone(), rpc: rpc.clone() }))
            .await;
        (rpc, Arc::new(claims))
    };

    let round = async |pass: usize| {
        let (rpc, _) = install().await;
        let mut addresses = Vec::new();
        for address in state.xite_addresses().await {
            if state.is_serving(&address).await {
                addresses.push(address);
            }
        }
        // The pass budget may expire on slow networks. Vary which Xites
        // supply the first probes and which are looked up first.
        if !addresses.is_empty() {
            addresses.sort_unstable();
            let offset = pass.wrapping_mul(8) % addresses.len();
            addresses.rotate_left(offset);
        }
        // Probe concurrently. The stamped FindNode reply gives us the
        // responder's ID as well as contacts it learned from other swarms.
        let targets = dht_probe_targets(&state, &addresses, pass).await;
        let probed = targets.len();
        let mut probe_set = tokio::task::JoinSet::new();
        for peer in targets {
            let rpc = rpc.clone();
            let dht = dht.clone();
            // Overlay-aware bound: an onion/i2p contact (or any contact over Tor
            // in Always mode) needs the longer dial deadline to join the table.
            let timeout = dht_dial_timeout(&peer, tor_always);
            probe_set.spawn(async move {
                if let Ok(Ok((responder, contacts))) =
                    tokio::time::timeout(timeout, rpc.probe(&peer, dht.id)).await
                {
                    for contact in std::iter::once(responder).chain(contacts) {
                        if contact.id != dht.id {
                            dht.add_contact(contact);
                        }
                    }
                }
            });
        }
        // A single successful probe is enough to start lookup. Leave the
        // remaining probes running so one dead onion cannot hold up every
        // Xite for a full dial timeout.
        while dht.routing_len() == 0 && probe_set.join_next().await.is_some() {}
        // A listener may have come up during the probes. Refresh both the
        // advertised addresses and the contact used by on-demand queries.
        let (rpc, claims) = install().await;
        let downloaded = state.local_xite_versions().await;
        let lookup_only = Arc::new(Vec::new());
        let query = |address: String| {
            // A registration waiting for its initial download needs hosts
            // but cannot yet offer the Xite to others.
            let offer = if downloaded.contains_key(&address) { &claims } else { &lookup_only };
            dht_announce_xite(state.clone(), dht.clone(), rpc.clone(), offer.clone(), address)
        };
        // Announce + look up each xite concurrently, bounded. A lookup is
        // several sequential round trips; over Tor each is far slower than
        // clearnet, so a serial pass across ~dozens of xites would not fit the
        // per-pass budget. A small cap keeps the pass roughly one lookup deep
        // without opening too many Tor streams at once.
        const XITE_CONCURRENCY: usize = 4;
        let mut found_total = 0usize;
        let mut set = tokio::task::JoinSet::new();
        let mut pending = addresses.iter().cloned();
        for address in pending.by_ref().take(XITE_CONCURRENCY) {
            set.spawn(query(address));
        }
        while let Some(res) = set.join_next().await {
            found_total += res.unwrap_or(0);
            if let Some(address) = pending.next() {
                set.spawn(query(address));
            }
        }
        while probe_set.join_next().await.is_some() {}
        let routing = dht.routing_len();
        if probed > 0 || routing > 0 || found_total > 0 {
            state
                .log(
                    "INFO",
                    format!(
                        "DHT: probed {probed} peer(s), {routing} node(s) in the routing table, {found_total} peer(s) found for {} xite(s)",
                        addresses.len()
                    ),
                )
                .await;
        }
    };

    // Use restored peers on the first available route. If no probe succeeded,
    // retry once after the startup announce has had time to populate peers.
    // Keep the usual delayed first pass outside Always mode.
    let startup = period.min(Duration::from_secs(30));
    let awaiting_onion = tor_always && port != 0 && state.onion_address().await.is_none();
    if !tor_always {
        install().await;
        tokio::select! {
            _ = shutdown.notified() => return,
            _ = tokio::time::sleep(startup) => {}
        }
    }
    let mut pass = 0usize;
    loop {
        tokio::select! {
            _ = shutdown.notified() => return,
            _ = tokio::time::timeout(Duration::from_secs(120), round(pass)) => {}
        }
        let retry = tor_always && pass == 0 && (dht.routing_len() == 0 || awaiting_onion);
        pass = pass.wrapping_add(1);
        tokio::select! {
            _ = shutdown.notified() => return,
            _ = tokio::time::sleep(if retry { startup } else { period }) => {}
        }
        if !await_peer_route(&state, tor_always, &shutdown).await {
            return;
        }
    }
}

/// Keep a small pool of warm peer connections open + pinged, so the dashboard's
/// connection stats reflect real live links. Warms up quickly (peers arrive from
/// the announce loop shortly after startup), then settles into `period`.
async fn connection_loop(
    state: Arc<AppState>,
    tor_always: bool,
    shutdown: Arc<Notify>,
    period: Duration,
) {
    // Warm only peers reachable on the currently available routes.
    if !await_peer_route(&state, tor_always, &shutdown).await {
        return;
    }
    // Retry every few seconds until the pool has a connection, so the count
    // shows soon after the background announce populates peers - rather than
    // waiting a full period after the empty first attempt.
    for _ in 0..10 {
        state.manage_connections().await;
        if state.connection_stats().await.total > 0 {
            break;
        }
        tokio::select! {
            _ = shutdown.notified() => return,
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
    // Re-snapshot the chart so connection stats reflect the warmed pool instead
    // of the empty startup snapshot.
    state.collect_chart().await;
    let mut last = state.connection_stats().await.total;
    if last > 0 {
        state.log("INFO", format!("Connected to {last} peers")).await;
    }
    let mut tick = interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = tick.tick() => {
                state.manage_connections().await;
                // Log only when the connection count changes (avoid spam).
                let now = state.connection_stats().await.total;
                if now != last {
                    state.log("INFO", format!("Peer connections: {now}")).await;
                    last = now;
                }
            }
        }
    }
}

/// How often the health prober wakes to look for benched peers due a re-check.
const PROBE_TICK: Duration = Duration::from_secs(30);
/// Most probes in flight at once, and the per-tick candidate cap. An overlay
/// probe builds a whole circuit, so this stays tiny; with the tick period it
/// also bounds total probe work per tick.
const PROBE_CONCURRENCY: usize = 2;

/// Background peer health prober. A peer that stops answering gets benched by
/// the registry's dial backoff, and the streaming path should not burn a
/// session slot rediscovering it. This loop re-checks benched peers whose
/// probe cooldown expired - a fresh dial + control Ping, off the streaming
/// path - and feeds the result back: an answer lifts the dial backoff so
/// connectable_peers returns the peer immediately (session revalidation picks
/// it up on its next window), while the error streak waits for a real fetch -
/// a ping is weaker evidence than the fetch-level failures that bench a peer,
/// and clearing the streak on it kept resurrecting zombies that handshake but
/// never serve. Silence advances the exponential cooldown (~30s doubling to a
/// ~10min cap + jitter, see epix_peer::probe_cooldown_secs).
async fn peer_probe_loop(state: Arc<AppState>, tor_always: bool, shutdown: Arc<Notify>) {
    // Wait for a route before probing saved peers.
    if !await_peer_route(&state, tor_always, &shutdown).await {
        return;
    }
    let mut tick = interval(PROBE_TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await; // skip the immediate tick
    // The first route on mobile may still be coming up. Check once before
    // the regular probe tick, preserving the original cadence and backoff.
    tokio::select! {
        _ = shutdown.notified() => return,
        _ = tokio::time::sleep(Duration::from_secs(10)) => {}
    }
    if let Some(opener) = state.link_opener().await {
        tokio::select! {
            _ = shutdown.notified() => return,
            _ = early_probe_pass(&state, opener, false) => {}
        }
    }
    let manual = state.manual_probe_requested();
    let mut next_manual = tokio::time::Instant::now();
    loop {
        let requested = tokio::select! {
            _ = shutdown.notified() => return,
            _ = tick.tick() => false,
            _ = async {
                tokio::time::sleep_until(next_manual).await;
                manual.notified().await;
            } => true,
        };
        let Some(opener) = state.link_opener().await else { continue };
        if requested {
            // Batch Update All. Give normal requests time to claim work and
            // the new route time to settle. Repeated clicks cannot force a
            // stream of retries or reset backoff for unrelated peers.
            next_manual = tokio::time::Instant::now() + PROBE_TICK;
            tokio::select! {
                _ = shutdown.notified() => return,
                _ = async {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    early_probe_pass(&state, opener, true).await;
                } => {}
            }
        } else {
            probe_pass(&state, opener).await;
        }
    }
}

async fn early_probe_pass(state: &Arc<AppState>, opener: Arc<dyn LinkOpener>, manual_only: bool) {
    let mut probes = tokio::task::JoinSet::new();
    for peer in state.early_probe_peers(PROBE_CONCURRENCY, manual_only).await {
        let opener = opener.clone();
        probes.spawn(async move {
            let ok = probe_peer(opener.as_ref(), &peer, true).await;
            (peer, ok)
        });
    }
    while let Some(result) = probes.join_next().await {
        // A miss keeps the normal probe schedule. Only a live, authenticated
        // peer that also answered Ping can lift the registry cooldown.
        if let Ok((peer, true)) = result {
            state.note_early_probe_success(&peer).await;
        }
    }
}

/// One prober pass: probe up to [`PROBE_CONCURRENCY`] due candidates in
/// parallel and fold the outcomes back into the registries. Split from the
/// loop so a test can drive a pass directly. No state lock spans a probe
/// await: candidates are snapshotted first, outcomes recorded after.
async fn probe_pass(state: &Arc<AppState>, opener: Arc<dyn LinkOpener>) {
    let candidates = state.probe_candidates(PROBE_CONCURRENCY).await;
    if candidates.is_empty() {
        return;
    }
    let mut set = tokio::task::JoinSet::new();
    for c in candidates {
        // A cached refusal to dial says nothing new about the peer.
        if opener.control_dial_deferred(&c.addr) {
            continue;
        }
        let opener = opener.clone();
        set.spawn(async move {
            let ok = probe_peer(opener.as_ref(), &c.addr, false).await;
            (c, ok)
        });
    }
    while let Some(res) = set.join_next().await {
        let Ok((c, ok)) = res else { continue };
        state.note_probe_outcome(&c.addr, ok).await;
        if ok {
            state
                .log(
                    "INFO",
                    format!("Peer {} answered a health probe after {} failure(s), reinstated", c.addr, c.failures),
                )
                .await;
        }
    }
}

/// One health probe: a fresh dial + frame-level Ping, bounded end to end
/// (10s clearnet, 30s overlay - an onion dial builds a circuit). The link
/// drops on return, so a probe never holds a connection or a session slot.
async fn probe_peer(opener: &dyn LinkOpener, addr: &PeerAddr, early: bool) -> bool {
    let budget = if addr.is_overlay() || epix_core::route_all_via_overlay() {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(10)
    };
    matches!(
        tokio::time::timeout(budget, async {
            let link = if early {
                opener.retry_missed_link(addr.clone()).await?
            } else {
                opener.open_link(addr.clone()).await?
            };
            link.ping().await
        })
            .await,
        Ok(Ok(_))
    )
}

/// Snapshot node metrics into the chart db so the dashboard's Stats page has
/// data. Collects once immediately, then every `period`.
async fn chart_loop(state: Arc<AppState>, shutdown: Arc<Notify>, period: Duration) {
    state.collect_chart().await;
    // Enforce retention once at startup, then roughly once a day (the collector
    // runs far more often, so archive only every Nth tick).
    state.archive_chart().await;
    let archive_every = (Duration::from_secs(24 * 60 * 60).as_secs() / period.as_secs().max(1)).max(1);
    let mut ticks: u64 = 0;
    let mut tick = interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await; // consume the immediate first tick
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = tick.tick() => {
                // The Chart plugin toggle pauses collection (data kept).
                if !state.plugin_enabled("Chart").await {
                    continue;
                }
                state.collect_chart().await;
                ticks += 1;
                if ticks % archive_every == 0 {
                    state.archive_chart().await;
                }
            }
        }
    }
}

/// Detect a large wall-clock jump between ticks - the signature of the
/// machine sleeping and resuming (tokio's interval is monotonic, so after a
/// suspend the loops just resume with stale peers and a stale announce). On a
/// jump, kick a fresh announce (via the trackers-changed notify the announce
/// loop already waits on) and a connection sweep, so a laptop that closes and
/// reopens rejoins the network at once instead of on the next 20-minute pass.
async fn wakeup_loop(state: Arc<AppState>, tor_always: bool, shutdown: Arc<Notify>) {
    let check = Duration::from_secs(30);
    // A jump longer than a few checks means real suspended time, not scheduler
    // jitter (EpixNet uses 3 minutes).
    let jump_threshold = Duration::from_secs(3 * 60);
    let mut last = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = tokio::time::sleep(check) => {}
        }
        let elapsed = last.elapsed();
        last = tokio::time::Instant::now();
        if elapsed > jump_threshold {
            state
                .log(
                    "INFO",
                    format!(
                        "Wakeup: {}s wall-clock jump detected, re-announcing",
                        elapsed.as_secs()
                    ),
                )
                .await;
            // Kick the announce loop (it selects on this) and refresh peers.
            state.trackers_changed().notify_one();
            state.live_network_wake().notify_one();
            state.request_all_xite_updates().await;
            // Both private routes may still be recovering after a wake.
            if !await_peer_route(&state, tor_always, &shutdown).await {
                break;
            }
            state.manage_connections().await;
        }
    }
}

/// At most four xites run automatic update work at once. A slow peer must not
/// hold every other xite behind its transport-specific dial timeout.
const UPDATE_CONCURRENCY: usize = 4;

#[derive(Clone, Copy)]
struct PendingUpdate {
    generation: u64,
    periodic: bool,
}

/// Ordered, coalesced work owned by the update coordinator. A new readiness
/// request moves ahead of the remaining periodic backlog, but an address that
/// is already active keeps one follow-up behind the waiting work rather than
/// starting a second pass or repeatedly jumping ahead of startup requests.
#[derive(Default)]
struct PendingUpdates {
    requests: HashMap<String, PendingUpdate>,
    order: VecDeque<String>,
}

impl PendingUpdates {
    fn add(
        &mut self, address: String, generation: u64, periodic: bool, active: &HashSet<String>,
    ) {
        let request = self.requests.entry(address.clone()).or_insert(PendingUpdate {
            generation,
            periodic,
        });
        if request.generation != generation {
            *request = PendingUpdate { generation, periodic };
        } else {
            request.periodic |= periodic;
        }
        self.order.retain(|queued| queued != &address);
        if periodic || active.contains(&address) {
            self.order.push_back(address);
        } else {
            self.order.push_front(address);
        }
    }

    fn collect_requests(&mut self, state: &AppState, periodic: bool, active: &HashSet<String>) {
        for (address, generation) in state.take_xite_update_requests() {
            self.add(address, generation, periodic, active);
        }
    }

    /// Only snapshot open pages when a free worker has a choice of Xites.
    async fn priority_views(&self, state: &AppState, running: usize) -> HashSet<String> {
        if running < UPDATE_CONCURRENCY && self.order.len() > 1 {
            state.live_view_keys().await
        } else {
            HashSet::new()
        }
    }

    /// Reserve up to half the workers for open views, including a recovery
    /// request queued while a stale pass was still active. Remaining workers
    /// follow the normal order so repeated wakes cannot starve other xites.
    fn next_for_views(
        &mut self, active: &HashSet<String>, open: &HashSet<String>,
    ) -> Option<(String, PendingUpdate)> {
        if active.intersection(open).count() < UPDATE_CONCURRENCY / 2 {
            if let Some(i) = self.order.iter().position(|k| open.contains(k) && !active.contains(k)) {
                let address = self.order.remove(i)?;
                let request = self.requests.remove(&address)?;
                return Some((address, request));
            }
        }
        self.next(active)
    }

    fn next(&mut self, active: &HashSet<String>) -> Option<(String, PendingUpdate)> {
        let index = self.order.iter().position(|address| !active.contains(address))?;
        let address = self.order.remove(index)?;
        let request = self.requests.remove(&address)?;
        Some((address, request))
    }

    /// A mobile sweep may satisfy a normal request for the same registration.
    /// Keep requests made after the xite was removed and added again.
    fn coalesce(&mut self, address: &str, generation: u64) -> bool {
        if self.requests.get(address).is_none_or(|request| request.generation != generation) {
            return false;
        }
        self.requests.remove(address);
        self.order.retain(|key| key != address);
        true
    }
}

/// Clear the UI phase even if a pass panics, is aborted at shutdown, or becomes
/// ineligible after deletion/pause. The coordinator owns automatic exclusion;
/// the phase itself is only presentation state, not a synchronization primitive.
struct UpdatePhase {
    state: Arc<AppState>,
    address: String,
}

impl UpdatePhase {
    fn begin(state: Arc<AppState>, address: String) -> Self {
        state.begin_xite_update(&address);
        Self { state, address }
    }
}

impl Drop for UpdatePhase {
    fn drop(&mut self) {
        self.state.end_xite_update(&self.address);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UpdateOwner {
    Coordinator,
    MobileSweep,
    Shared,
}

async fn update_xite(
    state: Arc<AppState>,
    address: String,
    request: PendingUpdate,
    owner: UpdateOwner,
    tor_always: bool,
    shutdown: Arc<Notify>,
) -> Option<UpdateOutcome> {
    // Re-check routing for every dispatched pass, including recovery after an
    // earlier successful Tor bootstrap. No eager path may use startup TCP in
    // Always mode. The installed transport also fails closed during recovery.
    if !await_peer_route(&state, tor_always, &shutdown).await
        || !state.xite_update_is_current(&address, request.generation).await
    {
        return None;
    }
    // On a live profile page the signed child manifests carry the messages.
    // Consult nearby peers before waiting for an unrelated root download or
    // for a peer to appear in the per-xite registry.
    let nearby_profile = !state.nearby_profile_candidates(&address).await.is_empty();
    // Use the same eligible sources as the pull itself. A tracker can serve
    // a signed update even if it knows no other peers for this xite.
    let ready = nearby_profile || state.has_update_candidate(&address).await;
    if !request.periodic && !ready {
        // An isolated replica may be the only seed left. There is no
        // network pass below to finish its startup check in this case.
        state.finish_cached_seed_check(&address, request.generation).await;
        return None;
    }
    // An OS-only sweep may be cancelled. A manual request that arrived
    // after it started belongs to a separate, non-cancellable pass.
    if ready && owner != UpdateOwner::MobileSweep {
        state.claim_update_requests(&address, request.generation).await;
    }
    let phase = UpdatePhase::begin(state.clone(), address.clone());
    state.push_xite_info_event(&address, UPDATE_PHASE_CHECKING).await;
    let users_first = nearby_profile || state.live_user_view(&address).await;
    let outcome = state.run_update_pass(&address, request.generation, users_first).await?;
    if owner != UpdateOwner::Coordinator {
        // Encrypted channel records live in pool shards, independent of the
        // manifest and merge files. This honors the same cooldown and policy
        // as a normal node sweep.
        state.resync_pool_shards_for(&address).await;
    }
    drop(phase);
    Some(outcome)
}

async fn resync_maintenance(
    state: Arc<AppState>,
    tor_always: bool,
    shutdown: Arc<Notify>,
    mut backoff: HashMap<(String, String), edx::VolunteerBackoff>,
) -> HashMap<(String, String), edx::VolunteerBackoff> {
    if await_peer_route(&state, tor_always, &shutdown).await {
        state.retry_pending_updates().await;
        state.reverify_incomplete_indexes().await;
        let freed = state.enforce_optional_limit().await;
        if freed > 0 {
            state.log("INFO", format!("Optional-file cleanup freed {freed} bytes")).await;
        }
        edx::volunteer_sweep(&state, &mut backoff).await;
    }
    backoff
}

/// Process startup/readiness/peer wakes and the periodic fallback through one
/// coordinator. JoinSet owns every active task, so dropping or shutting down
/// this loop cancels its work instead of leaving detached scans behind.
async fn resync_loop(
    state: Arc<AppState>,
    tor_always: bool,
    shutdown: Arc<Notify>,
    period: Duration,
) {
    let requests_changed = state.update_requests_changed();
    let mut inbox = mobile_sweep::register(&state);
    let mut sweep: Option<mobile_sweep::Sweep> = None;
    let mut tick = interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await;
    state.request_all_xite_updates().await;

    let mut pending = PendingUpdates::default();
    let mut active = HashSet::new();
    let mut jobs = tokio::task::JoinSet::new();
    let mut identities = HashMap::new();
    // Maintenance has one owned slot and retains its volunteer backoff between
    // passes. It never occupies the update coordinator while waiting on I/O.
    let mut maintenance = tokio::task::JoinSet::new();
    let mut maintenance_due = false;
    let mut volunteer_backoff = HashMap::new();

    loop {
        if sweep.as_ref().is_some_and(mobile_sweep::Sweep::complete) {
            sweep = None;
        }
        pending.collect_requests(&state, false, &active);
        if state.edx_fetcher_ready().await {
            let open = pending.priority_views(&state, jobs.len()).await;
            while jobs.len() < UPDATE_CONCURRENCY {
                let mobile = sweep.as_mut().and_then(|pass| pass.next(&active));
                let owned = mobile.is_some();
                let Some((address, request)) = mobile.or_else(|| pending.next_for_views(&active, &open)) else { break };
                if !state.xite_update_is_current(&address, request.generation).await {
                    if let Some(pass) = sweep.as_ref().filter(|_| owned) {
                        pass.skipped(&address);
                    }
                    continue;
                }
                // The OS may cancel the sweep, but not a shared update.
                let shared = owned && pending.coalesce(&address, request.generation);
                active.insert(address.clone());
                let owner = match (owned, shared) {
                    (false, _) => UpdateOwner::Coordinator,
                    (true, false) => UpdateOwner::MobileSweep,
                    (true, true) => UpdateOwner::Shared,
                };
                let handle = jobs.spawn(update_xite(
                    state.clone(), address.clone(), request, owner, tor_always, shutdown.clone(),
                ));
                identities.insert(handle.id(), (address.clone(), request.generation));
                if let Some(pass) = sweep.as_mut().filter(|_| owned) {
                    pass.started(address, (!shared).then_some(handle));
                }
            }
            if maintenance_due && maintenance.is_empty() {
                maintenance_due = false;
                maintenance.spawn(resync_maintenance(
                    state.clone(), tor_always, shutdown.clone(), std::mem::take(&mut volunteer_backoff),
                ));
            }
        }
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = requests_changed.notified() => {},
            Some(request) = inbox.recv(), if sweep.is_none() => sweep = Some(request),
            _ = mobile_sweep::cancelled(&sweep) => sweep = None,
            _ = tick.tick() => {
                state.request_all_xite_updates().await;
                pending.collect_requests(&state, true, &active);
                maintenance_due = true;
            },
            joined = jobs.join_next_with_id(), if !jobs.is_empty() => {
                let Some(joined) = joined else { continue };
                let id = match &joined {
                    Ok((id, _)) => *id,
                    Err(error) => error.id(),
                };
                let Some((address, generation)) = identities.remove(&id) else { continue };
                active.remove(&address);
                if let Some(pass) = sweep.as_mut() {
                    pass.finished(&address);
                }
                let outcome = match joined {
                    Err(error) if error.is_cancelled() => continue,
                    Ok((_, outcome)) => outcome,
                    Err(error) => {
                        state.log("ERROR", format!("Resync pass for {address} died: {error}")).await;
                        Some(UpdateOutcome::Failed)
                    }
                };
                if let Some(outcome) = outcome {
                    state.finish_update_pass(&address, generation, outcome).await;
                }
            },
            joined = maintenance.join_next(), if !maintenance.is_empty() => {
                match joined {
                    Some(Ok(backoff)) => volunteer_backoff = backoff,
                    Some(Err(error)) => {
                        state.log("ERROR", format!("Resync maintenance died: {error}")).await;
                    }
                    None => {}
                }
            },
        }
    }
    jobs.shutdown().await;
    maintenance.shutdown().await;
}

#[cfg(test)]
mod update_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn mobile_sweep_coalesces_only_the_matching_registration() {
        let mut queue = PendingUpdates::default();
        let active = HashSet::new();
        queue.add("shared".into(), 1, true, &active);
        queue.add("readded".into(), 3, false, &active);
        queue.add("waiting".into(), 2, true, &active);

        assert!(!queue.coalesce("readded", 2));
        assert!(queue.coalesce("shared", 1));
        assert!(!queue.coalesce("shared", 1));
        let (address, request) = queue.next(&active).unwrap();
        assert_eq!(address, "readded");
        assert_eq!(request.generation, 3);
        assert_eq!(queue.next(&active).unwrap().0, "waiting");
        assert!(queue.next(&active).is_none());
    }

    #[test]
    fn pending_updates_keep_one_followup_and_replace_old_registration_policy() {
        let mut queue = PendingUpdates::default();
        let active = HashSet::from(["active".to_string()]);
        queue.add("active".into(), 1, true, &active);
        queue.add("waiting".into(), 2, true, &active);
        for _ in 0..20 {
            queue.add("active".into(), 1, false, &active);
        }
        assert_eq!(queue.next(&active).unwrap().0, "waiting");
        assert!(queue.next(&active).is_none(), "an active xite retains its follow-up");
        let (_, request) = queue.next(&HashSet::new()).unwrap();
        assert!(request.periodic, "an eager wake must not erase periodic fallback work");
        assert!(queue.next(&HashSet::new()).is_none(), "repeated wakes coalesce");

        queue.add("readded".into(), 3, true, &active);
        queue.add("readded".into(), 4, false, &active);
        let (_, request) = queue.next(&HashSet::new()).unwrap();
        assert_eq!(request.generation, 4);
        assert!(!request.periodic, "a new registration must not inherit old periodic work");
    }

    #[test]
    fn a_live_retry_can_pass_the_startup_queue_after_an_active_pass() {
        let mut pending = PendingUpdates::default();
        let mut active = HashSet::from(["forum".to_string()]);
        let open = HashSet::from(["forum".to_string(), "feed".into(), "hub".into()]);
        for n in 0..10 {
            pending.add(format!("background-{n}"), 1, false, &active);
        }
        for _ in 0..3 {
            pending.add("forum".into(), 1, false, &active);
        }
        let take = |pending: &mut PendingUpdates, active: &HashSet<_>| {
            pending.next_for_views(active, &open).unwrap().0
        };
        assert_eq!(take(&mut pending, &active), "background-9");
        active.clear();
        assert_eq!(take(&mut pending, &active), "forum");
        assert!(!pending.requests.contains_key("forum"));
        active = open.clone();
        pending.add("hub".into(), 1, false, &active);
        active.remove("hub");
        assert_eq!(take(&mut pending, &active), "background-8");
    }

    #[test]
    fn active_followups_do_not_starve_waiting_startup_requests() {
        let mut queue = PendingUpdates::default();
        let running: Vec<_> = (0..UPDATE_CONCURRENCY).map(|index| format!("running-{index}")).collect();
        let mut active: HashSet<_> = running.iter().cloned().collect();
        queue.add("startup-first".into(), 1, false, &active);
        queue.add("startup-second".into(), 2, false, &active);

        for (completed, expected) in running.iter().zip(["startup-second", "startup-first"]) {
            for _ in 0..20 {
                for address in &running {
                    queue.add(address.clone(), 3, false, &active);
                }
            }
            // A newly ready idle xite still gets a prompt first pass.
            queue.add("newly-ready".into(), 4, false, &active);
            let (address, request) = queue.next(&active).unwrap();
            assert_eq!(address, "newly-ready");
            assert!(!request.periodic);

            active.remove(completed);
            let (address, request) = queue.next(&active).unwrap();
            assert_eq!(address, expected, "a freed slot must serve waiting startup work first");
            assert!(!request.periodic, "queue priority must not enable periodic fallback dialing");
            // Keep the other slots occupied while the next wave arrives.
            active.insert(completed.clone());
        }

        active.clear();
        let mut followups = HashSet::new();
        while let Some((address, request)) = queue.next(&active) {
            assert!(!request.periodic, "active eager follow-ups stay eager");
            followups.insert(address);
        }
        assert_eq!(followups, running.into_iter().collect(), "each active xite keeps one follow-up");
    }

    struct ActiveCall(Arc<AtomicUsize>);
    impl Drop for ActiveCall {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct BlockingContent {
        entered: tokio::sync::mpsc::UnboundedSender<String>,
        release: tokio::sync::Semaphore,
        active: Arc<AtomicUsize>,
        peak: AtomicUsize,
        panic_next: std::sync::Mutex<Option<String>>,
    }

    #[async_trait::async_trait]
    impl epix_ui::ContentSyncer for BlockingContent {
        async fn sync_user_content(&self, address: &str) -> (u64, Vec<String>) {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            let _active = ActiveCall(self.active.clone());
            self.peak.fetch_max(active, Ordering::SeqCst);
            self.entered.send(address.to_string()).unwrap();
            self.release.acquire().await.unwrap().forget();
            let panic_now = {
                let mut next = self.panic_next.lock().unwrap();
                if next.as_deref() == Some(address) {
                    next.take();
                    true
                } else {
                    false
                }
            };
            assert!(!panic_now, "test-owned content sync panic");
            (0, Vec::new())
        }
    }

    struct AbortTask(tokio::task::AbortHandle);
    impl Drop for AbortTask {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    #[derive(Default)]
    struct CountingTransport {
        calls: AtomicUsize,
        dialed: Notify,
    }

    #[async_trait::async_trait]
    impl epix_transport::Transport for CountingTransport {
        fn scheme(&self) -> &'static str { "test" }
        async fn dial(&self, _: &PeerAddr) -> epix_core::Result<epix_transport::PeerStream> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.dialed.notify_one();
            Err(epix_core::Error::Other("test transport has no remote endpoint".into()))
        }
    }

    async fn registered_update_target(state: &Arc<AppState>, data: &std::path::Path, peer: PeerAddr) -> String {
        let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        state.add_xite(&address, epix_ui::XiteEntry {
            storage: epix_xite::XiteStorage::new(data.join("data").join(&address)),
            content: None,
        }).await;
        state.add_peers(&address, [peer]).await;
        address
    }

    #[tokio::test]
    async fn open_forum_checks_posts_before_root_probes() {
        let data = tempfile::tempdir().unwrap();
        let state = AppState::new("reader");
        let transport = Arc::new(CountingTransport::default());
        state.set_transport(transport.clone()).await;
        let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        state.add_xite(&address, epix_ui::XiteEntry {
            storage: epix_xite::XiteStorage::new(data.path().join("data").join(&address)),
            content: Some(serde_json::json!({
                "address": address, "files": {}, "includes": {"data/users/content.json": {}}
            })),
        }).await;
        state.add_peers(&address, [PeerAddr::parse("127.0.0.1:26552").unwrap()]).await;
        state.register_bound_conn(&address, 1);
        assert!(crate::edx::enable_serving(&state, data.path(), epix_crypt::new_seed(), None).await.is_some());
        let (entered, mut entries) = tokio::sync::mpsc::unbounded_channel();
        let syncer = Arc::new(BlockingContent {
            entered,
            release: tokio::sync::Semaphore::new(0),
            active: Arc::new(AtomicUsize::new(0)),
            peak: AtomicUsize::new(0),
            panic_next: std::sync::Mutex::new(None),
        });
        state.set_content_syncer(syncer.clone()).await;
        let generation = state.xite_membership_generation(&address).await.unwrap();
        let pass = tokio::spawn(update_xite(
            state, address.clone(), PendingUpdate { generation, periodic: false },
            UpdateOwner::Coordinator, false, Arc::new(Notify::new()),
        ));
        let _abort = AbortTask(pass.abort_handle());
        let limit = Duration::from_secs(3);
        assert_eq!(tokio::time::timeout(limit, entries.recv()).await.unwrap(), Some(address));
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
        syncer.release.add_permits(1);
        tokio::time::timeout(limit, pass).await.unwrap().unwrap();
        assert!(transport.calls.load(Ordering::SeqCst) > 0, "still check for site updates");
    }

    #[tokio::test]
    async fn startup_pulls_signed_root_from_seed_without_registry_peers() {
        check_seed_sync(false).await;
    }

    #[tokio::test]
    async fn early_manual_update_waits_for_seed_and_reports_its_own_result() {
        check_seed_sync(true).await;
    }

    async fn signed_root_pair(
        source: &std::path::Path, target: &std::path::Path,
    ) -> (Arc<AppState>, Arc<AppState>, String) {
        use serde_json::json;

        let seed = AppState::with_data_dir("seed", source);
        let reader = AppState::with_data_dir("reader", target);
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        for (state, dir, modified) in [(&reader, target, 100), (&seed, source, 200)] {
            let storage = epix_xite::XiteStorage::new(dir.join("data").join(&address));
            let mut root = json!({"address": address, "modified": modified, "files": {}});
            epix_content::sign(&mut root, &key).unwrap();
            storage.write("content.json", &serde_json::to_vec(&root).unwrap()).unwrap();
            state.add_xite(&address, epix_ui::XiteEntry { storage, content: None }).await;
            assert!(state.load_content_from_disk(&address).await);
            assert!(state.mark_downloaded(&address).await);
        }
        (seed, reader, address)
    }

    async fn check_seed_sync(manual: bool) {
        use serde_json::json;
        use tokio::time::timeout;

        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let (seed, reader, address) = signed_root_pair(source.path(), target.path()).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = PeerAddr::Ip(listener.local_addr().unwrap());
        let cell = edx::new_serve_cell(edx::ControlHandles::detached());
        let accept = edx::ensure_edx_serve(&cell, &seed).await.unwrap().clearnet_hook(None);
        reader.set_transport(Arc::new(epix_transport::TcpTransport)).await;
        let _owner = reader.register_update_coordinator();
        if !manual {
            reader.set_extra_trackers(vec![epix_xite::Tracker::Epix(peer.clone())]).await;
        }
        assert_eq!(reader.xite_info(&address).await["sync_status"], "waiting");
        assert!(reader.connectable_peers(&address, 10).await.is_empty());
        assert!(edx::enable_serving(&reader, target.path(), epix_crypt::new_seed(), None).await.is_some());
        let shutdown = Arc::new(Notify::new());
        let mut events = reader.subscribe_events();
        let coordinator = tokio::spawn(resync_loop(
            reader.clone(), false, shutdown.clone(), Duration::from_secs(300),
        ));
        let _abort = AbortTask(coordinator.abort_handle());
        if manual {
            let session = epix_ui::WsSession::new_wrapper(reader.clone(), Some(address.clone()));
            let accepted = epix_ui::CommandRegistry::with_defaults().dispatch(
                &session, "siteUpdate", &json!({"update_request_id":"early"}), 1_000_001,
            ).await.unwrap();
            assert_eq!(accepted, "Updated");
            // No tracker or peer yet. The immediate return is an acknowledgement.
            assert!(timeout(Duration::from_millis(50), async {
                loop {
                    let event = events.recv().await.unwrap();
                    let msg: serde_json::Value = serde_json::from_str(&event.payload).unwrap();
                    if msg["params"]["event"][0] == "updated" { break; }
                }
            }).await.is_err(), "manual sync finished before a peer was available");
            assert_eq!(reader.xite_info(&address).await["sync_status"], "waiting");
            reader.set_extra_trackers(vec![epix_xite::Tracker::Epix(peer)]).await;
        }
        // Hold the source until the startup pull actually connects. There is
        // no announce, propagation hint, or page binding to wake the reader.
        let budget = Duration::from_secs(5);
        let (stream, remote) = timeout(budget, listener.accept()).await
            .expect("startup must dial the tracker before the five-minute fallback").unwrap();
        assert_eq!(reader.content(&address).await.unwrap()["modified"], 100);
        assert_eq!(reader.xite_info(&address).await["sync_status"], "checking");
        let server = tokio::spawn(accept(PeerAddr::Ip(remote), Box::pin(stream)));
        let _stop = AbortTask(server.abort_handle());
        timeout(budget, async {
            loop {
                let event = events.recv().await.unwrap();
                let msg: serde_json::Value = serde_json::from_str(&event.payload).unwrap();
                if msg["params"]["event"][0] == "updated" && msg["params"]["update_applied"] == true {
                    assert_eq!(msg["params"]["sync_status"], "checked");
                    assert_eq!(msg["params"]["update_request_id"].as_str(), manual.then_some("early"));
                    break;
                }
            }
        }).await.expect("the eager pass must apply the signed root");
        assert_eq!(reader.content(&address).await.unwrap()["modified"], 200);
        shutdown.notify_waiters();
        timeout(budget, coordinator).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn foreground_retries_a_failed_onion_handshake_and_pulls_the_signed_root() {
        check_foreground_recovery(false).await;
    }

    #[tokio::test]
    async fn foreground_stops_retrying_when_the_last_view_closes() {
        check_foreground_recovery(true).await;
    }

    async fn check_foreground_recovery(close_view: bool) {
        use tokio::io::DuplexStream;
        use tokio::time::timeout;

        // Substitute only the onion stream. Recovery still has to authenticate,
        // exchange a Ping and fetch the newer signed root through normal sync.
        struct Onion(tokio::sync::mpsc::UnboundedSender<(PeerAddr, DuplexStream)>);
        #[async_trait::async_trait]
        impl epix_transport::Transport for Onion {
            fn scheme(&self) -> &'static str { "test-onion" }
            async fn dial(&self, peer: &PeerAddr) -> epix_core::Result<epix_transport::PeerStream> {
                let (client, server) = tokio::io::duplex(64 * 1024);
                self.0.send((peer.clone(), server)).unwrap();
                Ok(Box::pin(client))
            }
        }

        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let (seed, reader, address) = signed_root_pair(source.path(), target.path()).await;
        let cell = edx::new_serve_cell(edx::ControlHandles::detached());
        let accept = edx::ensure_edx_serve(&cell, &seed).await.unwrap().overlay_hook();
        let peer = PeerAddr::Onion { host: "a".repeat(56), port: 26552 };
        let _owner = reader.register_update_coordinator();
        reader.set_tor_status(true, "Always").await;
        reader.set_transport(Arc::new(CountingTransport::default())).await;
        reader.add_peers(&address, [peer.clone()]).await;
        reader.register_bound_conn(&address, 1);
        edx::enable_serving(&reader, target.path(), epix_crypt::new_seed(), None).await.unwrap();

        // Android discarded the old socket. An ordinary dial failed while
        // the route was down, so both the control lane and registry backed off.
        let opener = reader.link_opener().await.unwrap();
        assert!(opener.open_link(peer.clone()).await.is_err());
        reader.note_edx_dials(&address, vec![(peer.clone(), false)]).await;
        assert!(opener.control_dial_deferred(&peer));
        assert!(!reader.has_update_candidate(&address).await);
        let (tx, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        reader.set_transport(Arc::new(Onion(tx))).await;
        let mut events = reader.subscribe_events();
        reader.network_changed().await;
        let shutdown = Arc::new(Notify::new());
        tokio::time::pause();
        let live = tokio::spawn(live_view_loop(reader.clone(), true, shutdown.clone()));
        let _stop_live = AbortTask(live.abort_handle());
        let sync = tokio::spawn(resync_loop(
            reader.clone(), true, shutdown.clone(), Duration::from_secs(300),
        ));
        let _stop_sync = AbortTask(sync.abort_handle());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let (dialed, first) = tokio::time::timeout_at(deadline, attempts.recv()).await
            .expect("foreground must recheck a recently failed onion").unwrap();
        assert_eq!(dialed, peer);
        if close_view {
            reader.unregister_bound_conn(&address, 1);
        }
        drop(first); // EOF during Hello. No further network or page wake.
        if close_view {
            assert!(timeout(PROBE_TICK, attempts.recv()).await.is_err());
            assert!(opener.control_dial_deferred(&peer));
            assert!(!reader.has_update_candidate(&address).await);
            return;
        }
        let (dialed, second) = tokio::time::timeout_at(deadline, attempts.recv()).await
            .expect("one wake should survive a failed first handshake").unwrap();
        assert_eq!(dialed, peer);
        assert!(!opener.control_link_reusable(&peer));
        assert!(!reader.has_update_candidate(&address).await);
        assert_eq!(reader.content(&address).await.unwrap()["modified"], 100);

        // Resume the clock before real verification and disk work.
        tokio::time::resume();
        let inbound = PeerAddr::Onion { host: String::new(), port: 0 };
        let server = tokio::spawn(accept(inbound, Box::pin(second)));
        let _stop_server = AbortTask(server.abort_handle());
        timeout(Duration::from_secs(5), async {
            loop {
                let event = events.recv().await.unwrap();
                let msg: serde_json::Value = serde_json::from_str(&event.payload).unwrap();
                if msg["params"]["event"][0] == "updated" && msg["params"]["update_applied"] == true {
                    break;
                }
            }
        }).await.expect("the recovered route should wake a verified pull without manual sync");
        assert_eq!(reader.content(&address).await.unwrap()["modified"], 200);
        assert!(attempts.try_recv().is_err(), "reuse the authenticated control link");
    }

    #[tokio::test]
    async fn startup_probe_revives_only_after_a_real_failed_dial_and_successful_ping() {
        check_early_probe(false).await;
    }

    #[tokio::test]
    async fn a_manual_check_waits_for_a_cached_seed_dial_without_registering_the_seed() {
        check_early_probe(true).await;
    }

    async fn check_early_probe(seed_only: bool) {
        let data = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let reader = AppState::with_data_dir("reader", data.path());
        let seed = AppState::with_data_dir("seed", other.path());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = PeerAddr::Ip(listener.local_addr().unwrap());
        let _coordinator = reader.register_update_coordinator();
        let address = if seed_only {
            let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
            reader.add_xite(&address, epix_ui::XiteEntry {
                storage: epix_xite::XiteStorage::new(data.path().join("data").join(&address)),
                content: None,
            }).await;
            reader.set_extra_trackers(vec![epix_xite::Tracker::Epix(peer.clone())]).await;
            address
        } else {
            registered_update_target(&reader, data.path(), peer.clone()).await
        };
        let transport = Arc::new(CountingTransport::default());
        reader.set_transport(transport.clone()).await;
        edx::enable_serving(&reader, data.path(), epix_crypt::new_seed(), None).await.unwrap();
        let opener = reader.link_opener().await.unwrap();
        if !seed_only {
            reader.note_edx_dials(&address, vec![(peer.clone(), false)]).await;
        }
        reader.take_xite_update_requests();
        early_probe_pass(&reader, opener.clone(), false).await;
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0, "no dial missed this boot");
        assert!(opener.open_link(peer.clone()).await.is_err());
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
        assert!(reader.update_candidate_peers(&address, 10).await.is_empty());
        assert!(reader.take_xite_update_requests().is_empty());

        if seed_only {
            let session = epix_ui::WsSession::new_wrapper(reader.clone(), Some(address.clone()));
            epix_ui::CommandRegistry::with_defaults().dispatch(
                &session, "siteUpdate", &serde_json::json!({"update_request_id":"cached"}), 1_000_001,
            ).await.unwrap();
            let generation = reader.take_xite_update_requests()[&address];
            let pass = update_xite(
                reader.clone(), address.clone(), PendingUpdate { generation, periodic: false },
                UpdateOwner::Coordinator, false, Arc::new(Notify::new()),
            );
            assert!(pass.await.is_none(), "cached failure must not claim the manual request");
            assert_eq!(reader.xite_info(&address).await["sync_status"], "waiting");
        }

        let cell = edx::new_serve_cell(edx::ControlHandles::detached());
        let accept = edx::ensure_edx_serve(&cell, &seed).await.unwrap().clearnet_hook(None);
        let server = tokio::spawn(async move {
            let (stream, remote) = listener.accept().await.unwrap();
            accept(PeerAddr::Ip(remote), Box::pin(stream)).await
        });
        let _stop = AbortTask(server.abort_handle());
        reader.set_transport(Arc::new(epix_transport::TcpTransport)).await;
        tokio::time::timeout(Duration::from_secs(5), early_probe_pass(&reader, opener.clone(), seed_only)).await.unwrap();
        assert_eq!(reader.update_candidate_peers(&address, 10).await, [peer.clone()]);
        assert!(reader.take_xite_update_requests().contains_key(&address));
        assert!(opener.retry_missed_link(peer).await.is_err());
        if seed_only {
            assert!(reader.connectable_peers(&address, 10).await.is_empty());
        }
    }

    #[tokio::test]
    async fn a_queued_manual_probe_retries_once_and_preserves_the_dial_cooldown() {
        let data = tempfile::tempdir().unwrap();
        let reader = AppState::with_data_dir("reader", data.path());
        let peer = PeerAddr::parse("127.0.0.1:41931").unwrap();
        let address = registered_update_target(&reader, data.path(), peer.clone()).await;
        let _coordinator = reader.register_update_coordinator();
        let transport = Arc::new(CountingTransport::default());
        reader.set_transport(transport.clone()).await;
        edx::enable_serving(&reader, data.path(), epix_crypt::new_seed(), None).await.unwrap();
        let opener = reader.link_opener().await.unwrap();
        assert!(opener.open_link(peer.clone()).await.is_err());
        reader.note_edx_dials(&address, vec![(peer.clone(), false)]).await;
        early_probe_pass(&reader, opener.clone(), true).await;
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1, "no manual request");
        let session = epix_ui::WsSession::new_wrapper(reader.clone(), Some(address.clone()));
        epix_ui::CommandRegistry::with_defaults().dispatch(
            &session, "siteUpdate", &serde_json::json!({"update_request_id":"manual"}), 1_000_001,
        ).await.unwrap();
        tokio::time::timeout(Duration::from_millis(100), reader.manual_probe_requested().notified()).await.unwrap();
        early_probe_pass(&reader, opener.clone(), true).await;
        assert_eq!(transport.calls.load(Ordering::SeqCst), 2, "the manual probe made a fresh dial");
        assert!(reader.update_candidate_peers(&address, 10).await.is_empty());
        assert!(opener.open_link(peer).await.is_err());
        assert_eq!(transport.calls.load(Ordering::SeqCst), 2, "ordinary callers still respect backoff");
        assert_eq!(reader.xite_info(&address).await["sync_status"], "waiting");
    }

    #[tokio::test]
    async fn eager_seed_does_not_enable_unavailable_or_benched_registry_peers() {
        let data = tempfile::tempdir().unwrap();
        let state = AppState::new("mixed-update");
        let plain = Arc::new(CountingTransport::default());
        let overlay = Arc::new(CountingTransport::default());
        state.set_transport(plain.clone()).await;
        state.set_i2p_transport(overlay.clone()).await;
        state.set_i2p_status(serde_json::json!({"phase": "Starting"})).await;
        let peer = PeerAddr::parse("shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p:26552").unwrap();
        let address = registered_update_target(&state, data.path(), peer).await;
        let generation = state.xite_membership_generation(&address).await.unwrap();
        let seed = PeerAddr::parse("127.0.0.1:26553").unwrap();
        state.set_extra_trackers(vec![epix_xite::Tracker::Epix(seed.clone())]).await;
        assert!(edx::enable_serving(&state, data.path(), epix_crypt::new_seed(), None).await.is_some());
        let pass = || update_xite(
            state.clone(), address.clone(), PendingUpdate { generation, periodic: false },
            UpdateOwner::Coordinator, false, Arc::new(Notify::new()),
        );
        assert!(pass().await.is_some(), "the seed can be dialed");
        assert_eq!(plain.calls.load(Ordering::SeqCst), 1);
        assert_eq!(overlay.calls.load(Ordering::SeqCst), 0, "I2P is still starting");
        state.note_edx_dials(&address, vec![(seed, false)]).await;
        assert!(pass().await.is_none(), "a benched seed must not admit an eager pass");
        assert_eq!(plain.calls.load(Ordering::SeqCst), 1);
        assert_eq!(overlay.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn eager_updates_skip_unavailable_overlay_until_ready() {
        let data = tempfile::tempdir().unwrap();
        let state = AppState::new("overlay-update");
        let transport = Arc::new(CountingTransport::default());
        state.set_i2p_transport(transport.clone()).await;
        state.set_i2p_status(serde_json::json!({"phase":"Starting"})).await;
        let peer = PeerAddr::parse("shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p:26552").unwrap();
        let address = registered_update_target(&state, data.path(), peer.clone()).await;
        // Pin the trap: the ordinary selector deliberately returns this peer
        // through its unavailable-network fallback even before I2P is Ready.
        assert!(state.connectable_peers(&address, 10).await.contains(&peer));
        assert!(crate::edx::enable_serving(&state, data.path(), epix_crypt::new_seed(), None).await.is_some());
        let shutdown = Arc::new(Notify::new());
        let mut coordinator = tokio::spawn(resync_loop(
            state.clone(), false, shutdown.clone(), Duration::from_secs(3600),
        ));
        let _abort = AbortTask(coordinator.abort_handle());
        assert!(tokio::time::timeout(Duration::from_millis(100), transport.dialed.notified()).await.is_err());
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0, "eager work must not dial the Starting overlay");
        state.set_i2p_status(serde_json::json!({"phase":"Ready"})).await;
        tokio::time::timeout(Duration::from_secs(2), transport.dialed.notified())
            .await.expect("the actual Ready event must retry the skipped update promptly");
        shutdown.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), &mut coordinator).await.unwrap().unwrap();
        assert_eq!(state.xite_update_phase(&address), None);
    }

    #[tokio::test]
    async fn private_sync_and_dht_use_i2p_while_tor_is_down() {
        use epix_dht_net::KadSender;

        let data = tempfile::tempdir().unwrap();
        let state = AppState::new("private-i2p-first");
        let base = Arc::new(CountingTransport::default());
        let overlay = Arc::new(CountingTransport::default());
        state.set_transport(base.clone()).await;
        state.set_tor_status(false, "Bootstrapping").await;
        state.set_i2p_transport(overlay.clone()).await;
        state.set_i2p_status(serde_json::json!({"phase":"Starting…"})).await;
        let peer = PeerAddr::parse("shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p:26552").unwrap();
        let address = registered_update_target(&state, data.path(), peer.clone()).await;
        assert!(edx::enable_serving(&state, data.path(), epix_crypt::new_seed(), None).await.is_some());
        let shutdown = Arc::new(Notify::new());
        let coordinator = tokio::spawn(resync_loop(
            state.clone(), true, shutdown.clone(), Duration::from_secs(3600),
        ));
        let _abort = AbortTask(coordinator.abort_handle());
        let sender = edx::EdxKadSender::with_tor_mode(&state, true);
        assert_eq!(sender.send(&peer, vec![]).await.unwrap_err(), "no public DHT route");
        assert!(tokio::time::timeout(Duration::from_millis(100), overlay.dialed.notified()).await.is_err());
        state.set_tor_status(false, "Failed").await;
        state.set_i2p_status(serde_json::json!({"phase":"Ready"})).await;
        tokio::time::timeout(Duration::from_secs(2), overlay.dialed.notified())
            .await.expect("ready I2P must wake the pending Xite independently of Tor");
        assert_eq!(state.tor_status().await.1, "Failed");
        assert!(dht_probe_targets(&state, &[address], 0).await.contains(&peer));
        let ip = PeerAddr::parse("203.0.113.9:26552").unwrap();
        assert_eq!(sender.send(&ip, vec![]).await.unwrap_err(), "no public DHT route");
        // A different destination bypasses the failed test dial's cache.
        let mut other = peer;
        if let PeerAddr::I2p { port, .. } = &mut other { *port = 26553; }
        let before = overlay.calls.load(Ordering::SeqCst);
        let _ = sender.send(&other, vec![]).await;
        assert!(overlay.calls.load(Ordering::SeqCst) > before);
        assert_eq!(base.calls.load(Ordering::SeqCst), 0);
        shutdown.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), coordinator).await.unwrap().unwrap();
    }

    #[cfg(feature = "tor")]
    #[tokio::test(start_paused = true)]
    async fn private_runtime_replaces_plain_transport_before_any_bootstrap_dial() {
        let _advert = crate::TEST_ADVERT.lock().await;
        // No data directory, so the runtime cannot start a live Tor router.
        let state = AppState::new("private-start");
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        tcp.set_nonblocking(true).unwrap();
        let peer = PeerAddr::Ip(tcp.local_addr().unwrap());
        state.set_transport(Arc::new(epix_transport::TcpTransport)).await;
        let mut runtime = NodeRuntime::new(state.clone(), vec![]);
        assert_eq!(runtime.config.tor_mode, TorMode::Always);
        runtime.start().await.unwrap();
        let guarded = state.transport().await.unwrap();
        assert!(guarded.dial(&peer).await.is_err());
        assert!(guarded.dial_lane(&peer, 1).await.is_err());
        assert_eq!(tcp.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        tokio::task::yield_now().await;
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn dht_bootstrap_samples_beyond_the_first_eight_peers() {
        let data = tempfile::tempdir().unwrap();
        let state = AppState::new("dht-rotation");
        state.set_transport(Arc::new(CountingTransport::default())).await;
        state.set_tor_status(true, "Always").await;
        let peers: Vec<_> = (1..=16)
            .map(|n| PeerAddr::parse(&format!("203.0.113.{n}:26552")).unwrap())
            .collect();
        let address = registered_update_target(&state, data.path(), peers[0].clone()).await;
        state.add_peers(&address, peers.clone()).await;
        let sites = [address];
        let first = dht_probe_targets(&state, &sites, 0).await;
        let second = dht_probe_targets(&state, &sites, 1).await;
        assert_eq!(first.len(), 8);
        assert_eq!(second.len(), 8);
        assert!(peers.iter().all(|p| first.contains(p) != second.contains(p)));
    }

    #[test]
    fn dht_rejects_private_and_portless_referrals() {
        for addr in [
            "10.1.2.3:26552", "127.0.0.1:26552", "[::ffff:127.0.0.1]:26552",
            "0.0.0.0:26552", "203.0.113.9:0", "[::]:26552",
        ] {
            assert!(!dialable_dht_peer(&PeerAddr::parse(addr).unwrap()), "{addr}");
        }
        assert!(dialable_dht_peer(&PeerAddr::parse("expyuzz4wqqyqhjn.onion:26552").unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn dht_waits_for_routed_tor_but_does_not_need_an_inbound_onion() {
        for port in [None, Some(26552)] {
            let data = tempfile::tempdir().unwrap();
            let state = AppState::new("dht-reader");
            let plain = Arc::new(CountingTransport::default());
            let routed = Arc::new(CountingTransport::default());
            state.set_transport(plain.clone()).await;
            state.set_tor_status(false, "Bootstrapping").await;
            let peer = PeerAddr::parse("203.0.113.9:26552").unwrap();
            let address = registered_update_target(&state, data.path(), peer).await;
            assert!(edx::enable_serving(&state, data.path(), epix_crypt::new_seed(), None).await.is_some());
            state.update_content(&address, Some(serde_json::json!({"address": address}))).await;
            state.mark_downloaded(&address).await;
            assert!(state.local_xite_versions().await.contains_key(&address));
            let shutdown = Arc::new(Notify::new());
            let dht = Arc::new(epix_dht::Node::new(epix_dht::NodeId::hash(b"phone")));
            let task = tokio::spawn(dht_loop(
                state.clone(), dht.clone(), port, false, true, shutdown.clone(),
                Duration::from_secs(3600),
            ));
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(!task.is_finished());
            assert_eq!(plain.calls.load(Ordering::SeqCst), 0);
            state.set_transport(routed.clone()).await;
            state.set_tor_status(true, "Always").await;
            tokio::time::timeout(Duration::from_secs(3), routed.dialed.notified())
                .await.expect("routed Tor must allow DHT probes before onion publication");
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(dht.stored_peers(), 0, "no listener to advertise");
            // A previously installed on-demand finder must stay quiet during
            // recovery, even if an embedder has swapped the transport.
            state.set_tor_status(false, "Recovering").await;
            state.set_transport(plain.clone()).await;
            dht.add_contact(epix_dht::Contact::new(
                epix_dht::NodeId::hash(b"other"),
                PeerAddr::parse("198.51.100.2:26552").unwrap(),
            ));
            assert!(state.find_peers_dht(&address).await.is_empty());
            assert_eq!(plain.calls.load(Ordering::SeqCst), 0);
            shutdown.notify_one();
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn eager_updates_in_tor_always_wait_for_routed_transport() {
        let data = tempfile::tempdir().unwrap();
        let state = AppState::new("tor-update");
        let plain = Arc::new(CountingTransport::default());
        let routed = Arc::new(CountingTransport::default());
        state.set_transport(plain.clone()).await;
        state.set_tor_status(false, "Bootstrapping").await;
        let address = registered_update_target(&state, data.path(), PeerAddr::parse("8.8.8.8:26552").unwrap()).await;
        assert!(crate::edx::enable_serving(&state, data.path(), epix_crypt::new_seed(), None).await.is_some());
        let shutdown = Arc::new(Notify::new());
        let mut coordinator = tokio::spawn(resync_loop(
            state.clone(), true, shutdown.clone(), Duration::from_secs(3600),
        ));
        let _abort = AbortTask(coordinator.abort_handle());
        assert!(tokio::time::timeout(Duration::from_millis(100), plain.dialed.notified()).await.is_err());
        assert_eq!(plain.calls.load(Ordering::SeqCst), 0, "Always must never use the initial plain transport");
        // Match production ordering: routed transport first, then Ready state.
        state.set_transport(routed.clone()).await;
        state.set_tor_status(true, "Always").await;
        tokio::time::timeout(Duration::from_secs(2), routed.dialed.notified())
            .await.expect("an update must proceed after the routed transport becomes ready");
        shutdown.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), &mut coordinator).await.unwrap().unwrap();
        assert_eq!(plain.calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.xite_update_phase(&address), None);
    }

    #[tokio::test]
    async fn offline_runtime_ignores_queued_update_and_network_wakes() {
        let data = tempfile::tempdir().unwrap();
        let state = AppState::new("offline-update");
        let transport = Arc::new(CountingTransport::default());
        state.set_transport(transport.clone()).await;
        let address = registered_update_target(&state, data.path(), PeerAddr::parse("8.8.8.8:26552").unwrap()).await;
        assert!(crate::edx::enable_serving(&state, data.path(), epix_crypt::new_seed(), None).await.is_some());
        let mut runtime = NodeRuntime::with_config(state.clone(), vec![], RuntimeConfig {
            offline: true,
            resync_interval: Duration::from_millis(20),
            ..RuntimeConfig::default()
        });
        runtime.start().await.unwrap();
        state.network_changed().await;
        let dial = tokio::time::timeout(Duration::from_millis(100), transport.dialed.notified()).await;
        runtime.shutdown().await;
        assert!(dial.is_err(), "offline start must not spawn the eager or periodic update worker");
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.xite_update_phase(&address), None);
    }

    #[tokio::test]
    async fn update_coordinator_waits_for_edx_bounds_work_and_keeps_inflight_wakes() {
        let data = tempfile::tempdir().unwrap();
        let state = AppState::new("update-coordinator");
        let (entered, mut entries) = tokio::sync::mpsc::unbounded_channel();
        let syncer = Arc::new(BlockingContent {
            entered,
            release: tokio::sync::Semaphore::new(0),
            active: Arc::new(AtomicUsize::new(0)),
            peak: AtomicUsize::new(0),
            panic_next: std::sync::Mutex::new(None),
        });
        state.set_content_syncer(syncer.clone()).await;
        let mut addresses = Vec::new();
        for _ in 0..5 {
            let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
            state.add_xite(&address, epix_ui::XiteEntry {
                storage: epix_xite::XiteStorage::new(data.path().join("data").join(&address)),
                content: None,
            }).await;
            state.add_peers(&address, [PeerAddr::parse("8.8.8.8:26552").unwrap()]).await;
            addresses.push(address);
        }
        let shutdown = Arc::new(Notify::new());
        let mut coordinator = tokio::spawn(resync_loop(
            state.clone(), false, shutdown.clone(), Duration::from_secs(3600),
        ));
        let _abort = AbortTask(coordinator.abort_handle());
        assert!(tokio::time::timeout(Duration::from_millis(100), entries.recv()).await.is_err(),
            "startup work must wait for outbound EDX installation");
        // Install the real fetcher without a peer transport. Root checks fail
        // promptly, then the actual update pipeline reaches our gated content
        // hook. This tests scheduling without making an external dial.
        assert!(crate::edx::enable_serving(&state, data.path(), epix_crypt::new_seed(), None).await.is_some());
        let mut first = Vec::new();
        for _ in 0..UPDATE_CONCURRENCY {
            first.push(tokio::time::timeout(Duration::from_secs(2), entries.recv())
                .await.unwrap().unwrap());
        }
        assert_eq!(first.iter().collect::<HashSet<_>>().len(), UPDATE_CONCURRENCY);
        assert!(tokio::time::timeout(Duration::from_millis(100), entries.recv()).await.is_err(),
            "the fifth xite must wait for an owned worker slot");
        let repeated = first[0].clone();
        for _ in 0..20 {
            state.request_xite_update(&repeated).await;
        }
        *syncer.panic_next.lock().unwrap() = Some(repeated.clone());
        syncer.release.add_permits(UPDATE_CONCURRENCY);
        let mut next = Vec::new();
        for _ in 0..2 {
            next.push(tokio::time::timeout(Duration::from_secs(2), entries.recv())
                .await.unwrap().unwrap());
        }
        assert!(next.contains(&repeated), "a wake during the panicking pass must survive");
        assert!(next.iter().any(|address| !first.contains(address)), "the queued fifth xite must run");
        assert_eq!(syncer.peak.load(Ordering::SeqCst), UPDATE_CONCURRENCY);
        assert!(tokio::time::timeout(Duration::from_millis(100), entries.recv()).await.is_err(),
            "twenty wakes must produce only one follow-up");
        shutdown.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), &mut coordinator).await.unwrap().unwrap();
        assert_eq!(syncer.active.load(Ordering::SeqCst), 0, "shutdown owns and cancels active passes");
        for address in addresses {
            assert_eq!(state.xite_update_phase(&address), None, "shutdown clears every update phase");
        }
    }
}

/// A small PEX with no offered addresses registers interest on the exact
/// pooled link that can receive Update in reverse. Keep it warm only for
/// pages with viewers, independently of the slower node-wide PEX walk.
async fn live_view_loop(
    state: Arc<AppState>,
    tor_always: bool,
    shutdown: Arc<Notify>,
) {
    let opened = state.live_view_opened();
    let wake = state.live_network_wake();
    let mut checks = tokio::task::JoinSet::new();
    let mut reads = tokio::task::JoinSet::new();
    let mut checking = HashMap::new();
    let mut recovery_round = 0usize;
    let mut next_check = tokio::time::Instant::now();
    let mut tick = interval(Duration::from_secs(45));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tick.tick().await; // The first bind or transport-ready wake is retained.
    let mut round = 0usize;
    let mut jobs = tokio::task::JoinSet::new();
    let mut next_open = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = shutdown.notified() => return,
            // A lost route may have stalled all eight regular jobs.
            // Give wake checks their own bounded slots, one per peer, and
            // coalesce repeated availability / foreground notifications.
            _ = async {
                tokio::time::sleep_until(next_check).await;
                wake.notified().await
            }, if checks.len() < 8 => {
                if !await_peer_route(&state, tor_always, &shutdown).await {
                    return;
                }
                next_check = tokio::time::Instant::now() + Duration::from_secs(2);
                let peers = state.live_recovery_peers(recovery_round).await;
                recovery_round = recovery_round.wrapping_add(1);
                let catchup = Arc::new(epix_ui::state::LiveCatchup::default());
                for (peer, addresses) in peers {
                    if checks.len() >= 8 || checking.values().any(|p| p == &peer) {
                        continue;
                    }
                    let state = state.clone();
                    let key = peer.clone();
                    let catchup = catchup.clone();
                    let task = checks.spawn(async move {
                        if !state.recover_live_link(&peer).await {
                            return None;
                        }
                        for address in &addresses {
                            state.request_xite_update(address).await;
                        }
                        state.live_view_opened().notify_one();
                        Some((addresses, catchup))
                    });
                    checking.insert(task.id(), key);
                }
                continue;
            },
            Some(done) = checks.join_next_with_id(), if !checks.is_empty() => {
                let (id, recovered) = match done {
                    Ok(done) => done,
                    Err(error) => (error.id(), None),
                };
                // Release the probe slot before any file IO. Another handoff
                // must still be able to replace a stalled replacement.
                if let (Some(peer), Some((addresses, catchup))) = (checking.remove(&id), recovered) {
                    if reads.len() < 8 {
                        let state = state.clone();
                        reads.spawn(async move {
                            state.catch_up_live_records(&peer, &addresses, &catchup).await;
                        });
                    }
                }
                continue;
            },
            Some(_) = reads.join_next(), if !reads.is_empty() => continue,
            _ = tick.tick(), if jobs.len() < 8 => {},
            _ = async {
                tokio::time::sleep_until(next_open).await;
                opened.notified().await
            }, if jobs.len() < 8 => {},
            Some(_) = jobs.join_next(), if !jobs.is_empty() => continue,
        }
        if !await_peer_route(&state, tor_always, &shutdown).await {
            return;
        }
        next_open = tokio::time::Instant::now() + Duration::from_secs(2);
        if !state.edx_fetcher_ready().await {
            continue;
        }
        for (address, peer) in state.live_view_peers(8 - jobs.len(), round).await {
            let state = state.clone();
            jobs.spawn(async move {
                if !state.uses_user_sync(&address).await {
                    if let Some(Ok(_)) = state.edx_pex(peer.clone(), &address, 0, Vec::new()).await {
                        if let Some((key, _)) = state.live_registration(&address).await {
                            state.set_peer_connected(&key, &peer, true).await;
                        }
                    }
                }
            });
        }
        round = round.wrapping_add(1);
    }
}

/// Poll up to eight independent peers concurrently. Hand a useful reply to
/// the update coordinator immediately, even while other dials are pending.
/// A peer hint never authorizes content. The ordinary sync verifies it.
async fn propagation_loop(
    state: Arc<AppState>,
    tor_always: bool,
    shutdown: Arc<Notify>,
    period: Duration,
) {
    let mut cursors = HashMap::new();
    let mut round = 0usize;
    let mut tick = interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tick.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.notified() => return,
            _ = tick.tick() => {},
        }
        if !await_peer_route(&state, tor_always, &shutdown).await {
            return;
        }
        tokio::select! {
            _ = shutdown.notified() => return,
            _ = poll_propagation_peers(&state, &mut cursors, round) => {
                round = round.wrapping_add(1);
            },
        }
    }
}

async fn poll_propagation_peers(
    state: &Arc<AppState>,
    cursors: &mut HashMap<PeerAddr, (u64, usize)>,
    round: usize,
) {
    let local = state.local_xite_versions().await;
    if local.is_empty() {
        return;
    }
    // Keep a short history across rotations, at most 8 peers x 8 rounds.
    cursors.retain(|_, (_, seen)| round.wrapping_sub(*seen) < 8);
    let peers = state.propagation_peers_for_round(8, round).await;
    let mut jobs = tokio::task::JoinSet::new();
    for peer in peers {
        let after = cursors.get(&peer).map_or(0, |(head, _)| *head);
        let state = state.clone();
        jobs.spawn(async move {
            let reply = state.edx_updates_since(peer.clone(), after).await;
            (peer, reply)
        });
    }
    let mut requested = HashMap::new();
    while let Some(result) = jobs.join_next().await {
        let Ok((peer, Some(Ok((updates, head))))) = result else { continue };
        cursors.insert(peer, (head, round));
        let hints: Vec<_> = updates.into_iter()
            .map(|(xite, modified)| epix_propagation::Notification { xite, modified })
            .collect();
        let mut latest = HashMap::new();
        for hint in epix_propagation::needs_sync(&hints, &local) {
            let value = latest.entry(hint.xite).or_insert(hint.modified);
            *value = (*value).max(hint.modified);
        }
        for (address, modified) in latest {
            if !requested.get(&address).is_some_and(|seen| *seen >= modified) {
                // This resolves aliases and checks the serving flag under
                // the same registry lock as the registration generation.
                state.request_xite_update(&address).await;
                requested.insert(address, modified);
            }
        }
    }
}

/// Bind the first available file-server port according to the clearnet policy.
#[cfg(feature = "inbound-seeding")]
async fn bind_seed_listener(
    port: u16,
    clearnet: bool,
) -> std::io::Result<tokio::net::TcpListener> {
    let host = if clearnet { std::net::Ipv4Addr::UNSPECIFIED } else { std::net::Ipv4Addr::LOCALHOST };
    bind_seed_port(port, |port| {
        std::future::ready(bind_owned_listener(std::net::SocketAddrV4::new(host, port).into()))
    })
    .await
}

/// Bind a listener that owns its port outright.
///
/// Windows lets a wildcard bind share a port that another process holds on
/// one address. With WSL running, its relay holds `127.0.0.1:26552`, and a
/// plain `0.0.0.0:26552` bind still succeeds: two nodes then serve one port,
/// and local dials reach the other one. `SO_EXCLUSIVEADDRUSE` makes that bind
/// fail with `AddrInUse`, so `bind_seed_port` moves on to the next port. It
/// also stops another process from claiming one address on our port later.
/// A restart still gets its port back while the last run's connections sit
/// in TIME_WAIT (checked on Windows 11).
///
/// Elsewhere this matches `TcpListener::bind`: `SO_REUSEADDR`, so a restart
/// can rebind past TIME_WAIT.
#[cfg(feature = "inbound-seeding")]
fn bind_owned_listener(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    #[cfg(windows)]
    set_exclusive_address_use(&socket)?;
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    #[cfg(windows)]
    socket.bind(addr).map_err(taken_port_is_in_use)?;
    #[cfg(not(windows))]
    socket.bind(addr)?;
    socket.listen(1024)
}

/// Windows refuses a bind with WSAEACCES, not WSAEADDRINUSE, when another
/// socket holds the port exclusively (a second node bound to `0.0.0.0` while
/// we want `127.0.0.1`), or when the port sits in a range Windows reserved
/// (Hyper-V and WSL reserve ranges). Either way the port is taken, so report
/// it as in use and let `bind_seed_port` try the next one.
#[cfg(all(windows, feature = "inbound-seeding"))]
fn taken_port_is_in_use(error: std::io::Error) -> std::io::Error {
    if error.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEACCES) {
        std::io::Error::new(std::io::ErrorKind::AddrInUse, error)
    } else {
        error
    }
}

#[cfg(all(windows, feature = "inbound-seeding"))]
fn set_exclusive_address_use(socket: &tokio::net::TcpSocket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
    };
    let enable: i32 = 1;
    // SAFETY: the socket handle stays open for the call, and the option value
    // is a 4-byte BOOL that outlives it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&enable as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if result == 0 {
        return Ok(());
    }
    // SAFETY: reads this thread's last Winsock error; no arguments.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
}

#[cfg(feature = "inbound-seeding")]
async fn bind_seed_port<T, F, Fut>(mut port: u16, mut bind: F) -> std::io::Result<T>
where
    F: FnMut(u16) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    let requested = port;
    loop {
        if port != requested && (43110..=43113).contains(&port) {
            port = 43114;
        }
        match bind(port).await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && port != 0 => {
                let Some(next) = port.checked_add(1) else { return Err(e) };
                port = next;
            }
            result => return result,
        }
    }
}

/// Serve inbound peers (seeding) on the bound listener until shutdown. Peers
/// bring up an EDX link and pull verified ranges over it.
#[cfg(feature = "inbound-seeding")]
async fn seed_loop(
    state: Arc<AppState>,
    listener: tokio::net::TcpListener,
    bound: std::net::SocketAddr,
    clearnet: bool,
    edx_cell: edx::EdxServeCell,
    shutdown: Arc<Notify>,
) {
    // Open the content-addressed object store + the verified-streaming fetcher
    // (shared across every transport via edx_cell) and register the loaded
    // xites. Without a data dir there is nowhere to put the store, so such a
    // node cannot seed at all.
    let Some(es) = edx::ensure_edx_serve(&edx_cell, &state).await else {
        state.log("INFO", "No EDX object store: not seeding".to_string()).await;
        return;
    };
    // A real peer reaching us over clearnet TCP proves the fileserver port is
    // open from the internet - the privacy-preserving alternative to the Python
    // client's third-party port-scan services (no phone-home). The first public
    // inbound peer flips the status if nothing already has (a public interface
    // IP or UPnP may have set it first). Onion/I2P inbound never runs this
    // server, so it stays strictly clearnet.
    let mut on_inbound = None;
    if clearnet {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<std::net::SocketAddr>();
        let listener_state = state.clone();
        tokio::spawn(async move {
            while let Some(addr) = rx.recv().await {
                if is_public_ipv4(&addr.ip()) {
                    let (already, known_ip) = listener_state.port_status().await;
                    if !already {
                        // Keep OUR external address (detected/configured by
                        // the UPnP loop) - the inbound peer's address is
                        // theirs, not ours.
                        listener_state.set_port_status(true, known_ip).await;
                        listener_state
                            .log(
                                "INFO",
                                format!("Fileserver port confirmed open by inbound peer {}", addr.ip()),
                            )
                            .await;
                    }
                    break; // one public confirmation is enough
                }
            }
        });
        on_inbound = Some(Arc::new(move |peer: &epix_core::PeerAddr| {
            if let epix_core::PeerAddr::Ip(addr) = peer {
                let _ = tx.send(*addr);
            }
        }) as epix_protocol::InboundHook);
    }
    let server = epix_protocol::PeerServer::new(es.clearnet_hook(on_inbound));
    // The bound port was published before startup; advertise a source IP only
    // once the clearnet accept handler is ready.
    if clearnet {
        state.set_clearnet_listener(Some(bound)).await;
    }
    let port = bound.port();
    state.log("INFO", format!("Seeding files (+ DHT + propagation) on port {port}")).await;
    tokio::select! {
        _ = shutdown.notified() => {}
        _ = server.serve(listener) => {}
    }
    state.set_clearnet_listener(None).await;
}

#[cfg(all(test, feature = "inbound-seeding"))]
mod seed_binding_tests {
    use super::*;

    async fn reserve_consecutive_ports(count: u16, clearnet: bool) -> Vec<tokio::net::TcpListener> {
        let host = if clearnet { std::net::Ipv4Addr::UNSPECIFIED } else { std::net::Ipv4Addr::LOCALHOST };
        // Reserve the way the node binds. A plain bind on Windows would let a
        // parallel test take the same port on another address.
        let reserve = |port| bind_owned_listener(std::net::SocketAddrV4::new(host, port).into());
        for _ in 0..100 {
            let first = reserve(0).unwrap();
            let base = first.local_addr().unwrap().port();
            let Some(end) = base.checked_add(count - 1) else { continue };
            if base <= 43113 && end >= 43110 { continue; }
            let mut listeners = vec![first];
            for port in base + 1..=end {
                match reserve(port) {
                    Ok(listener) => listeners.push(listener),
                    Err(_) => break,
                }
            }
            if listeners.len() == usize::from(count) {
                return listeners;
            }
        }
        panic!("could not reserve {count} consecutive TCP ports");
    }

    #[tokio::test]
    async fn tor_always_seed_listener_is_limited_to_loopback_host() {
        let listener = bind_seed_listener(0, false).await.unwrap();
        let bound = listener.local_addr().unwrap();
        assert!(bound.ip().is_loopback(), "Tor-Always listener bound to {bound}");
        assert_ne!(bound.port(), 0);
        assert!(tokio::net::TcpStream::connect(bound).await.is_ok());
    }

    #[tokio::test]
    async fn clearnet_seed_listener_accepts_external_interfaces() {
        let listener = bind_seed_listener(0, true).await.unwrap();
        assert!(listener.local_addr().unwrap().ip().is_unspecified());
    }

    /// Another process holding our port on loopback only (WSL's relay holds
    /// `127.0.0.1:<port>`) means the port is taken. Windows let the wildcard
    /// bind share it until the listener asked for exclusive use. macOS is
    /// left out: BSD `SO_REUSEADDR` rules still allow the shared bind there.
    #[cfg(any(windows, target_os = "linux"))]
    #[tokio::test]
    async fn clearnet_seed_listener_skips_a_port_held_on_loopback() {
        // Plain loopback-only listener, like WSL's relay. The OS picks the
        // port, so no other test can be holding it. The node may land on any
        // later port (parallel tests take ports too), never on this one.
        let holder = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let held = holder.local_addr().unwrap().port();
        let listener = bind_seed_listener(held, true).await.unwrap();
        assert!(listener.local_addr().unwrap().port() > held, "shared the held port {held}");
    }

    /// Two nodes on one machine: a clearnet node owns the port on every
    /// interface, and a Tor-Always node then binds loopback. Windows refuses
    /// that bind with WSAEACCES, which must still move it to a later port
    /// instead of failing the file server.
    #[cfg(any(windows, target_os = "linux"))]
    #[tokio::test]
    async fn loopback_seed_listener_skips_a_port_owned_on_every_interface() {
        let clearnet_node = bind_seed_listener(0, true).await.unwrap();
        let owned = clearnet_node.local_addr().unwrap().port();
        let listener = bind_seed_listener(owned, false).await.unwrap();
        assert!(listener.local_addr().unwrap().port() > owned, "shared the owned port {owned}");
    }

    /// A restart must get its port back while the last run's connections sit
    /// in TIME_WAIT. Otherwise every restart would move up one port.
    #[tokio::test]
    async fn seed_listener_rebinds_its_port_after_serving_a_connection() {
        let first = bind_seed_listener(0, true).await.unwrap();
        let port = first.local_addr().unwrap().port();
        let client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (served, _) = first.accept().await.unwrap();
        // The server side closes first, so it is the side left in TIME_WAIT.
        // Let the close settle while the listener still holds the port, then
        // rebind at once so no parallel test can take it in between.
        drop(served);
        drop(client);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(first);
        let again = bind_seed_listener(port, true).await.unwrap();
        assert_eq!(again.local_addr().unwrap().port(), port);
    }

    #[tokio::test]
    async fn ten_seed_instances_use_consecutive_ports() {
        for clearnet in [false, true] {
            let mut reserved: Vec<_> = reserve_consecutive_ports(10, clearnet)
                .await
                .into_iter()
                .map(Some)
                .collect();
            let base = reserved[0].as_ref().unwrap().local_addr().unwrap().port();
            let mut listeners = Vec::new();
            for (offset, reservation) in reserved.iter_mut().enumerate() {
                drop(reservation.take());
                let listener = bind_seed_listener(base, clearnet).await.unwrap();
                let bound = listener.local_addr().unwrap();
                assert_eq!(bound.port(), base + offset as u16);
                assert_eq!(bound.ip().is_unspecified(), clearnet);
                assert_eq!(bound.ip().is_loopback(), !clearnet);
                listeners.push(listener);
            }
        }
    }

    #[tokio::test]
    async fn seed_binding_stops_on_other_errors() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::AddrNotAvailable,
            ErrorKind::InvalidInput,
        ] {
            let mut attempts = Vec::new();
            let result: std::io::Result<()> = bind_seed_port(26552, |port| {
                attempts.push(port);
                std::future::ready(Err(Error::new(kind, "bind failed")))
            })
            .await;
            assert_eq!(result.unwrap_err().kind(), kind);
            assert_eq!(attempts, [26552]);
        }
    }

    #[tokio::test]
    async fn seed_fallback_skips_legacy_ports_but_preserves_explicit_requests() {
        let mut attempted = Vec::new();
        let chosen = bind_seed_port(43109, |port| {
            attempted.push(port);
            std::future::ready(if port == 43109 {
                Err(std::io::Error::from(std::io::ErrorKind::AddrInUse))
            } else {
                Ok(port)
            })
        }).await.unwrap();
        assert_eq!(attempted, [43109, 43114]);
        assert_eq!(chosen, 43114);
        let explicit = bind_seed_port(43111, |port| std::future::ready(Ok(port))).await.unwrap();
        assert_eq!(explicit, 43111);
    }

    #[tokio::test]
    async fn seed_binding_never_wraps_or_retries_ephemeral_ports() {
        for (start, expected) in [
            (u16::MAX - 2, vec![u16::MAX - 2, u16::MAX - 1, u16::MAX]),
            (0, vec![0]),
        ] {
            let mut attempts = Vec::new();
            let result: std::io::Result<()> = bind_seed_port(start, |port| {
                attempts.push(port);
                std::future::ready(Err(std::io::Error::from(std::io::ErrorKind::AddrInUse)))
            })
            .await;
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
            assert_eq!(attempts, expected);
        }
    }

    #[tokio::test]
    async fn startup_publishes_the_bound_port_before_returning() {
        let _advert = crate::TEST_ADVERT.lock().await;
        let mut reserved = reserve_consecutive_ports(2, true).await;
        let occupied_port = reserved[0].local_addr().unwrap().port();
        let mut next_port = reserved.pop();
        for requested in [occupied_port, 0] {
            let data = tempfile::tempdir().unwrap();
            let state = AppState::with_data_dir("seed-port-test", data.path());
            let mut runtime = NodeRuntime::with_config(
                state.clone(),
                vec![],
                RuntimeConfig {
                    fileserver_port: Some(requested),
                    #[cfg(feature = "tor")]
                    tor_mode: epix_tor::TorMode::Disable,
                    ..Default::default()
                },
            );
            // Free the next port only now. Tests run in parallel, and Windows
            // hands out ephemeral ports nearly in order, so a port freed
            // earlier often goes to another test before the runtime binds.
            drop(next_port.take());
            runtime.start().await.unwrap();
            let actual = state.fileserver_port().await;
            assert_ne!(actual, 0);
            if requested != 0 {
                assert_eq!(actual, occupied_port + 1);
            }
            assert_eq!(state.self_advert().await.port, actual);
            // BSD SO_REUSEADDR permits a loopback listener beside a wildcard
            // listener. On Apple platforms, probe the exact clearnet binding.
            let host = if cfg!(target_vendor = "apple") {
                std::net::Ipv4Addr::UNSPECIFIED
            } else {
                std::net::Ipv4Addr::LOCALHOST
            };
            let conflict = tokio::net::TcpListener::bind((host, actual)).await;
            // Windows refuses a bind on an exclusively held port with WSAEACCES.
            let refused = if cfg!(windows) {
                std::io::ErrorKind::PermissionDenied
            } else {
                std::io::ErrorKind::AddrInUse
            };
            assert_eq!(conflict.unwrap_err().kind(), refused);
            // These assertions need no peer or router traffic. Stop tasks
            // before yielding to their network setup on the test runtime.
            for handle in &runtime.handles {
                handle.abort();
            }
            for handle in runtime.handles {
                let _ = handle.await;
            }
        }
    }
}

/// Bridges the Arti-persisted onion identity key to the announcer's
/// challenge-signing hook (`epix-tor` doesn't depend on `epix-discovery`).
#[cfg(feature = "tor")]
struct TorOnionSigner(epix_tor::OnionKey);

#[cfg(feature = "tor")]
impl epix_xite::OnionSigner for TorOnionSigner {
    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }

    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg)
    }
}

/// The result of one arti bootstrap attempt under the watchdog.
#[cfg(feature = "tor")]
enum BootstrapAttempt {
    /// Tor is up and usable.
    Ready(epix_tor::Tor),
    /// The attempt failed or timed out; the string is a ready-to-log reason.
    Failed(String),
    /// Shutdown fired mid-attempt; the caller should stop.
    Shutdown,
}

/// Bootstrap arti, returning the client once it is up, or `None` if shutdown
/// fired before that.
///
/// A fresh install on a slow or filtered network (the VirtualBox Windows 10 in
/// EpixNet#239) can take minutes or stall outright. With no timeout the task
/// parks forever inside arti, the status stays "Bootstrapping" - which the UI
/// renders as "off" - and nothing ever explains why. Cap each attempt (see
/// [`bootstrap_tor_attempt`]) and keep retrying with a backoff so a transient
/// failure self-heals once the network settles. arti's own reason now reaches
/// the log via the node's tracing subscriber; these lines add the coarse story
/// to the in-UI log.
///
/// Returns the bootstrapped client together with a session guard the caller
/// holds for as long as Tor should run: under `bridges` it owns the running
/// Snowflake (dropping it stops the transport), so the bridge stays up for the
/// whole session, not just the bootstrap.
#[cfg(all(feature = "tor", feature = "bridges"))]
type SnowflakeGuard = Option<epix_tor::bridges::Snowflake>;
#[cfg(all(feature = "tor", not(feature = "bridges")))]
type SnowflakeGuard = ();

#[cfg(feature = "tor")]
async fn bootstrap_tor_with_watchdog(
    state: &AppState,
    data_dir: &std::path::Path,
    shutdown: &Notify,
    force_bridges: bool,
) -> Option<(epix_tor::Tor, SnowflakeGuard)> {
    const RETRY_BACKOFF_SECS: u64 = 30;
    // Consecutive direct-bootstrap failures to tolerate before auto-falling back
    // to a Snowflake bridge (the signature of a network that blocks Tor, like
    // EpixNet#239). `tor_use_bridges` forces the bridge up front instead.
    #[cfg(feature = "bridges")]
    const DIRECT_FAILURES_BEFORE_BRIDGE: u32 = 2;

    // Surface a bootstrapping state so the browser's Tor icon can show progress.
    state.set_tor_status(false, "Bootstrapping").await;

    #[allow(unused_mut)] // both are only reassigned under the `bridges` feature
    let mut opts = epix_tor::BootstrapOpts::default();
    #[allow(unused_mut)]
    let mut attempt_timeout_secs = 150u64;
    // Snowflake guard, held for the rest of the call once started (eagerly when
    // forced, else lazily after repeated direct failures).
    #[cfg(feature = "bridges")]
    let mut snowflake: Option<epix_tor::bridges::Snowflake> = None;
    #[cfg(feature = "bridges")]
    let mut failures = 0u32;

    #[cfg(feature = "bridges")]
    if force_bridges {
        if let Some((guard, o, t)) = start_snowflake_bridge(state, data_dir).await {
            snowflake = Some(guard);
            opts = o;
            attempt_timeout_secs = t;
        }
    }
    #[cfg(not(feature = "bridges"))]
    let _ = force_bridges;

    loop {
        state.log("INFO", "Tor: bootstrapping in-process Arti client …".to_string()).await;
        match bootstrap_tor_attempt(state, data_dir, shutdown, &opts, attempt_timeout_secs).await {
            BootstrapAttempt::Ready(tor) => {
                #[cfg(feature = "bridges")]
                return Some((tor, snowflake));
                #[cfg(not(feature = "bridges"))]
                return Some((tor, ()));
            }
            BootstrapAttempt::Shutdown => {
                state.set_tor_status(false, "Disabled").await;
                return None;
            }
            BootstrapAttempt::Failed(reason) => state.log("ERROR", reason).await,
        }

        // Auto-fallback: after repeated direct failures, bring Snowflake up and
        // route later attempts through it. Once up it stays up for this call.
        #[cfg(feature = "bridges")]
        {
            failures += 1;
            if snowflake.is_none() && failures >= DIRECT_FAILURES_BEFORE_BRIDGE {
                state
                    .log(
                        "INFO",
                        "Tor: direct bootstrap keeps failing; trying a Snowflake bridge".to_string(),
                    )
                    .await;
                if let Some((guard, o, t)) = start_snowflake_bridge(state, data_dir).await {
                    snowflake = Some(guard);
                    opts = o;
                    attempt_timeout_secs = t;
                }
            }
        }

        // Make the failure visible instead of a silent perpetual "Bootstrapping",
        // then wait before the next attempt (waking early on shutdown).
        state.set_tor_status(false, "Failed").await;
        state.log("INFO", format!("Tor: retrying bootstrap in {RETRY_BACKOFF_SECS}s …")).await;
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(RETRY_BACKOFF_SECS)) => {}
            _ = shutdown.notified() => {
                state.set_tor_status(false, "Disabled").await;
                return None;
            }
        }
        state.set_tor_status(false, "Bootstrapping").await;
    }
}

/// Fetch the current Snowflake rendezvous params from Tor's Moat API - through
/// the node's Tor SOCKS listener when it is up, so it also works on a censored
/// link - and persist them into `snowflake.json`'s fetched section. Best-effort:
/// any failure just leaves the existing params in place.
#[cfg(all(feature = "tor", feature = "bridges"))]
async fn refresh_snowflake_params(
    state: &AppState,
    data_dir: &std::path::Path,
    socks_port: Option<u16>,
) {
    // The SOCKS listener is bound a little later in `tor_loop`; give it a moment
    // so the fetch routes through Tor rather than hitting an unbound port.
    tokio::time::sleep(Duration::from_secs(10)).await;
    state
        .log("INFO", "Snowflake: refreshing rendezvous params from Tor's Moat API".to_string())
        .await;
    let mut builder = epix_tls::http_client().timeout(Duration::from_secs(60));
    if let Some(port) = socks_port {
        if let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")) {
            builder = builder.proxy(proxy);
        }
    }
    let Ok(client) = builder.build() else { return };
    let resp = client
        .get(epix_tor::bridges::MOAT_BUILTIN_URL)
        .header("User-Agent", "Mozilla/5.0")
        .send()
        .await
        .and_then(|r| r.error_for_status());
    let json = match resp {
        Ok(r) => match r.text().await {
            Ok(t) => t,
            Err(_) => return,
        },
        Err(e) => {
            state.log("INFO", format!("Snowflake: rendezvous refresh skipped ({e})")).await;
            return;
        }
    };
    match epix_tor::bridges::persist_fetched(data_dir, &json) {
        Ok(true) => {
            state
                .log("INFO", "Snowflake: refreshed rendezvous params from Tor's Moat API".to_string())
                .await
        }
        Ok(false) => {}
        Err(e) => state.log("INFO", format!("Snowflake: rendezvous refresh failed ({e})")).await,
    }
}

/// Start the in-process Snowflake bridge and build the bootstrap options that
/// route arti through it: `(guard, opts, attempt_timeout_secs)`. `None` if
/// Snowflake is unavailable (the caller then keeps trying direct).
#[cfg(all(feature = "tor", feature = "bridges"))]
async fn start_snowflake_bridge(
    state: &AppState,
    data_dir: &std::path::Path,
) -> Option<(epix_tor::bridges::Snowflake, epix_tor::BootstrapOpts, u64)> {
    // The bridge line and rendezvous params come from the built-in defaults,
    // overridable per node via `<data_dir>/private/snowflake.json` (edited by
    // hand when the public defaults rotate).
    let bridge_line = epix_tor::bridges::bridge_line(data_dir);
    match epix_tor::bridges::start_snowflake(data_dir).await {
        Ok((guard, port)) => {
            state.log("INFO", format!("Tor: Snowflake up, SOCKS on 127.0.0.1:{port}")).await;
            let opts = epix_tor::BootstrapOpts { bridge: Some((bridge_line, port)) };
            // WebRTC rendezvous is legitimately slow on a censored link.
            Some((guard, opts, 300))
        }
        Err(e) => {
            state.log("ERROR", format!("Tor: Snowflake unavailable ({e})")).await;
            None
        }
    }
}

/// One bootstrap attempt: race the bootstrap against a heartbeat that logs
/// progress every `HEARTBEAT_SECS` and gives up after `ATTEMPT_TIMEOUT_SECS`,
/// and against shutdown. Dropping the bootstrap future on timeout cancels it.
#[cfg(feature = "tor")]
async fn bootstrap_tor_attempt(
    state: &AppState,
    data_dir: &std::path::Path,
    shutdown: &Notify,
    opts: &epix_tor::BootstrapOpts,
    attempt_timeout_secs: u64,
) -> BootstrapAttempt {
    const HEARTBEAT_SECS: u64 = 15;
    let boot = epix_tor::Tor::bootstrap_with_progress(data_dir, opts, |percent| {
        state.set_tor_bootstrap_percent(percent);
    });
    tokio::pin!(boot);
    let mut elapsed = 0u64;
    let mut ticker = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECS));
    ticker.tick().await; // an interval fires immediately; drop the zero tick
    loop {
        tokio::select! {
            res = &mut boot => {
                return match res {
                    Ok(tor) => BootstrapAttempt::Ready(tor),
                    Err(e) => BootstrapAttempt::Failed(format!("Tor bootstrap failed: {e}")),
                };
            }
            _ = ticker.tick() => {
                elapsed += HEARTBEAT_SECS;
                if elapsed >= attempt_timeout_secs {
                    return BootstrapAttempt::Failed(format!(
                        "Tor bootstrap did not complete within {attempt_timeout_secs}s"
                    ));
                }
                state.log("INFO", format!("Tor: still bootstrapping ({elapsed}s elapsed) …")).await;
            }
            _ = shutdown.notified() => return BootstrapAttempt::Shutdown,
        }
    }
}

/// Why one Tor generation stopped serving.
#[cfg(feature = "tor")]
enum TorGenerationEnd {
    /// The node is shutting down; leave Tor down.
    Shutdown,
    /// Onion transport stopped working. Clear the guard sample and re-bootstrap.
    Unhealthy,
}

/// How often to probe that onion traffic still works.
#[cfg(feature = "tor")]
const ONION_HEALTH_INTERVAL: Duration = Duration::from_secs(180);
/// Budget for one probe. A live onion dial needs a descriptor fetch plus a
/// rendezvous circuit (single-digit seconds when healthy), so this is generous
/// enough that only a real outage trips it.
#[cfg(feature = "tor")]
const ONION_PROBE_TIMEOUT: Duration = Duration::from_secs(60);
/// Consecutive failed probes before rebuilding the client. Onion circuits fail
/// individually all the time; only a sustained run means the guard sample has
/// gone bad, and the rebuild is disruptive enough to be worth confirming.
#[cfg(feature = "tor")]
const ONION_FAILURES_BEFORE_RESET: u32 = 3;
/// Shortest gap between two client rebuilds, doubled per repeat up to
/// [`ONION_REBUILD_MAX_BACKOFF_SECS`].
///
/// A rebuild that is followed within minutes by the same failure did not help:
/// the cause is outside the guard sample (a hostile or throttled link), and
/// rebuilding again just adds another bootstrap plus descriptor republish, with
/// the client fully down in between. Rate-limiting the *rebuild* while leaving
/// the current client running keeps whatever partial service it still provides.
#[cfg(feature = "tor")]
const ONION_REBUILD_BACKOFF_SECS: i64 = 15 * 60;
#[cfg(feature = "tor")]
const ONION_REBUILD_MAX_BACKOFF_SECS: i64 = 2 * 60 * 60;
/// A generation that served this long before failing means the previous rebuild
/// worked, so the next failure starts the escalation over rather than inheriting
/// a backoff earned hours earlier.
#[cfg(feature = "tor")]
const ONION_REBUILD_ESCALATION_RESET_SECS: i64 = 60 * 60;

/// Seconds since the Unix epoch.
#[cfg(feature = "tor")]
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Resolve once onion transport has been unreachable for
/// `ONION_FAILURES_BEFORE_RESET` consecutive probes - the signal that arti's
/// guard sample has rotted and the client needs rebuilding.
///
/// Arti can keep reporting "bootstrapped", keep its directory fresh and keep
/// building ordinary exit circuits while every onion circuit dies, so the node
/// looks healthy from the inside and is invisible to the network: peers cannot
/// fetch from us and we cannot reach them. Probing is the only way to see it.
/// Pends forever when there is no onion service to probe (nothing to check, and
/// nothing that a rebuild would fix).
///
/// `earliest_rebuild` (unix seconds) rate-limits the rebuild, not the probing:
/// while the threshold is met but the gap has not elapsed, the current client
/// keeps running and is re-probed each interval, so a client that recovers on
/// its own is never torn down and one that stays broken is rebuilt as soon as
/// the gap passes.
#[cfg(feature = "tor")]
async fn await_onion_failure(
    state: &AppState,
    tor: &epix_tor::Tor,
    onion: Option<(String, u16)>,
    earliest_rebuild: i64,
) {
    let Some((host, port)) = onion else {
        std::future::pending::<()>().await;
        return;
    };
    let mut failures = 0u32;
    let mut held_off = false;
    loop {
        tokio::time::sleep(ONION_HEALTH_INTERVAL).await;
        if tor.onion_reachable(&host, port, ONION_PROBE_TIMEOUT).await {
            failures = 0;
            held_off = false;
            continue;
        }
        failures += 1;
        state
            .log(
                "WARNING",
                format!(
                    "Tor: onion self-check failed ({failures}/{ONION_FAILURES_BEFORE_RESET}); \
                     peers cannot reach this node over Tor"
                ),
            )
            .await;
        if failures < ONION_FAILURES_BEFORE_RESET {
            continue;
        }
        let now = unix_now();
        if now >= earliest_rebuild {
            return;
        }
        // Stay armed at the threshold so the rebuild happens on the first probe
        // after the gap, without re-running the whole confirmation streak.
        failures = ONION_FAILURES_BEFORE_RESET;
        if !held_off {
            held_off = true;
            state
                .log(
                    "WARNING",
                    format!(
                        "Tor: onion still unreachable, but the last rebuild did not help; \
                         keeping this client and retrying the rebuild in {}m",
                        (earliest_rebuild - now).max(0) / 60
                    ),
                )
                .await;
        }
    }
}

/// Bootstrap in-process Tor and run its three surfaces until shutdown: the peer
/// transport for onion peers and optionally IP peers, an onion service whose inbound streams feed
/// the same node handler as the TCP seed loop, and a local SOCKS listener for
/// the browser shells.
///
/// Runs as a supervision loop: each pass owns one bootstrapped client and the
/// surfaces built on it, and a failed onion health check ends the pass so the
/// poisoned guard state can be cleared and the client rebuilt.
#[cfg(feature = "tor")]
async fn tor_loop(
    state: Arc<AppState>,
    data_dir: std::path::PathBuf,
    mode: epix_tor::TorMode,
    fileserver_port: Option<u16>,
    socks: Option<socks::SocksControl>,
    tor_use_bridges: bool,
    edx_cell: edx::EdxServeCell,
    shutdown: Arc<Notify>,
) {
    // Repeated rebuilds that do not help are throttled (see
    // ONION_REBUILD_BACKOFF_SECS); a generation that serves well before failing
    // clears the escalation.
    let mut consecutive_rebuilds = 0u32;
    let mut earliest_rebuild = 0i64;
    loop {
        let started = unix_now();
        let end = run_tor_generation(
            state.clone(),
            data_dir.clone(),
            mode,
            fileserver_port,
            socks.clone(),
            tor_use_bridges,
            edx_cell.clone(),
            shutdown.clone(),
            earliest_rebuild,
        )
        .await;
        match end {
            TorGenerationEnd::Shutdown => break,
            TorGenerationEnd::Unhealthy => {
                if unix_now().saturating_sub(started) >= ONION_REBUILD_ESCALATION_RESET_SECS {
                    consecutive_rebuilds = 0;
                }
                consecutive_rebuilds += 1;
                let backoff = ONION_REBUILD_BACKOFF_SECS
                    .saturating_mul(1 << (consecutive_rebuilds - 1).min(3))
                    .min(ONION_REBUILD_MAX_BACKOFF_SECS);
                earliest_rebuild = unix_now().saturating_add(backoff);
                // Fail closed while no client is routed: in Always mode a
                // transport without Tor must never fall through to clearnet.
                state.set_transport(Arc::new(epix_tor::MixedTransport::new(None, mode))).await;
                state.set_tor_status(false, "Recovering").await;
                let cleared = epix_tor::reset_guard_state(&data_dir);
                state
                    .log(
                        "WARNING",
                        format!(
                            "Tor: onion transport was dead; {}re-bootstrapping \
                             (the .onion address is unchanged; rebuild {consecutive_rebuilds}, \
                             next one no sooner than {}m from now)",
                            if cleared { "cleared the guard sample and " } else { "" },
                            backoff / 60
                        ),
                    )
                    .await;
                // Give the decommissioned onion service a moment to release
                // its identity before relaunch. The SOCKS socket stays owned.
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
    state.set_tor_status(false, "Disabled").await;
}

/// One Tor generation: bootstrap a client, run the transport, onion service and
/// SOCKS forwarding on it, and serve until shutdown or an onion health failure.
/// The socket owner survives recovery; old SOCKS connections are canceled when
/// forwarding is disabled at the end of this generation.
#[cfg(feature = "tor")]
async fn run_tor_generation(
    state: Arc<AppState>,
    data_dir: std::path::PathBuf,
    mode: epix_tor::TorMode,
    fileserver_port: Option<u16>,
    socks: Option<socks::SocksControl>,
    tor_use_bridges: bool,
    edx_cell: edx::EdxServeCell,
    shutdown: Arc<Notify>,
    earliest_rebuild: i64,
) -> TorGenerationEnd {
    // Cancels this generation's onion accept loop; SOCKS has a stable owner.
    let (generation, _) = tokio::sync::watch::channel(false);
    // Bootstrap under a watchdog (heartbeat + timeout + retry). It starts a
    // Snowflake bridge when `tor_use_bridges` forces it, or automatically after
    // repeated direct failures (a censored network). `None` means shutdown fired
    // before Tor came up, so the loop stops. The guard keeps Snowflake up for
    // the whole session (not just the bootstrap); it is dropped on shutdown or
    // when the bridge is turned off live.
    let Some((tor, snowflake_guard)) =
        bootstrap_tor_with_watchdog(&state, &data_dir, &shutdown, tor_use_bridges).await
    else {
        return TorGenerationEnd::Shutdown;
    };
    state.log("INFO", "Tor: bootstrapped".to_string()).await;
    if let Some(endpoint) = &socks {
        endpoint.enable(tor.clone());
    }
    // Set once the onion service is up; what the health watchdog probes.
    let mut onion_probe: Option<(String, u16)> = None;

    // Self-heal the Snowflake rendezvous params: now that Tor is up (possibly
    // via the current params on a censored link), refresh them from Tor's Moat
    // API through this Tor circuit and persist, so the next start uses a current
    // set even if the built-in defaults have since rotated. Best-effort, in the
    // background.
    #[cfg(feature = "bridges")]
    {
        if let Some(port) = socks.as_ref().map(socks::SocksControl::port) {
            let state = state.clone();
            let data_dir = data_dir.clone();
            tokio::spawn(async move {
                refresh_snowflake_params(&state, &data_dir, Some(port)).await;
            });
        }
    }

    // Tor carries onions and, in Private mode, IP peers. The composed
    // transport keeps I2P destinations on their own router.
    let route_all = mode == epix_tor::TorMode::Always;
    let transport: Arc<dyn epix_transport::Transport> =
        Arc::new(epix_tor::MixedTransport::new(Some(tor.transport(route_all)), mode));
    state.set_transport(transport).await;
    // Our onion and i2p addresses reach clearnet trackers through an exit,
    // never next to our IP.
    state
        .set_tor_exit_transport(Some(Arc::new(tor.transport(true)) as Arc<dyn epix_transport::Transport>))
        .await;
    state.set_tor_status(true, if route_all { "Always" } else { "OK" }).await;

    // Host an onion service for inbound peers (so Tor-only peers reach us) and
    // feed its streams to the same handler the TCP listener uses.
    // An onion address used in mixed mode may have been seen next to our
    // clearnet IP. Tor-always mode keeps the node's onion address unless that
    // happened, and otherwise moves to its own onion identity, once, so
    // anyone who saw both cannot identify the user after the switch.
    // A node that has only ever run Tor-always keeps
    // its address.
    let mixed_marker = data_dir.join("onion-used-in-mixed-mode");
    let onion_nickname = if route_all && mixed_marker.exists() { "epix-always" } else { "epix" };
    if let Some(port) = fileserver_port {
        match tor.launch_onion_service(onion_nickname, port) {
            Ok((svc, onion_host, mut inbound)) => {
                state
                    .log("INFO", format!("Tor: onion service up at {onion_host}.onion:{port}"))
                    .await;
                state.set_onion_address(&onion_host).await;
                if !route_all {
                    let _ = tokio::fs::write(&mixed_marker, b"").await;
                }
                onion_probe = Some((onion_host.clone(), port));
                // Handshakes on Tor-bound connections now offer this onion as
                // our dial-back address (Phase 6).
                let advert_host = onion_host.clone();
                epix_protocol::update_self_advert(move |a| a.onion = Some(advert_host));
                // Load the identity key so announces can answer the tracker's
                // onion-ownership challenge; without it the onion is never
                // registered and Tor-only peers can't discover us.
                match epix_tor::OnionKey::load(&data_dir, onion_nickname) {
                    Ok(key) => {
                        state.set_onion_signer(std::sync::Arc::new(TorOnionSigner(key))).await
                    }
                    Err(e) => {
                        state
                            .log(
                                "WARNING",
                                format!("Tor: onion identity key unavailable ({e}); tracker onion announces will not register"),
                            )
                            .await
                    }
                }
                let hook_state = state.clone();
                let hook_cell = edx_cell.clone();
                let mut gen_rx = generation.subscribe();
                tokio::spawn(async move {
                    // The RunningOnionService handle keeps the service alive:
                    // dropping it decommissions the service, so its descriptor
                    // is never published and no peer can ever reach us. Hold it
                    // for as long as we accept inbound streams (the process
                    // lifetime).
                    let _svc = svc;
                    // Run hybrid EDX with the overlay identity inside the onion stream.
                    let Some(es) = edx::ensure_edx_serve(&hook_cell, &hook_state).await else {
                        return;
                    };
                    let edx_hook = es.overlay_hook();
                    loop {
                        // Ending the generation drops `_svc`, decommissioning the
                        // service so the rebuilt client can relaunch it on the
                        // same key (and so the same address).
                        let stream = tokio::select! {
                            _ = gen_rx.changed() => break,
                            recv = inbound.recv() => match recv {
                                Some(s) => s,
                                None => break,
                            },
                        };
                        let edx_hook = edx_hook.clone();
                        // Inbound onion peers arrive with no dial-back address;
                        // the Hello carries the peer's advertised `onion`
                        // self-address. Until then it is an empty placeholder
                        // that never enters a peer table.
                        let peer = epix_core::PeerAddr::Onion {
                            host: String::new(),
                            port: 0,
                        };
                        tokio::spawn(async move { edx_hook(peer, stream).await });
                    }
                });
            }
            Err(e) => state.log("WARNING", format!("Tor: onion service failed: {e}")).await,
        }
    }

    // Serve until shutdown. The bridges setting (`tor_use_bridges`) applies live:
    // when it changes, reconfigure the running client to add or drop the
    // Snowflake bridge (Arti retires the affected circuits and rebuilds them over
    // the new path) instead of restarting the node - the onion service and SOCKS
    // listener above keep running on the same client throughout.
    // A third exit joins shutdown and the bridges setting: the onion health
    // watchdog, which ends the generation so the caller can clear the guard
    // sample and rebuild the client.
    #[cfg(feature = "bridges")]
    let end = {
        let tor_config_changed = state.tor_config_changed();
        let mut snowflake_guard = snowflake_guard;
        let health = await_onion_failure(&state, &tor, onion_probe, earliest_rebuild);
        tokio::pin!(health);
        loop {
            tokio::select! {
                _ = shutdown.notified() => break TorGenerationEnd::Shutdown,
                _ = tor_config_changed.notified() => {
                    apply_bridge_change(&state, &data_dir, &tor, &mut snowflake_guard).await;
                }
                _ = &mut health => break TorGenerationEnd::Unhealthy,
            }
        }
    };
    #[cfg(not(feature = "bridges"))]
    let end = {
        let _ = snowflake_guard;
        tokio::select! {
            _ = shutdown.notified() => TorGenerationEnd::Shutdown,
            _ = await_onion_failure(&state, &tor, onion_probe, earliest_rebuild) => TorGenerationEnd::Unhealthy,
        }
    };

    // Clear forwarding and cancel old SOCKS connections without releasing
    // the endpoint; the next Tor generation uses the same retained socket.
    if let Some(endpoint) = &socks {
        endpoint.disable();
    }
    state.set_tor_exit_transport(None).await;
    let _ = generation.send(true);
    end
}

/// Apply a live change to the Tor bridges setting on the running client: start
/// Snowflake and reconfigure to route through it when the setting is turned on,
/// or reconfigure back to direct guards and stop Snowflake when turned off. A
/// no-op when the current guard state already matches the setting.
#[cfg(all(feature = "tor", feature = "bridges"))]
async fn apply_bridge_change(
    state: &AppState,
    data_dir: &std::path::Path,
    tor: &epix_tor::Tor,
    guard: &mut Option<epix_tor::bridges::Snowflake>,
) {
    let want = state.config_bool("tor_use_bridges", false).await;
    if want == guard.is_some() {
        return;
    }
    if want {
        // Start Snowflake, then point the live client at its bridge.
        let Some((snowflake, opts, _)) = start_snowflake_bridge(state, data_dir).await else {
            return; // unavailable; start_snowflake_bridge already logged why
        };
        match tor.reconfigure_bridge(data_dir, opts.bridge) {
            Ok(()) => {
                *guard = Some(snowflake);
                state
                    .log("INFO", "Tor: now routing through the Snowflake bridge (applied live)".to_string())
                    .await;
            }
            // Dropping `snowflake` here stops the transport we could not use.
            Err(e) => state.log("ERROR", format!("Tor: enabling the bridge failed ({e})")).await,
        }
    } else {
        match tor.reconfigure_bridge(data_dir, None) {
            Ok(()) => {
                *guard = None; // drops the guard, stopping Snowflake
                state
                    .log("INFO", "Tor: routing directly again (bridge turned off, applied live)".to_string())
                    .await;
            }
            Err(e) => state.log("ERROR", format!("Tor: disabling the bridge failed ({e})")).await,
        }
    }
}

#[cfg(feature = "mesh")]
mod native_mesh;

#[cfg(all(test, feature = "i2p"))]
mod i2p_startup_tests;

#[cfg(feature = "i2p")]
async fn i2p_loop(
    state: Arc<AppState>,
    data_dir: std::path::PathBuf,
    mode: String,
    sam_port: u16,
    fileserver_port: Option<u16>,
    edx_cell: edx::EdxServeCell,
    shutdown: Arc<Notify>,
) {
    let config = epix_i2p::I2pConfig {
        mode: epix_i2p::I2pMode::parse(&mode),
        sam_tcp_port: sam_port,
        data_dir,
    };
    state.log("INFO", format!("I2P: starting ({mode} router) in the background")).await;
    #[cfg(all(target_os = "ios", feature = "i2p-embedded"))]
    let (i2p, mut inbound) = epix_i2p::I2p::spawn_with_wake(config, state.listener_wake());
    #[cfg(not(all(target_os = "ios", feature = "i2p-embedded")))]
    let (i2p, mut inbound) = epix_i2p::I2p::spawn(config);
    let inbound_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Layer .b32.i2p dialing onto the transport (composed with TCP/Tor).
    state.set_i2p_transport(Arc::new(i2p.transport())).await;

    // Feed inbound I2P peer streams to the same EDX serve context the TCP
    // listener uses.
    if fileserver_port.is_some() {
        let hook_state = state.clone();
        let inbound_ready = inbound_ready.clone();
        tokio::spawn(async move {
            // Run hybrid EDX with the overlay identity inside the I2P stream.
            let Some(es) = edx::ensure_edx_serve(&edx_cell, &hook_state).await else { return };
            let edx_hook = es.overlay_hook();
            inbound_ready.store(true, std::sync::atomic::Ordering::Release);
            while let Some(stream) = inbound.recv().await {
                let edx_hook = edx_hook.clone();
                // Inbound I2P peers arrive with no dial-back address; the Hello
                // carries the peer's advertised `i2p` destination. Until then it
                // is an empty placeholder that never enters a peer table.
                let peer = epix_core::PeerAddr::I2p { dest: String::new(), port: 0 };
                tokio::spawn(async move { edx_hook(peer, stream).await });
            }
        });
    }

    // Poll live status (phase, peers, tunnels, destination) into the app state
    // for the Stats page until shutdown.
    let mut announced_b32 = false;
    // One WARN per stretch without inbound tunnels (see `i2p_health`), and one
    // INFO when they return; never a line per tick.
    let mut warned_missing_tunnels = false;
    loop {
        let s = i2p.status().await;
        let missing_tunnels = i2p_health::inbound_tunnels_missing();
        match missing_tunnels {
            Some(missing)
                if !warned_missing_tunnels && missing.for_secs >= i2p_health::WARN_AFTER_SECS =>
            {
                warned_missing_tunnels = true;
                state
                    .log(
                        "WARN",
                        i2p_health::missing_tunnels_warning(
                            &missing,
                            s.connected_routers,
                            s.tunnels_built,
                            s.tunnel_failures,
                        ),
                    )
                    .await;
            }
            None if warned_missing_tunnels => {
                warned_missing_tunnels = false;
                state
                    .log(
                        "INFO",
                        "I2P: inbound tunnels are back; peers can reach this node over I2P again",
                    )
                    .await;
            }
            _ => {}
        }
        // Publish only after an EDX accept handler is installed: a download-only
        // node can dial I2P but must not announce an unserved destination.
        // Once ready, publish our `.b32.i2p` (minus the `.i2p` suffix) so PEX
        // advertises us and peers can reach + gossip us over I2P.
        if announced_b32 && s.b32.is_empty() {
            state.clear_i2p_address().await;
            epix_protocol::update_self_advert(|a| a.i2p = None);
            announced_b32 = false;
        }
        if !announced_b32 && inbound_ready.load(std::sync::atomic::Ordering::Acquire) {
            if let Some(host) = s.b32.strip_suffix(".i2p") {
                state.set_i2p_address(host).await;
                // A Hello on an i2p connection now offers this destination as
                // our dial-back address (Phase 6).
                let advert_dest = host.to_string();
                epix_protocol::update_self_advert(move |a| a.i2p = Some(advert_dest));
                state.log("INFO", format!("I2P: inbound address {}", s.b32)).await;
                announced_b32 = true;
            }
        }
        state
            .set_i2p_status(serde_json::json!({
                "mode": s.mode.as_str(),
                "phase": s.phase.label(),
                "destination": s.destination,
                "b32": s.b32,
                "sam_port": s.sam_port,
                "reseed_routers": s.reseed_routers,
                "connected_routers": s.connected_routers,
                "tunnels_built": s.tunnels_built,
                "tunnel_failures": s.tunnel_failures,
                "inbound_tunnels_missing_secs": missing_tunnels.map(|m| m.for_secs),
            }))
            .await;
        // Surface the first usable route quickly, then sample the running
        // router at the normal cadence for diagnostics.
        let poll = if s.phase == epix_i2p::I2pPhase::Starting {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(5)
        };
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = tokio::time::sleep(poll) => {}
        }
    }
}

/// Keep the fileserver `port` mapped through the home router with UPnP so peers
/// on the internet can reach us, refreshing the lease before it expires and
/// removing the mapping on shutdown. Best effort - many networks have no UPnP
/// gateway, in which case the node still serves on the LAN and to manually
/// forwarded ports.
#[cfg(feature = "inbound-seeding")]
async fn upnp_loop(state: Arc<AppState>, port: u16, clearnet: bool, shutdown: Arc<Notify>) {
    upnp_loop_with_probe(
        state,
        port,
        clearnet,
        shutdown,
        local_ipv4,
        crate::portcheck::port_check,
        Duration::from_secs(3600 * 4 / 5),
    )
    .await;
}

// Keep discovery, mapping, status updates, renewal and cleanup on one path.
// The isolated router lab replaces only the external dial-back service and
// renewal clock; normal startup always uses the production services above.
#[cfg(feature = "inbound-seeding")]
async fn upnp_loop_with_probe<P, F>(
    state: Arc<AppState>,
    port: u16,
    clearnet: bool,
    shutdown: Arc<Notify>,
    local_ip: impl Fn() -> Option<std::net::IpAddr>,
    port_check: P,
    refresh_interval: Duration,
) where
    P: Fn(u16) -> F,
    F: std::future::Future<Output = Option<crate::portcheck::PortCheck>>,
{
    use igd_next::aio::tokio::search_gateway;
    use igd_next::{PortMappingProtocol, SearchOptions};
    use std::net::SocketAddr;

    // Tor Always serves through its onion service and loopback listener.
    // Do not inspect LAN routes, discover a gateway, or publish a public IP.
    if !clearnet {
        return;
    }

    // A clearnet node with a directly-routable path (configured IP, or a
    // dial-back-confirmed public IP) needs no UPnP: the status is settled and
    // the task just holds until shutdown. Only a NAT'd host falls through.
    if resolve_direct_port_status(&state, port, &local_ip, &port_check).await {
        shutdown.notified().await;
        state.set_port_status(false, None).await;
        return;
    }

    let Some(local_ip) = local_ip() else {
        state.log("INFO", "UPnP: no local IPv4 address; skipping port mapping").await;
        return;
    };
    let local = SocketAddr::new(local_ip, port);

    let gateway = match search_gateway(SearchOptions::default()).await {
        Ok(g) => g,
        Err(e) => {
            state
                .log("INFO", format!("UPnP: no gateway found ({e}); port {port} not auto-forwarded"))
                .await;
            return;
        }
    };
    let ext_ip = gateway.get_external_ip().await.ok().map(|ip| ip.to_string());
    const LEASE: u32 = 3600; // 1 hour; refreshed before it expires
    // The verdict + external IP adopted after the first successful mapping,
    // reused on lease renewals so a verified-closed port doesn't flap open.
    let mut verified: Option<(bool, Option<String>)> = None;

    loop {
        match gateway
            .add_port(PortMappingProtocol::TCP, port, local, LEASE, "EpixNet fileserver")
            .await
        {
            Ok(()) => {
                if verified.is_none() {
                    verified = Some(
                        verify_mapped_port(&state, port, clearnet, &ext_ip, &port_check).await,
                    );
                }
                let (opened, ip) = verified.clone().unwrap_or((true, ext_ip.clone()));
                state.set_port_status(opened, ip).await;
            }
            Err(e) => {
                state.set_port_status(false, ext_ip.clone()).await;
                state.log("INFO", format!("UPnP: could not map port {port} ({e})")).await;
            }
        }
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = tokio::time::sleep(refresh_interval) => {}
        }
    }
    // Remove the mapping on shutdown (best effort).
    let _ = gateway.remove_port(PortMappingProtocol::TCP, port).await;
    state.set_port_status(false, None).await;
}

/// Try to settle the fileserver port status for a clearnet node WITHOUT UPnP:
/// an operator-configured `ip_external`, or the Python client's dial-back
/// check (an external service connects to our port and reports both the
/// verdict and our external IP). Returns true if the status is settled (the
/// caller holds until shutdown); false means a NAT'd host that should try
/// UPnP mapping instead.
///
/// A public interface IP is NOT proof of reachability: provider panel
/// firewalls (VPS hosts allow 22/80/443 by default) silently drop other
/// ports, and assuming "public IP = open" hid exactly that on the gateway.
#[cfg(feature = "inbound-seeding")]
async fn resolve_direct_port_status<P, F>(
    state: &Arc<AppState>,
    port: u16,
    local_ip: &impl Fn() -> Option<std::net::IpAddr>,
    port_check: &P,
) -> bool
where
    P: Fn(u16) -> F,
    F: std::future::Future<Output = Option<crate::portcheck::PortCheck>>,
{
    // Operator-configured external IP: trusted as-is (Python parity:
    // "Server port opened based on configuration").
    let configured = state
        .config_get("ip_external")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
        .filter(|s| !s.trim().is_empty());
    if let Some(ip) = configured {
        state.set_port_status(true, Some(ip.clone())).await;
        state
            .log("INFO", format!("Fileserver port {port} open (ip_external configured: {ip})"))
            .await;
        return true;
    }

    let Some(check) = port_check(port).await else {
        // No check service reachable: reachability is UNKNOWN. A public-IP
        // host records the address and lets the first inbound handshake
        // confirm; a NAT'd host falls through to UPnP.
        let Some(ip) = local_ip().filter(is_public_ipv4) else { return false };
        let (already_open, _) = state.port_status().await;
        state.set_port_status(already_open, Some(ip.to_string())).await;
        state
            .log(
                "INFO",
                format!(
                    "Port check services unreachable; {ip}:{port} reported open once an inbound connection confirms it"
                ),
            )
            .await;
        return true;
    };

    // Never regress a confirmation that raced in from the seed listener (an
    // inbound handshake is proof too).
    let (already_open, _) = state.port_status().await;
    state.set_port_status(check.opened || already_open, Some(check.ip.clone())).await;
    if check.opened {
        state
            .log("INFO", format!("Port check: {}:{port} is reachable from the internet", check.ip))
            .await;
        return true;
    }
    state
        .log(
            "WARNING",
            format!("Port check: {}:{port} is NOT reachable from the internet", check.ip),
        )
        .await;
    // Public IP and still unreachable: there is no NAT router to map, so
    // something upstream drops the port. An inbound handshake still flips the
    // status if the path opens later (see seed_loop). A NAT'd host (no public
    // IP) returns false to try UPnP.
    if local_ip().filter(is_public_ipv4).is_some() {
        state
            .log(
                "WARNING",
                format!(
                    "The OS is listening on port {port} but probes never arrive; check the provider/network firewall for TCP {port}"
                ),
            )
            .await;
        return true;
    }
    false
}

/// After a UPnP mapping succeeds, confirm it actually opened the port with a
/// dial-back check (a mapping can "succeed" behind double-NAT or upstream
/// filtering, like Python's portOpen -> portCheck). Returns the `(opened, ip)`
/// to record; with no check service reachable, stays optimistic (the old
/// behavior) and reports the router's external IP.
#[cfg(feature = "inbound-seeding")]
async fn verify_mapped_port<P, F>(
    state: &Arc<AppState>,
    port: u16,
    clearnet: bool,
    ext_ip: &Option<String>,
    port_check: &P,
) -> (bool, Option<String>)
where
    P: Fn(u16) -> F,
    F: std::future::Future<Output = Option<crate::portcheck::PortCheck>>,
{
    let check = if clearnet { port_check(port).await } else { None };
    match check {
        Some(check) => {
            state
                .log(
                    "INFO",
                    format!(
                        "UPnP: mapped port {port}; dial-back check: {} (external {})",
                        if check.opened { "reachable" } else { "still not reachable" },
                        check.ip
                    ),
                )
                .await;
            (check.opened, Some(check.ip))
        }
        None => {
            let ip = ext_ip.clone().unwrap_or_else(|| "?".into());
            state.log("INFO", format!("UPnP: opened port {port} (external {ip}:{port})")).await;
            (true, ext_ip.clone())
        }
    }
}

/// The node's primary local IPv4 address (the source IP for outbound traffic),
/// used as the internal target of the UPnP port mapping. Connecting the UDP
/// socket only sets the default route - no packets are sent.
#[cfg(feature = "inbound-seeding")]
fn local_ipv4() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    ip.is_ipv4().then_some(ip)
}

/// Whether an IPv4 is reachable from the public internet: excludes private,
/// loopback, link-local, unspecified, broadcast, and the 100.64.0.0/10 CGNAT
/// range (carrier NAT, not directly reachable).
#[cfg(feature = "inbound-seeding")]
fn is_public_ipv4(ip: &std::net::IpAddr) -> bool {
    let std::net::IpAddr::V4(v4) = ip else { return false };
    let o = v4.octets();
    !v4.is_private()
        && !v4.is_loopback()
        && !v4.is_link_local()
        && !v4.is_unspecified()
        && !v4.is_broadcast()
        && !(o[0] == 100 && (0x40..0x80).contains(&o[1])) // 100.64.0.0/10 CGNAT
}

#[cfg(all(test, feature = "inbound-seeding"))]
mod tests {
    use super::{dht_dial_timeout, dht_self_claims, is_public_ipv4};
    use epix_core::PeerAddr;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn tor_always_skips_upnp_without_inspecting_lan_or_changing_port_status() {
        for configured_ip in [None, Some("203.0.113.1")] {
            let state = crate::AppState::new("test");
            state.config_set("ip_external", serde_json::json!(configured_ip)).await;
            let before = state.port_status().await;
            let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                super::upnp_loop_with_probe(
                    state.clone(),
                    43111,
                    false,
                    shutdown,
                    || panic!("Tor Always must not inspect LAN routing or discover a UPnP gateway"),
                    |_| -> std::future::Ready<Option<super::portcheck::PortCheck>> {
                        panic!("Tor Always must not contact a public port checker")
                    },
                    std::time::Duration::from_secs(2880),
                ),
            )
            .await
            .expect("Tor Always must finish without waiting for a gateway or shutdown");
            assert_eq!(state.port_status().await, before);
        }
    }

    #[test]
    fn dht_self_claims_cover_every_configured_network() {
        // Clearnet only: the 0.0.0.0 claim the serving side rewrites.
        let claims = dht_self_claims(48333, true, None, None, None);
        assert_eq!(claims, vec![PeerAddr::parse("0.0.0.0:48333").unwrap()]);

        // All networks up: one claim per network, fileserver port throughout
        // (it doubles as the onion/i2p virtual port).
        let claims = dht_self_claims(
            48333,
            true,
            Some("expyuzz4wqqyqhjn".into()),
            Some("shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32".into()),
            Some("00112233445566778899aabbccddeeff".into()),
        );
        let strings: Vec<String> = claims.iter().map(|c| c.to_string()).collect();
        assert_eq!(
            strings,
            vec![
                "0.0.0.0:48333",
                "expyuzz4wqqyqhjn.onion:48333",
                "shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p:48333",
                "rns:00112233445566778899aabbccddeeff",
            ]
        );

        // Tor-Always mode or no TCP listener: preserve every overlay claim
        // without advertising an unserved clearnet port.
        let claims = dht_self_claims(
            48333,
            false,
            Some("expyuzz4wqqyqhjn".into()),
            Some("shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32".into()),
            Some("00112233445566778899aabbccddeeff".into()),
        );
        let strings: Vec<String> = claims.iter().map(|c| c.to_string()).collect();
        assert_eq!(
            strings,
            vec![
                "expyuzz4wqqyqhjn.onion:48333",
                "shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p:48333",
                "rns:00112233445566778899aabbccddeeff",
            ],
            "no clearnet claim without an allowed TCP listener"
        );
        // An Always-mode node with no overlay address yet claims nothing.
        assert!(dht_self_claims(48333, false, None, None, None).is_empty());

        // No fileserver port = no inbound service on any network: claim
        // nothing (an onion claim with port 0 is not connectable either).
        assert!(dht_self_claims(0, true, Some("expyuzz4wqqyqhjn".into()), None, None).is_empty());

        // Empty overlay hosts (address not yet learned) are skipped, not
        // announced as junk like ".onion:48333".
        let claims = dht_self_claims(48333, true, Some(String::new()), Some(String::new()), None);
        assert_eq!(claims.len(), 1);
    }

    #[tokio::test]
    async fn selective_xid_readers_skip_dht_claims_only_for_the_directory() {
        use std::sync::Arc;

        let state = crate::AppState::new("xid-reader");
        let dht = Arc::new(epix_dht::Node::new(epix_dht::NodeId::hash(b"xid-reader")));
        let peer = PeerAddr::parse("0.0.0.0:48333").unwrap();
        let rpc = Arc::new(epix_dht_net::WireRpcClient::new(
            epix_dht::Contact::new(dht.id, peer.clone()),
            Arc::new(crate::edx::EdxKadSender::new(state.clone())),
        ));
        let claims = Arc::new(vec![peer]);
        let announce = |address: &str| super::dht_announce_xite(
            state.clone(), dht.clone(), rpc.clone(), claims.clone(), address.to_owned(),
        );
        announce(epix_ui::state::XID_XITE_ADDRESS).await;
        assert_eq!(dht.stored_peers(), 0);
        announce("example.epix").await;
        assert_eq!(dht.stored_peers(), 1);
    }

    #[test]
    fn dht_dial_timeout_uses_overlay_bound_over_tor() {
        let clearnet = PeerAddr::parse("8.8.8.8:26552").unwrap();
        let onion = PeerAddr::parse("expyuzz4wqqyqhjn.onion:26552").unwrap();
        // Normal mode: a clearnet peer gets the 15s direct-socket bound, an
        // onion peer the 45s overlay bound.
        assert_eq!(dht_dial_timeout(&clearnet, false), std::time::Duration::from_secs(15));
        assert_eq!(dht_dial_timeout(&onion, false), std::time::Duration::from_secs(45));
        // An IP destination using a Tor exit also gets the overlay budget.
        assert_eq!(dht_dial_timeout(&clearnet, true), std::time::Duration::from_secs(45));
        assert_eq!(dht_dial_timeout(&onion, true), std::time::Duration::from_secs(45));
    }

    #[tokio::test]
    async fn await_peer_route_is_noop_outside_always_mode() {
        let state = crate::AppState::new("test");
        let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
        // Not Always mode: proceed immediately even though Tor is not up (an
        // Enable/Disable node may dial clearnet).
        assert!(super::await_peer_route(&state, false, &shutdown).await);
    }

    #[tokio::test]
    async fn await_peer_route_proceeds_once_tor_is_up() {
        let state = crate::AppState::new("test");
        state.set_tor_status(true, "Always").await;
        let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
        // Always mode with Tor up: the Tor-routed transport is live, so proceed.
        assert!(super::await_peer_route(&state, true, &shutdown).await);
    }

    #[tokio::test]
    async fn await_peer_route_returns_false_on_shutdown_in_always_mode() {
        let state = crate::AppState::new("test");
        // Tor never comes up. The gate blocks (never dials clearnet); a shutdown
        // releases it with false so the loop stops instead of leaking.
        let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
        let sd = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            sd.notify_waiters();
        });
        assert!(!super::await_peer_route(&state, true, &shutdown).await);
    }

    #[test]
    fn public_addresses_are_reachable() {
        // A VPS public IP (this server) and other routable addresses.
        assert!(is_public_ipv4(&ip("74.208.249.9")));
        assert!(is_public_ipv4(&ip("8.8.8.8")));
        assert!(is_public_ipv4(&ip("1.1.1.1")));
    }

    #[test]
    fn nat_and_reserved_addresses_are_not() {
        // Private ranges (home NAT) - UPnP should handle these, not us.
        assert!(!is_public_ipv4(&ip("192.168.1.10")));
        assert!(!is_public_ipv4(&ip("10.0.0.5")));
        assert!(!is_public_ipv4(&ip("172.16.4.4")));
        // Loopback, link-local, unspecified, CGNAT.
        assert!(!is_public_ipv4(&ip("127.0.0.1")));
        assert!(!is_public_ipv4(&ip("169.254.1.1")));
        assert!(!is_public_ipv4(&ip("0.0.0.0")));
        assert!(!is_public_ipv4(&ip("100.64.0.1")));
        assert!(!is_public_ipv4(&ip("100.127.255.255")));
        // 100.0.0.0/8 outside the CGNAT sub-range is still public.
        assert!(is_public_ipv4(&ip("100.0.0.1")));
        // IPv6 is out of scope for this clearnet check.
        assert!(!is_public_ipv4(&ip("2001:4860:4860::8888")));
    }
}
