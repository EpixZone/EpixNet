//! `epix-ui` - the local UI server.
//!
//! Serves the wrapper (`GET /{address}/`), the wrapper runtime assets
//! (`/uimedia/*`, embedded at build time), a xite's own files
//! (`GET /{address}/{inner_path}`), and the EpixFrame WebSocket command API at
//! `/EpixNet-Internal/Websocket?wrapper_key=…`. Commands are dispatched through
//! the [`CommandRegistry`], which the plugin system extends.

pub mod addons;
pub mod addon_broker;
pub mod backup;
#[cfg(feature = "benchmark")]
pub mod benchmark;
pub mod chart;
pub mod command;
mod config_form;
mod config_page;
pub mod config_schema;
pub mod conn_pool;
pub mod data_relocation;
mod deletion_reserve;
pub mod feed;
/// The inert `/list/<xite>/?evx=1` EVX inspection panel.
mod evx_view;
mod file_revert;
mod xite_zip;
mod xite_zip_http;
pub mod geoip;
#[cfg(any(target_os = "ios", test))]
pub mod ios_listener;
pub mod local_feed;
mod nmh_auth;
mod nmh_status;
pub mod node_client;
mod page_path;
pub mod paths;
pub mod pool;
pub mod startup_hold;
pub mod state;
mod timestamp;
mod loopback_content;

/// Re-exported for callers (the CLI) that hold sign options without a
/// direct epix-xite dependency.
pub use epix_xite::SignOpts;
pub mod tracker;
#[cfg(feature = "ui-password")]
pub mod uipassword;

pub use command::{CommandRegistry, WsCommand, WsSession};
pub use nmh_auth::{
    new_nmh_nonce, nmh_request_mac, nmh_request_mac_valid, nmh_response_mac, nmh_response_mac_valid,
};
pub use state::{
    self_exe, AppState, ContentSyncer, LaunchStatus, OnDemandResolver, PeerFinder, ResolveStatus,
    ResolvedHost, UpdateOutcome, XiteEntry, DASHBOARD_XITE_ADDRESS, DEFAULT_SIZE_LIMIT_MB,
    UPDATE_PHASE_CHECKING, UPDATE_PHASE_UPDATING,
};

use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    extract::{ConnectInfo, Json, Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Router,
};
use include_dir::{include_dir, Dir};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

/// The wrapper runtime (all.js / all.css / img / lib), embedded at build time.
static UIMEDIA: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../ui/media");
const WRAPPER_HTML: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui/wrapper.html"));
static WRAPPER_MEDIA_REV: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    let mut hash = blake3::Hasher::new();
    for name in ["all.js", "all.css"] {
        if let Some(file) = UIMEDIA.get_file(name) {
            hash.update(file.contents());
        }
    }
    hash.finalize().to_hex()[..16].to_owned()
});

// The compiler is a separate, lazily loaded worker. Its URL and the EVX
// verification records both follow the actual bytes embedded in this binary.
static EVX_COMPILER: &[u8] = include_bytes!("../../../tools/evx-compiler/evx-compiler.js.gz");

/// Digest of the bundled EVX compiler, including the SDK and optimizer.
pub fn evx_compiler_hash() -> &'static str {
    use sha2::Digest as _;
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| hex::encode(sha2::Sha256::digest(EVX_COMPILER)))
}

/// Authenticated node endpoint used by the separate native-messaging process.
pub const NMH_RESOLVE_PATH: &str = "/EpixNet-Internal/Resolve";
pub const NMH_STATUS_PATH: &str = "/EpixNet-Internal/NmhStatus";

/// One plugin's `/uimedia/*` contributions.
#[derive(Default, Clone)]
pub struct PluginMedia {
    /// Plugin name; empty for base (always-on) contributions.
    pub name: String,
    pub append_js: Vec<u8>,
    pub append_css: Vec<u8>,
    pub files: std::collections::HashMap<String, Vec<u8>>,
}

/// Plugins' contributions to `/uimedia/*`, kept per-plugin so a disabled plugin
/// can be excluded at request time (append_js/css concatenated onto the base
/// bundle, plus extra static files keyed by path under `/uimedia/`).
#[derive(Default, Clone)]
pub struct MediaBundle {
    pub plugins: Vec<PluginMedia>,
}

#[derive(Clone)]
struct Ctx {
    state: Arc<AppState>,
    addon_broker: addon_broker::AddonBroker,
    registry: Arc<CommandRegistry>,
    media: Arc<MediaBundle>,
    zip_exports: Arc<tokio::sync::Semaphore>,
    /// The BitTorrent streaming engine backing `/bt/stream`. Present only in a
    /// `bittorrent` build; the iOS binary has neither the field nor the route.
    #[cfg(feature = "bittorrent")]
    bt: Arc<epix_bt::Engine>,
}

/// The UI server.
pub struct UiServer {
    ctx: Ctx,
    /// A listener acquired by the node before it publishes its native-messaging
    /// endpoint metadata. Keeping the socket here closes the probe-then-bind
    /// race while preserving the existing `serve` API for other callers.
    bound_listener: Option<std::net::TcpListener>,
}

#[derive(Clone, Copy)]
struct BrowserProxy;

impl UiServer {
    pub fn new(state: Arc<AppState>) -> Self {
        Self::with_registry(state, CommandRegistry::with_defaults())
    }

    pub fn with_registry(state: Arc<AppState>, registry: CommandRegistry) -> Self {
        Self::with_registry_and_media(state, registry, MediaBundle::default())
    }

    /// Build the server with plugin-contributed `/uimedia` content.
    pub fn with_registry_and_media(
        state: Arc<AppState>,
        registry: CommandRegistry,
        media: MediaBundle,
    ) -> Self {
        // Streamed BT media is cached under <data-root>/bt-cache (a temp dir if
        // no data root is configured, e.g. in tests). Built once per server.
        #[cfg(feature = "bittorrent")]
        let bt = {
            let cache = state
                .data_root_path()
                .unwrap_or_else(std::env::temp_dir)
                .join("bt-cache");
            Arc::new(epix_bt::Engine::new(cache))
        };
        Self {
            ctx: Ctx {
                addon_broker: addon_broker::AddonBroker::new(state.clone()),
                state,
                registry: Arc::new(registry),
                media: Arc::new(media),
                zip_exports: Arc::new(tokio::sync::Semaphore::new(1)),
                #[cfg(feature = "bittorrent")]
                bt,
            },
            bound_listener: None,
        }
    }

    /// Retain an already-bound standard listener until the server future is
    /// driven. The listener must be nonblocking before `serve` converts it to a
    /// Tokio listener.
    pub fn with_bound_listener(mut self, listener: std::net::TcpListener) -> Self {
        self.bound_listener = Some(listener);
        self
    }

    /// Native launcher handle. Registration happens before any browser starts.
    pub fn addon_broker(&self) -> addon_broker::AddonBroker {
        self.ctx.addon_broker.clone()
    }

    /// Only the desktop profile's proxy listener gets this marker. A normal
    /// browser visiting the node's UI port can send the same Host and Origin.
    pub fn browser_router(&self) -> Router {
        self.router().layer(axum::Extension(BrowserProxy))
    }

    pub fn router(&self) -> Router {
        let router = Router::new()
            .route("/", get(health))
            .route("/EpixNet-Internal/Status", get(serve_status))
            .route("/EpixNet-Internal/Zip", get(xite_zip_http::download))
            .route(NMH_RESOLVE_PATH, axum::routing::post(serve_nmh_resolve))
            .route(NMH_STATUS_PATH, axum::routing::post(nmh_status::serve)
                .layer(axum::extract::DefaultBodyLimit::max(2048)))
            .route(addon_broker::PATH, axum::routing::post(addon_broker::serve)
                .layer(axum::extract::DefaultBodyLimit::max(addon_broker::MAX_REQUEST_BYTES)))
            .route("/EpixNet-Internal/Websocket", get(ws_upgrade))
            // The upload body is bounded per request by the size declared in
            // `bigfileUploadInit` (see `bigfile_upload`), not by the global
            // 2 MB default, so big files can actually be uploaded.
            .route(BIGFILE_UPLOAD_PATH, axum::routing::post(bigfile_upload)
                .layer(axum::extract::DefaultBodyLimit::disable()))
            .route("/uimedia/{*path}", get(serve_uimedia))
            .route("/Plugins", get(serve_plugins_page).post(serve_plugins_post))
            .route("/Config", get(serve_config_page).post(serve_config_post))
            .route("/Stats", get(serve_stats_page))
            .route("/StatsJson", get(serve_stats_json))
            // The Backup & Restore wizard. Mutations are POSTed (passwords and
            // destructive actions never ride a URL); the upload route gets its
            // own generous body limit (a xites backup can be gigabytes - the
            // global default is 2 MB) and streams to disk.
            .route(
                "/Backup",
                get(backup::serve_backup_page).post(backup::backup_post),
            )
            .route("/Backup/Download", axum::routing::post(backup::backup_download))
            .route(
                "/Backup/Upload",
                axum::routing::post(backup::backup_upload)
                    .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024 * 1024)),
            )
            // Trailing-slash variants would otherwise fall through to the
            // xite route ("/Stats/" -> serve_wrapper("Stats") -> 404).
            .route("/Plugins/", get(|| async { Redirect::permanent("/Plugins") }))
            .route("/Config/", get(|| async { Redirect::permanent("/Config") }))
            .route("/Stats/", get(|| async { Redirect::permanent("/Stats") }))
            .route("/Backup/", get(|| async { Redirect::permanent("/Backup") }))
            // The Epix Wallet web app for the mobile shells (see
            // AppState::wallet_ui_dir); 404s when nothing is staged.
            .route("/EpixWallet", get(|| async { Redirect::permanent("/EpixWallet/mobile.html") }))
            .route("/EpixWallet/", get(|| async { Redirect::permanent("/EpixWallet/mobile.html") }))
            .route("/EpixWallet/{*path}", get(serve_wallet))
            .route("/list/{*path}", get(serve_file_manager))
            .route("/EpixNet-Internal/Revert/{*path}", get(file_revert::confirm).post(file_revert::restore))
            // Browsers ask for /favicon.ico at the origin root.
            .route(
                "/favicon.ico",
                get(|| async { Redirect::permanent("/uimedia/img/favicon.ico") }),
            )
            // Cached wrapper metadata and browser probes may still request
            // touch icons at the origin root instead of the declared URL.
            .route(
                "/apple-touch-icon.png",
                get(|| async { Redirect::permanent("/uimedia/img/apple-touch-icon.png") }),
            )
            .route(
                "/apple-touch-icon-precomposed.png",
                get(|| async { Redirect::permanent("/uimedia/img/apple-touch-icon.png") }),
            )
            // EpixNet's /raw/<xite>/<path>: the file without the wrapper,
            // under the restrictive noscript CSP.
            .route("/raw/{address}/{*path}", get(serve_raw))
            // EpixNet's /add/<xite> confirmation flow maps onto this node's
            // on-demand design: navigating to a xite already resolves +
            // clones it (gated by NoNewSites), so /add is a redirect.
            .route("/add/{address}", get(redirect_add))
            .route("/add/{address}/", get(redirect_add))
            .route("/{address}", get(redirect_to_slash))
            .route("/{address}/", get(serve_wrapper))
            .route("/{address}/{*path}", get(serve_file));
        // Benchmark: a diagnostics page timing the node's hot paths.
        #[cfg(feature = "benchmark")]
        let router = router.route("/Benchmark", get(serve_benchmark));
        // BitTorrent streaming gateway: a xite's <video> points here with a
        // magnet, the node fetches + verifies pieces (through Tor when on) and
        // returns 206 ranges. Present only in a `bittorrent` build.
        #[cfg(feature = "bittorrent")]
        let router = router.route("/bt/stream", get(serve_bt_stream));
        // Tier 1 UI security (EpixNet's UiRequest.route entry checks): the
        // Host allowlist (DNS-rebinding protection), the OPTIONS preflight
        // answer, and the cross-origin request gate.
        let router = router.layer(axum::middleware::from_fn_with_state(
            self.ctx.clone(),
            security_gate,
        ));
        // UiPassword: mount the login/logout routes and the session gate.
        #[cfg(feature = "ui-password")]
        let router = router
            .route("/Login", get(serve_login).post(serve_login_post))
            .route("/Logout", get(serve_logout_confirm).post(serve_logout))
            .layer(axum::middleware::from_fn_with_state(
                self.ctx.clone(),
                ui_password_gate,
            ));
        // Reserved localhost content hosts must never reach node routes,
        // including the password form mounted above.
        router.layer(axum::middleware::from_fn_with_state(
            self.ctx.clone(),
            loopback_content::gate,
        )).with_state(self.ctx.clone())
    }

    pub async fn serve(mut self, addr: SocketAddr) -> std::io::Result<()> {
        let listener = match self.bound_listener.take() {
            Some(listener) => {
                listener.set_nonblocking(true)?;
                tokio::net::TcpListener::from_std(listener)?
            }
            None => tokio::net::TcpListener::bind(addr).await?,
        };
        self.serve_listener(listener).await
    }

    /// Serve on an already-bound listener. Callers that must guarantee the UI
    /// is reachable before they proceed (the mobile shells point a web view at
    /// it the moment boot returns) bind first and hand the listener over, so
    /// there is no window where the port is not yet listening.
    pub async fn serve_on(mut self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        if self.bound_listener.take().is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "UI server already owns a bound listener",
            ));
        }
        self.serve_listener(listener).await
    }

    async fn serve_listener(self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        let addr = listener.local_addr()?;
        // EpixNet enables the cross-origin gate by default only on a loopback
        // bind (a LAN/public bind is a deliberate multi-client deployment);
        // the `ui_check_cors` config key overrides either way.
        self.ctx.state.set_ui_loopback(addr.ip().is_loopback()).await;
        self.ctx.state.set_ui_port(addr.port()).await;
        // Wrap the router so a transparent-proxy request (Firefox routing a
        // `*.epix` host to us) is rewritten from host form to the path form the
        // routes already understand, BEFORE routing. `Router::layer` runs after
        // route matching, so the rewrite is a `map_request` around the whole
        // router served per-connection via `Shared`.
        let rewritten = tower::ServiceExt::<axum::extract::Request>::map_request(
            self.router(),
            rewrite_proxy_host,
        );
        let app = Router::new().fallback_service(rewritten);
        #[cfg(target_os = "ios")]
        let listener = {
            // Axum provides SocketAddr connect info for custom listeners via TapIo.
            use axum::serve::ListenerExt;
            ios_listener::IosListener::new(listener, self.ctx.state.listener_wake())?
                .tap_io(|stream| { let _ = stream.set_nodelay(true); })
        };
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    }

    /// Spawn the local admin socket at `path` (a Unix domain socket). Each
    /// connection is a trusted operator session: it takes one JSON
    /// `{"cmd":…,"params":…,"xite":…}` request per line and returns one JSON
    /// reply, dispatched through the full command registry with no gateway
    /// restrictions. Reachable only with filesystem access to the data dir (the
    /// socket is created mode 0600 and a reverse proxy never forwards it), so it
    /// is the sanctioned way to administer a locked-down node from the server.
    #[cfg(unix)]
    pub fn spawn_admin_socket(&self, path: std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            let _ = tokio::fs::remove_file(&path).await; // a stale socket from a crash
            let pointer = path.with_extension("sock.path");
            let (listener, path) = match tokio::net::UnixListener::bind(&path) {
                Ok(l) => {
                    let _ = tokio::fs::remove_file(&pointer).await;
                    (l, path)
                }
                Err(e) => {
                    // A data dir on a network share (SMB/NFS) cannot host a
                    // unix socket; without this fallback every live CLI
                    // command (siteCmd, live sitePublish) silently dies. Bind
                    // under a per-user directory instead and leave the actual
                    // path in admin.sock.path for the CLI to follow.
                    //
                    // This socket is full node admin, so it never goes in the
                    // shared system temp dir: the base is XDG_RUNTIME_DIR
                    // (per-user, 0700 by spec) or the user's home cache. On
                    // top of that the socket sits in a private 0700
                    // subdirectory whose ownership is proven, not assumed:
                    // set_permissions on a directory another user owns fails,
                    // so a squatted path is refused instead of bound next to.
                    use std::hash::{Hash, Hasher};
                    let base = std::env::var_os("XDG_RUNTIME_DIR")
                        .map(std::path::PathBuf::from)
                        .or_else(|| {
                            std::env::var_os("HOME")
                                .map(|h| std::path::PathBuf::from(h).join(".cache"))
                        });
                    let Some(base) = base else {
                        ctx.state
                            .log(
                                "WARNING",
                                format!(
                                    "admin socket {path:?}: {e}; no XDG_RUNTIME_DIR or HOME for a fallback"
                                ),
                            )
                            .await;
                        return;
                    };
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    path.hash(&mut h);
                    let dir = base.join(format!("epix-admin-{:016x}", h.finish()));
                    let _ = tokio::fs::create_dir_all(&base).await;
                    let _ = tokio::fs::DirBuilder::new().mode(0o700).create(&dir).await;
                    let meta = tokio::fs::symlink_metadata(&dir).await;
                    let owned = meta.map(|m| m.is_dir()).unwrap_or(false)
                        && tokio::fs::set_permissions(
                            &dir,
                            std::fs::Permissions::from_mode(0o700),
                        )
                        .await
                        .is_ok();
                    if !owned {
                        ctx.state
                            .log(
                                "WARNING",
                                format!(
                                    "admin socket {path:?}: {e}; fallback dir {dir:?} is not a directory this user owns"
                                ),
                            )
                            .await;
                        return;
                    }
                    let fb = dir.join("admin.sock");
                    let _ = tokio::fs::remove_file(&fb).await;
                    match tokio::net::UnixListener::bind(&fb) {
                        Ok(l) => {
                            let _ = tokio::fs::write(&pointer, fb.to_string_lossy().as_bytes()).await;
                            ctx.state
                                .log(
                                    "INFO",
                                    format!(
                                        "admin socket {path:?}: {e}; listening on {} instead",
                                        fb.display()
                                    ),
                                )
                                .await;
                            (l, fb)
                        }
                        Err(e2) => {
                            ctx.state
                                .log(
                                    "WARNING",
                                    format!("admin socket {path:?}: {e}; fallback {fb:?}: {e2}"),
                                )
                                .await;
                            return;
                        }
                    }
                }
            };
            let _ = tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await;
            ctx.state.log("INFO", format!("Admin socket at {}", path.display())).await;
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        tokio::spawn(handle_admin_conn(ctx.clone(), stream));
                    }
                    Err(_) => break,
                }
            }
        });
    }
}

/// One admin-socket connection: newline-delimited JSON requests, one reply each.
#[cfg(unix)]
async fn handle_admin_conn(ctx: Ctx, stream: tokio::net::UnixStream) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let reply = handle_admin_text(&ctx, line).await;
        if w.write_all(reply.as_bytes()).await.is_err() || w.write_all(b"\n").await.is_err() {
            break;
        }
    }
}

/// Dispatch one admin-socket request as a trusted session.
#[cfg(unix)]
async fn handle_admin_text(ctx: &Ctx, text: &str) -> String {
    let req: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => return json!({ "error": format!("bad json: {e}") }).to_string(),
    };
    let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or_default();
    if cmd.is_empty() {
        return json!({ "error": "missing cmd" }).to_string();
    }
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    // An unregistered command dispatches to `null` so a xite page mid-load
    // survives it. An operator typing at a socket wants the typo reported.
    if !ctx.registry.has(cmd) && cmd != "as" {
        return json!({ "error": format!("unknown command: {cmd}") }).to_string();
    }
    let xite = req.get("xite").and_then(|v| v.as_str()).map(str::to_string);
    let session = WsSession::new_trusted(ctx.state.clone(), xite);
    // A high id keeps the wrapper-elevation path happy too; `trusted` already
    // clears every gate.
    match ctx.registry.dispatch(&session, cmd, &params, i64::MAX).await {
        Ok(result) => json!({ "result": result }).to_string(),
        Err(e) => json!({ "error": e }).to_string(),
    }
}

/// The route-entry security checks, ported from EpixNet's `UiRequest.route`:
///
/// 1. **Host allowlist** (DNS-rebinding protection, `isHostAllowed`): a
///    request must carry a Host we recognize - an IP literal, `localhost`, a
///    `.epix` name (the transparent-proxy wildcard), or an operator-listed
///    `ui_host` config entry. A rebinding attacker's DNS name matches none.
/// 2. **OPTIONS preflight**: answered directly with the same headers EpixNet
///    sends (`Access-Control-Allow-Origin: null` + the allow-list), never
///    routed.
/// 3. **Cross-origin gate** (`isCrossOriginRequest`): blocks non-navigation
///    requests that are untraceable or from another origin, so a clearnet
///    page cannot probe which xites this node serves. Cross-xite reads are
///    allowed when the source xite holds the `Cors:<target>` permission.
async fn security_gate(
    State(ctx): State<Ctx>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let host_raw = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !host_allowed(&ctx, &host_raw).await {
        return (
            StatusCode::FORBIDDEN,
            format!(
                "Invalid host: {host_raw}
Add it to the ui_host config key, or access the UI                  by IP."
            ),
        )
            .into_response();
    }

    let proxied = req.extensions().get::<BrowserProxy>().is_some();
    if is_operator_path(req.uri().path()) {
        let gate = operator_origin_gate(&ctx, req.headers(), req.uri().path(), req.method(), &host_raw, proxied);
        if let Some(response) = gate.await {
            return response;
        }
    }

    if let Some(response) = content_host_node_route(&ctx, req.method(), req.uri().path(), &host_raw, proxied).await {
        return response;
    }

    if req.method() == axum::http::Method::OPTIONS {
        return (
            [
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "null".to_string()),
                (
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "Origin, X-Requested-With, Content-Type, Accept, Cookie, Range, Referer"
                        .to_string(),
                ),
                (header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true".to_string()),
            ],
            "",
        )
            .into_response();
    }

    // Unsafe methods must be same-origin, ALWAYS - this check is deliberately
    // not behind `ui_check_cors`, which defaults off for a non-loopback bind
    // and would leave a LAN-bound node with no protection at all.
    //
    // Browsers send `Origin` on every POST, including cross-origin form posts,
    // and a page cannot forge or suppress it. Checking it here covers every
    // mutating route (config, plugins, backup, logout) in one place, ahead of
    // the per-handler CSRF token - so a route that forgets its token check is
    // still not reachable from a hostile page.
    if !matches!(req.method(), &axum::http::Method::GET | &axum::http::Method::HEAD | &axum::http::Method::OPTIONS)
        && !unsafe_method_is_same_origin(req.headers(), req.uri().path(), &host_raw)
    {
        return (StatusCode::FORBIDDEN, "Cross-origin write blocked").into_response();
    }

    // The sandboxed inner frame (an opaque origin) sends `Origin: null` on
    // CORS requests and, in newer Gecko, no-cors subresource loads too.
    // Decide once whether it may read the file or only load it opaquely.
    // Only an authorised read gets `Access-Control-Allow-Origin: null`,
    // whether or not the gate itself is switched on.
    let null_read = if req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some("null") {
        Some(null_origin_read(&ctx, req.headers(), req.uri().path(), req.uri().query()).await)
    } else {
        None
    };

    if ctx.state.ui_check_cors().await
        && is_cross_origin_request(&ctx, req.headers(), req.uri().path(), &host_raw, null_read).await
    {
        return (StatusCode::FORBIDDEN, "Cross-origin request blocked").into_response();
    }

    let operator_page = is_operator_path(req.uri().path());
    let mut response = next.run(req).await;
    if null_read == Some(NullOriginRead::Authorised) {
        response.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, "null".parse().unwrap());
        response.headers_mut().insert(header::VARY, "Origin".parse().unwrap());
    }
    if operator_page {
        // Operator forms include the node-wide CSRF token and must never be
        // embedded as a script-readable frame in xite content.
        response.headers_mut().insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
        response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'".parse().unwrap());
        response.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    }
    response
}

fn is_operator_path(path: &str) -> bool {
    matches!(path, "/Config" | "/Config/") || path.starts_with(file_revert::PREFIX)
}

/// The query key a node page is opened with when a xite host hands the
/// navigation over to the node origin. The page's corner button then goes
/// back to the homepage on its own host ([`FIXBUTTON_RETURN_JS`]).
///
/// Its plain link is to the node origin's copy of the homepage. There the
/// node cannot tell which browser is asking, so a dashboard reached that way
/// has to warn about the browser's routing, also in Epix Browser with
/// everything set to private.
const PROXY_RETURN_KEY: &str = "home";

/// The value that goes with [`PROXY_RETURN_KEY`]: random, one per run. A
/// link someone else wrote must not carry it: it would point the button at
/// a xite host in a browser that has no way to reach one. So it is shown
/// only where such a writer cannot read it ([`shown_return_mark`]). It
/// guards nothing else. `None` without a random source: then no page
/// returns to a xite host.
fn proxy_return_mark() -> Option<&'static str> {
    static MARK: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    MARK.get_or_init(|| {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).ok().map(|()| hex::encode(bytes))
    })
    .as_deref()
}

/// The return mark, on a node that may show it: one whose UI only this
/// machine reaches. That is a loopback listener that is not a restricted
/// gateway and has no extra host names for a reverse proxy (`ui_host`).
/// Anywhere else a visitor could read the mark off a page and put it in a
/// link. Xite script cannot read it. It runs on a content host or on an
/// opaque origin: node pages are moved or refused there
/// ([`content_host_node_route`]), one served on any other host is
/// cross-origin to it with no CORS grant, and the redirect that carries the
/// mark leaves its origin.
async fn shown_return_mark(state: &AppState) -> Option<&'static str> {
    let published = state
        .config_get("ui_host")
        .await
        .is_some_and(|hosts| hosts.as_str().is_some_and(|hosts| !hosts.trim().is_empty()));
    if state.ui_is_loopback().await && !state.ui_restrict().await && !published {
        proxy_return_mark()
    } else {
        None
    }
}

/// Move a navigation from a xite host to the same node page on the node
/// origin, where xite script cannot read it.
///
/// `proxied`: the request came in on the browser profile's proxy listener
/// ([`UiServer::browser_router`]), so this browser does route xite hosts.
/// Only then does the page learn that it can go back to one. The node's own
/// port answers a xite Host from any browser.
async fn node_page_redirect(ctx: &Ctx, path: &str, proxied: bool) -> Response {
    let port = ctx.state.ui_port().await;
    let mark = if proxied { shown_return_mark(&ctx.state).await } else { None };
    let returns = mark.map(|mark| format!("?{PROXY_RETURN_KEY}={mark}")).unwrap_or_default();
    Redirect::temporary(&format!("http://127.0.0.1:{port}{path}{returns}")).into_response()
}

/// A same-origin xite request is not a node-operator request: proxy hosts have
/// their own origin. Move operator navigation to the node origin, and refuse
/// writes on xite hosts even when a caller knows the node's CSRF token.
async fn operator_origin_gate(
    ctx: &Ctx,
    headers: &header::HeaderMap,
    path: &str,
    method: &axum::http::Method,
    host: &str,
    proxied: bool,
) -> Option<Response> {
    if ctx.state.ui_restrict().await {
        return Some((StatusCode::FORBIDDEN, "Node controls are disabled on this gateway").into_response());
    }
    if is_proxy_host(strip_port(host)) {
        return Some(if !matches!(method, &axum::http::Method::GET | &axum::http::Method::HEAD) {
            (StatusCode::FORBIDDEN, "Open node controls on the node's own origin").into_response()
        } else if path.starts_with(file_revert::PREFIX) {
            Redirect::temporary(&format!("http://127.0.0.1:{}{path}", ctx.state.ui_port().await)).into_response()
        } else {
            node_page_redirect(ctx, "/Config", proxied).await
        });
    }
    // Always protect the token, even if general cross-xite CORS checks are off.
    // An opaque-origin page never reaches node controls (no null-origin read).
    is_cross_origin_request(ctx, headers, path, host, None).await
        .then(|| (StatusCode::FORBIDDEN, "Xite access to node controls blocked").into_response())
}

/// The node's global routes on a host-mode content host (`name.content.epix`).
///
/// That host is the xite page's own origin, and the page keeps
/// `allow-same-origin` there, so anything served on it is same-origin to xite
/// script: a `fetch()` reads the body, and a frame or popup the page opens
/// exposes its DOM. Global paths are not rewritten under the xite's path
/// ([`rewrite_proxy_host`]), so without this gate the plugin manager, the
/// backup wizard, the statistics and the file manager would all be the
/// page's to read and to drive, CSRF tokens included.
///
/// A content host therefore gets only what a page loads from its own origin:
/// static UI media, the Bigfile upload POST, the BitTorrent stream and the
/// xite export (the dashboard's "Save as .zip", which checks the page against
/// the xite it asks for). The
/// dashboard page links to the node's own pages, so a read of one of those
/// moves to the node origin, as `/Config` already does
/// ([`operator_origin_gate`], which keeps answering the operator paths).
/// Every other global route is refused, whatever token the caller holds.
/// `None`: not a content host, or not a global route.
async fn content_host_node_route(
    ctx: &Ctx,
    method: &axum::http::Method,
    path: &str,
    host: &str,
    proxied: bool,
) -> Option<Response> {
    content_host_xite(strip_port(host))?;
    if !is_global_path(path) || is_operator_path(path) {
        return None;
    }
    let read = matches!(method, &axum::http::Method::GET | &axum::http::Method::HEAD);
    if read
        && (path.starts_with("/uimedia/")
            || path == "/bt/stream"
            // The xite export authorises the page against the xite it names.
            || path == "/EpixNet-Internal/Zip"
            || matches!(path, "/favicon.ico" | "/apple-touch-icon.png" | "/apple-touch-icon-precomposed.png"))
    {
        return None;
    }
    if path == BIGFILE_UPLOAD_PATH && method == axum::http::Method::POST {
        return None;
    }
    if read && matches!(path, "/Plugins" | "/Plugins/" | "/Stats" | "/Stats/" | "/Backup" | "/Backup/") {
        // To the bare form: the node origin would redirect the slash form
        // once more, and that redirect drops the query.
        return Some(node_page_redirect(ctx, path.trim_end_matches('/'), proxied).await);
    }
    Some((StatusCode::FORBIDDEN, "Open node pages on the node's own origin").into_response())
}

/// Whether a state-changing request came from this node's own UI.
///
/// `Sec-Fetch-Xite` is the primary signal (a browser sets it itself and script
/// cannot override it); `Origin` is the fallback for clients that do not send
/// it. A request carrying neither is accepted only because non-browser clients
/// (the desktop shell's own fetches, curl, the admin socket) have no ambient
/// credentials to abuse - the browser-driven attack this blocks always carries
/// at least one of the two.
fn unsafe_method_is_same_origin(headers: &header::HeaderMap, path: &str, host: &str) -> bool {
    // The sandboxed inner frame is an opaque origin, so its one legitimate
    // write - the Bigfile upload POST - looks cross-site. That route is
    // authorised by its one-time `upload_nonce` (issued over the wrapper's
    // WebSocket to the page that asked), not by the origin; everything else
    // a null origin posts is refused like any other cross-site write.
    if path == BIGFILE_UPLOAD_PATH
        && headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some("null")
    {
        return true;
    }
    if let Some(xite) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        return xite == "same-origin" || xite == "none";
    }
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin) => url_is_same_host(origin, host),
        None => true,
    }
}

/// EpixNet's `isHostAllowed`. The `.epix` wildcard covers transparent-proxy
/// requests (the desktop browser routes every `*.epix` host to the node).
async fn host_allowed(ctx: &Ctx, host: &str) -> bool {
    if host.is_empty() {
        return true; // HTTP/1.0-style, nothing to rebind
    }
    let bare = strip_port(host);
    if bare == "localhost" || bare.parse::<std::net::IpAddr>().is_ok() {
        return true; // IPs are not affected by DNS rebinding
    }
    if is_proxy_host(bare) {
        return true; // *.epix names and bare epix1… addresses (proxy origins)
    }
    // Operator-listed extra hosts (reverse proxies etc.), one per line.
    ctx.state
        .config_get("ui_host")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case(bare))
}

/// `host:port` -> `host`, handling `[v6]:port` and bare `[v6]`.
fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
}

/// `POST /EpixNet-Internal/BigfileUpload?upload_nonce=…`, the one write a
/// xite page makes over HTTP.
const BIGFILE_UPLOAD_PATH: &str = "/EpixNet-Internal/BigfileUpload";
/// Room for a multipart upload's part headers and boundaries on top of the
/// declared file size.
const BIGFILE_MULTIPART_OVERHEAD: u64 = 64 * 1024;

/// Whether a request carrying `Origin: null` may read or opaquely load a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NullOriginRead {
    Authorised,
    OpaqueSubresource,
    Refused,
}

/// Decide a null-origin read. The sandboxed inner frame sends `Origin: null`
/// on every CORS-mode request: the XHR/fetch calls the frame library keys
/// with the xite's `ajax_key`, plus its module scripts and CSS fonts, which
/// carry no key. Any other opaque document (a sandboxed frame on some other
/// page) sends the very same header, so a null origin is authorised only by
///
/// 1. a valid `ajax_key`: it names the source xite, and the read passes when
///    the target is that xite or one it holds `Cors:<target>` for; or
/// 2. a request kind that executes or renders the file without exposing its
///    bytes to script (`Sec-Fetch-Dest: font` or `script`, set by the browser
///    and not forgeable), for the xite's own fonts and ES modules; or
/// 3. the Bigfile upload POST, authorised by its own one-time nonce.
///
/// Newer Gecko also sends `Origin: null` on no-cors subresource loads.
/// Browser-set script, style, image and media destinations may load xite
/// files this way, but receive no CORS grant to read the response bytes.
///
/// Everything else - a keyless fetch of a xite file, any node page - is
/// refused, so a foreign opaque page learns nothing it could not already.
async fn null_origin_read(
    ctx: &Ctx,
    headers: &header::HeaderMap,
    path: &str,
    query: Option<&str>,
) -> NullOriginRead {
    if path == BIGFILE_UPLOAD_PATH {
        return NullOriginRead::Authorised;
    }
    if is_public_ui_path(path) || is_backup_path(path) || is_operator_path(path) {
        return NullOriginRead::Refused;
    }
    let Some(target) = path.trim_start_matches('/').split('/').next().filter(|s| !s.is_empty()) else {
        return NullOriginRead::Refused;
    };
    // Only files. The wrapper route (`/{address}/`, directories) carries the
    // xite's secret keys and is for the chrome alone: a page reading its own
    // wrapper document with its ajax key would learn its wrapper key.
    let rest = path.trim_start_matches('/').split_once('/').map(|(_, r)| r).unwrap_or("");
    if rest.is_empty() || rest.ends_with('/') {
        return NullOriginRead::Refused;
    }
    let ajax_key = query
        .unwrap_or("")
        .split('&')
        .find_map(|kv| kv.strip_prefix("ajax_key="))
        .filter(|k| !k.is_empty());
    if let Some(key) = ajax_key {
        let Some(source) = ctx.state.xite_by_ajax_key(key).await else {
            return NullOriginRead::Refused;
        };
        let target = ctx.state.canonical_key(target).await;
        return if source == target || ctx.state.has_cors_permission(&source, &target).await {
            NullOriginRead::Authorised
        } else {
            NullOriginRead::Refused
        };
    }
    let mode = headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok());
    let dest = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok());
    if mode == Some("no-cors")
        && matches!(dest, Some("script" | "style" | "image" | "font" | "audio" | "video" | "track"))
    {
        return NullOriginRead::OpaqueSubresource;
    }
    if mode == Some("cors") && matches!(dest, Some("font") | Some("script")) {
        return NullOriginRead::Authorised;
    }
    NullOriginRead::Refused
}

/// EpixNet's `isCrossOriginRequest`, same decision order, extended for the
/// opaque-origin inner frame: it sends no `Referer` at all. Its loads arrive
/// with `Origin: null` (decided by `null_read`, see [`null_origin_read`]) or
/// as a no-cors request with neither header (`Sec-Fetch-Mode: no-cors`,
/// which cannot read the bytes it fetches - scripts, styles, images).
async fn is_cross_origin_request(
    ctx: &Ctx,
    headers: &header::HeaderMap,
    path: &str,
    host: &str,
    null_read: Option<NullOriginRead>,
) -> bool {
    // User navigation is always allowed.
    if headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()) == Some("navigate") {
        return false;
    }
    // /StatsJson is the public gateway stats endpoint: aggregate counters
    // only, never per-xite content. A gateway page fetches it cross-origin
    // through a reverse proxy that adds the CORS headers (the route itself
    // sends none, so the response stays unreadable to foreign pages hitting
    // the node directly). The Python gateway got the same effect by running
    // with the whole gate off (ui_ip_protect=off); exempting just this path
    // keeps the gate on for everything else.
    if path == "/StatsJson" {
        return false;
    }
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let referer = headers.get(header::REFERER).and_then(|v| v.to_str().ok());
    // A null origin is the sandboxed inner frame or some other opaque page;
    // it passes only for an authorised read or an opaque subresource load.
    if origin == Some("null") {
        return !matches!(null_read, Some(NullOriginRead::Authorised | NullOriginRead::OpaqueSubresource));
    }
    // Untraceable requests are blocked for xite paths (checked below for /) -
    // except the inner frame's own no-cors subresource loads, which carry no
    // Referer (opaque origin) and no Origin (no-cors) but a browser-set
    // `Sec-Fetch-Mode: no-cors`: a script, stylesheet or image the page runs
    // or renders without being able to read it. Node pages that hold secrets
    // (backup, operator forms) stay blocked regardless.
    if origin.is_none() && referer.is_none() && !is_public_ui_path(path) {
        let no_cors = headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()) == Some("no-cors")
            && headers.contains_key("sec-fetch-dest");
        if no_cors && !is_backup_path(path) && !is_operator_path(path) {
            return false;
        }
        return true;
    }
    // A foreign origin never reads xite content.
    if let Some(origin) = origin {
        if !url_is_same_host(origin, host) {
            return true;
        }
    }
    // Non-xite-specific routes carry nothing to probe.
    if is_public_ui_path(path) {
        return false;
    }
    let Some(target) = path.trim_start_matches('/').split('/').next().filter(|s| !s.is_empty())
    else {
        return false;
    };
    // Same-xite requests pass; cross-xite needs the Cors:<target> permission
    // on the source xite.
    let source = referer.and_then(|r| referer_xite(ctx, r, host));
    match source {
        Some(source) if source == target => false,
        Some(source) => {
            let source = ctx.state.canonical_key(&source).await;
            let target = ctx.state.canonical_key(target).await;
            source != target && !ctx.state.has_cors_permission(&source, &target).await
        }
        None => true,
    }
}

/// Routes that identify no xite (safe to answer regardless of referer).
/// Operator pages are protected because their forms include the node-wide CSRF token.
/// /Backup is deliberately NOT public even though it is a global path: its
/// responses hold the node's keys, so a xite's same-origin fetch() to it must
/// hit the full cross-origin gate (user navigation and the page's own form
/// posts still pass as `sec-fetch-mode: navigate`).
fn is_public_ui_path(path: &str) -> bool {
    (path == "/" || is_global_path(path)) && !is_backup_path(path) && !is_operator_path(path)
}

/// The Backup & Restore wizard's routes.
fn is_backup_path(path: &str) -> bool {
    path == "/Backup" || path.starts_with("/Backup/")
}

/// Whether `url`'s host equals the request `host` (both with ports ignored).
fn url_is_same_host(url: &str, host: &str) -> bool {
    let url_host = url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("");
    strip_port(url_host).eq_ignore_ascii_case(strip_port(host))
}

/// The xite a referer URL points at: the nested path segment if it is itself a
/// xite (`/epix1…/` or `/name.epix/`), else - in transparent-proxy mode - the
/// `.epix` host itself, else the first path segment.
fn referer_xite(_ctx: &Ctx, referer: &str, _host: &str) -> Option<String> {
    let after_scheme = referer
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    // Drop the query/fragment before splitting on '/': a client-routed xite's
    // referer carries its route in the query (`?Topic:…_user.epix/Some+Title`),
    // and that query can hold both a `.epix` and a `/`. Splitting the raw string
    // would read `index.html?Topic:…_user.epix` as the first path segment, treat
    // it as a `.epix` source xite, and 403 the xite's own stylesheet in proxy
    // (host) mode where the path is just `index.html?…`.
    let after_scheme = after_scheme
        .split(['?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let (ref_host, ref_path) = after_scheme.split_once('/').unwrap_or((after_scheme, ""));
    let ref_host = strip_port(ref_host);
    // A page on its content host (`talk.content.epix`) is the `talk.epix` xite.
    let content_xite = content_host_xite(ref_host);
    let ref_host = content_xite.as_deref().unwrap_or(ref_host);
    // A xite can be served nested under another xite's proxy host: clicking a
    // xite in the dashboard lands the iframe on `dashboard.epix/epix1talk…/`,
    // so that page's OWN resources carry a referer like
    // `dashboard.epix/epix1talk…/index.html`. The nested path segment is the
    // real source xite (a page loading its own files is same-origin), so it
    // wins over the host - mirroring the target routing in `rewrite_proxy_host`.
    // Without this the cross-origin gate reads the source as the host and
    // 403s the nested xite's stylesheet, scripts, and images.
    let first_seg = ref_path.split('/').next().unwrap_or("");
    if plausible_xite_ref(first_seg) {
        return Some(first_seg.to_string());
    }
    if is_proxy_host(ref_host) {
        return Some(ref_host.to_string());
    }
    ref_path.split('/').next().filter(|s| !s.is_empty()).map(str::to_string)
}

/// Global routes that are served the same regardless of Host (the UI chrome and
/// the wrapper runtime), so a `*.epix` proxy request to one of these is NOT
/// rewritten into a per-xite path.
fn is_global_path(path: &str) -> bool {
    path.starts_with("/uimedia/")
        || path.starts_with("/EpixNet-Internal/")
        // The BitTorrent stream gateway identifies no xite (the magnet is in the
        // query), so it can't be used to probe which xites this node serves;
        // treat it like the other global endpoints so a xite's own <video> can
        // reach it same-origin without tripping the cross-origin gate.
        || path.starts_with("/bt/")
        || path == "/Config"
        || path == "/Plugins"
        || path == "/Stats"
        || path == "/StatsJson"
        || path == "/Config/"
        || path == "/Plugins/"
        || path == "/Stats/"
        || is_backup_path(path)
        || path.starts_with("/list/")
        || path == "/Benchmark"
        || path == "/Login"
        || path == "/Logout"
        || path == "/favicon.ico"
        || path == "/apple-touch-icon.png"
        || path == "/apple-touch-icon-precomposed.png"
}

/// True if `host` (no port) is a transparent-proxy xite host - a `.epix` name
/// or a bare bech32 `epix1…` address Firefox routed to us - rather than the
/// loopback UI bind.
fn is_proxy_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    (host.ends_with(".epix") && !host.is_empty())
        || (host.starts_with("epix1") && host.len() > 20 && !host.contains('.'))
}

/// The reserved label under which a xite's CONTENT is served in host mode.
/// `talk.epix` is the wrapper's origin (the chrome the user trusts and sees
/// in the URL bar); `talk.content.epix` is the xite page's own origin, so the
/// page can keep `allow-same-origin` - storage, service workers, a real
/// origin of its own - without ever sharing the wrapper's. Names are single
/// labels, so a three-label host can never be a xite name, and the label
/// itself is refused as a name (`xite_domain_name`) so no xite can sit above
/// another's content hosts. See docs/wrapper-sandbox.md.
const CONTENT_HOST_LABEL: &str = "content";

/// Marks a request the proxy rewrite took from a content host, so handlers
/// know the xite page (not the wrapper) is the client. Stripped from incoming
/// requests like [`PROXY_REWRITE_MARKER`].
const CONTENT_HOST_MARKER: &str = "x-epix-content-host";

/// `talk.content.epix` -> `talk.epix`: the xite host a content host serves
/// for, or `None` when `host` is not a content host.
fn content_host_xite(host: &str) -> Option<String> {
    // Host names are matched without regard to case, like xite names.
    let host = host.to_ascii_lowercase();
    let suffix = format!(".{CONTENT_HOST_LABEL}.epix");
    let label = host.strip_suffix(suffix.as_str())?;
    (!label.is_empty() && !label.contains('.')).then(|| format!("{label}.epix"))
}

/// `talk.epix` (or a bare `epix1…` address) -> `talk.content.epix`.
fn content_host_for(xite_host: &str) -> String {
    let xite_host = xite_host.to_ascii_lowercase();
    let label = xite_host.strip_suffix(".epix").unwrap_or(&xite_host);
    format!("{label}.{CONTENT_HOST_LABEL}.epix")
}

/// True if a path segment plausibly references a xite we could fetch on
/// demand: a `.epix` name (xID) or a bech32 `epix1…` address.
fn plausible_xite_ref(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    s.ends_with(".epix") || (s.starts_with("epix1") && s.len() > 20)
}

/// The bare bech32 address when `host` is its dotted alias `<epix1…>.epix`,
/// else `None`. Browsers special-case dotless hosts (search fixup, proxy
/// bypass filters), so a bare address is always presented as this dotted alias
/// in URLs; checksum-validated, so a look-alike xID name never collapses.
fn address_alias(host: &str) -> Option<&str> {
    let (label, suffix) = host.rsplit_once('.')?;
    if !suffix.eq_ignore_ascii_case("epix") {
        return None;
    }
    (!label.contains('.') && epix_core::classify_label(label) == epix_core::LabelClass::Address)
        .then_some(label)
}

/// The dotted-alias origin for a xite reference: a bare `epix1…` address gains
/// the `.epix` suffix (so the browser treats it as a normal dotted host); a
/// name (or an already-dotted alias) passes through unchanged. Public so the
/// desktop browser applies the same rule to its homepage / start URL.
pub fn aliased_origin(xite_ref: &str) -> String {
    if epix_core::classify_label(xite_ref) == epix_core::LabelClass::Address {
        format!("{}.epix", xite_ref.to_ascii_lowercase())
    } else {
        xite_ref.to_string()
    }
}

/// An untrusted path segment may become an origin only when it names a
/// supported xite. Decoded URL delimiters must never enter the authority.
fn cross_xite_origin(xite_ref: &str) -> Option<String> {
    if epix_core::classify_label(xite_ref) == epix_core::LabelClass::Address {
        return Some(aliased_origin(xite_ref));
    }
    if address_alias(xite_ref).is_some() {
        return Some(xite_ref.to_ascii_lowercase());
    }
    let normalized = xite_ref.to_ascii_lowercase();
    state::xite_domain_name(&normalized).filter(|name| name == &normalized)
}

/// Rewrite a transparent-proxy request into the path form the router uses.
/// Marks a request whose path was prefixed by [`rewrite_proxy_host`]. Lets the
/// wrapper tell a rewritten `GET /` (serve it) apart from a URL that LITERALLY
/// carried its own host as a path segment (`dashboard.epix/dashboard.epix/`,
/// e.g. the Config page's path-form home link) - the latter redirects to the
/// clean origin. Stripped from incoming requests, so a client can't forge it
/// (forging would only suppress that cosmetic redirect anyway).
const PROXY_REWRITE_MARKER: &str = "x-epix-host-rewrite";

/// `Host: dashboard.epix` + `GET /index.html` (or absolute-form
/// `GET http://dashboard.epix/index.html`) becomes `GET /dashboard.epix/index.html`,
/// so the existing `/:address/*path` handlers serve it. The Host header is left
/// intact so [`serve_wrapper`] can tell it is host mode and emit host-relative
/// URLs. Non-`.epix` hosts and the global routes pass through unchanged.
///
/// Public so the desktop browser proxy (which serves the same router over TLS)
/// can apply the identical rewrite.
pub fn rewrite_proxy_host(mut req: axum::extract::Request) -> axum::extract::Request {
    req.headers_mut().remove(PROXY_REWRITE_MARKER);
    req.headers_mut().remove(CONTENT_HOST_MARKER);
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();
    if !is_proxy_host(&host) {
        return req;
    }
    let path = req.uri().path();
    if is_global_path(path) {
        return req;
    }
    // A path that already targets a xite (`/epix1…/` or `/name.epix/`, as the
    // dashboard's xite links do) routes as-is instead of being nested under
    // this host's path; the wrapper redirects such a document to the xite's
    // own origin.
    let first_seg = path.trim_start_matches('/').split('/').next().unwrap_or("");
    if plausible_xite_ref(first_seg) {
        return req;
    }
    // A content host (`talk.content.epix`) serves its xite's files: route it
    // under the xite's path, marked so the handlers never render the wrapper
    // there and never take a chrome-host request for one.
    let content_host = content_host_xite(&host);
    let xite_host = content_host.clone().unwrap_or_else(|| host.clone());
    let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let new_paq = format!("/{xite_host}{path}{query}");
    let mut parts = req.uri().clone().into_parts();
    parts.scheme = None;
    parts.authority = None;
    if let Ok(paq) = new_paq.parse() {
        parts.path_and_query = Some(paq);
        if let Ok(uri) = axum::http::Uri::from_parts(parts) {
            *req.uri_mut() = uri;
            req.headers_mut().insert(
                PROXY_REWRITE_MARKER,
                axum::http::HeaderValue::from_static("1"),
            );
            if content_host.is_some() {
                req.headers_mut().insert(
                    CONTENT_HOST_MARKER,
                    axum::http::HeaderValue::from_static("1"),
                );
            }
        }
    }
    req
}

/// The built-in plugins/features this node ships, for the Plugins page and
/// `serverInfo.plugins`. The always-on ones are listed unconditionally; the
/// feature-gated ones appear only when compiled in.
pub fn builtin_plugins() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut plugins = vec![
        "Cors",
        "PeerDb",
        "Notification",
        "FilePack",
        "UiFileManager",
        "AnnounceLocal",
        "AnnounceShare",
        "AnnounceBitTorrent",
        "NoNewSites",
        "ContentFilter",
        "MergerSite",
        "OptionalManager",
        "Newsfeed",
        "CryptMessage",
        "Chart",
        "Bigfile",
        "Stats",
        "UiConfig",
        "UiPluginManager",
        "UiBackup",
    ];
    #[cfg(feature = "ui-password")]
    plugins.push("UiPassword");
    #[cfg(feature = "multiuser")]
    plugins.push("Multiuser");
    #[cfg(feature = "benchmark")]
    plugins.push("Benchmark");
    plugins
}

/// Falls back to the liveness string only if no xite is served yet. A temporary
/// redirect (never cached) so it always tracks the current homepage.
async fn health(State(ctx): State<Ctx>) -> Response {
    if let Some(home) = ctx.state.homepage().await {
        return Redirect::temporary(&format!("/{home}/")).into_response();
    }
    "Epix UI server".into_response()
}

/// `GET /EpixNet-Internal/Status` - a small JSON status the browser's native
/// host polls to drive the wallet's Epix panel: whether the node is serving,
/// the Tor state (`tor_enabled`/`tor_status`) + our onion address, and the I2P
/// state (`i2p_enabled`/`i2p_status`) + our `.b32.i2p` address if published.
async fn status_body(state: &AppState) -> Value {
    let (tor_enabled, tor_status) = state.tor_status().await;
    let onion = state.onion_address().await;
    // I2P: the runtime keeps a status object (mode, phase, b32, tunnels, ...);
    // surface a concise view. `i2p_status` is the phase label ("Off",
    // "Starting…", "Ready", "Failed: …"), `i2p_mode` is
    // disable/embedded/external, and `i2p_enabled` is true once the router has
    // published our address (fully ready).
    let i2p = state.i2p_status().await;
    let i2p_phase = i2p.get("phase").and_then(|v| v.as_str()).unwrap_or("Off").to_string();
    let i2p_mode = i2p.get("mode").and_then(|v| v.as_str()).unwrap_or("disable").to_string();
    let i2p_address = state.i2p_address().await;
    let mesh_address = state.rns_address().await;
    let mesh_reliable_address = state.rns_reliable_address().await;
    // Live pool connections split by network, so the status page can show
    // how the node actually talks (clearnet vs Tor vs I2P), not just which
    // services are up.
    let conns = state.connection_stats().await;
    json!({
        "serving": true,
        "tor_enabled": tor_enabled,
        "tor_status": tor_status,
        "onion_address": onion,
        "i2p_enabled": i2p_address.is_some(),
        "i2p_status": i2p_phase,
        "i2p_mode": i2p_mode,
        "i2p_address": i2p_address,
        "mesh_enabled": mesh_address.is_some(),
        "mesh_address": mesh_address,
        "mesh_endpoints": {
            "legacy": mesh_address.as_ref().map(|address| format!("rns:{address}")),
            "reliable_v2": mesh_reliable_address.map(|address| format!("rns:{address}")),
        },
        "connections": {
            "total": conns.total,
            "in": conns.incoming,
            "clearnet": conns.clearnet,
            "onion": conns.onion,
            "i2p": conns.i2p,
            "mesh": conns.mesh,
        },
    })
}

async fn serve_status(State(ctx): State<Ctx>) -> Response {
    let body = status_body(&ctx.state).await;
    (
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "null".to_string()),
        ],
        body.to_string(),
    )
        .into_response()
}

#[derive(Deserialize)]
struct NmhResolveRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    mac: String,
}

fn signed_nmh_resolve_response(
    token: &str,
    request: &NmhResolveRequest,
    status: StatusCode,
    address: Option<&str>,
    error: Option<&str>,
) -> Response {
    let response_mac = match nmh_response_mac(
        token,
        &request.nonce,
        &request.name,
        status.as_u16(),
        address,
        error,
    ) {
        Ok(mac) => mac,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "native-messaging response authentication failed" })),
            )
                .into_response();
        }
    };
    let mut body = json!({
        "nonce": request.nonce,
        "mac": response_mac,
    });
    if let Some(address) = address {
        body["address"] = json!(address);
    }
    if let Some(error) = error {
        body["error"] = json!(error);
    }
    (status, Json(body)).into_response()
}

/// Resolve through the node-owned, finality-configured resolver. The native
/// host runs in another process and must not instantiate an unpinned resolver
/// of its own. A nonce-bound request MAC prevents a web page from using
/// loopback requests to leak names to the chain. The authenticated response
/// also lets the native host reject a process that has captured a stale port.
async fn serve_nmh_resolve(
    State(ctx): State<Ctx>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(request): Json<NmhResolveRequest>,
) -> Response {
    if !peer.ip().is_loopback() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "native-messaging endpoint is loopback-only" })),
        )
            .into_response();
    }
    let token = ctx.state.nmh_token();
    if !nmh_request_mac_valid(token, &request.nonce, &request.name, &request.mac) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "native-messaging authentication failed" })),
        )
            .into_response();
    }
    let name = request.name.trim();
    if name.is_empty() {
        return signed_nmh_resolve_response(
            token,
            &request,
            StatusCode::BAD_REQUEST,
            None,
            Some("resolve name is empty"),
        );
    }
    match ctx.state.resolve_on_demand(name).await {
        Some(resolved) => signed_nmh_resolve_response(
            token,
            &request,
            StatusCode::OK,
            Some(&resolved.address),
            None,
        ),
        None => signed_nmh_resolve_response(
            token,
            &request,
            StatusCode::BAD_GATEWAY,
            None,
            Some(&format!("could not resolve {name}")),
        ),
    }
}

/// `/{address}` → `/{address}/` (so a xite URL works without the trailing slash).
async fn redirect_to_slash(
    Path(address): Path<String>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Redirect {
    match query.as_deref().filter(|q| !q.is_empty()) {
        Some(q) => Redirect::permanent(&format!("/{address}/?{q}")),
        None => Redirect::permanent(&format!("/{address}/")),
    }
}

/// Assemble the wrapper scripts or styles on each request so changes to
/// enabled plugins take effect on reload.
async fn wrapper_bundle(ctx: &Ctx, path: &str) -> Option<Vec<u8>> {
    if !matches!(path, "all.js" | "all.css") {
        return None;
    }
    let mut body = UIMEDIA.get_file(path)?.contents().to_vec();
    for plugin in &ctx.media.plugins {
        if !plugin.name.is_empty() && !ctx.state.plugin_enabled(&plugin.name).await {
            continue;
        }
        let append = if path == "all.js" { &plugin.append_js } else { &plugin.append_css };
        if !append.is_empty() {
            body.push(b'\n');
            body.extend_from_slice(append);
        }
    }
    Some(body)
}

/// Serve `/uimedia/*` from the embedded wrapper runtime, with plugin
/// contributions: `all.js`/`all.css` get each plugin's client code appended,
/// and plugins can add extra files (e.g. the sidebar's `globe/*`).
async fn serve_uimedia(State(ctx): State<Ctx>, Path(path): Path<String>) -> Response {
    if path.starts_with("evx-compiler-") {
        if path != format!("evx-compiler-{}.js", evx_compiler_hash()) {
            return StatusCode::NOT_FOUND.into_response();
        }
        return ([
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CONTENT_ENCODING, "gzip"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'wasm-unsafe-eval'; connect-src 'none'"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "private, max-age=31536000, immutable"),
        ], EVX_COMPILER).into_response();
    }
    if path == "avatar-processor.html" {
        // Keep the decoder and its source together in one static, opaque
        // document. It never inherits the wrapper's origin or credentials.
        const PROCESSOR: &str = concat!(
            "<!doctype html><meta charset=utf-8><title>Avatar processor</title><script>",
            include_str!("../../../ui/media/lib/avatar-pica.min.js"),
            "\n</script><script>",
            include_str!("../../../ui/media/avatar-processor.js"),
            "\n</script>"
        );
        return ([
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; connect-src http: https:; img-src blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ], PROCESSOR).into_response();
    }
    let ct = content_type(&path);
    if let Some(body) = wrapper_bundle(&ctx, &path).await {
        return ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, "no-cache")], body).into_response();
    }
    // Plugin-provided static files (e.g. globe assets) - only for enabled plugins.
    for pm in &ctx.media.plugins {
        if let Some(bytes) = pm.files.get(&path) {
            if pm.name.is_empty() || ctx.state.plugin_enabled(&pm.name).await {
                return ([(header::CONTENT_TYPE, ct)], bytes.clone()).into_response();
            }
        }
    }
    match UIMEDIA.get_file(&path) {
        Some(file) => ([(header::CONTENT_TYPE, ct)], file.contents().to_vec()).into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

/// Serve the Epix Wallet web app from `<data_root>/wallet-ui`, where the
/// mobile shells stage their bundled wallet build (their WebViews cannot run
/// the WebExtension the desktop browser embeds, so the wallet runs as a
/// plain web app served from this loopback origin - see the wallet repo's
/// mobile.html). 404s when nothing is staged.
async fn serve_wallet(State(ctx): State<Ctx>, Path(path): Path<String>) -> Response {
    let Some(root) = ctx.state.wallet_ui_dir() else {
        return (StatusCode::NOT_FOUND, "no wallet staged").into_response();
    };
    // Plain relative components only - no traversal out of the staging dir.
    if path.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    match tokio::fs::read(root.join(&path)).await {
        Ok(body) => ([(header::CONTENT_TYPE, content_type(&path))], body).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

/// Serve the wrapper page for a xite (`GET /{address}/`).
/// The page shown in place of a blocked xite (ContentFilter).
fn blocklisted_html(address: &str, reason: &str) -> String {
    let reason_html = if reason.is_empty() {
        String::new()
    } else {
        format!("<p>Reason: {}</p>", html_escape(reason))
    };
    status_page_html(
        "Xite blocked",
        "This xite is blocked",
        &format!(
            "<p style='color:#ABABB5;overflow-wrap:anywhere'>{}</p>{}",
            html_escape(address),
            reason_html,
        ),
    )
}

/// The page shown when a locked-down node (NoNewSites) is asked for a xite it
/// does not already serve. Distinct from the block page: nothing is wrong with
/// the xite, this node just does not add new ones.
fn no_new_xites_html(requested: &str) -> String {
    status_page_html(
        "New xites disabled",
        "New xites are disabled",
        &format!(
            "<p style='color:#ABABB5;overflow-wrap:anywhere'>This node does not add new xites. \
             It only serves the ones it already has.</p>\
             <p style='color:#6B6B76;overflow-wrap:anywhere;font-size:13px'>{}</p>",
            html_escape(requested),
        ),
    )
}

/// The dark full-page shell shared by the standalone status pages (blocked /
/// new-xites-disabled): a centered heading with `body_html` (already-escaped
/// markup) beneath it.
fn status_page_html(title: &str, heading: &str, body_html: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>\
         <meta name='viewport' content='width=device-width, initial-scale=1'></head>\
         <body style='font-family:Inter,-apple-system,Segoe UI,Roboto,sans-serif;background:#09090A;color:#F6F6F9;text-align:center;margin:0;padding:15vh 24px 0'>\
         <h1 style='font-size:24px;font-weight:600'>{heading}</h1>{body_html}</body></html>"
    )
}

async fn serve_wrapper(
    State(ctx): State<Ctx>,
    Path(requested): Path<String>,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> Response {
    render_wrapper(ctx, requested, "index.html".to_string(), wrapper_request_path(&uri), raw_query, headers).await
}

/// The raw document path after its routing address. Axum's `Path` has already
/// decoded escapes; redirects must retain these bytes and explicit index files.
fn wrapper_request_path(uri: &axum::http::Uri) -> String {
    uri.path().splitn(3, '/').nth(2).unwrap_or_default().to_string()
}

/// The inner file a wrapper request points its iframe at, for a `/:address/path`
/// URL. A top-level navigation to a directory renders the wrapper with the
/// iframe pointed at that directory's `index.html` (this is how multi-page
/// xites like Git Epix navigate: `index/`, `myrepos/`). A bare `.html` file
/// wraps too, but ONLY for a top-level document navigation
/// (`top_level_document`, from `Sec-Fetch-Dest: document`): a deep link like
/// `/addr/videos.html` must get the wrapper - loading screen, websocket, nav
/// icon - while the same URL clicked INSIDE the iframe (no nonce either, the
/// query does not survive relative links) must stay raw or the frame nests a
/// second wrapper. Non-html files and nonce-less requests from clients that
/// send no Sec-Fetch-Dest (curl, old browsers) serve raw as before.
fn wrapper_inner_path(path: &str, top_level_document: bool) -> Option<String> {
    if path.is_empty() {
        Some("index.html".to_string())
    } else if path.ends_with('/') {
        Some(format!("{path}index.html"))
    } else if top_level_document && (path.ends_with(".html") || path.ends_with(".htm")) {
        Some(path.to_string())
    } else {
        None
    }
}

/// A document request for a frame (`Sec-Fetch-Dest: iframe` or `frame`).
fn framed_document(headers: &header::HeaderMap) -> bool {
    headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|dest| {
            dest.eq_ignore_ascii_case("iframe") || dest.eq_ignore_ascii_case("frame")
        })
}

/// The top-level URL of a framed wrapper request: the same path and query on
/// the same origin, root-relative, so the browser resolves it against the
/// frame's own URL. It comes from the request's own path only, never from a
/// parameter. `requested` must name a xite (no URL delimiter can hide in it)
/// and the rest of the path must not begin with a slash or backslash, which a
/// browser reads as the start of another host. `None`: no escape page.
fn framed_wrapper_target(
    proxy_mode: bool,
    requested: &str,
    requested_path: &str,
    raw_query: Option<&str>,
) -> Option<String> {
    if requested_path.starts_with(['/', '\\']) || requested_path.contains(|c: char| c.is_control())
    {
        return None;
    }
    let path = if proxy_mode {
        format!("/{requested_path}")
    } else {
        let plain = requested
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
        if !plain || cross_xite_origin(requested).is_none() {
            return None;
        }
        format!("/{requested}/{requested_path}")
    };
    let query = raw_query
        .map(strip_wrapper_nonce)
        .filter(|q| !q.is_empty())
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    Some(format!("{path}{query}"))
}

/// The answer to a framed wrapper request: a page with no content whose one
/// script sends the top window to `target`, a URL of this node built from
/// the request's own path ([`framed_wrapper_target`], or the node-origin URL
/// the loopback content gate picks for a page of another xite). It
/// carries no wrapper nonce, key or UI, so framing it shows nothing, and its
/// only effect is a top-level navigation to a URL of this node that any page
/// could open with a link. Xite frames allow top navigation; `replace` keeps
/// the framing page out of the history, so Back does not bounce. The wrapper
/// itself keeps `frame-ancestors 'none'`.
fn framed_wrapper_escape(target: &str) -> Response {
    use base64::Engine as _;
    use sha2::Digest as _;
    let script = format!(
        "try{{top.location.replace({})}}catch(e){{}}",
        script_json(&json!(target))
    );
    let hash =
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(script.as_bytes()));
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                format!("default-src 'none'; script-src 'sha256-{hash}'; base-uri 'none'; form-action 'none'"),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::VARY, "Sec-Fetch-Dest".to_string()),
            (header::REFERRER_POLICY, "same-origin".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        format!("<!doctype html><html><head><meta charset=\"utf-8\"><script>{script}</script></head><body></body></html>"),
    )
        .into_response()
}

/// A relative xite link on a path-form page resolves under its source address:
/// `/source.epix/target.epix/`. Host-form pages already route `target.epix/` to
/// that xite. Give browser navigations the same meaning in path mode, without
/// treating file requests or ordinary inner directories as xite links.
fn relative_xite_navigation(
    requested: &str,
    uri: &axum::http::Uri,
    headers: &header::HeaderMap,
    top_level_document: bool,
) -> Option<String> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    if is_proxy_host(strip_port(host))
        || cross_xite_origin(requested).is_none()
        || headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()) != Some("navigate")
        || !matches!(
            headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok()),
            None | Some("document" | "iframe" | "frame")
        )
    {
        return None;
    }
    // Split the encoded path, so a decoded slash cannot change the boundary
    // between the validated target and the suffix copied into the redirect.
    let inner = wrapper_request_path(uri);
    let (target, path) = inner.split_once('/').unwrap_or((&inner, ""));
    let target = cross_xite_origin(target)?;
    // Match the existing wrapper rules: iframe HTML file links stay within
    // their current wrapper, while root and directory links leave it.
    wrapper_inner_path(path, top_level_document)?;
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    Some(format!("/{target}/{path}{query}"))
}

async fn render_wrapper(
    ctx: Ctx,
    requested: String,
    inner_path: String,
    requested_path: String,
    raw_query: Option<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    // The Host without port; in transparent-proxy mode it equals the xite name.
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or(h).to_string())
        .unwrap_or_default();
    // In transparent-proxy (host) mode, a document whose URL literally carries
    // a xite path segment (the rewrite marker is absent - see
    // [`PROXY_REWRITE_MARKER`]) is sent to that xite's own origin instead of
    // serving nested under this host. Clicking a xite on the dashboard links
    // `/epix1talk…/`, which used to land on `https://dashboard.epix/epix1talk…/`:
    // a page whose wrapper was in path mode, so its home button resolved to
    // `dashboard.epix/dashboard.epix/`, and whose origin was the dashboard's.
    // The same rule collapses a literal self path - the Config page's path-form
    // home link lands on `dashboard.epix/dashboard.epix/` - to the clean origin.
    // Loopback (path) serving is untouched - the mobile shells and the node's
    // own UI address xites by path on one origin.
    if is_proxy_host(&host) && !headers.contains_key(PROXY_REWRITE_MARKER) {
        // Keep the exact encoded document path and query. Scheme-relative,
        // so http/https carries. A bare address becomes its dotted alias,
        // so the browser never navigates a single-label host.
        let Some(origin) = cross_xite_origin(&requested) else {
            return (StatusCode::BAD_REQUEST, "invalid xite navigation target").into_response();
        };
        let query = raw_query.as_deref().filter(|q| !q.is_empty()).map(|q| format!("?{q}")).unwrap_or_default();
        return Redirect::temporary(&format!("//{origin}/{requested_path}{query}")).into_response();
    }
    // The wrapper is chrome: it lives on the xite host only. A document
    // navigation that reached a content host (a `_top` link from inside the
    // page, a typed URL) lands back on the chrome host, same path and query.
    if headers.contains_key(CONTENT_HOST_MARKER) {
        let Some(origin) = cross_xite_origin(&requested) else {
            return (StatusCode::BAD_REQUEST, "invalid xite navigation target").into_response();
        };
        let query = raw_query.as_deref().filter(|q| !q.is_empty()).map(|q| format!("?{q}")).unwrap_or_default();
        return Redirect::temporary(&format!("//{origin}/{requested_path}{query}")).into_response();
    }
    let proxy_mode = host.eq_ignore_ascii_case(&requested);
    // The wrapper can never render inside a frame (frame-ancestors 'none').
    // A frame that navigates to a wrapper URL - an older xite start page
    // sending its own frame to another xite's page - would dead-end on the
    // browser's "Can't Open This Page". Send the top window to the same URL
    // instead, before any side effect of a wrapper render.
    if framed_document(&headers) {
        if let Some(target) = framed_wrapper_target(
            proxy_mode,
            &requested,
            &requested_path,
            raw_query.as_deref(),
        ) {
            return framed_wrapper_escape(&target);
        }
    }
    // Proxy hosts and the local loopback UI use a separate content origin per
    // xite. Shared LAN/gateway path access retains the opaque iframe sandbox.
    // The loopback host is selected below after resolving the canonical address.
    let site_file_server = if proxy_mode { format!("//{}", content_host_for(&host)) } else { String::new() };

    // Bootstrap endpoints belong to the node, never the publisher's iframe.
    // Retain all unrelated query bytes so client-side xite routing is unchanged.
    let (raw_query, bootstrap_peers) = sidebar_peer_query(raw_query.as_deref());

    // The path segment may be a `.epix` name (xID) or the bech32 address; the
    // node's identity for a xite is ALWAYS the bech32 address, so translate
    // once here and key everything below (state lookups, wrapper identity,
    // the WS session) by the address.
    let mut address = ctx.state.canonical_key(&requested).await;
    // ContentFilter: a blocked xite gets the block page before anything below
    // can register or clone it. A name resolved later is checked again below.
    if let Some(reason) = ctx.state.siteblock_reason(&address).await {
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            blocklisted_html(&address, &reason),
        )
            .into_response();
    }
    // The wrapper is chrome for a navigation. A subresource request naming a
    // xite this node does not have (an <img>, a no-cors fetch from any page)
    // is not the user asking for it, so it never registers or clones one.
    let subresource = headers
        .get("sec-fetch-mode")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|mode| !mode.eq_ignore_ascii_case("navigate"));
    if subresource && !ctx.state.has_xite(&address).await {
        return (StatusCode::NOT_FOUND, "unknown xite").into_response();
    }
    if !bootstrap_peers.is_empty() && !ctx.state.ui_restrict().await {
        // Shared links use the canonical address. Register before the resolver
        // starts so its first fetch can use the supplied peer, without relaxing
        // NoNewSites or enabling any transport.
        if !ctx.state.has_xite(&address).await && epix_core::Address::parse(&address).is_ok()
            && ctx.state.has_on_demand().await && !ctx.state.no_new_xites().await
        {
            if let Err(error) = ctx.state.register_for_download(&address).await {
                ctx.state.log("INFO", format!("Could not register shared xite: {error}")).await;
            }
        }
        ctx.state.import_sidebar_peers(&address, &bootstrap_peers).await;
    }
    let address_form = epix_core::classify_label(&requested) == epix_core::LabelClass::Address
        || address_alias(&requested).is_some();
    let mut loading = false;
    // Set when the name has no address yet: the wrapper is served in
    // resolving mode (no xite identity, no inner document, polls
    // resolveStatus and reloads itself once the name maps).
    let mut resolving_host = String::new();
    let ready = |state: &Arc<AppState>, addr: String| {
        let state = state.clone();
        async move {
            state.has_xite(&addr).await
                && state.content(&addr).await.is_some()
                && state.xite_file_exists(&addr, "index.html").await
                // index.html alone isn't ready: it downloads first, and the
                // core set (styles, scripts, chunks) may still be coming. Show
                // the loading screen; the iframe's document request waits on
                // the same condition, so the two dismiss together.
                && !state.html_doc_gated(&addr).await
        }
    };
    if !ready(&ctx.state, address.clone()).await {
        // On-demand: resolve + clone in the background and serve the wrapper
        // with the loading screen immediately (EpixNet's flow: the wrapper's
        // inner file request blocks per file until it lands). The entry
        // registers (empty) as soon as the clone starts, so "loading" means
        // not-ready, not not-registered. Works for `.epix` names and raw
        // addresses, in path and proxy mode alike.
        if !plausible_xite_ref(&requested) || !ctx.state.has_on_demand().await {
            return (StatusCode::NOT_FOUND, "unknown xite").into_response();
        }
        // NoNewSites: a locked node still resolves an xID and serves (and
        // resumes) a xite it already has, but a brand-new one gets a clear page
        // instead of an endless loading screen. Resolve first (chain allowed),
        // so following an xID to an already-served xite still works.
        if ctx.state.no_new_xites().await {
            let key = ctx.state.resolve_for_serving(&requested).await;
            if !ctx.state.has_xite(&key).await {
                return (
                    StatusCode::FORBIDDEN,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    no_new_xites_html(&requested),
                )
                    .into_response();
            }
            address = key;
        }
        let ensure = {
            let state = ctx.state.clone();
            let target = requested.clone();
            tokio::spawn(async move {
                state.ensure_xite(&target).await;
            })
        };
        // A name resolves quickly (cache hit, one fast chain query) while the
        // clone continues in the background: give that a moment so the page
        // lands on the address-keyed loading screen directly (the WS session
        // and its events key off the bech32 identity). The instant the node
        // reports it is waiting on something outside its control - the
        // network, the name registry, Tor - stop waiting and serve the
        // resolving screen instead: it explains the wait, shows progress, and
        // reloads itself the moment the name lands.
        if !address_form {
            for _ in 0..20 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let key = ctx.state.canonical_key(&requested).await;
                if key != requested {
                    address = key;
                    break;
                }
                if let Some(status) = ctx.state.resolve_status(&requested).await {
                    if matches!(
                        status.state.as_str(),
                        "waiting_network" | "establishing_trust" | "failed"
                    ) {
                        break;
                    }
                }
                if ensure.is_finished() {
                    break;
                }
            }
            if address == requested {
                // Re-check once: the resolve may have landed just as the loop
                // exited.
                let key = ctx.state.canonical_key(&requested).await;
                if key == requested {
                    // A mistyped/forged address shape gets a clear message: it
                    // was refused by policy, not "not found" on the chain, and
                    // retrying can never fix a bad checksum.
                    if matches!(
                        epix_core::classify_label(requested.rsplit_once('.')
                            .filter(|(_, suffix)| suffix.eq_ignore_ascii_case("epix"))
                            .map_or(requested.as_str(), |(label, _)| label)),
                        epix_core::LabelClass::AddressShaped
                    ) {
                        return (
                            StatusCode::NOT_FOUND,
                            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                            status_page_html(
                                "Mistyped address",
                                "This looks like a mistyped address",
                                &format!(
                                    "<p style='color:#ABABB5;overflow-wrap:anywhere'>{} \
                                     looks like an epix1 address, but its checksum does \
                                     not match, so it will not be resolved as a name.</p>",
                                    html_escape(&requested),
                                ),
                            ),
                        )
                            .into_response();
                    }
                    // Not resolved yet, for whatever reason the node reports
                    // (no network, trust still establishing, a name server
                    // that did not answer, or not registered): the wrapper in
                    // resolving mode shows it and keeps polling.
                    resolving_host = requested.clone();
                } else {
                    address = key;
                }
            }
        }
        loading = !resolving_host.is_empty() || !ready(&ctx.state, address.clone()).await;
    }
    // Trust this Host as a WebSocket origin (the wrapper's own page will open
    // the WS from it).
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        ctx.state.allow_ws_origin(host);
    }
    // ContentFilter: a blocked xite is not served - show the block page instead.
    if let Some(reason) = ctx.state.siteblock_reason(&address).await {
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            blocklisted_html(&address, &reason),
        )
            .into_response();
    }
    // Reverse lookup is independent of address discovery, including before
    // content.json arrives. Only a verified name-to-this-address binding may
    // change the visible origin; saved display metadata is not proof.
    if address_form {
        ctx.state.request_xite_domain(&address).await;
        if let Some(domain) = ctx.state.verified_xite_domain(&address).await {
            let query = raw_query.as_deref().filter(|q| !q.is_empty())
                .map(|q| format!("?{q}")).unwrap_or_default();
            let target = if proxy_mode {
                format!("//{domain}/{requested_path}{query}")
            } else {
                format!("/{domain}/{requested_path}{query}")
            };
            return Redirect::temporary(&target).into_response();
        }
    }
    let content = ctx.state.content(&address).await;
    let title = content
        .as_ref()
        .and_then(|c| c.get("title"))
        .and_then(|t| t.as_str())
        .filter(|t| !t.trim().is_empty())
        .unwrap_or(&requested)
        .to_string();
    // A xite's content.json can opt into strict postMessage nonce checks
    // (EpixNet honors this flag; the wrapper then requires the wrapper_nonce
    // on every inner message instead of running the opener test).
    let nonce_security = content
        .as_ref()
        .and_then(|c| c.get("postmessage_nonce_security"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // One-time nonce released on the inner file request.
    let nonce = ctx.state.issue_wrapper_nonce();
    // Forward the request's query string into the iframe src so client-routed
    // xites keep working: EpixTalk links use `<base target="_top">`, the top
    // window lands on `/{address}/?Topic:...`, and the inner page reads the
    // query on boot to route. Without this the inner page always reloads at
    // its default view.
    let query_string = match raw_query.as_deref().filter(|q| !q.is_empty()) {
        Some(q) => format!("?{q}&wrapper_nonce={nonce}"),
        None => format!("?wrapper_nonce={nonce}"),
    };
    // The xite's real permissions (empty until the user grants one). This is
    // only the wrapper's initial value; the authoritative list arrives over the
    // WebSocket via siteInfo.
    let permissions = ctx.state.xite_permissions(&address).await;

    // The corner home button returns to the node's homepage (the launch xite,
    // e.g. dashboard.epix), not the xite being viewed. In transparent-proxy
    // (host) mode a named homepage links as a host (`//dashboard.epix`) so the
    // browser lands on its clean origin; an address links by path, which the
    // proxy rewrite routes as-is. File URLs stay relative to the current xite.
    let node_home = ctx.state.homepage().await.unwrap_or_else(|| requested.clone());
    let local_content_server = if proxy_mode {
        None
    } else {
        let authority = headers.get(header::HOST).and_then(|value| value.to_str().ok()).unwrap_or("");
        loopback_content::iframe_server(&ctx, authority, &address).await
    };
    let isolated_content = proxy_mode || local_content_server.is_some();
    let site_file_server = local_content_server.unwrap_or(site_file_server);
    let (homepage, file_url) = if proxy_mode {
        // Host mode always links the homepage as a dotted origin - a name
        // as-is, a bare address via its `<addr>.epix` alias - so the browser
        // lands on a clean origin without a path-form redirect hop.
        let home = format!("//{}", aliased_origin(&node_home));
        (home, format!("/{inner_path}"))
    } else if isolated_content {
        (format!("/{node_home}"), format!("/{inner_path}"))
    } else {
        (format!("/{node_home}"), format!("/{requested}/{inner_path}"))
    };

    // In resolving mode the wrapper has no xite identity yet: its WebSocket
    // binds to nothing, it loads no inner document, and it polls resolveStatus
    // until the name maps. The home button is pointless on the homepage's own
    // loading screen (it reloads the same page), so the wrapper hides it there.
    let resolving = !resolving_host.is_empty();
    let wrapper_identity = if resolving { String::new() } else { address.clone() };
    let file_url = if resolving { "about:blank".to_string() } else { file_url };
    // A blank frame loads from no content host.
    let site_file_server = if resolving { String::new() } else { site_file_server };
    let is_homepage = node_home == requested || node_home == address;

    // The xite's secret wrapper/AJAX keys (EpixNet's `site.settings`): the
    // wrapper opens its WebSocket with `wrapper_key`, which is what makes that
    // socket the trusted chrome for this address; `ajax_key` is handed to the
    // inner page (`wrapperGetAjaxKey`) so its opaque-origin fetches of its own
    // files pass the cross-origin gate. Neither is ever in `siteInfo`.
    let (wrapper_key, ajax_key) = if resolving {
        (String::new(), String::new())
    } else {
        ctx.state.wrapper_keys(&address).await
    };
    // Separate proxy/loopback content hosts allow a real origin without the
    // wrapper's authority. Shared LAN/gateway paths retain the opaque origin
    // unless the user explicitly grants the existing NOSANDBOX permission.
    // Delegate screen wake lock to the frame's source when it has an origin.
    // Gecko requires `*` for this feature when the frame's origin is opaque.
    let (sandbox_permissions, wake_lock_allowlist) = if isolated_content || permissions.iter().any(|p| p == "NOSANDBOX") {
        ("allow-same-origin", "'src'")
    } else {
        ("", "*")
    };
    // Grants are impossible on a public gateway (the node refuses them from
    // every visitor); the wrapper skips the dead-end prompt when it knows.
    let ui_restrict = ctx.state.ui_restrict().await;
    let themeclass = ctx.state.theme_class().await;
    // The wrapper also needs this root when content.json arrives over the
    // WebSocket. The iframe may be served from a separate content host.
    let xite_root = if proxy_mode { "/".to_string() } else { format!("/{requested}/") };
    // Wrapper page hints from the root content.json (UiRequest parity):
    // `background-color` (with a per-theme variant) styles the page behind
    // the iframe, `viewport` and `favicon` become head tags.
    let (meta_tags, body_style) = {
        let mut meta = String::new();
        let mut style = String::new();
        if let Some(content) = ctx.state.content(&address).await {
            // Empty authoring placeholders leave the wrapper defaults intact.
            let hint = |key: &str| content.get(key).and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty());
            let theme = themeclass.trim_start_matches("theme-");
            let themed_key = format!("background-color-{theme}");
            let background = hint(&themed_key).and_then(wrapper_background_color)
                .or_else(|| hint("background-color").and_then(wrapper_background_color));
            if let Some(color) = background {
                style.push_str(&format!("background-color: {};", html_escape(color)));
            }
            if let Some(viewport) = hint("viewport") {
                meta.push_str(&format!(
                    "<meta name=\"viewport\" id=\"viewport\" content=\"{}\">",
                    html_escape(viewport)
                ));
            }
            if let Some(favicon) = hint("favicon") {
                meta.push_str(&format!(
                    "<link rel=\"icon\" href=\"{}{}\">",
                    html_escape(&xite_root),
                    html_escape(favicon)
                ));
            }
        }
        (meta, style)
    };
    let vars: Vec<(&str, String)> = vec![
        ("title", html_escape(&title)),
        ("file_manager_view", String::new()),
        ("meta_tags", meta_tags),
        ("body_style", body_style),
        ("themeclass", html_escape(&themeclass)),
        ("homepage", html_escape(&homepage)),
        ("xite_root", script_string(&xite_root)),
        ("site_file_server", script_string(&site_file_server)),
        ("file_url", script_string(&file_url)),
        ("file_inner_path", script_string(&inner_path)),
        ("query_string", script_string(&query_string)),
        ("address", script_string(&wrapper_identity)),
        ("wrapper_nonce", nonce),
        ("wrapper_key", wrapper_key),
        ("ajax_key", ajax_key),
        ("postmessage_nonce_security", nonce_security.to_string()),
        ("permissions", script_json(&json!(permissions))),
        ("show_loadingscreen", if loading { "true" } else { "false" }.into()),
        ("resolving_host", script_string(&resolving_host)),
        ("is_homepage", if is_homepage { "true" } else { "false" }.into()),
        ("sandbox_permissions", sandbox_permissions.into()),
        ("wake_lock_allowlist", wake_lock_allowlist.into()),
        ("ui_restrict", if ui_restrict { "true" } else { "false" }.into()),
    ];
    wrapper_response(&ctx, vars).await
}

async fn wrapper_response(ctx: &Ctx, mut vars: Vec<(&str, String)>) -> Response {
    let script_nonce = ctx.state.issue_wrapper_nonce();
    vars.extend([
        ("script_nonce", script_nonce.clone()),
        ("rev", WRAPPER_MEDIA_REV.clone()),
        ("evx_compiler", evx_compiler_hash().into()),
        ("xid_xite_address", crate::state::XID_XITE_ADDRESS.into()),
        ("server_url", String::new()),
        ("lang", html_escape(&ctx.state.ui_language().await)),
    ]);
    let mut html = render(WRAPPER_HTML, &vars);
    // NoNewSites gateway: every page carries the read-only banner.
    if ctx.state.no_new_xites().await {
        html = inject_gateway_banner(html);
    }
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (header::CONTENT_SECURITY_POLICY, wrapper_csp(&script_nonce)),
            (header::X_FRAME_OPTIONS, "DENY".to_string()),
            (header::REFERRER_POLICY, "same-origin".to_string()),
            (header::CACHE_CONTROL, "no-cache, no-store, private, must-revalidate, max-age=0".to_string()),
        ],
        html,
    )
        .into_response()
}

/// `POST /Plugins` - apply staged toggles (`<name>=on|off`), or flip a single
/// plugin (`toggle=<name>`, the no-JS fallback). Takes effect on the next page
/// load, no restart.
///
/// POST-only for the same reason as [`serve_config_post`]: as a GET, any page
/// could have navigated a hidden iframe at `/Plugins?save=1&UiConfig=off` and
/// silently disabled this node's plugins, including the security-relevant ones.
async fn serve_plugins_post(
    State(ctx): State<Ctx>,
    axum::extract::Form(q): axum::extract::Form<std::collections::HashMap<String, String>>,
) -> Response {
    if !ctx.state.plugin_enabled("UiPluginManager").await {
        return (StatusCode::FORBIDDEN, "The plugin manager is disabled on this node")
            .into_response();
    }
    if !q.get("csrf").is_some_and(|t| ctx.state.ui_csrf_valid(t)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    if let Some(name) = q.get("toggle") {
        let enabled = ctx.state.plugin_enabled(name).await;
        ctx.state.set_plugin_enabled(name, !enabled).await;
        return Redirect::to("/Plugins").into_response();
    }
    let known = ctx.state.plugin_states().await;
    for (name, val) in &q {
        if known.iter().any(|(n, _, _)| n == name) {
            ctx.state.set_plugin_enabled(name, val == "on").await;
        }
    }
    Redirect::to("/Plugins").into_response()
}

/// `GET /Plugins` - render the plugin manager page. Read-only: every toggle
/// goes through [`serve_plugins_post`].
async fn serve_plugins_page(State(ctx): State<Ctx>) -> Response {
    // Turning UiPluginManager off removes the page, not just its dashboard
    // link: navigating straight to /Plugins is refused, so the only way back
    // is server-side.
    if !ctx.state.plugin_enabled("UiPluginManager").await {
        return (StatusCode::FORBIDDEN, "The plugin manager is disabled on this node")
            .into_response();
    }
    let states = ctx.state.plugin_states().await;
    let homepage = ctx.state.homepage().await.unwrap_or_default();
    let theme = ctx.state.theme_class().await;
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        render_plugins_page(&states, PageHome::of(&ctx.state, &homepage).await, &theme, ctx.state.ui_csrf_token()),
    )
        .into_response()
}

/// A short description for a known built-in plugin/feature.
fn plugin_description(name: &str) -> &'static str {
    match name {
        "Sidebar" => "Slide-out xite info panel with peers, transfer stats, and the world globe.",
        "Stats" => "Network stats charts and the peer world map on the dashboard.",
        "UiPluginManager" => "This plugin manager page.",
        "UiConfig" => "The node configuration page.",
        "UiBackup" => "The Backup & Restore wizard for keys, settings, and xites.",
        "Cors" => "Cross-xite file access via a Cors:<address> permission grant.",
        "PeerDb" => "Remembers known peers across restarts.",
        "Notification" => "Per-xite notification subscriptions, muting, and counts.",
        "FilePack" => "Serves files from inside .tar.gz / .zip archives.",
        "UiFileManager" => "Browse a xite's files from the dashboard.",
        "AnnounceLocal" => "Finds peers on the local network over UDP broadcast.",
        "AnnounceShare" => "Remembers working trackers and reuses them across restarts.",
        "Beacon" => "Announcer discovery: starts from the built-in bootstrap list, learns working announcers from peers, shares yours back, and keeps the set healthy. Can also follow a list published on a xite (trackers_xite) - and maintains that list automatically when this node owns the xite.",
        "AnnounceBitTorrent" => "Announces to HTTP(S) and UDP BitTorrent trackers.",
        "NoNewSites" => "Locks the node's xite set: blocks adding and deleting xites.",
        "ContentFilter" => "Mute authors and block xites (enforced on serve + db).",
        "MergerSite" => "Aggregates merged xites into one database.",
        "OptionalManager" => "Manages optional (on-demand) files and the size limit.",
        "Newsfeed" => "Cross-xite news feed from followed xites.",
        "CryptMessage" => "ECIES encrypt/decrypt, AES, and ECDSA sign/verify for xites.",
        "Chart" => "Collects the time-series data behind the Stats charts.",
        "Bigfile" => "Piecewise download of large files with piecefield exchange.",
        "UiPassword" => "Password-protects the whole UI with a login gate.",
        "Multiuser" => "Multiple master-seed identities with login/switch.",
        "Benchmark" => "A /Benchmark page timing the node's crypto/hash/pack hot paths.",
        _ => "Built-in plugin.",
    }
}

/// Render the plugin manager page (sliding toggle switches, one row per
/// plugin). With JS a click only stages the change and a floating save bar
/// applies them together; the link href (`/Plugins?toggle=…`) stays as the
/// no-JS fallback where each click applies directly.
fn render_plugins_page(
    states: &[(String, bool, bool)],
    home: PageHome<'_>,
    theme: &str,
    csrf: &str,
) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let mut rows = String::new();
    for (name, enabled, default_enabled) in states {
        let checked = if *enabled { "checked" } else { "" };
        let default_txt = if *default_enabled { "enabled" } else { "disabled" };
        // Each toggle is its own POST form (the no-JS path); the page script
        // intercepts the click and stages the change instead. It used to be a
        // plain link, which meant any page could flip a plugin off by pointing
        // an iframe at it.
        rows.push_str(&format!(
            "<div class='plugin' data-name='{name}' data-enabled='{on}'>\
               <div class='title'><h3>{name}</h3>\
                 <div class='description'>{descr} <span class='default'>(default: {default_txt})</span></div></div>\
               <form method='post' action='/Plugins' class='inline-form'>\
                 <input type='hidden' name='csrf' value='{csrf}'>\
                 <input type='hidden' name='toggle' value='{name}'>\
                 <button class='value value-right checkbox {checked}' type='submit' \
                    title='Toggle {name}'><div class='checkbox-skin'></div></button>\
               </form>\
             </div>",
            name = esc(name),
            on = if *enabled { "1" } else { "0" },
            descr = esc(plugin_description(name)),
            csrf = esc(csrf),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<div class='description'>No plugins loaded.</div>");
    }
    let body = format!(
        "<div class='plugins' id='plugins-root' data-csrf='{csrf}'>{rows}</div>\
         <div class='bottom bottom-save' id='bottom-save'>\
           <div class='bottom-content'>\
             <div class='title'><span><span id='save-count'>0</span> <span id='save-what'>plugins</span> changed</span></div>\
             <a class='button button-submit' id='save-btn' href='#save'>Save changes</a>\
           </div>\
         </div>{PLUGINS_PAGE_JS}",
        csrf = esc(csrf),
    );
    page_shell("Plugins", "Plugins", "", &body, home, theme)
}

/// Client script for the plugin manager: stage toggle clicks, show the
/// floating save bar with the changed count, apply staged changes together
/// via `/Plugins?save=1`.
const PLUGINS_PAGE_JS: &str = "<script>(function(){\
var changed={};\
var rows=Array.prototype.slice.call(document.querySelectorAll('.plugin[data-name]'));\
function apply(){\
var n=Object.keys(changed).length;\
document.getElementById('save-count').textContent=n;\
document.getElementById('save-what').textContent=n===1?'plugin':'plugins';\
document.getElementById('bottom-save').classList.toggle('visible',n>0);\
}\
rows.forEach(function(row){\
var a=row.querySelector('button.checkbox');if(!a)return;\
a.addEventListener('click',function(e){\
e.preventDefault();\
a.classList.toggle('checked');\
var name=row.getAttribute('data-name');\
var initial=row.getAttribute('data-enabled')==='1';\
var now=a.classList.contains('checked');\
if(now===initial){delete changed[name];}else{changed[name]=now;}\
apply();\
});\
});\
document.getElementById('save-btn').addEventListener('click',function(e){\
e.preventDefault();\
var keys=Object.keys(changed);if(!keys.length)return;\
var f=document.createElement('form');\
f.method='post';f.action='/Plugins';\
function add(n,v){var i=document.createElement('input');i.type='hidden';i.name=n;i.value=v;f.appendChild(i);}\
add('csrf',document.getElementById('plugins-root').getAttribute('data-csrf'));\
keys.forEach(function(k){add(k,changed[k]?'on':'off');});\
document.body.appendChild(f);f.submit();\
});\
})();</script>";

/// `POST /Config` - persist changed keys (via configSet), or run an action
/// button, then redirect back.
///
/// This is POST-only on purpose. It used to be `GET /Config?save=1&...`, which
/// any page on the internet could trigger by navigating a hidden iframe at the
/// node: that let a hostile page turn Tor off (deanonymizing a Tor-Always
/// node), move the data directory, or restart the node in a loop, with no
/// interaction beyond visiting the page. A GET is now inert, and the write
/// needs both a same-origin request (checked in [`security_gate`]) and this
/// run's CSRF token, which a foreign page cannot read.
async fn serve_config_post(
    State(ctx): State<Ctx>,
    axum::extract::Form(params): axum::extract::Form<std::collections::HashMap<String, String>>,
) -> Response {
    if !ctx.state.plugin_enabled("UiConfig").await {
        return (StatusCode::FORBIDDEN, "The configuration page is disabled on this node")
            .into_response();
    }
    if !params.get("csrf").is_some_and(|t| ctx.state.ui_csrf_valid(t)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    // An action button (e.g. Clear xID Cache) runs instead of saving, so
    // pressing one never also commits whatever edits are on the page.
    match params.get("action") {
        Some(action) => run_config_action(&ctx, action).await,
        None => save_config_values(&ctx, &params).await,
    }
}

/// One settings-page action button. Unknown names redirect back rather than
/// erroring: the button set is rendered from the schema, so an unknown one
/// means a stale page, not an attack (the CSRF token was already checked).
async fn run_config_action(ctx: &Ctx, action: &str) -> Response {
    let done = |msg: &str| Redirect::to(&format!("/Config?done={}", url_encode(msg))).into_response();
    let failed = |msg: &str| Redirect::to(&format!("/Config?error={}", url_encode(msg))).into_response();
    // Per-row actions carry their argument after a colon (`identityRemove:<addr>`).
    let (name, arg) = action.split_once(':').unwrap_or((action, ""));
    match name {
        // --- Identities section
        "identityDefault" => match ctx.state.identity_set_default(Some(arg)).await {
            Ok(_) => done("Default identity changed"),
            Err(error) => failed(&error),
        },
        "identityRemove" => {
            if ctx.state.identity_remove(arg).await {
                done("Identity removed. Its key stays in users.json and its published content stays valid.")
            } else {
                failed("Unknown identity")
            }
        }
        // Hands the browser to the xID xite, which links the address on chain
        // and returns here; the node records the link when the xite's poll
        // confirms the transaction (see `xid_invalidate_cache`).
        "identityLinkStart" => match ctx.state.identity_link_start("Config").await {
            Ok((_, url)) => Redirect::to(&url).into_response(),
            Err(error) => failed(&error),
        },
        "identityDiscover" => done(&discover_and_link_identities(ctx).await),
        "identityHook" => match run_identity_hook(ctx, arg).await {
            Ok(()) => done("Done"),
            Err(error) => failed(&error),
        },
        // Drop the on-disk resolve cache, the display-name bindings, and the
        // chain layer's in-memory caches, so the next visit to any `.epix`
        // name re-resolves on chain (e.g. after a name is moved to a new
        // address).
        "xidClearCache" => {
            ctx.state.xid_clear_cache().await;
            Redirect::to("/Config?cleared=1").into_response()
        }
        // The restart bar's button: stop the node and relaunch once the
        // process is gone. A data move selects a different browser profile;
        // that path explains how to reopen instead of polling with the old CA.
        "restart" => {
            let data_move = ctx.state.restart_pending_keys().await.iter().any(|key| key == "data_dir");
            ctx.state.push_notification("info", "Restarting...", 5000);
            ctx.state.shutdown(true).await;
            let theme = ctx.state.theme_class().await;
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], render_restarting_page(&theme, data_move, ctx.state.restart_uses_managed_browser_profile()))
                .into_response()
        }
        _ => Redirect::to("/Config").into_response(),
    }
}

/// `identityDiscover`: link every active name the chain lists for an address
/// this node holds but has not linked yet. Returns the flash message.
async fn discover_and_link_identities(ctx: &Ctx) -> String {
    let found = ctx.state.identity_discover(&[]).await;
    let mut linked = 0;
    for candidate in found.iter().filter(|d| !d.held_locally && d.active) {
        let result = ctx
            .state
            .identity_link_complete(&candidate.auth_address, Some(&candidate.name), None, None)
            .await;
        if result.is_ok_and(|r| r.get("xid").is_some()) {
            linked += 1;
        }
    }
    match linked {
        0 => "No new identities found".to_string(),
        1 => "Linked 1 identity".to_string(),
        n => format!("Linked {n} identities"),
    }
}

/// A status provider's action: `identityHook:<cmd>:<base64url params>`, run
/// as the node itself (the page is already behind the CSRF token).
async fn run_identity_hook(ctx: &Ctx, arg: &str) -> Result<(), String> {
    use base64::Engine as _;
    let (cmd, params_b64) = arg.split_once(':').unwrap_or((arg, ""));
    let params = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(params_b64)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .unwrap_or_else(|| json!([]));
    if cmd.is_empty() || !ctx.registry.has(cmd) {
        return Err("Unknown action".to_string());
    }
    let session = WsSession::new_trusted(ctx.state.clone(), None);
    ctx.registry.dispatch(&session, cmd, &params, i64::MAX).await.map(|_| ())
}

/// Persist the submitted settings and redirect back, carrying any `data_dir`
/// outcome as the page's flash message.
async fn save_config_values(
    ctx: &Ctx,
    params: &std::collections::HashMap<String, String>,
) -> Response {
    if let Err(message) = config_form::validate(params) {
        let error = url_encode(message);
        return Redirect::to(&format!("/Config?error={error}")).into_response();
    }
    let flash = apply_data_dir(ctx, params).await;
    config_form::apply(&ctx.state, params).await;
    let to = match flash {
        Some((true, msg)) => format!("/Config?done={}", url_encode(&msg)),
        Some((false, msg)) => format!("/Config?error={}", url_encode(&msg)),
        None => "/Config".to_string(),
    };
    Redirect::to(&to).into_response()
}

/// `data_dir` is special: it queues a move that copies the data to
/// the new location, so its outcome is reported back on the page. `None` when
/// it was not submitted or did not change.
async fn apply_data_dir(
    ctx: &Ctx,
    params: &std::collections::HashMap<String, String>,
) -> Option<(bool, String)> {
    let dir = params.get("data_dir")?;
    if dir.trim() == ctx.state.data_dir_config_value() {
        return None;
    }
    Some(match ctx.state.set_data_dir(dir).await {
        Ok(msg) => (true, msg),
        Err(e) => (false, e),
    })
}

/// `GET /Config` - render the node settings page. Read-only: every mutation
/// goes through [`serve_config_post`]. The query string is only ever a flash
/// message (`?done=` / `?error=` / `?cleared=`) from that redirect.
async fn serve_config_page(
    State(ctx): State<Ctx>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Response {
    // Turning UiConfig off removes the page, not just its dashboard link:
    // navigating straight to /Config is refused, so node config can only be
    // changed server-side.
    if !ctx.state.plugin_enabled("UiConfig").await {
        return (StatusCode::FORBIDDEN, "The configuration page is disabled on this node")
            .into_response();
    }
    let flash = if params.contains_key("cleared") {
        Some((true, "xID cache cleared.".to_string()))
    } else if let Some(msg) = params.get("done") {
        Some((true, msg.clone()))
    } else {
        params.get("error").map(|msg| (false, msg.clone()))
    };
    axum::response::Html(config_page::render(&ctx.state, flash).await).into_response()
}

/// A managed browser needs a fresh profile after a data move. Other restarts
/// poll until /Config answers again, with a meta refresh as the no-JS fallback.
fn render_restarting_page(theme: &str, data_move: bool, managed_browser: bool) -> String {
    if data_move && managed_browser {
        return page_shell("Restarting", "Moving node data", "",
            "<p class='sub'>EpixNet is restarting and moving its node data. \
             When the EpixNet tray is ready, close this browser window and open Epix Browser from the tray. \
             This window uses the previous folder's browser profile.</p>\
             <p class='sub'>Browser profiles and wallet extension storage remain in their original folder. \
             The original node data is also kept as a backup.</p>", PageHome::default(), theme);
    }
    let body = "<meta http-equiv='refresh' content='6;url=/Config'>\
        <p class='sub'>EpixNet is restarting. This page returns to the settings when the node is back - \
        if it does not, reload it manually.</p>\
        <script>(function(){\
        var tries=0;\
        var timer=setInterval(function(){\
        tries++;\
        if(tries<3){return;}\
        if(tries>60){clearInterval(timer);return;}\
        fetch('/Config',{cache:'no-store'}).then(function(r){\
        if(r.ok){clearInterval(timer);location.replace('/Config');}\
        }).catch(function(){});\
        },1000);\
        })();</script>";
    page_shell("Restarting", "Restarting EpixNet", "", body, PageHome::default(), theme)
}

/// Percent-encode a query-parameter value or one URL path segment.
fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `GET /StatsJson` - the lightweight public stats endpoint the NoNewSites
/// gateway exposes for a marketing page (CORS left to the reverse proxy, as
/// in the original, so headers are not doubled).
async fn serve_stats_json(State(ctx): State<Ctx>) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], ctx.state.stats_json().await.to_string())
        .into_response()
}

/// The public-gateway banner the NoNewSites plugin injects into every wrapper
/// page (ported from the original): a fixed top bar telling visitors this is
/// a read-only gateway, with the iframe shifted down to make room.
const GATEWAY_BANNER_HTML: &str = "<style>#epix-gateway-banner {    position: fixed; top: 0; left: 0; right: 0; z-index: 1;    height: 38px;    background: #151517; color: #DCDCE3;    font: 13px/1.45 Inter, -apple-system, 'Segoe UI', Roboto, sans-serif;    display: flex; align-items: center; justify-content: center;    text-align: center; padding: 0 16px;    box-sizing: border-box; white-space: nowrap; overflow: hidden;}#epix-gateway-banner .banner-inner { display: inline-block; max-width: 1200px; }#epix-gateway-banner strong { color: #FEFEFE; font-weight: 600; }#epix-gateway-banner a {    color: #09090A; background: #2DCE89; text-decoration: none;    padding: 5px 12px; border-radius: 4px; margin-left: 10px;    font-weight: 600; display: inline-block;}#epix-gateway-banner a:hover { text-decoration: underline; }#inner-iframe { top: 38px !important; height: calc(100% - 38px) !important; }@media (max-width: 900px) {#epix-gateway-banner { height: 76px; padding: 8px 12px; white-space: normal; }#inner-iframe { top: 76px !important; height: calc(100% - 76px) !important; }}@media (max-width: 640px) {#epix-gateway-banner { height: 112px; font-size: 12px; }#epix-gateway-banner a { padding: 0 16px; display: inline-flex; align-items: center; justify-content: center; min-height: 44px; }#inner-iframe { top: 112px !important; height: calc(100% - 112px) !important; }}</style><div id='epix-gateway-banner'><span class='banner-inner'>    <strong>Public gateway - read-only.</strong>    Install EpixNet to use your own identity, browse the full network, and host sites.    <a href='https://epixnet.io/#download' target='_blank' rel='noopener'>Get EpixNet</a></span></div>";

/// Inject the gateway banner just before the wrapper's closing body tag.
fn inject_gateway_banner(html: String) -> String {
    match html.rfind("</body>") {
        Some(i) => {
            let mut out = html;
            out.insert_str(i, GATEWAY_BANNER_HTML);
            out
        }
        None => html,
    }
}

/// `GET /Stats` - the diagnostics page (EpixNet's `/Stats`): node identity,
/// live connections, tracker stats, Tor state, and a per-xite table.
async fn serve_stats_page(State(ctx): State<Ctx>) -> Response {
    // Each table gets an overflow-x scroll container so wide rows (peer
    // addresses) scroll inside the content card instead of the page.
    let body = ctx
        .state
        .stats_html()
        .await
        .replace("<table>", "<div class='overflow'><table>")
        .replace("</table>", "</table></div>");
    let homepage = ctx.state.homepage().await.unwrap_or_default();
    let home = PageHome::of(&ctx.state, &homepage).await;
    let theme = ctx.state.theme_class().await;
    let styled = format!(
        "<style>\
         .stats-wrap{{font-family:var(--epix-font-mono);font-size:12.5px}}\
         .stats-wrap h2{{margin:24px 0 8px;font-size:14px;font-family:var(--epix-font-sans)}}\
         .stats-wrap table{{border-collapse:collapse;width:100%;max-width:100%;margin-bottom:6px}}\
         .stats-wrap th,.stats-wrap td{{text-align:left;padding:4px 12px 4px 0;border-bottom:1px solid var(--epix-border);white-space:nowrap}}\
         .stats-wrap th{{color:var(--epix-text-mid);font-weight:600}}\
         .stats-wrap tr.muted td,.stats-wrap .muted{{color:var(--epix-text-low)}}\
         .stats-wrap .stat-head{{padding:8px 0;color:var(--epix-text-mid);border-bottom:1px solid var(--epix-border);overflow-wrap:anywhere}}\
         .stats-wrap .stat-row{{padding:2px 0;overflow-wrap:anywhere}}\
         .stats-wrap .overflow{{overflow-x:auto;max-width:100%}}\
         </style>\
         <div class='stats-wrap'>{body}</div>"
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], page_shell("Stats", "Stats", "", &styled, home, &theme))
        .into_response()
}

/// The Identities section: one `config-item` holding the linked-identity table
/// (xID, address, one column per status provider, per-row actions). The
/// buttons are submit buttons inside the settings form, like every other
/// action button on the page (see the `button:` branch above), with the row's
/// address carried in the `action` value.
fn render_identities_item(label: &str, identities: &[Value]) -> String {
    let description = "Browsing needs no identity; posting needs one. The default applies \
                       to every xite that has not chosen its own. Xites pick a different \
                       identity from their account menu.";
    if identities.is_empty() {
        return format!(
            "<div class='config-item identities-item'>\
               <div class='title'><h3>{label}</h3>\
                 <div class='description'>{description}</div></div>\
               <div class='value'><p class='identities-empty'>No identities linked yet. \
               Link one below, or from any xite's account menu.</p></div>\
             </div>",
            label = attr_escape(label),
        );
    }
    let providers = identity_status_providers(identities);
    let mut head = String::from("<th>xID</th><th>Address</th>");
    for name in &providers {
        head.push_str(&format!("<th>{}</th>", attr_escape(name)));
    }
    head.push_str("<th></th>");
    let body: String = identities.iter().map(|row| render_identity_row(row, &providers)).collect();
    format!(
        "<div class='config-item identities-item'>\
           <div class='title'><h3>{label}</h3>\
             <div class='description'>{description}</div></div>\
           <div class='value'><table class='identities'>\
             <thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>\
         </div>",
        label = attr_escape(label),
    )
}

/// HTML-escape text for element content or a single-quoted attribute.
fn attr_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// One column per status provider seen on any row, in stable order.
fn identity_status_providers(identities: &[Value]) -> Vec<String> {
    let mut providers: Vec<String> = Vec::new();
    for row in identities {
        let Some(status) = row["status"].as_object() else { continue };
        for name in status.keys() {
            if !providers.contains(name) {
                providers.push(name.clone());
            }
        }
    }
    providers.sort();
    providers
}

/// One identity's table row: name and address, a cell per status provider,
/// and the row actions.
fn render_identity_row(row: &Value, providers: &[String]) -> String {
    let xid = row["xid"].as_str().unwrap_or("");
    let addr = row["auth_address"].as_str().unwrap_or("");
    let is_default = row["default"] == true;
    let default_pill = if is_default { " <span class='pill'>default</span>" } else { "" };
    let mut cells = format!(
        "<td><b>{xid}</b>{default_pill}</td><td class='mono'>{addr}</td>",
        xid = attr_escape(xid),
        addr = attr_escape(addr),
    );
    for name in providers {
        cells.push_str(&format!("<td>{}</td>", render_identity_status_cell(&row["status"][name.as_str()])));
    }
    cells.push_str(&format!("<td class='actions'>{}</td>", render_identity_row_actions(xid, addr, is_default)));
    format!("<tr>{cells}</tr>")
}

/// A provider's status for one identity: state, summary, detail, and its
/// action buttons (`identityHook:<cmd>:<base64url params>`).
fn render_identity_status_cell(status: &Value) -> String {
    use base64::Engine as _;
    let summary = status["summary"].as_str().unwrap_or("");
    let detail = status["detail"].as_str().unwrap_or("");
    let mut cell = format!(
        "<span class='status status-{}'>{}</span>",
        attr_escape(status["state"].as_str().unwrap_or("")),
        attr_escape(summary)
    );
    if !detail.is_empty() {
        cell.push_str(&format!("<div class='detail'>{}</div>", attr_escape(detail)));
    }
    for action in status["actions"].as_array().into_iter().flatten() {
        let (Some(cmd), Some(text)) = (action["cmd"].as_str(), action["label"].as_str()) else {
            continue;
        };
        let params =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(action["params"].to_string());
        cell.push_str(&format!(
            "<button class='button button-small' type='submit' name='action' \
             value='identityHook:{cmd}:{params}'>{text}</button>",
            cmd = attr_escape(cmd),
            text = attr_escape(text),
        ));
    }
    cell
}

/// "Make default" (unless it already is) and "Remove" for one identity.
fn render_identity_row_actions(xid: &str, addr: &str, is_default: bool) -> String {
    let mut actions = String::new();
    if !is_default {
        actions.push_str(&format!(
            "<button class='button button-small' type='submit' name='action' \
             value='identityDefault:{addr}'>Make default</button>",
            addr = attr_escape(addr),
        ));
    }
    actions.push_str(&format!(
        "<button class='button button-small button-danger' type='submit' name='action' \
         value='identityRemove:{addr}' data-confirm='Remove {xid} from this node? Its key \
         stays in users.json and content it already published stays valid.'>Remove</button>",
        addr = attr_escape(addr),
        xid = attr_escape(xid),
    ));
    actions
}

/// Query of the file manager. `evx=1` adds the EVX inspection panel
/// (`docs/evx-milestone-2.md` section 6); that exact value and nothing else,
/// so a link cannot half-ask for it.
#[derive(Deserialize)]
struct FileManagerQuery {
    evx: Option<String>,
}

/// `GET /list/<address>/<inner_path>` - the UiFileManager file browser. Lists a
/// directory inside a xite with links to navigate and open files. With
/// `?evx=1` the listing is headed by the inert EVX inspection panel when the
/// xite's root declares an `evx` section (see [`evx_view`]).
async fn serve_file_manager(
    State(ctx): State<Ctx>,
    Path(path): Path<String>,
    Query(query): Query<FileManagerQuery>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !ctx.state.plugin_enabled("UiFileManager").await {
        return (StatusCode::NOT_FOUND, "UiFileManager plugin is disabled").into_response();
    }
    let (address, inner) = match path.split_once('/') {
        Some((a, i)) => (a.to_string(), i.trim_end_matches('/').to_string()),
        None => (path.clone(), String::new()),
    };
    // A `.epix` name in the URL resolves to the bech32 serving key.
    let address = ctx.state.canonical_key(&address).await;
    let Some(mut entries) = ctx.state.list_dir(&address, &inner).await else {
        return (StatusCode::NOT_FOUND, "unknown xite or path").into_response();
    };
    let restricted = ctx.state.ui_restrict().await;
    if !restricted && ctx.state.xite_owned(&address).await {
        for entry in &mut entries {
            if entry["is_dir"].as_bool() == Some(false) {
                let name = entry["name"].as_str().unwrap_or("");
                let child = if inner.is_empty() { name.to_string() } else { format!("{inner}/{name}") };
                entry["can_revert"] = json!(file_revert::can_revert(&ctx.state, &address, &child).await);
            }
        }
    }
    let theme = ctx.state.theme_class().await;
    // The EVX panel reads the stored root content.json BYTES, as the EVX
    // service does (`docs/evx-milestone-2.md` section 4): the decoded
    // `AppState::content` value has already collapsed a duplicated key, and
    // the panel must not call verified and valid what the service refuses as
    // malformed. All of it is display: nothing here opens a program file or
    // links the runtime, so the panel is as safe to serve as the listing
    // itself. The grant is left out entirely on a restricted (public
    // gateway) node, like the revert links above.
    let content = ctx.state.content(&address).await;
    let evx = if query.evx.as_deref() == Some("1") {
        let grant = if restricted { None } else { ctx.state.evx_grant_summary(&address) };
        // The root is bounded by the xite's own size limit, the guard it was
        // stored under; a read failure (no root on disk) is no declaration.
        let limit = u64::try_from(ctx.state.size_limit_bytes(&address).await).unwrap_or(0);
        let raw = match ctx.state.xite_storage(&address).await {
            Some(storage) => storage.read_bounded("content.json", limit).ok(),
            None => None,
        };
        // Program links go to `/raw/<xite>/<path>`, which only the loopback
        // origin serves as itself: on a transparent proxy host that path is
        // routed under the host's own xite and sent to its content host, so
        // there the panel shows the paths as text.
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(strip_port).unwrap_or("");
        match raw {
            Some(raw) => {
                let facts = evx_view::XiteFacts {
                    active: content.as_ref(),
                    address: &address,
                    complete: ctx.state.xite_core_complete(&address).await,
                    grant: grant.as_ref(),
                    restricted,
                    linkable: !is_proxy_host(host),
                };
                evx_view::render(&raw, &facts)
                    .map(EvxBlock::Panel)
                    .unwrap_or(EvxBlock::None)
            }
            None => EvxBlock::None,
        }
    } else if evx_view::declares_evx(content.as_ref()) {
        EvxBlock::Link
    } else {
        EvxBlock::None
    };
    // /list is also a public metadata endpoint. A fetch, embedded page or
    // restricted gateway must never get a chrome socket key from this route.
    let interactive = loopback_content::top_navigation(&headers)
        && !headers.contains_key(CONTENT_HOST_MARKER)
        && !headers.contains_key(header::ORIGIN)
        && ctx.media.plugins.iter().any(|plugin| plugin.name == "Sidebar")
        && !restricted
        && ctx.state.plugin_enabled("Sidebar").await;
    let listing = render_file_manager(&address, &inner, &entries, &theme, evx, interactive);
    let mut response = if interactive {
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
        file_manager_wrapper(&ctx, host, &address, &theme, &listing).await
    } else {
        ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], listing).into_response()
    };
    response.headers_mut().append(
        header::VARY, header::HeaderValue::from_static("Sec-Fetch-Mode, Sec-Fetch-Dest, Origin"),
    );
    response
}

/// Reuse the real sidebar and its address-bound WebSocket. Entering the
/// file manager never visits the Xite, resolves a new name or starts a clone.
async fn file_manager_wrapper(
    ctx: &Ctx,
    host: &str,
    address: &str,
    theme: &str,
    listing: &str,
) -> Response {
    ctx.state.allow_ws_origin(host);
    let (wrapper_key, _) = ctx.state.wrapper_keys(address).await;
    let proxy = is_proxy_host(strip_port(host));
    let url = |target: &str| {
        if proxy {
            if let Some(origin) = cross_xite_origin(target) {
                return format!("//{origin}");
            }
        }
        format!("/{}", url_encode(target))
    };
    let dashboard = ctx.state.homepage().await
        .map(|home| format!("{}/", url(&home))).unwrap_or_else(|| "/".into());
    let view = format!(
        "data-file-manager data-dashboard='{}' data-listing='{}'",
        attr_escape(&dashboard), attr_escape(listing),
    );
    let mut vars = vec![
        ("title", format!("Files: {}", html_escape(address))),
        ("file_manager_view", view),
        ("homepage", html_escape(&url(address))),
        ("themeclass", html_escape(theme)),
        ("address", script_string(address)),
        ("wrapper_key", wrapper_key),
        ("file_url", "about:blank".into()),
        ("permissions", "[]".into()),
        ("postmessage_nonce_security", "true".into()),
        ("show_loadingscreen", "false".into()),
        ("is_homepage", "false".into()),
        ("ui_restrict", "false".into()),
    ];
    // No Xite frame, AJAX credentials, custom page hints or loading screen.
    for key in ["meta_tags", "body_style", "xite_root", "site_file_server",
        "file_inner_path", "query_string", "wrapper_nonce", "ajax_key",
        "resolving_host", "sandbox_permissions", "wake_lock_allowlist"] {
        vars.push((key, String::new()));
    }
    wrapper_response(ctx, vars).await
}

/// What the file manager shows about EVX above the listing.
enum EvxBlock {
    /// The xite declares nothing, or the panel was asked for and there is
    /// nothing to inspect: the listing exactly as before EVX existed.
    None,
    /// The xite declares an `evx` section: a link to the inspection view.
    Link,
    /// The rendered inspection panel.
    Panel(String),
}

/// Render the file browser for a xite directory.
fn render_file_manager(
    address: &str, inner: &str, entries: &[Value], theme: &str, evx: EvxBlock, framed: bool,
) -> String {
    let esc = attr_escape;
    // Escape URL segments independently so literal '#', '%', quotes and
    // non-ASCII filenames survive navigation without becoming markup.
    let url_path = |path: &str| path.split('/').map(url_encode).collect::<Vec<_>>().join("/");
    let url_address = url_encode(address);
    let human = |n: u64| {
        if n >= 1 << 20 {
            format!("{:.1} MB", n as f64 / (1 << 20) as f64)
        } else if n >= 1 << 10 {
            format!("{:.1} kB", n as f64 / (1 << 10) as f64)
        } else {
            format!("{n} B")
        }
    };
    let mut rows = String::new();
    // Parent link.
    if !inner.is_empty() {
        let parent = inner.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        rows.push_str(&format!(
            "<div class='row'><a class='name dir' href='/list/{address}/{parent}'>../</a></div>",
            address = url_address,
            parent = url_path(parent),
        ));
    }
    for e in entries {
        let name = e["name"].as_str().unwrap_or("");
        let is_dir = e["is_dir"].as_bool().unwrap_or(false);
        let child = if inner.is_empty() { name.to_string() } else { format!("{inner}/{name}") };
        if is_dir {
            rows.push_str(&format!(
                "<div class='row'><a class='name dir' href='/list/{address}/{child}'>{name}/</a></div>",
                address = url_address,
                child = url_path(&child),
                name = esc(name),
            ));
        } else {
            let size = human(e["size"].as_u64().unwrap_or(0));
            let revert = if e["can_revert"].as_bool() == Some(true) {
                format!("<a class='revert' href='{}' title='Restore signed version'>Revert</a>",
                    esc(&file_revert::url(address, &child)))
            } else { String::new() };
            rows.push_str(&format!(
                "<div class='row'><a class='name' href='/{address}/{child}'>{name}</a>\
                 {revert}<span class='size'>{size}</span></div>",
                address = url_address,
                child = url_path(&child),
                name = esc(name),
            ));
        }
    }
    // Breadcrumb heading: the address and every parent directory link back to
    // their own /list page; the current (last) segment stays plain text.
    let heading = if inner.is_empty() {
        format!("Files: {}", esc(address))
    } else {
        let mut heading =
            format!("Files: <a href='/list/{url_address}'>{}</a>", esc(address));
        let segs: Vec<&str> = inner.split('/').filter(|s| !s.is_empty()).collect();
        let mut prefix = String::new();
        for (i, seg) in segs.iter().enumerate() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if i + 1 == segs.len() {
                heading.push_str(&format!("/{}", esc(seg)));
            } else {
                heading.push_str(&format!(
                    "/<a href='/list/{}/{}'>{}</a>",
                    url_address,
                    url_path(&prefix),
                    esc(seg),
                ));
            }
        }
        heading
    };
    let evx = match evx {
        EvxBlock::None => String::new(),
        EvxBlock::Link => format!(
            "<p class='evx-link'><a href='/list/{url_address}?evx=1'>EVX declaration</a></p>"
        ),
        EvxBlock::Panel(panel) => panel,
    };
    let body = format!(
        "<style>.row{{padding:10px 0;border-bottom:1px solid var(--epix-border);overflow:hidden}}\
          .name{{font-size:15px;overflow-wrap:anywhere}} .name.dir{{font-weight:600}}\
          .size{{float:right;color:var(--epix-text-low);font-size:13px;margin-left:12px}}\
          .revert{{float:right;margin-left:16px;font-size:13px}}\
          .evx-link{{margin:0 0 12px;font-size:13px}}</style>\
         {evx}<div class='files'>{rows}</div>"
    );
    if framed {
        // Keep folder, revert and file links in the main tab. Only the
        // surrounding wrapper owns a fixbutton.
        format!(
            "<!doctype html><html><head><meta charset='utf-8'><base target='_top'>\
             <style>{PAGE_CSS}</style></head><body class='{theme}'>\
             <h1>{heading}</h1><div class='content'>{body}</div></body></html>"
        )
    } else {
        page_shell("Files", &heading, "", &body, PageHome::plain(address), theme)
    }
}

/// Design tokens + shared styles for the server-rendered admin pages, adapted
/// from the Epix UI kit (assets/ui-kit/epix-tokens.css, trimmed to what these
/// pages use). Light values live on :root/.theme-light; dark values apply
/// through prefers-color-scheme (guarded so body.theme-light still wins) and
/// through the explicit .theme-dark class the server renders on <body> from
/// the user's stored theme (see AppState::theme_class).
const PAGE_CSS: &str = "\
:root,.theme-light{color-scheme:light;\
--epix-purple:#8A4BDB;--epix-cyan:#69E9F5;\
--epix-neutral-0:#FEFEFE;--epix-neutral-1:#F6F6F9;--epix-neutral-2:#F2F2F6;--epix-neutral-3:#DCDCE3;--epix-neutral-4:#ABABB5;--epix-neutral-5:#72747B;--epix-neutral-6:#404045;--epix-neutral-7:#2E2E32;--epix-neutral-8:#242428;--epix-neutral-9:#1D1D1F;--epix-neutral-11:#09090A;\
--epix-success-soft:#E8F8F0;--epix-danger-soft:#FDEDEC;--epix-ink-soft:#1D1D1F;\
--epix-success:#149A5D;--epix-warning:#B77E00;\
--epix-bg:var(--epix-neutral-1);--epix-surface:var(--epix-neutral-0);--epix-surface-2:var(--epix-neutral-2);--epix-border:var(--epix-neutral-3);--epix-border-strong:var(--epix-neutral-4);\
--epix-text:var(--epix-neutral-9);--epix-text-mid:var(--epix-neutral-6);--epix-text-low:var(--epix-neutral-5);\
--epix-accent:var(--epix-purple);--epix-on-accent:#FEFEFE;--epix-focus:var(--epix-purple);--epix-link:var(--epix-purple);\
--epix-font-sans:Inter,-apple-system,'Segoe UI',Roboto,sans-serif;--epix-font-mono:'IBM Plex Mono',ui-monospace,Menlo,Consolas,monospace;\
--epix-shadow:0 1px 3px rgba(2,2,2,.12)}\
@media (prefers-color-scheme:dark){:root:not(.theme-light){color-scheme:dark;\
--epix-bg:var(--epix-neutral-11);--epix-surface:var(--epix-neutral-9);--epix-surface-2:var(--epix-neutral-8);--epix-border:var(--epix-neutral-7);--epix-border-strong:var(--epix-neutral-6);\
--epix-text:var(--epix-neutral-1);--epix-text-mid:var(--epix-neutral-3);--epix-text-low:var(--epix-neutral-4);\
--epix-success:#2DCE89;--epix-warning:#FFA200;\
--epix-focus:var(--epix-cyan);--epix-link:var(--epix-cyan)}}\
.theme-dark{color-scheme:dark;\
--epix-bg:var(--epix-neutral-11);--epix-surface:var(--epix-neutral-9);--epix-surface-2:var(--epix-neutral-8);--epix-border:var(--epix-neutral-7);--epix-border-strong:var(--epix-neutral-6);\
--epix-text:var(--epix-neutral-1);--epix-text-mid:var(--epix-neutral-3);--epix-text-low:var(--epix-neutral-4);\
--epix-success:#2DCE89;--epix-warning:#FFA200;\
--epix-focus:var(--epix-cyan);--epix-link:var(--epix-cyan)}\
*{box-sizing:border-box}\
body{margin:0;padding:0;background:var(--epix-bg);color:var(--epix-text);font-family:var(--epix-font-sans);font-size:14px;line-height:1.5}\
h1{background:var(--epix-purple);color:#FEFEFE;margin:0;padding:20px max(16px,calc((100% - 800px)/2 + 32px));font-size:24px;font-weight:700;line-height:1.25;overflow-wrap:anywhere}\
h1 a{color:#FEFEFE;text-decoration:none}\
h1 a:hover{text-decoration:underline}\
.content{max-width:min(800px,calc(100% - 32px));margin:24px auto 130px;background:var(--epix-surface);border:1px solid var(--epix-border);border-radius:12px;padding:28px 32px 48px}\
.sub{color:var(--epix-text-mid);font-size:14px;margin:0 0 24px}\
a{color:var(--epix-link);text-decoration:none}\
.plugin,.config-item{position:relative;padding:16px 0;border-bottom:1px solid var(--epix-border)}\
.plugin{padding-right:66px}\
.plugin .title h3,.config-item .title h3{font-size:15px;font-weight:600;margin:0;line-height:1.4}\
.plugin .description,.config-item .description{font-size:13px;color:var(--epix-text-mid);line-height:1.5;margin-top:2px}\
.default{color:var(--epix-text-low);font-size:12px}\
.plugin .value-right{position:absolute;right:0;top:50%;transform:translateY(-50%)}\
.config-item .value{margin-top:10px}\
.config-item:has(.checkbox){padding-right:66px}\
.config-item:has(.value .button){padding-right:180px}\
.config-item:has(.checkbox) .value,.config-item:has(.value .button) .value{position:absolute;right:0;top:50%;transform:translateY(-50%);margin-top:0}\
.checkbox{display:inline-block;cursor:pointer}\
.checkbox-skin{background:var(--epix-border-strong);width:50px;height:24px;border-radius:12px;transition:background .2s ease;display:inline-block;vertical-align:middle}\
.checkbox-skin:before{content:'';position:relative;width:20px;height:20px;background:#FEFEFE;display:block;border-radius:50%;margin:2px 0 0 2px;transition:margin .25s ease}\
.checkbox.checked .checkbox-skin{background:var(--epix-accent)}\
.checkbox.checked .checkbox-skin:before{margin-left:27px}\
.checkbox input{position:absolute;opacity:0;width:0;height:0}\
.checkbox input:checked + .checkbox-skin{background:var(--epix-accent)}\
.checkbox input:checked + .checkbox-skin:before{margin-left:27px}\
.checkbox input:disabled + .checkbox-skin{opacity:.45;cursor:not-allowed}\
a.checkbox:focus-visible,.button:focus-visible{outline:2px solid var(--epix-focus);outline-offset:2px}\
.input-text{width:100%;padding:9px 12px;border:1px solid var(--epix-border-strong);border-radius:8px;font-size:14px;font-family:var(--epix-font-sans);background:var(--epix-surface);color:var(--epix-text)}\
.input-text:focus{border-color:var(--epix-focus);outline:1px solid var(--epix-focus)}\
textarea.input-text{resize:vertical;line-height:1.5}\
.input-text:disabled{background:var(--epix-surface-2);color:var(--epix-text-low);border-color:var(--epix-border);cursor:not-allowed}\
.section-title{font-size:12px;font-weight:600;color:var(--epix-text-mid);text-transform:uppercase;letter-spacing:.08em;margin:32px 0 4px;padding-bottom:8px;border-bottom:1px solid var(--epix-border)}\
.config{margin-bottom:8px}\
.identities{width:100%;border-collapse:collapse;font-size:13px}\
.identities th{text-align:left;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--epix-text-mid);padding:6px 8px;border-bottom:1px solid var(--epix-border)}\
.identities td{padding:8px;border-bottom:1px solid var(--epix-border);vertical-align:top}\
.identities tr:last-child td{border-bottom:0}\
.identities .mono{font-family:var(--epix-font-mono);font-size:12px;overflow-wrap:anywhere}\
.identities .actions{white-space:nowrap;text-align:right}\
.identities .detail{color:var(--epix-text-low);font-size:12px;margin-top:2px}\
.identities .pill{display:inline-block;margin-left:6px;padding:0 8px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--epix-border-strong);color:var(--epix-text-mid);vertical-align:middle}\
.identities-empty{color:var(--epix-text-mid);font-size:13px;margin:0}\
.button-small{margin:0 0 0 6px;height:30px;padding:0 12px;font-size:12px;border-radius:6px}\
.button-danger{background:var(--epix-danger-soft);color:var(--epix-ink-soft)}\
.config-item.identities-item:has(.value .button){padding-right:0}\
.config-item.identities-item:has(.value .button) .value{position:static;transform:none;margin-top:10px}\
@media (max-width:640px){.identities thead{display:none}.identities tr{display:block;padding:8px 0;border-bottom:1px solid var(--epix-border)}.identities td{display:block;border:0;padding:2px 0}.identities .actions{text-align:left;white-space:normal}.identities .button-small{margin:6px 6px 0 0}}\
.bottom{position:fixed;left:0;right:0;bottom:0;z-index:900;padding:14px 16px calc(14px + env(safe-area-inset-bottom,0px));transform:translateY(110%);transition:transform .45s cubic-bezier(.86,0,.07,1);background:var(--epix-surface);background:color-mix(in srgb,var(--epix-surface) 88%,transparent);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px);border-top:1px solid var(--epix-border);box-shadow:0 -6px 24px rgba(2,2,2,.12)}\
.bottom.visible{transform:translateY(0)}\
.bottom-content{max-width:800px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;gap:16px}\
.bottom .title{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--epix-text-mid);display:flex;align-items:center;gap:10px;min-width:0}\
.bottom .title::before{content:'';width:9px;height:9px;border-radius:50%;background:var(--epix-success);flex:none}\
.bottom-restart .title::before{background:var(--epix-warning)}\
.bottom .button{margin-top:0;flex:none}\
.notification{padding:12px 16px;border-radius:8px;margin:0 0 20px;font-size:14px;color:var(--epix-ink-soft)}\
.notification-done{background:var(--epix-success-soft)}\
.notification-error{background:var(--epix-danger-soft)}\
.button{margin-top:24px;background:var(--epix-accent);color:var(--epix-on-accent);border:none;border-radius:8px;height:44px;padding:0 24px;font-size:15px;font-weight:600;font-family:var(--epix-font-sans);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;text-decoration:none}\
.button:hover{box-shadow:var(--epix-shadow)}\
.button:active{transform:translateY(1px)}\
.config-item .value .button{margin-top:0;height:36px;padding:0 16px;font-size:14px;color:var(--epix-on-accent)}\
.fixbutton{position:fixed;right:23px;top:9px;width:48px;height:48px;z-index:999;border-radius:50%;background:#020202 url('/uimedia/img/logo.png') center/48px no-repeat;display:block;transition:box-shadow .3s,transform .15s}\
.fixbutton{-webkit-user-select:none;user-select:none;-webkit-user-drag:none}\
.fixbutton:hover{box-shadow:var(--epix-shadow)}\
@media (max-width:640px){\
.content{max-width:100%;margin:0;border:none;border-radius:0;padding:20px 16px 130px}\
h1{padding:18px 84px 18px 16px;font-size:20px}\
.config-item:has(.value .button){padding-right:0}\
.config-item:has(.value .button) .value{position:static;transform:none;margin-top:10px}\
.button,.config-item .value .button{height:44px;min-height:44px}\
.checkbox{padding:10px 0 10px 10px}\
.bottom-content{gap:10px}\
.bottom .title{font-size:11px;letter-spacing:.05em}\
}";

/// Shared page shell for the server-rendered admin pages, on the flat Epix
/// design tokens (purple header bar, centered content card, themed light/dark
/// from the user's setting with a prefers-color-scheme fallback).
fn page_shell(
    title: &str,
    heading: &str,
    subtitle: &str,
    body: &str,
    home: PageHome<'_>,
    theme: &str,
) -> String {
    let sub = if subtitle.is_empty() {
        String::new()
    } else {
        format!("<p class='sub'>{subtitle}</p>")
    };
    let markup = format!("<h1>{heading}</h1><div class='content'>{sub}{body}</div>");
    page_frame(title, &markup, home, theme, "")
}

/// Where the corner button of a standalone node page goes back to.
#[derive(Clone, Copy, Default)]
pub(crate) struct PageHome<'a> {
    /// The xite, as the reference its path starts with. Empty: no button.
    xite: &'a str,
    /// This run's return mark, when the page may show it.
    mark: Option<&'static str>,
}

impl<'a> PageHome<'a> {
    /// Back to `xite` on the node's own origin, and nowhere else.
    pub(crate) fn plain(xite: &'a str) -> Self {
        Self { xite, mark: None }
    }

    /// Back to the node's homepage. A visitor who came from a xite host goes
    /// back to the homepage's own host, on a node that may offer that
    /// ([`shown_return_mark`]).
    pub(crate) async fn of(state: &AppState, homepage: &'a str) -> Self {
        Self { xite: homepage, mark: shown_return_mark(state).await }
    }
}

/// Shared head, theme and dashboard shortcut for standalone node pages.
fn page_frame(title: &str, markup: &str, home: PageHome<'_>, theme: &str, css: &str) -> String {
    let homepage = home.xite;
    // The corner fixbutton (like the wrapper's): click to return to the
    // dashboard. Hidden when there is no homepage xite to go back to.
    let fixbutton = if homepage.is_empty() {
        String::new()
    } else {
        // The same xite on its own host, for a visitor who came from one
        // and shows the mark for it. Only a reference that can be a host
        // gets it.
        let proxy_home = cross_xite_origin(homepage)
            .zip(home.mark)
            .map(|(origin, mark)| format!(" data-proxy-home='//{origin}/' data-proxy-mark='{mark}'"))
            .unwrap_or_default();
        format!(
            "<a class='fixbutton' draggable='false' href='/{homepage}/'{proxy_home} title='Back to the dashboard'></a>"
        )
    };
    // Rubber-band drag: on these standalone pages the fixbutton is not a sidebar
    // handle, so a drag attempt gives way a little then springs back.
    let (returns, drag) = if homepage.is_empty() { ("", "") } else { (FIXBUTTON_RETURN_JS, FIXBUTTON_DRAG_JS) };
    format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>\
         <meta name='viewport' content='width=device-width, initial-scale=1'>\
         <link rel='icon' type='image/x-icon' href='/uimedia/img/favicon.ico'>\
         <link rel='apple-touch-icon' href='/uimedia/img/apple-touch-icon.png'>\
         <style>{PAGE_CSS}{css}</style></head><body class='{theme}'>\
         {fixbutton}{markup}{returns}{drag}</body></html>"
    )
}

/// Where the fixbutton of a standalone page goes back to. A visitor a xite
/// host sent here returns to that xite's own host: the address then carries
/// [`PROXY_RETURN_KEY`] with this run's mark ([`proxy_return_mark`]), which
/// the button holds too. So does every later node page in the same tab: the
/// tab remembers that it came that way, because a form post or a link
/// between node pages drops the query, and so does the page a node restart
/// returns to. Only this script sets that memory, and only for the right
/// mark. Only a page at the node's own address acts on any of it: that is
/// where the redirect leads, and a page read through a reverse proxy is
/// somewhere else. The query is taken out of the address, whatever its
/// value, so that a reload or a bookmark of the page does not carry it.
/// Anyone else keeps the plain link.
const FIXBUTTON_RETURN_JS: &str = "<script>(function(){\
var b=document.querySelector('.fixbutton');if(!b)return;\
var home=b.getAttribute('data-proxy-home'),mark=b.getAttribute('data-proxy-mark');\
var key='epix-return-home',via=false,cut=false;\
var q=location.search.slice(1).split('&').filter(function(p){\
if(p.indexOf('home=')!==0)return true;\
cut=true;via=via||(!!mark&&p==='home='+mark);return false;});\
if(cut)try{history.replaceState(null,'',location.pathname+(q.length?'?'+q.join('&'):'')+location.hash);}catch(e){}\
if(!home||!mark||location.hostname!=='127.0.0.1')return;\
try{if(via)sessionStorage.setItem(key,'1');else via=sessionStorage.getItem(key)==='1';}catch(e){}\
if(via)b.href=home;\
})();</script>";

/// A drag on the standalone-page fixbutton follows the pointer a little (damped
/// and capped) then springs back with a slight overshoot, so it's clear the
/// button is click-to-dashboard, not a draggable sidebar handle. A real drag
/// suppresses the click so it doesn't navigate.
const FIXBUTTON_DRAG_JS: &str = "<script>(function(){\
var b=document.querySelector('.fixbutton');if(!b)return;\
var sx=0,sy=0,drag=false,moved=0;\
function pt(e){return e.touches&&e.touches[0]?e.touches[0]:e;}\
function down(e){var p=pt(e);sx=p.clientX;sy=p.clientY;drag=true;moved=0;b.style.transition='none';}\
function move(e){if(!drag)return;var p=pt(e),dx=p.clientX-sx,dy=p.clientY-sy;\
moved=Math.max(moved,Math.abs(dx)+Math.abs(dy));var c=16;\
var rx=Math.max(-c,Math.min(c,dx*0.4)),ry=Math.max(-c,Math.min(c,dy*0.4));\
b.style.transform='translate('+rx+'px,'+ry+'px)';}\
function up(){if(!drag)return;drag=false;\
b.style.transition='transform .55s cubic-bezier(.18,.89,.32,1.28)';\
b.style.transform='translate(0,0)';if(moved>5){b._dragged=true;}}\
b.addEventListener('mousedown',down);\
window.addEventListener('mousemove',move);window.addEventListener('mouseup',up);\
b.addEventListener('touchstart',down,{passive:true});\
window.addEventListener('touchmove',move,{passive:true});window.addEventListener('touchend',up);\
b.addEventListener('click',function(e){if(b._dragged){e.preventDefault();b._dragged=false;}});\
})();</script>";

/// JSON embedded in an HTML script must also prevent the HTML parser from
/// recognizing a closing script tag, even inside a JavaScript string.
fn script_json(value: &Value) -> String {
    value.to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// String contents for the wrapper template's double-quoted JS literals.
fn script_string(value: &str) -> String {
    let encoded = script_json(&json!(value));
    encoded[1..encoded.len() - 1].to_string()
}

/// A publisher can request a background color, never another CSS declaration
/// that hides or repositions the trusted consent surface. The browser still
/// validates the color; this alphabet excludes declaration delimiters, escapes,
/// comments and markup while retaining ordinary CSS color functions.
fn wrapper_background_color(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= 128 && value.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '#' | '(' | ')' | ',' | '.' | '%' | ' ' | '-' | '+' | '/' | '_')
    })).then_some(value)
}

/// Drop wrapper nonce parameters, including encoded keys, without changing
/// unrelated raw query bytes used by xite routers.
fn strip_wrapper_nonce(q: &str) -> String {
    q.split('&')
        .filter(|kv| percent_decode(kv.split('=').next().unwrap_or("")) != "wrapper_nonce")
        .collect::<Vec<_>>()
        .join("&")
}

fn sidebar_peer_query(query: Option<&str>) -> (Option<String>, Vec<String>) {
    let Some(query) = query else { return (None, Vec::new()); };
    let mut remaining = Vec::new();
    let mut peers = Vec::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(key) == "epixnet_peers" {
            // Bound parsing work independently from the node's validation.
            if value.len() <= 8192 && peers.len() < 20 {
                let decoded = percent_decode(value);
                peers.extend(decoded.split(',').take(20 - peers.len()).map(str::to_string));
            }
        } else {
            remaining.push(pair);
        }
    }
    let remaining = remaining.join("&");
    ((!remaining.is_empty()).then_some(remaining), peers)
}

fn render(template: &str, vars: &[(&str, String)]) -> String {
    // Scan only the template, never substituted values. Publisher text can
    // contain `{script_nonce}` or `{wrapper_key}` without receiving either.
    // Unknown braces belong to the template's JavaScript and stay unchanged.
    let mut out = String::with_capacity(template.len());
    let mut remaining = template;
    while let Some(open) = remaining.find('{') {
        out.push_str(&remaining[..open]);
        let after_open = &remaining[open + 1..];
        if let Some(close) = after_open.find('}') {
            let key = &after_open[..close];
            if let Some((_, value)) = vars.iter().find(|(name, _)| *name == key) {
                out.push_str(value);
                remaining = &after_open[close + 1..];
                continue;
            }
        }
        out.push('{');
        remaining = after_open;
    }
    out.push_str(remaining);
    out
}

/// Serve a xite's own file (the inner iframe content + its assets).
/// `/raw/<xite>/<path>`: the file bytes with no wrapper and EpixNet's
/// noscript Content-Security-Policy, so active content cannot run - the
/// share-a-file view (`actionSiteMedia(raw=True)`).
async fn serve_raw(
    State(ctx): State<Ctx>,
    Path((address, path)): Path<(String, String)>,
) -> Response {
    let address = ctx.state.canonical_key(&address).await;
    // The same merged-path routing + permission checks as serve_file.
    let (address, path) = match ctx.state.resolve_merged(&address, &path).await {
        Ok(Some(target)) => target,
        Ok(None) => (address, path),
        Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
    };
    let Some(bytes) = ctx.state.read_file(&address, &path).await else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let mut headers = file_headers(content_type(&path), StatusCode::OK);
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; sandbox allow-top-navigation allow-forms allow-downloads; img-src *;          font-src * data:; media-src *; style-src * 'unsafe-inline';"
            .parse()
            .unwrap(),
    );
    (headers, bytes).into_response()
}

/// `/add/<xite>` -> `/<xite>/`: the wrapper route resolves + clones unknown
/// xites on demand (and NoNewSites gates it), so the EpixNet add-confirmation
/// page reduces to a redirect here.
async fn redirect_add(Path(address): Path<String>) -> Redirect {
    Redirect::temporary(&format!("/{address}/"))
}

/// Max bytes one Range response serves. A media element opens a file with
/// `bytes=0-`; serving that literally would pull the whole object - over the
/// network for a file we do not hold yet - into one response. A short 206 is
/// valid: the player asks for the next window as it plays. Same window as
/// epix-bt's streaming cap.
const RANGE_MAX_CHUNK: u64 = 4 * 1024 * 1024;

/// A discovery attempt ending does not mean the document does not exist.
/// Keep the wrapper's waiting screen recoverable, and let direct document
/// navigations retry too. Normal `ensure_xite` requests respect clone backoff.
fn download_wait_response(is_html: bool) -> Response {
    let (content_type, body) = if is_html {
        ("text/html; charset=utf-8", r#"<!doctype html>
<html lang="en" data-epix-load-state="waiting">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30"><title>Waiting for this xite - EpixNet</title>
<script>try{var n=(location.search.match(/wrapper_nonce=([A-Za-z0-9]+)/)||[])[1];parent.postMessage({cmd:"innerLoadState",params:"waiting",wrapper_nonce:n},"*")}catch(e){}</script>
<style>body{margin:0;background:#101116;color:#eeeef5;font:16px/1.6 system-ui,sans-serif;display:grid;min-height:100vh;place-items:center}main{max-width:28rem;padding:2rem}h1{font-size:1.5rem}p{color:#b2b4c7}a{color:#a8a0ff}</style></head>
<body><main><h1>Waiting for this xite</h1><p>The download isn't ready yet. This page will try again automatically.</p><a href="/Config">Connection settings</a></main></body></html>"#)
    } else {
        ("text/plain; charset=utf-8", "Download not ready yet. Please retry shortly.")
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
            (header::RETRY_AFTER, "30"),
        ],
        body,
    ).into_response()
}

// A real click in a sandboxed Xite navigates the frame. Images, scripts,
// speculative requests and individual media ranges are transient reads.
fn selected_file_navigation(method: &axum::http::Method, headers: &axum::http::HeaderMap) -> bool {
    let value = |name| headers.get(name).and_then(|v| v.to_str().ok());
    method == axum::http::Method::GET
        && !headers.contains_key(header::RANGE)
        && value("sec-fetch-user") == Some("?1")
        && matches!(value("sec-fetch-mode"), None | Some("navigate"))
        && matches!(value("sec-fetch-dest"), None | Some("document" | "iframe" | "frame" | "empty"))
}

async fn serve_file(
    method: axum::http::Method,
    State(ctx): State<Ctx>,
    Path((address, mut path)): Path<(String, String)>,
    Query(q): Query<FileQuery>,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> Response {
    // The dedicated localhost gate already selected this address and file.
    // It cannot render wrapper chrome or resolve another merger underneath
    // the content origin that the browser uses for wallet permissions.
    let local_content = headers.get(header::HOST).and_then(|value| value.to_str().ok())
        .and_then(loopback_content::address).is_some();
    // A top-level navigation to a directory or HTML page (no wrapper_nonce)
    // renders the wrapper with the iframe pointed at that inner file, matching
    // EpixNet's isWrapperNecessary. Multi-page xites (Git Epix's `index/`,
    // `myrepos/`) navigate this way. Iframe resource loads carry the nonce and
    // fall through to the raw file below.
    if q.wrapper_nonce.is_none() && !local_content {
        let top_level_document = headers
            .get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|d| d.eq_ignore_ascii_case("document"));
        if let Some(target) = relative_xite_navigation(&address, &uri, &headers, top_level_document) {
            return Redirect::temporary(&target).into_response();
        }
        if let Some(inner) = wrapper_inner_path(&path, top_level_document) {
            // Strip the wrapper_nonce we would append back; the caller had none.
            let outer_query = raw_query
                .as_deref()
                .map(strip_wrapper_nonce)
                .filter(|s| !s.is_empty())
                .map(String::from);
            return render_wrapper(ctx, address, inner, wrapper_request_path(&uri), outer_query, headers).await;
        }
    }
    if let Some(response) = loopback_content::redirect_node_file(&ctx, &address, &path, &uri, &headers).await {
        return response;
    }
    // No content host took this request, so the file would be served on the
    // origin its wrapper uses. A top-level document navigation is never the
    // wrapper's own iframe load: a nonce in its URL (forged, stale, or copied
    // out of the frame) must not suppress the wrapper.
    if q.wrapper_nonce.is_some()
        && !local_content
        && !is_proxy_host(headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(strip_port).unwrap_or(""))
        && headers
            .get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|d| d.eq_ignore_ascii_case("document"))
    {
        if let Some(inner) = wrapper_inner_path(&path, true) {
            let outer_query = raw_query
                .as_deref()
                .map(strip_wrapper_nonce)
                .filter(|s| !s.is_empty())
                .map(String::from);
            return render_wrapper(ctx, address, inner, wrapper_request_path(&uri), outer_query, headers).await;
        }
    }
    // In host mode the chrome host serves only the wrapper. Every xite FILE
    // belongs on the content host: an HTML file served raw here - in a frame
    // some page opened, with a nonce it guessed - would run as the wrapper's
    // origin, which is the one thing the content host exists to prevent.
    // A host-form request (the rewrite marker: the host IS this xite) moves
    // to the xite's content host. A path-form request on a xite host
    // (`dashboard.epix/epix1talk…/img/x.png`, a link or resource naming
    // another xite by path) keeps serving nested when it is an opaque
    // subresource or comes from a client without fetch metadata, exactly as
    // the browser proxy's canonical redirect does; anything that could run or
    // be read is sent to that xite's own origin (and on to its content host).
    {
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(strip_port).unwrap_or("");
        if is_proxy_host(host) && !headers.contains_key(CONTENT_HOST_MARKER) {
            let query = raw_query.as_deref().filter(|q| !q.is_empty()).map(|q| format!("?{q}")).unwrap_or_default();
            if headers.contains_key(PROXY_REWRITE_MARKER) {
                let target = format!("//{}/{path}{query}", content_host_for(host));
                return Redirect::temporary(&target).into_response();
            }
            let dest = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok());
            let opaque = dest.is_none_or(|d| matches!(d, "image" | "font" | "audio" | "video" | "track"));
            if !opaque {
                if let Some(origin) = cross_xite_origin(&address) {
                    return Redirect::temporary(&format!("//{origin}/{path}{query}")).into_response();
                }
            }
        }
    }
    // Release a one-time wrapper nonce if the inner frame passed one (tracks
    // that the request came through the wrapper; EpixNet warns otherwise).
    if let Some(nonce) = &q.wrapper_nonce {
        if !ctx.state.consume_wrapper_nonce(nonce) {
            ctx.state.log("WARNING", format!("Invalid wrapper nonce for /{address}/{path}")).await;
        }
    }
    // A `.epix` name in the URL resolves to the bech32 serving key.
    let mut requested = address;
    let mut address = ctx.state.canonical_key(&requested).await;
    // Off a content host the bytes below are served on the origin the wrapper
    // uses, where the wrapper's iframe sandbox is all that keeps the page an
    // opaque origin, and only inside that iframe. The same sandbox on the
    // response keeps the document opaque wherever it loads: top-level, in a
    // popup, or in a frame another page created. Only the user's NOSANDBOX
    // grant to this xite (the same-origin iframe) lifts it.
    let mut sandbox_response = !local_content
        && !headers.contains_key(CONTENT_HOST_MARKER)
        && !ctx.state.xite_permissions(&address).await.iter().any(|p| p == "NOSANDBOX");
    // A merger xite's `merged-<type>/<address>/<path>` URL serves the merged
    // xite's file (MergerSite's checkMergerPath): retarget everything below -
    // the clone/wait loop, the Range branch, and the read - at the merged xite.
    match if local_content { Ok(None) } else { ctx.state.resolve_merged(&address, &path).await } {
        Ok(Some((maddr, minner))) => {
            requested = maddr.clone();
            address = maddr;
            path = minner;
            // The grant is the merger's; this file is another xite's.
            sandbox_response = !headers.contains_key(CONTENT_HOST_MARKER);
        }
        Ok(None) => {}
        Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
    }
    // ContentFilter: a blocked xite's files are neither served nor fetched,
    // on any route (content host, nonce-carrying frame load, merged path).
    if ctx.state.siteblock_reason(&address).await.is_some() {
        return (StatusCode::FORBIDDEN, "This xite is blocked on this node").into_response();
    }
    // Progressive serve during an on-demand clone (EpixNet's `needFile`, per
    // file): kick the clone off (coalesced with any already running) and serve
    // each file the moment its verified bytes hit disk - the page renders
    // seconds into a big clone because index.html/css/js download first. The
    // entry registers (empty) at clone start, so a registered entry whose
    // requested file is missing gets the same wait-for-disk treatment.
    let registered = ctx.state.has_xite(&address).await;
    if !registered && ctx.state.no_new_xites().await {
        // NoNewSites: don't start a clone for a file request either.
        return (StatusCode::FORBIDDEN, "Adding new xites is disabled on this node")
            .into_response();
    }
    // Never let an unpinned, malformed or stale profile link fall through to
    // a normal file or range read of the current revision. Only a direct
    // address-bar navigation may fetch a missing picture without a session.
    if address == state::PUBLIC_IMAGE_STORE
        && path.starts_with("data/users/")
        && path.ends_with("/avatar.png")
    {
        let selected = selected_file_navigation(&method, &headers)
            && headers.get("sec-fetch-mode").is_some_and(|v| v == "navigate")
            && headers.get("sec-fetch-dest").is_some_and(|v| v == "document")
            && headers.get("sec-fetch-site").is_some_and(|v| v == "none")
            && ctx.state.ui_is_loopback().await
            && !ctx.state.ui_restrict().await;
        let query = strip_wrapper_nonce(raw_query.as_deref().unwrap_or(""));
        let policy = [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, "sandbox"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ];
        return match command::public_file::profile_image(&ctx.state, &path, &query, selected).await {
            Some(bytes) => (policy, [(header::CONTENT_TYPE, "image/png")], bytes).into_response(),
            None => (StatusCode::NOT_FOUND, policy, "not found").into_response(),
        };
    }
    // An html document is the page itself: while its xite's core set (every
    // file the root content.json declares) is still downloading, hold it back
    // instead of serving it the moment it lands. index.html downloads first,
    // so serving it right away boots the page with its styles, scripts and
    // lazy chunks missing - and the wrapper drops its loading screen once the
    // iframe loads, stranding the user in a half-downloaded xite. Non-html
    // assets still serve as they land: only an already-running page asks for
    // them, and each request waits for its own file (EpixNet's needFile).
    let is_html = content_type(&path).starts_with("text/html");
    // A Range request for a declared file we haven't started downloading: it
    // serves through the Range branch below, which pulls only the bytes the
    // range covers (EDX chunk groups for a `b3` entry, pieces for a legacy
    // piecemap), so neither the whole-file fetch gate nor the clone wait loop
    // may swallow it. An entry with neither is not range-fetchable and keeps
    // the whole-file path.
    let range_bigfile = headers.get(header::RANGE).is_some()
        && !ctx.state.xite_file_exists(&address, &path).await
        && (ctx.state.bigfile_total(&address, &path).await.is_some()
            || ctx.state.edx_resolve(&address, &path).await.is_some());
    // An asset request for a file we don't hold but whose content.json (root
    // or a child's - a per-user optional avatar, a merged xite's lazy asset)
    // declares: fetch just that file from peers (EpixNet's `needFile`) instead
    // of falling into the whole-xite clone path below.
    if registered
        && !is_html
        && !range_bigfile
        && !ctx.state.xite_file_exists(&address, &path).await
    {
        if let Some((info, optional)) = ctx.state.file_info_any(&address, &path).await {
            // Optional files are opt-in: without the xite's download flag,
            // never fetch silently - ask the user once (wrapper confirm) and
            // 404 this request; the page retries after they accept.
            if optional && !ctx.state.optional_fetch_allowed(&address).await {
                ctx.state
                    .prompt_optional_download(&address, &path, info.size, None);
                return (StatusCode::NOT_FOUND, "optional file (downloads disabled)")
                    .into_response();
            }
            // Overlay-aware wait. A multi-MB asset pulled over Tor moves at a
            // fraction of clearnet speed - a 2.5MB image measures 25-45s - so
            // the clearnet 45s expired mid-transfer and the browser rendered a
            // broken image even though the file landed moments later. Mirrors
            // PeerAddr::file_timeout's clearnet/overlay split.
            let need_deadline = if epix_core::route_all_via_overlay() {
                std::time::Duration::from_secs(180)
            } else {
                std::time::Duration::from_secs(45)
            };
            let selected = optional && selected_file_navigation(&method, &headers)
                && !ctx.state.ui_restrict().await;
            let need = async {
                if selected {
                    ctx.state.request_optional_file(&address, &path).await
                } else {
                    ctx.state.file_need(&address, &path).await
                }
            };
            match tokio::time::timeout(need_deadline, need).await {
                Ok(Ok(true)) => {} // on disk now - the normal Range/read path serves it
                _ if selected && ctx.state.pending_optional_downloads(&address).await.contains(&path) => {
                    // A non-success status keeps the browser from saving this
                    // notice as the file. Reopening must try the local copy.
                    return (
                        StatusCode::NOT_FOUND,
                        [(header::CACHE_CONTROL, "no-store")],
                        "Download pending. EpixNet will retry when peers are available. You can cancel in the Xite sidebar under Pending downloads.",
                    ).into_response();
                }
                _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
            }
        }
    }
    let still_loading = !range_bigfile
        && (!registered
            || !ctx.state.xite_file_exists(&address, &path).await
            || (is_html && ctx.state.html_doc_gated(&address).await));
    if still_loading && plausible_xite_ref(&requested) && ctx.state.has_on_demand().await {
        // A file request is never the user asking to add a xite: any page can
        // issue an <img>, font or media load for any address, with no prompt.
        // Only a navigation (the wrapper) or an explicit add starts a new
        // registration; here an unknown xite may only wait on an attempt that
        // is already running. A registered but incomplete xite still resumes.
        let attempt_in_flight = |key: &str| {
            ctx.state.is_cloning(key) || ctx.state.clone_attempt_running(key)
        };
        if !registered && !attempt_in_flight(&address) && !attempt_in_flight(&requested) {
            return if is_html {
                download_wait_response(true)
            } else {
                (StatusCode::NOT_FOUND, "unknown xite").into_response()
            };
        }
        // Kick the clone off; also resumes an interrupted clone. Keep the
        // handle so an unsuccessful attempt returns a retryable waiting page
        // instead of serving an incomplete document or stranding the request.
        let ensure = registered.then(|| {
            let state = ctx.state.clone();
            let target = requested.clone();
            tokio::spawn(async move {
                state.ensure_xite(&target).await;
            })
        });
        let ct = content_type(&path).to_string();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
        loop {
            let key = ctx.state.canonical_key(&requested).await;
            // Never boot the page while its required scripts/styles are
            // missing, including the gap between automatic retry attempts.
            let gated = is_html && ctx.state.html_doc_gated(&key).await;
            let attempt_running = ctx.state.is_cloning(&key)
                || ensure.as_ref().map_or_else(
                    || attempt_in_flight(&key) || attempt_in_flight(&requested),
                    |ensure| !ensure.is_finished(),
                );
            if !gated
                && ctx.state.has_xite(&key).await
                && ctx.state.xite_file_exists(&key, &path).await
            {
                address = key; // the file is on disk - serve the normal path
                break;
            }
            // Once the name resolved (or was an address all along), the clone
            // dir is known - check the disk.
            let disk_key = if key != requested || requested.starts_with("epix1") {
                Some(key)
            } else {
                None
            };
            if let Some(k) = disk_key {
                match ctx.state.loading_file(&k, &path) {
                    crate::state::LoadingFile::Ready(_) if gated => {} // wait for the core set
                    crate::state::LoadingFile::Ready(bytes) => {
                        let bytes = substitute_html_vars(&ctx.state, &k, &ct, bytes).await;
                        return sandbox_shared_origin(serve_file_conditional(&ct, &headers, bytes), sandbox_response);
                    }
                    crate::state::LoadingFile::NotInXite => {
                        return (StatusCode::NOT_FOUND, "not found").into_response();
                    }
                    crate::state::LoadingFile::Pending => {
                        // Programmatically registered xites may live outside
                        // the clone data directory. Their accepted manifest
                        // still distinguishes an absent path from a declared
                        // file waiting to download, including optional files.
                        // Pending was observed before the completeness check:
                        // the last file may have arrived in between. A clone
                        // can also finish its disk writes before adopting its
                        // manifest, so a missing declaration is inconclusive
                        // until that metadata is loaded.
                        if ctx.state.has_xite(&k).await
                            && (ctx.state.xite_owned(&k).await
                                || ctx.state.xite_core_complete(&k).await)
                            && ctx.state.content(&k).await.is_some()
                            && ctx.state.file_info_any(&k, &path).await.is_none()
                            && !ctx.state.xite_file_exists(&k, &path).await
                        {
                            return (StatusCode::NOT_FOUND, "not found").into_response();
                        }
                    }
                }
            }
            if std::time::Instant::now() >= deadline || !attempt_running {
                return download_wait_response(is_html);
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    let ct = content_type(&path).to_string();
    // Range request → 206 Partial Content, streamed from disk (big files seek
    // in the browser without loading the whole file).
    if let Some(range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        // On-disk size; a big file never touched before has no sparse file
        // yet, so fall back to its declared size (bigfile_fetch_range below
        // creates the file).
        let on_disk = ctx.state.file_size(&address, &path).await;
        // A bigfile Range request that would START a download (nothing on
        // disk yet) is optional content arriving silently: same opt-in gate
        // as the whole-file path above. A partially-fetched file keeps
        // streaming - it was permitted when it started.
        if on_disk.is_none() {
            if let Some((info, true)) = ctx.state.file_info_any(&address, &path).await {
                if !ctx.state.optional_fetch_allowed(&address).await {
                    ctx.state
                        .prompt_optional_download(&address, &path, info.size, None);
                    return (StatusCode::NOT_FOUND, "optional file (downloads disabled)")
                        .into_response();
                }
            }
        }
        let total = match on_disk {
            Some(total) => Some(total),
            None => match ctx.state.bigfile_total(&address, &path).await {
                Some(t) => Some(t),
                // An EDX file that has never been touched has no piecemap and
                // no sparse file; its total comes from the signed manifest.
                None => ctx.state.edx_size(&address, &path).await,
            },
        };
        if let Some(total) = total {
            if let Some((start, end)) = parse_range(range, total) {
                if start >= total {
                    // Unsatisfiable range: 416 with the real length (RFC 9110),
                    // not 404 - native players treat 404 as the resource being
                    // gone and tear the stream down.
                    let mut h = file_headers(&ct, StatusCode::RANGE_NOT_SATISFIABLE);
                    if let Ok(v) = header::HeaderValue::from_str(&format!("bytes */{total}")) {
                        h.insert(header::CONTENT_RANGE, v);
                    }
                    return (StatusCode::RANGE_NOT_SATISFIABLE, h, "").into_response();
                }
                let end = end
                    .unwrap_or(total - 1)
                    .min(total - 1)
                    .min(start.saturating_add(RANGE_MAX_CHUNK - 1));
                let len = (end - start + 1) as usize;
                // EDX: fetch just this range over the verified path and serve it
                // straight from the object store (media seek, no whole-file
                // download). The fetch may return only a contiguous PREFIX of
                // the window (overlay peers mid-transfer): serve that prefix
                // as a shorter 206 - the browser re-requests the remainder -
                // instead of 404ing bytes we hold. Falls through to the
                // legacy path on miss/error (zero bytes available).
                let edx = ctx.state.edx_fetch_range(&address, &path, start, len as u64).await;
                if let Some(Ok(Some(bytes))) = &edx {
                    if !bytes.is_empty() {
                        let end = start + bytes.len() as u64 - 1;
                        let mut h = file_headers(&ct, StatusCode::PARTIAL_CONTENT);
                        if let Ok(v) =
                            header::HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            h.insert(header::CONTENT_RANGE, v);
                        }
                        return sandbox_shared_origin(
                            (StatusCode::PARTIAL_CONTENT, h, bytes.clone()).into_response(),
                            sandbox_response,
                        );
                    }
                }
                // EDX range missed: serve the covering bytes if they are already
                // on disk (a legacy file present locally); otherwise this range
                // is unavailable (msgpack range fetch retired). A short read
                // gets its Content-Range recomputed from the bytes actually
                // read - advertising the requested end over a shorter body
                // desyncs strict players.
                if let Some(bytes) = ctx.state.read_file_range(&address, &path, start, len).await {
                    if !bytes.is_empty() {
                        let end = start + bytes.len() as u64 - 1;
                        let mut h = file_headers(&ct, StatusCode::PARTIAL_CONTENT);
                        if let Ok(v) = header::HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
                            h.insert(header::CONTENT_RANGE, v);
                        }
                        return sandbox_shared_origin(
                            (StatusCode::PARTIAL_CONTENT, h, bytes).into_response(),
                            sandbox_response,
                        );
                    }
                }
                // The file is declared and the range is satisfiable, but the
                // bytes are not here YET - the EDX groups covering the range
                // have not landed (or a legacy bigfile is still filling in via
                // the whole-file path). Falling through would answer 404,
                // which a media element reads as "this resource is gone": it
                // tears the stream down and the user is dropped back to the
                // start of the film, for what is really a "not yet". 503 +
                // Retry-After says the same thing in a form a player can act
                // on - re-request the same range - and matches what the rest
                // of this path already assumes, that a short or missing answer
                // is re-requested rather than fatal.
                let mut h = file_headers(&ct, StatusCode::SERVICE_UNAVAILABLE);
                h.insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    h,
                    "range not available yet; retry",
                )
                    .into_response();
            }
        }
    }
    match ctx.state.read_file(&address, &path).await {
        Some(bytes) => {
            let bytes = substitute_html_vars(&ctx.state, &address, &ct, bytes).await;
            sandbox_shared_origin(serve_file_conditional(&ct, &headers, bytes), sandbox_response)
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

/// EpixNet substitutes wrapper variables in served .html files
/// (`replaceHtmlVariables` + Translate): `{themeclass}` (the user's theme, or
/// empty while the user follows the system theme),
/// `{xite_modified}` (content.json's modified time) and the `lang={lang}`
/// cache-buster. Xites key their styling off `body.theme-…`, so serving the
/// raw placeholder leaves them unstyled.
async fn substitute_html_vars(
    state: &Arc<AppState>,
    address: &str,
    content_type: &str,
    bytes: Vec<u8>,
) -> Vec<u8> {
    if !content_type.starts_with("text/html") {
        return bytes;
    }
    let mut text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => return e.into_bytes(),
    };
    text = text.replace("{themeclass}", &state.xite_theme_class().await);
    text = text.replace("lang={lang}", &format!("lang={}", state.ui_language().await));
    if text.contains("{site_modified}") {
        let modified = state
            .content(address)
            .await
            .and_then(|c| c.get("modified").and_then(|m| m.as_f64()))
            .unwrap_or(0.0) as i64;
        text = text.replace("{site_modified}", &modified.to_string());
    }
    text.into_bytes()
}

#[derive(Deserialize)]
struct FileQuery {
    wrapper_nonce: Option<String>,
}

#[derive(Deserialize)]
struct UploadQuery {
    upload_nonce: Option<String>,
}

/// `POST /EpixNet-Internal/BigfileUpload?upload_nonce=<nonce>` - receive a big
/// file's bytes (from `bigfileUploadInit`), hash + store them, and return the
/// merkle root + piece info. Accepts a raw body or a single multipart part.
async fn bigfile_upload(
    State(ctx): State<Ctx>,
    Query(q): Query<UploadQuery>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Response {
    if !ctx.state.bigfile_enabled().await {
        return (StatusCode::FORBIDDEN, "Bigfile plugin is disabled").into_response();
    }
    let Some(nonce) = q.upload_nonce else {
        return (StatusCode::BAD_REQUEST, "missing upload_nonce").into_response();
    };
    let upload_error = |status: StatusCode, error: String| {
        (status, [(header::CONTENT_TYPE, "application/json")], json!({ "error": error }).to_string())
            .into_response()
    };
    // The body may be as large as the size declared at `bigfileUploadInit`
    // (plus the multipart framing), and no larger. A refused body leaves the
    // nonce valid; the finish step checks the exact length.
    let Some(declared) = ctx.state.bigfile_upload_declared_size(&nonce) else {
        return upload_error(StatusCode::BAD_REQUEST, "Unknown or expired upload nonce".into());
    };
    let content_type = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let overhead = if content_type.starts_with("multipart/form-data") {
        BIGFILE_MULTIPART_OVERHEAD
    } else {
        0
    };
    let limit = declared.saturating_add(overhead);
    let mut stream = body.into_data_stream();
    let mut received = Vec::new();
    while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(error) => {
                return upload_error(StatusCode::BAD_REQUEST, format!("Could not read upload body: {error}"));
            }
        };
        if (received.len() + chunk.len()) as u64 > limit {
            return upload_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("Upload body exceeds the declared size of {declared} bytes"),
            );
        }
        received.extend_from_slice(&chunk);
    }
    let body = received;
    // If multipart/form-data, extract the single file part's bytes.
    let data: &[u8] = if content_type.starts_with("multipart/form-data") {
        match extract_multipart_file(&body) {
            Some(slice) => slice,
            None => return (StatusCode::BAD_REQUEST, "malformed multipart body").into_response(),
        }
    } else {
        &body
    };
    let result = match headers.get(header::HOST).and_then(|value| value.to_str().ok())
        .and_then(loopback_content::address)
    {
        Some(xite) => ctx.state.bigfile_upload_finish_for_xite(&nonce, data, &xite).await,
        None => ctx.state.bigfile_upload_finish(&nonce, data).await,
    };
    match result {
        Ok(r) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            json!({
                "merkle_root": r.merkle_root,
                "piece_num": r.piece_num,
                "piece_size": r.piece_size,
                "inner_path": r.inner_path,
            })
            .to_string(),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "application/json")],
            json!({ "error": e }).to_string(),
        )
            .into_response(),
    }
}

/// Extract the single file part's bytes from a `multipart/form-data` body: the
/// content between the first blank line (`\r\n\r\n`) after the part headers and
/// the trailing boundary. Good enough for the wrapper's single-file XHR upload.
fn extract_multipart_file(body: &[u8]) -> Option<&[u8]> {
    let header_end = find_subslice(body, b"\r\n\r\n")? + 4;
    let rest = &body[header_end..];
    // The part ends at the last CRLF before the closing boundary line (`--…`).
    let boundary_start = rfind_subslice(rest, b"\r\n--")?;
    Some(&rest[..boundary_start])
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Parse an HTTP `Range: bytes=start-end` (single range). `end` is optional.
/// The suffix form `bytes=-N` (last N bytes) resolves against `total`; native
/// media players (AVFoundation and friends) fetch an mp4's trailing moov atom
/// this way, so refusing it breaks seeking outright.
fn parse_range(header: &str, total: u64) -> Option<(u64, Option<u64>)> {
    let spec = header.trim().strip_prefix("bytes=")?.trim();
    if let Some(n) = spec.strip_prefix('-') {
        let n: u64 = n.trim().parse().ok()?;
        if n == 0 {
            return None;
        }
        return Some((total.saturating_sub(n), None));
    }
    let (start, end) = spec.split_once('-')?;
    let start: u64 = start.trim().parse().ok()?;
    let end = end.trim();
    let end = if end.is_empty() { None } else { Some(end.parse().ok()?) };
    Some((start, end))
}

/// Security + caching headers for an inner xite file, matching EpixNet's
/// `sendHeader`: Referrer-Policy, Cache-Control by type, and
/// Content-Disposition:attachment for file types dangerous to render inline
/// (svg/xml/pdf/flash).
///
/// A xite's own files carry no Content-Security-Policy on their content host:
/// the page has a real origin of its own there. Applying a noscript CSP to
/// those files would block the xite's own scripts. In the shared-origin
/// fallback `serve_file` adds [`SHARED_ORIGIN_SANDBOX`], the wrapper iframe's
/// own sandbox, so the file stays opaque outside that iframe too. Raw
/// responses and foreign files served through a loopback content host add
/// their restrictive response policy.
fn file_headers(content_type: &str, status: StatusCode) -> axum::http::HeaderMap {
    let mut pairs = vec![
        (header::CONTENT_TYPE, content_type.to_string()),
        (header::ACCEPT_RANGES, "bytes".to_string()),
        (header::REFERRER_POLICY, "same-origin".to_string()),
    ];
    // Download (don't render) types that can carry active content.
    if ["/svg", "/xml", "/x-shockwave-flash", "/pdf"].iter().any(|t| content_type.contains(t)) {
        pairs.push((header::CONTENT_DISPOSITION, "attachment".to_string()));
    }
    let base = content_type.split('/').next().unwrap_or("");
    let cacheable = matches!(base, "image" | "video" | "font")
        || content_type.starts_with("application/javascript")
        || content_type.starts_with("text/css");
    // `no-cache` = store, but revalidate before every use (the ETag the file
    // handler adds makes that a 304 while unchanged). EpixNet served these
    // with max-age=600, but the wrapper navigates its iframe from SCRIPT, so
    // a user's hard reload never bypass-caches the inner xite's assets: a
    // freshly published script kept running stale for up to 10 minutes with
    // no recourse. Revalidation makes a publish visible on the next reload.
    let cache = if matches!(status, StatusCode::OK | StatusCode::PARTIAL_CONTENT) && cacheable {
        "public, no-cache"
    } else {
        "no-cache, no-store, private, must-revalidate, max-age=0"
    };
    pairs.push((header::CACHE_CONTROL, cache.to_string()));
    header_map(pairs)
}

/// The magnet a xite hands `/bt/stream`, percent-encoded by the caller so its
/// own `&`/`=` survive query parsing (axum decodes the single `m` value back to
/// the full `magnet:?...` URI).
#[cfg(feature = "bittorrent")]
#[derive(serde::Deserialize)]
struct BtStreamQuery {
    m: String,
}

/// Stream a magnet's largest media file as 206 ranges. The engine fetches and
/// SHA-1-verifies pieces from web seeds (through the node's Tor proxy when it is
/// routing), so the xite page itself never speaks BitTorrent. Engine errors map
/// to a status the player can act on: 416 for an unsatisfiable range, 501 when
/// nothing is streamable over the current transport (no web seed / no metadata
/// source), 502 for an upstream fetch or verification failure.
#[cfg(feature = "bittorrent")]
async fn serve_bt_stream(
    State(ctx): State<Ctx>,
    Query(q): Query<BtStreamQuery>,
    headers: axum::http::HeaderMap,
) -> Response {
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    match ctx.bt.stream(&q.m, range).await {
        Ok(served) => {
            let mut h = file_headers(&served.content_type, StatusCode::PARTIAL_CONTENT);
            if let Ok(v) = header::HeaderValue::from_str(&format!(
                "bytes {}-{}/{}",
                served.start, served.end, served.total
            )) {
                h.insert(header::CONTENT_RANGE, v);
            }
            (StatusCode::PARTIAL_CONTENT, h, served.bytes).into_response()
        }
        Err(e) => {
            use epix_bt::EngineError::{
                NoWebSeed, Swarm, SwarmDisabled, Unsatisfiable, UnsupportedSource,
            };
            use epix_bt::SwarmError::{NoMetadata, NoPeers};
            let status = match &e {
                Unsatisfiable => StatusCode::RANGE_NOT_SATISFIABLE,
                UnsupportedSource => StatusCode::BAD_REQUEST,
                // Nothing streamable over this transport (no web seed, or a
                // trackerless magnet while Tor is in always mode).
                NoWebSeed | SwarmDisabled => StatusCode::NOT_IMPLEMENTED,
                // Peer discovery ran but found nothing usable - a timeout the
                // player can retry, not a permanent "not implemented".
                Swarm(NoPeers | NoMetadata) => StatusCode::GATEWAY_TIMEOUT,
                _ => StatusCode::BAD_GATEWAY,
            };
            (status, format!("bt stream: {e}")).into_response()
        }
    }
}

/// The response sandbox for a xite file served on an origin the wrapper also
/// uses: the token list of the wrapper's iframe (`ui/wrapper.html`), so the
/// page inside that iframe keeps exactly what it had, and never
/// `allow-same-origin`.
const SHARED_ORIGIN_SANDBOX: &str = "sandbox allow-forms allow-scripts allow-downloads allow-top-navigation allow-popups allow-modals allow-presentation allow-pointer-lock allow-popups-to-escape-sandbox";

/// Keep a xite file an opaque origin however the browser loads it. Only a
/// document is affected: scripts, styles, media and data ignore the directive.
fn sandbox_shared_origin(mut response: Response, sandbox: bool) -> Response {
    if sandbox {
        response.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            header::HeaderValue::from_static(SHARED_ORIGIN_SANDBOX),
        );
    }
    response
}

/// Serve xite-file bytes with an ETag, answering a matching `If-None-Match`
/// with `304 Not Modified` so the `no-cache` policy above stays cheap: an
/// unchanged file revalidates with an empty response instead of a re-download.
/// The tag is a content hash, so it changes exactly when a publish (or a local
/// edit) changes the file.
fn serve_file_conditional(
    ct: &str,
    req_headers: &axum::http::HeaderMap,
    bytes: Vec<u8>,
) -> Response {
    let etag = format!("\"{:016x}\"", {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        bytes.hash(&mut h);
        h.finish()
    });
    let mut headers = file_headers(ct, StatusCode::OK);
    if let Ok(v) = header::HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, v);
    }
    let matches = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm.split(',').any(|t| t.trim() == etag));
    if matches {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    (headers, bytes).into_response()
}

/// Build a `HeaderMap` from name/value pairs (bad values are skipped).
fn header_map(pairs: Vec<(header::HeaderName, String)>) -> axum::http::HeaderMap {
    let mut map = axum::http::HeaderMap::new();
    for (name, value) in pairs {
        if let Ok(v) = header::HeaderValue::from_str(&value) {
            map.insert(name, v);
        }
    }
    map
}

/// The wrapper's script-nonce CSP header value (EpixNet's `script_nonce` path).
///
/// `wasm-unsafe-eval` permits WebAssembly COMPILATION only (scripts still need
/// the nonce; JS eval stays blocked). The Epix wallet injects its provider
/// into every page, wrapper included, and its crypto is wasm - without this
/// the wrapper console reports "blocked WebAssembly (script-src)" on every
/// page view.
fn wrapper_csp(script_nonce: &str) -> String {
    // Passive media (img/media/font) is intentionally cross-origin. In the
    // desktop browser each xite is its OWN origin (https://<name>.epix), so a
    // xite that legitimately shows another's content - an EpixTalk avatar whose
    // URL lives on the poster's xite, an embedded image or video - is
    // cross-origin and `'self'` would block it. Loopback/mobile content now
    // also has a separate origin per xite. These passive sources retain the
    // existing policy from issue #337: `connect-src`
    // is already `*`, a strictly more capable channel. The script nonce, not
    // the resource origins, is the real boundary here.
    // Gecko checks frame-src when a sandboxed xite downloads a generated blob.
    // The iframe's sandbox still isolates that document from the wrapper.
    format!(
        "default-src 'none'; script-src 'nonce-{script_nonce}' 'wasm-unsafe-eval'; \
         img-src * blob: data:; media-src * blob: data:; font-src * data:; \
         style-src 'self' blob: 'unsafe-inline'; worker-src 'self'; connect-src *; frame-src * blob:; frame-ancestors 'none'"
    )
}

/// Minimal HTML attribute escaping for wrapper-injected values.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "png" => "image/png",
        "gif" => "image/gif",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "webmanifest" => "application/manifest+json",
        "xml" => "text/xml; charset=utf-8",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        // Gecko refuses <track> caption files served with any other type, so
        // without this captions silently never show.
        "vtt" => "text/vtt; charset=utf-8",
        "mp3" => "audio/mpeg",
        "ogg" => "application/ogg",
        "oga" => "audio/ogg",
        "ogv" => "video/ogg",
        "otf" => "font/otf",
        "eot" => "font/eot",
        "asc" => "application/pgp-keys",
        "gpg" => "application/pgp-encrypted",
        "sig" => "application/pgp-signature",
        _ => "application/octet-stream",
    }
}

#[derive(Deserialize)]
struct WsQuery {
    wrapper_key: Option<String>,
    xite: Option<String>,
    /// The wrapper page load this socket belongs to: new on every load of
    /// the wrapper page, the same on each of its reconnects.
    page: Option<String>,
}

/// Whether `page` is a page-load id a wrapper sends (`page` on its socket
/// URL): 8 to 64 characters of `[A-Za-z0-9_-]`.
fn valid_page_id(page: &str) -> bool {
    (8..=64).contains(&page.len())
        && page
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn ws_upgrade(
    State(ctx): State<Ctx>,
    Query(q): Query<WsQuery>,
    proxy: Option<axum::Extension<BrowserProxy>>,
    headers: axum::http::HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // Reject a WebSocket whose Origin isn't the request host or a
    // previously-served wrapper host - so a cross-origin page, another
    // loopback port included, can't drive the local command API (EpixNet's
    // allowed_ws_origins check).
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).unwrap_or("");
    // The xite page is never the wrapper. In path mode it is an opaque origin
    // (the iframe sandbox has no `allow-same-origin`), so a WebSocket it
    // opens itself says `Origin: null`; in host mode it lives on a content
    // host, which is neither a wrapper origin nor a host the wrapper
    // connects to. Refuse both before anything else.
    if origin == "null" || loopback_content::is_content_origin(origin) {
        return (StatusCode::FORBIDDEN, "Invalid origin").into_response();
    }
    let origin_host = origin.rsplit("://").next().unwrap_or("");
    if content_host_xite(strip_port(origin_host)).is_some() || content_host_xite(strip_port(host)).is_some() {
        return (StatusCode::FORBIDDEN, "Invalid origin").into_response();
    }
    if !ctx.state.is_ws_origin_allowed(origin_host, host) {
        return (StatusCode::FORBIDDEN, "Invalid origin").into_response();
    }
    // The wrapper page embeds its xite's secret `wrapper_key` (a random value
    // only the wrapper receives); presenting it binds the session to that
    // xite AND marks the socket as the wrapper chrome, which is what lets its
    // elevated-id commands carry authority. The key is the only way to bind
    // a socket to a xite. A socket bound by naming the xite (its address or
    // `.epix` name as the key, or `?xite=`) proved nothing, yet it would act
    // as that xite: every grant the xite holds, and the dashboard holds ADMIN
    // at a public address. So an unknown key is refused, as EpixNet answers
    // "Wrapper key not found". A wrapper in resolving mode (the name has no
    // address yet) sends an empty key: that session binds to no xite at all.
    // The key also needs the wrapper's own origin (the request host, or a
    // host the wrapper was served from): a key that leaked to some other
    // origin buys nothing.
    let wrapper_origin = origin_host.is_empty()
        // Ports are part of an origin. Another server on the same loopback
        // host must not acquire wrapper authority if it learns a key.
        || origin_host == host
        || ctx.state.is_served_wrapper_host(origin_host);
    let (xite, wrapper) = match q.wrapper_key.filter(|key| !key.is_empty()) {
        Some(key) => match ctx.state.xite_by_wrapper_key(&key).await {
            Some(address) if wrapper_origin => (Some(address), true),
            Some(_) => return (StatusCode::FORBIDDEN, "Invalid origin").into_response(),
            None => return (StatusCode::FORBIDDEN, "Wrapper key not found").into_response(),
        },
        None if q.xite.as_deref().is_some_and(|key| !key.is_empty()) => {
            return (StatusCode::FORBIDDEN, "Wrapper key not found").into_response();
        }
        None => (None, false),
    };
    let page = q.page.filter(|page| valid_page_id(page));
    let browser_proxy = proxy.is_some() && is_proxy_host(strip_port(host));
    ws.on_upgrade(move |socket| handle_ws(socket, ctx, xite, wrapper, page, browser_proxy))
}

/// One item pumped from the shared event broadcast to a connection's queue.
enum Pumped {
    Event(state::UiEvent),
    /// The broadcast wrapped past this connection's cursor and events were
    /// lost. The forwarder repairs the damage it can: a lost `updated` event
    /// would strand a xite row's "Updating..." pill forever.
    Lagged,
}

async fn handle_ws(
    socket: WebSocket,
    ctx: Ctx,
    xite: Option<String>,
    wrapper: bool,
    page: Option<String>,
    browser_proxy: bool,
) {
    use futures_util::{SinkExt, StreamExt};
    let mut session = if wrapper {
        WsSession::new_wrapper(ctx.state.clone(), xite)
    } else {
        WsSession::new(ctx.state.clone(), xite)
    };
    session.browser_proxy = browser_proxy;
    let session = std::sync::Arc::new(session);
    // Don't read the broadcast directly in the select loop below: while
    // `sink.send` waits on a slow socket (a backgrounded tab that stops
    // reading), a sync burst - one setSiteInfo per arriving file - wraps the
    // broadcast's ring buffer and events are dropped, updating/updated pairs
    // included. A pump task that does nothing but move events into this
    // connection's own unbounded queue can't fall behind, so nothing is
    // dropped (EpixNet writes to each websocket's own queue the same way).
    let mut broadcast_rx = ctx.state.subscribe_events();
    let (event_tx, mut events) = tokio::sync::mpsc::unbounded_channel::<Pumped>();
    let bound_xite = session.xite.clone();
    let pump = tokio::spawn(async move {
        loop {
            let item = match broadcast_rx.recv().await {
                // Keep private messages out of unrelated sockets' queues.
                // The wider siteChanged subscriptions below apply only to
                // ordinary Xite updates. Missing targets fail closed.
                Ok(ev) if ev.target_only && (ev.target.is_none() || ev.target != bound_xite) => continue,
                Ok(ev) => Pumped::Event(ev),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Pumped::Lagged,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            if event_tx.send(item).is_err() {
                break; // connection gone
            }
        }
    });
    // Register this connection as bound to its xite (after subscribing, so no
    // event can slip through the gap) and flush any confirm/prompt that was
    // pushed for the xite while nothing was bound - the fix for prompts that
    // only appeared after a restart. Delivered once, to this connection.
    if let Some(addr) = session.xite.clone() {
        // A wrapper names its page load: a dialog asked on this tab then
        // lives while the page does, across this socket's reconnects, and a
        // reload (a new page that never saw it) frees its caller.
        if let Some(page) = page.as_deref().filter(|_| wrapper) {
            ctx.state.set_conn_page(session.id, page);
        }
        for payload in ctx.state.register_bound_conn(&addr, session.id) {
            ctx.state.deliver_payload_to(session.id, payload);
        }
    }
    let (mut sink, mut stream) = socket.split();
    // Replies from concurrently-running command handlers (the sink has one
    // writer: this loop).
    let (reply_tx, mut replies) = tokio::sync::mpsc::unbounded_channel::<String>();
    loop {
        tokio::select! {
            // Xite -> server requests. Each command runs on its OWN task
            // (EpixNet runs every ws action in its own greenlet): the wrapper
            // and the inner page share this single connection, so a command
            // that waits on the user (certXid's account dialog, a confirm) or
            // on the network (fileGet's download wait) must not stall it -
            // the dialog events AND the user's answer ride this same socket,
            // and every later command (the page's boot queries) would queue
            // behind the wait forever.
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let ctx = ctx.clone();
                        let session = session.clone();
                        let reply_tx = reply_tx.clone();
                        tokio::spawn(async move {
                            let reply = handle_text(&ctx, &session, &text).await;
                            // An empty reply (e.g. a response to a pushed
                            // callback) isn't sent back.
                            if !reply.is_empty() {
                                let _ = reply_tx.send(reply);
                            }
                        });
                    }
                    Some(Ok(_)) => {} // ignore non-text frames (ping/pong/binary)
                    _ => break, // stream closed or errored
                }
            }
            // A finished command's response.
            Some(reply) = replies.recv() => {
                if sink.send(Message::Text(reply.into())).await.is_err() {
                    break;
                }
            }
            // Server -> xite pushed events (setSiteInfo, setAnnouncerInfo, …).
            event = events.recv() => {
                match event {
                    Some(Pumped::Event(ev)) => {
                        // Per-connection routing first: an event caused by this
                        // connection's own command is never echoed back to it
                        // (EpixNet's `ws != self` - the page already knows what
                        // it did, and the echo re-renders it mid-interaction),
                        // and a single-recipient event reaches only its
                        // addressee (EpixNet's `self.cmd`).
                        if ev.exclude == Some(session.id) {
                            continue;
                        }
                        if let Some(only) = ev.only {
                            if only != session.id {
                                continue;
                            }
                            let merged = match (&ev.target, session.xite.as_deref()) {
                                (Some(addr), Some(xite)) if addr != xite => {
                                    merger_receives(&ctx.state, Some(xite), addr).await
                                }
                                _ => false,
                            };
                            let payload = if merged {
                                merger_payload(&ctx.state, session.xite.as_deref(), ev.payload).await
                            } else {
                                ev.payload
                            };
                            if sink.send(Message::Text(payload.into())).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        // Deliver only if the connection joined the event's
                        // channel (ungated events always pass) and it is for this
                        // connection's xite (untargeted events always pass).
                        let channel_ok = match &ev.channel {
                            None => true,
                            Some(ch) => session.in_channel(ch),
                        };
                        // None: not for this connection. Some(true): a merged
                        // xite's event on its merger's page.
                        let delivery = match (&ev.target, &ev.channel) {
                            (None, _) => Some(false),
                            // Bound xite matches, or the connection joined this
                            // channel for all xites (channelJoinAllsite), or the
                            // event is for a xite merged into this connection's
                            // merger xite (EpixNet forwards merged xites' events
                            // to their merger's sockets - Git Epix's repo pages
                            // track their repo xite's download this way).
                            (Some(addr), channel) => {
                                if session.xite.as_deref() == Some(addr.as_str())
                                    || channel.as_deref().is_some_and(|ch| session.in_allsite(ch))
                                {
                                    Some(false)
                                } else if merger_receives(&ctx.state, session.xite.as_deref(), addr).await {
                                    Some(true)
                                } else {
                                    None
                                }
                            }
                        };
                        let Some(merged) = delivery.filter(|_| channel_ok) else {
                            continue;
                        };
                        let payload = if merged {
                            merger_payload(&ctx.state, session.xite.as_deref(), ev.payload).await
                        } else if ev.channel.as_deref() == Some("serverChanged") && session.direct_desktop() {
                            // Apply the same connection scope as a serverInfo request.
                            let Ok(mut event) = serde_json::from_str::<Value>(&ev.payload) else { continue };
                            if event["cmd"] == "setServerInfo" {
                                session.scope_browser_info(&mut event["params"]);
                            }
                            event.to_string()
                        } else {
                            ev.payload
                        };
                        if sink.send(Message::Text(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    // Events were dropped before reaching this connection's
                    // queue. Re-send the closing `updated` event for every
                    // finished xite: if the drop swallowed one, its row's
                    // "Updating..." pill would never clear (a harmless extra
                    // "Updated!" flash otherwise).
                    Some(Pumped::Lagged) => {
                        ctx.state.push_missed_update_results(session.id).await;
                    }
                    None => break, // pump ended (state shutting down)
                }
            }
        }
    }
    if let Some(addr) = &session.xite {
        ctx.state.unregister_bound_conn(addr, session.id);
    }
    // A console's log stream ends with its connection (EpixNet's streamer
    // stopped once its websocket closed).
    ctx.state.console_log_streams_close(session.id).await;
    pump.abort();
}

/// A merged xite's event as its merger's page gets it: a `setSiteInfo` carries
/// the merger's identity fields, because that page's writes into the merged
/// xite sign as the merger's identity ([`AppState::merger_view_of_event`]).
async fn merger_payload(state: &Arc<AppState>, merger: Option<&str>, payload: String) -> String {
    let Some(merger) = merger else { return payload };
    state
        .merger_view_of_event(&payload, merger)
        .await
        .unwrap_or(payload)
}

/// Whether a session bound to `session_xite` should also receive events
/// targeted at `target` because `target` is merged into it: the session's
/// xite holds a `Merger:<type>` permission matching the target's
/// `merged_type`. Mirrors EpixNet's MergerSite plugin, which notifies a
/// merger xite's websockets about its merged xites' changes.
async fn merger_receives(
    state: &Arc<AppState>,
    session_xite: Option<&str>,
    target: &str,
) -> bool {
    let Some(merger) = session_xite else { return false };
    if merger == target {
        return false;
    }
    let Some(merged_type) = state.xite_merged_type(target).await else { return false };
    state.merger_types(merger).await.contains(&merged_type)
}

/// Parse one `{cmd, id, params}` request and format the EpixFrame response.
async fn handle_text(ctx: &Ctx, session: &WsSession, text: &str) -> String {
    let req: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return json!({"cmd": "response", "to": 0, "error": "invalid JSON"}).to_string(),
    };
    let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
    let id = req.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    // The chrome marks every frame it forwards for its page (`page`), and a
    // page's id is always below the chrome's own range. The id alone used to
    // tell the two apart, so a page command the chrome restamped with one of
    // its own ids (a page sent `id: null`) ran with the chrome's authority
    // and granted its xite ADMIN. Whatever the chrome does to a page frame's
    // id, it never carries the chrome's authority: refuse it here, before the
    // dialog answers and the dispatcher that both trust an elevated id.
    if id >= crate::command::WRAPPER_ID_BASE && req.get("page").is_some() {
        ctx.state
            .log("WARNING", format!("ws {cmd}: page frame with wrapper id {id} refused"))
            .await;
        return json!({"cmd": "response", "to": id, "result": {"error": "Invalid message id"}}).to_string();
    }

    // A reply to a server-pushed confirm/prompt: resolve the waiting callback
    // rather than dispatching it as a command. `to` is the pushed event's id.
    if cmd == "response" {
        // Only the wrapper chrome (an elevated id on a socket that presented
        // the xite's `wrapper_key`) or the operator socket may answer a pushed
        // confirm or prompt. Callback ids are sequential, so a page forwarding
        // `response` frames with guessed `to` values, or opening its own
        // socket, could otherwise accept its own dialogs.
        if !crate::command::is_wrapper_authority(session, id) {
            ctx.state
                .log("WARNING", format!("ws response with non-wrapper id {id} ignored"))
                .await;
            return String::new();
        }
        if let Some(to) = req.get("to").and_then(|v| v.as_i64()) {
            let result = req.get("result").cloned().unwrap_or(Value::Null);
            // Nothing waits on `to` any more: the dialog was answered already,
            // or its wait was given up. Say so rather than drop it silently,
            // but never log the answer itself (a prompt's may be a secret).
            if !ctx.state.resolve_callback(to, result) {
                ctx.state
                    .log("INFO", format!("ws response to unknown or expired callback {to} ignored"))
                    .await;
            }
        }
        return String::new(); // no reply to a response
    }

    match ctx.registry.dispatch(session, cmd, &params, id).await {
        Ok(result) => json!({"cmd": "response", "to": id, "result": result}).to_string(),
        // EpixNet convention: a command error is the result being
        // `{"error": ...}`, which is what xite scripts and epixframe.js read
        // (a top-level `error` field is dropped by callback-mode ws.cmd).
        Err(error) => {
            // Xite scripts often iterate an expected array and die on the
            // error object instead - a frozen page whose cause never reached
            // any log. Name every errored command here.
            ctx.state
                .log("INFO", format!("ws {cmd} -> error: {error}"))
                .await;
            json!({"cmd": "response", "to": id, "result": { "error": error }}).to_string()
        }
    }
}

// ---- UiPassword: session gate + login/logout routes ------------------------

/// Middleware: when a UI password is configured, require a valid `session_id`
/// cookie on every request except the login page and favicon. Unauthenticated
/// requests get the login page.
#[cfg(feature = "ui-password")]
async fn ui_password_gate(
    State(ctx): State<Ctx>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    // /Login and /Logout are mounted outside `security_gate`, and the login
    // page below answers before it. A xite's content host gets neither: the
    // logout form carries the node CSRF token.
    let host = request.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let proxied = request.extensions().get::<BrowserProxy>().is_some();
    if let Some(response) = content_host_node_route(&ctx, request.method(), request.uri().path(), host, proxied).await {
        return response;
    }
    if ctx.state.ui_password().await.is_none() {
        return next.run(request).await;
    }
    let path = request.uri().path();
    // The native addon endpoint has independent per-run authentication. It
    // never inherits page cookies or grants access to other UI routes.
    if path == "/Login" || path.ends_with("favicon.ico") || path == addon_broker::PATH
        || path == NMH_STATUS_PATH
    {
        return next.run(request).await;
    }
    let cookie = request
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok());
    if uipassword::session_valid(&uipassword::cookie_session_id(cookie)) {
        return next.run(request).await;
    }
    // Host mode: the wrapper on the chrome host holds the session cookie, but
    // the xite page lives on its content host, which the browser scopes that
    // host-only cookie away from. The wrapper's iframe document request
    // carries a wrapper nonce that was issued only to a wrapper render this
    // gate already admitted, so it proves the session: answer it and hand
    // the content host a session of its own for the page's later requests.
    if request.headers().contains_key(CONTENT_HOST_MARKER) {
        let nonce = request
            .uri()
            .query()
            .unwrap_or("")
            .split('&')
            .find_map(|kv| kv.strip_prefix("wrapper_nonce="))
            .filter(|n| !n.is_empty())
            .map(str::to_string);
        if nonce.as_deref().is_some_and(|n| ctx.state.wrapper_nonce_outstanding(n)) {
            let mut response = next.run(request).await;
            let sid = uipassword::session_create();
            if let Ok(value) = format!("session_id={sid}; path=/; max-age=2592000").parse() {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            return response;
        }
    }
    login_page(false)
}

/// Render the login page as an HTML response.
#[cfg(feature = "ui-password")]
fn login_page(bad_password: bool) -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        uipassword::login_html(bad_password),
    )
        .into_response()
}

/// `GET /Login` - show the login form.
#[cfg(feature = "ui-password")]
async fn serve_login() -> Response {
    login_page(false)
}

/// `POST /Login` - check the password; on success set the session cookie and
/// redirect home, otherwise re-show the form with the error state.
#[cfg(feature = "ui-password")]
async fn serve_login_post(State(ctx): State<Ctx>, body: String) -> Response {
    let password = form_field(&body, "password");
    match ctx.state.ui_password().await {
        Some(expected) if password == expected => {
            let sid = uipassword::session_create();
            let cookie = format!("session_id={sid}; path=/; max-age=2592000");
            (
                StatusCode::SEE_OTHER,
                [(header::LOCATION, "/".to_string()), (header::SET_COOKIE, cookie)],
            )
                .into_response()
        }
        _ => login_page(true),
    }
}

/// `GET /Logout` - a confirmation form, not the logout itself.
///
/// Ending the session is a state change, so it cannot ride a GET: any page
/// could otherwise log the operator out by pointing an image or iframe at this
/// URL. Nothing in the UI links here (it is a typed URL), so rather than answer
/// a navigation with 405 we render the button that POSTs.
#[cfg(feature = "ui-password")]
async fn serve_logout_confirm(State(ctx): State<Ctx>) -> Response {
    let theme = ctx.state.theme_class().await;
    let body = format!(
        "<form method='post' action='/Logout'>\
           <input type='hidden' name='csrf' value='{csrf}'>\
           <p class='sub'>End this session on the node?</p>\
           <button class='button button-submit' type='submit'>Log out</button>\
         </form>",
        csrf = ctx.state.ui_csrf_token(),
    );
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        page_shell("Log out", "Log out", "", &body, PageHome::default(), &theme),
    )
        .into_response()
}

/// `POST /Logout` - drop the current session and clear the cookie.
#[cfg(feature = "ui-password")]
async fn serve_logout(
    State(ctx): State<Ctx>,
    headers: header::HeaderMap,
    axum::extract::Form(form): axum::extract::Form<std::collections::HashMap<String, String>>,
) -> Response {
    if !form.get("csrf").is_some_and(|t| ctx.state.ui_csrf_valid(t)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    uipassword::session_delete(&uipassword::cookie_session_id(cookie));
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/".to_string()),
            (
                header::SET_COOKIE,
                "session_id=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT".to_string(),
            ),
        ],
    )
        .into_response()
}

/// Pull a single field out of an `application/x-www-form-urlencoded` body.
#[cfg(feature = "ui-password")]
fn form_field(body: &str, key: &str) -> String {
    for pair in body.split('&') {
        if let Some(val) = pair.strip_prefix(&format!("{key}=")) {
            return percent_decode(val);
        }
    }
    String::new()
}

/// Minimal form-value decode: `+` to space and `%XX` escapes.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod data_move_page_tests {
    #[test]
    fn relocated_browser_gets_reopen_instructions_without_polling_the_old_profile() {
        let page = super::render_restarting_page("theme-light", true, true);
        assert!(page.contains("close this browser window"));
        assert!(page.contains("open Epix Browser from the tray"));
        assert!(page.contains("wallet extension storage remain in their original folder"));
        assert!(!page.contains("http-equiv='refresh'"));
        assert!(!page.contains("fetch('/Config'"));
        for (data_move, managed_browser) in [(true, false), (false, true), (false, false)] {
            let ordinary = super::render_restarting_page("theme-light", data_move, managed_browser);
            assert!(ordinary.contains("fetch('/Config'"));
            assert!(!ordinary.contains("open Epix Browser from the tray"));
        }
    }
}

// ---- Benchmark: /Benchmark diagnostics page --------------------------------

#[cfg(feature = "benchmark")]
#[derive(Deserialize)]
struct BenchmarkQuery {
    #[serde(default)]
    filter: String,
}

/// `GET /Benchmark?filter=` - run the micro-benchmark suite and return its
/// plain-text report. Runs on a blocking thread since it is CPU-bound.
#[cfg(feature = "benchmark")]
async fn serve_benchmark(Query(q): Query<BenchmarkQuery>) -> Response {
    let report = tokio::task::spawn_blocking(move || benchmark::run(&q.filter))
        .await
        .unwrap_or_else(|_| "benchmark task failed".to_string());
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], report).into_response()
}


/// The CSRF gate. These pin the fix for a real hole: `/Config?save=1&...` and
/// `/Plugins?save=1&...` used to be state-changing GETs, so any page on the
/// internet could point a hidden iframe at the node and silently turn Tor off,
/// move the data directory, disable plugins, or restart the node in a loop.
#[cfg(test)]
mod csrf_tests {
    use super::unsafe_method_is_same_origin;
    use axum::http::header::{HeaderMap, HeaderName, HeaderValue};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn a_hostile_pages_form_post_is_rejected() {
        // The classic CSRF shape: a form on evil.example auto-submitting to the
        // node. The browser sets Origin itself and script cannot forge it.
        let h = headers(&[("origin", "https://evil.example")]);
        assert!(!unsafe_method_is_same_origin(&h, "/Config", "127.0.0.1:42222"));
        // Sec-Fetch-Xite is decisive even when an Origin looks plausible.
        let h = headers(&[("sec-fetch-site", "cross-site"), ("origin", "http://127.0.0.1:42222")]);
        assert!(!unsafe_method_is_same_origin(&h, "/Config", "127.0.0.1:42222"));
    }

    #[test]
    fn the_nodes_own_pages_still_post() {
        let h = headers(&[("sec-fetch-site", "same-origin")]);
        assert!(unsafe_method_is_same_origin(&h, "/Config", "127.0.0.1:42222"));
        // Older browsers send no Sec-Fetch-Xite; Origin carries it instead.
        let h = headers(&[("origin", "http://127.0.0.1:42222")]);
        assert!(unsafe_method_is_same_origin(&h, "/Config", "127.0.0.1:42222"));
        // A LAN bind is the same case with a different host.
        let h = headers(&[("origin", "http://192.168.1.9:42222")]);
        assert!(unsafe_method_is_same_origin(&h, "/Config", "192.168.1.9:42222"));
    }

    #[test]
    fn the_opaque_inner_frame_may_post_only_a_bigfile_upload() {
        // The sandboxed xite frame is an opaque origin: its one legitimate
        // write is the nonce-authorised upload. Any other null-origin write,
        // and any cross-site write, stays refused.
        let h = headers(&[("sec-fetch-site", "cross-site"), ("origin", "null")]);
        assert!(unsafe_method_is_same_origin(&h, super::BIGFILE_UPLOAD_PATH, "127.0.0.1:42222"));
        assert!(!unsafe_method_is_same_origin(&h, "/Config", "127.0.0.1:42222"));
        assert!(!unsafe_method_is_same_origin(&h, "/Plugins", "127.0.0.1:42222"));
        let h = headers(&[("sec-fetch-site", "cross-site"), ("origin", "https://evil.example")]);
        assert!(!unsafe_method_is_same_origin(&h, super::BIGFILE_UPLOAD_PATH, "127.0.0.1:42222"));
    }

    #[test]
    fn non_browser_clients_are_not_locked_out() {
        // curl / the desktop shell / the admin socket send neither header and
        // carry no ambient cookie for a hostile page to ride.
        assert!(unsafe_method_is_same_origin(&headers(&[]), "/Config", "127.0.0.1:42222"));
        // A browser-initiated top-level POST to a typed URL reports "none".
        let h = headers(&[("sec-fetch-site", "none")]);
        assert!(unsafe_method_is_same_origin(&h, "/Config", "127.0.0.1:42222"));
    }
}

#[cfg(test)]
mod csrf_token_tests {
    use crate::AppState;

    #[test]
    fn the_token_is_unguessable_stable_and_compared_exactly() {
        let s = AppState::new("test");
        let token = s.ui_csrf_token().to_string();
        // 32 random bytes, hex - not a counter a caller could predict.
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        // Stable within a run, so a form stays submittable.
        assert_eq!(s.ui_csrf_token(), token);
        assert!(s.ui_csrf_valid(&token));
        // A near-miss, an empty string, and a prefix all fail.
        assert!(!s.ui_csrf_valid(""));
        assert!(!s.ui_csrf_valid(&token[..63]));
        let mut wrong = token.clone();
        wrong.pop();
        wrong.push(if token.ends_with('a') { 'b' } else { 'a' });
        assert!(!s.ui_csrf_valid(&wrong));
        // Distinct per node (per run).
        assert_ne!(AppState::new("test").ui_csrf_token(), token);
    }
}

#[cfg(test)]
mod page_frame_tests {
    use super::{page_frame, proxy_return_mark, shown_return_mark, PageHome};
    use super::{AppState, FIXBUTTON_RETURN_JS, PROXY_RETURN_KEY};

    #[test]
    fn a_node_page_can_return_to_the_homepage_on_its_own_host() {
        // One mark per run, and not a guessable one.
        let mark = proxy_return_mark().expect("a random source");
        assert!(mark.len() == 32 && mark.bytes().all(|b| b.is_ascii_hexdigit()), "{mark}");
        assert_eq!(proxy_return_mark(), Some(mark));
        let marked = |xite| PageHome { xite, mark: Some(mark) };
        // A name is its own host.
        let page = page_frame("Stats", "", marked("dashboard.epix"), "", "");
        let held = format!("href='/dashboard.epix/' data-proxy-home='//dashboard.epix/' data-proxy-mark='{mark}'");
        assert!(page.contains(&held), "{page}");
        // A bare address is a host only as its dotted alias.
        let address = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let page = page_frame("Stats", "", marked(address), "", "");
        assert!(page.contains(&format!("href='/{address}/' data-proxy-home='//{address}.epix/'")), "{page}");
        // The script acts on the query the redirect adds, with the mark the
        // button holds, and on nothing else.
        assert!(page.contains(FIXBUTTON_RETURN_JS));
        assert!(FIXBUTTON_RETURN_JS.contains(&format!("p==='{PROXY_RETURN_KEY}='+mark")));

        // Anything that cannot be a host keeps only the plain link, and so
        // does a page that may not show the mark.
        for home in [marked("dashboard.epix/data"), PageHome::plain("dashboard.epix/data")] {
            let page = page_frame("Files", "", home, "", "");
            assert!(page.contains("href='/dashboard.epix/data/' title="), "{page}");
            assert!(!page.contains("data-proxy-home='") && !page.contains("data-proxy-mark='"), "{page}");
        }
        let page = page_frame("Files", "", PageHome::plain("dashboard.epix"), "", "");
        assert!(page.contains("href='/dashboard.epix/' title="), "{page}");
        // No homepage: no button, and nothing to redirect.
        let page = page_frame("Stats", "", PageHome::default(), "", "");
        assert!(!page.contains("class='fixbutton'") && !page.contains(FIXBUTTON_RETURN_JS));
    }

    /// Anyone who can read a page of the node can read the mark off it. So
    /// only a node that nobody else reaches shows it.
    #[tokio::test]
    async fn only_a_loopback_only_node_shows_the_return_mark() {
        let state = AppState::new("return-mark");
        assert_eq!(shown_return_mark(&state).await, None, "the listener is not known to be local yet");
        state.set_ui_loopback(true).await;
        assert_eq!(shown_return_mark(&state).await, proxy_return_mark());
        assert!(PageHome::of(&state, "dashboard.epix").await.mark.is_some());
        state.config_set("ui_restrict", serde_json::json!(true)).await;
        assert_eq!(shown_return_mark(&state).await, None, "a restricted gateway");
        state.config_set("ui_restrict", serde_json::json!(false)).await;
        state.config_set("ui_host", serde_json::json!("gw.example")).await;
        assert_eq!(shown_return_mark(&state).await, None, "published through a reverse proxy");
        state.config_set("ui_host", serde_json::json!(" \n")).await;
        assert_eq!(shown_return_mark(&state).await, proxy_return_mark());
        state.set_ui_loopback(false).await;
        assert_eq!(shown_return_mark(&state).await, None, "a LAN or public bind");
        assert!(PageHome::of(&state, "dashboard.epix").await.mark.is_none());
    }
}

#[cfg(test)]
mod gateway_tests {
    use super::inject_gateway_banner;

    #[test]
    fn banner_lands_before_the_closing_body_tag() {
        let html = "<html><body><h1>site</h1></body></html>".to_string();
        let out = inject_gateway_banner(html);
        assert!(out.contains("epix-gateway-banner"));
        assert!(out.ends_with("</body></html>"));
        let banner_at = out.find("epix-gateway-banner").unwrap();
        assert!(banner_at < out.rfind("</body>").unwrap());
        assert!(banner_at > out.find("<h1>site</h1>").unwrap());
    }
}

#[cfg(test)]
mod range_tests {
    use super::parse_range;

    #[test]
    fn plain_and_open_ended_forms() {
        assert_eq!(parse_range("bytes=0-99", 1000), Some((0, Some(99))));
        assert_eq!(parse_range("bytes=500-", 1000), Some((500, None)));
        assert_eq!(parse_range(" bytes=42-43 ", 1000), Some((42, Some(43))));
    }

    #[test]
    fn suffix_form_resolves_against_total() {
        // Native players fetch an mp4's trailing moov atom this way.
        assert_eq!(parse_range("bytes=-100", 1000), Some((900, None)));
        // Asking for more than the file holds means "the whole file".
        assert_eq!(parse_range("bytes=-5000", 1000), Some((0, None)));
        assert_eq!(parse_range("bytes=-0", 1000), None);
    }

    #[test]
    fn malformed_forms_are_rejected() {
        assert_eq!(parse_range("bytes=", 1000), None);
        assert_eq!(parse_range("bytes=abc-", 1000), None);
        assert_eq!(parse_range("items=0-99", 1000), None);
        assert_eq!(parse_range("bytes=0-99,200-299", 1000), None);
    }
}

#[cfg(test)]
mod csp_tests {
    use super::wrapper_csp;

    #[test]
    fn consent_wrapper_cannot_be_framed() {
        let csp = wrapper_csp("NONCE123");
        assert!(csp.split(';').any(|directive| directive.trim() == "frame-ancestors 'none'"),
            "the wrapper's permission and EVX dialogs must not be exposed to clickjacking: {csp}");
    }

    #[test]
    fn passive_media_is_cross_origin_but_scripts_stay_nonce_locked() {
        let csp = wrapper_csp("NONCE123");
        // Cross-origin avatars/media/fonts must load: in host mode each xite is
        // its own origin, so 'self' would block another xite's image (issue
        // #337). data:/blob: stay listed since `*` does not cover them.
        assert!(csp.contains("img-src * blob: data:"), "img-src must be cross-origin");
        assert!(csp.contains("media-src * blob: data:"), "media-src must be cross-origin");
        assert!(csp.contains("font-src * data:"), "font-src must be cross-origin");
        // The real boundary is untouched: only nonce'd scripts run, and the
        // default is still deny.
        assert!(csp.contains("script-src 'nonce-NONCE123' 'wasm-unsafe-eval'"));
        assert!(csp.starts_with("default-src 'none'"));
        assert!(!csp.contains("img-src 'self'"), "the 'self' image scope was the bug");
    }
}

#[cfg(test)]
mod identities_page_tests {
    use super::render_identities_item;
    use serde_json::json;

    #[test]
    fn identity_table_renders_rows_status_and_actions() {
        let rows = vec![
            json!({
                "xid": "alice.epix", "auth_address": "epix1alice", "default": true,
                "status": { "Channels": {
                    "state": "published", "summary": "channels: published", "detail": "3 peers",
                    "actions": [{ "cmd": "channelIdentitySetup", "params": [{ "auth": "epix1alice" }], "label": "Retry setup" }]
                } }
            }),
            json!({ "xid": "bob.epix", "auth_address": "epix1bob", "default": false, "status": {} }),
        ];
        let html = render_identities_item("Linked xIDs", &rows);
        assert!(html.contains("<b>alice.epix</b> <span class='pill'>default</span>"), "{html}");
        assert!(html.contains("<th>Channels</th>"));
        assert!(html.contains("channels: published") && html.contains("3 peers"));
        assert!(html.contains("value='identityHook:channelIdentitySetup:"), "provider action button");
        assert!(!html.contains("value='identityDefault:epix1alice'"), "the default has no Make default");
        assert!(html.contains("value='identityDefault:epix1bob'"));
        assert!(html.contains("value='identityRemove:epix1bob'"));
        assert!(html.contains("data-confirm='Remove bob.epix"));

        let empty = render_identities_item("Linked xIDs", &[]);
        assert!(empty.contains("No identities linked yet"));
        assert!(!empty.contains("<table"));
    }
}

/// Live log lines are the node's own log: they reach only the console that
/// opened the stream, never another open page, and the stream ends when that
/// console's connection closes.
#[cfg(test)]
mod log_stream_routing_tests {
    use crate::state::{AppState, XiteEntry};
    use futures_util::{SinkExt, StreamExt};
    use serde_json::{json, Value};
    use tokio_tungstenite::tungstenite::Message;

    type Ws = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// The next text frame as JSON, or None after `ms` of silence.
    async fn next_json(ws: &mut Ws, ms: u64) -> Option<Value> {
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(ms), ws.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => return Some(serde_json::from_str(&text).unwrap()),
                Ok(Some(Ok(_))) => continue,
                _ => return None,
            }
        }
    }

    #[tokio::test]
    async fn log_lines_reach_only_the_console_that_opened_the_stream() {
        let root = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("log-stream-test", root.path());
        for addr in ["1Dashboard", "1Page"] {
            let storage = epix_xite::XiteStorage::new(root.path().join("data").join(addr));
            state
                .add_xite(addr, XiteEntry { storage, content: Some(json!({ "address": addr })) })
                .await;
        }
        let (key, _) = state.wrapper_keys("1Dashboard").await;
        // A real page socket presents its own xite's wrapper key: an address
        // is not a credential.
        let (page_key, _) = state.wrapper_keys("1Page").await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::UiServer::new(state.clone()).router();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let url = |k: &str| format!("ws://{addr}/EpixNet-Internal/Websocket?wrapper_key={k}");
        let (mut console, _) = tokio_tungstenite::connect_async(url(&key)).await.unwrap();
        let (mut page, _) = tokio_tungstenite::connect_async(url(&page_key)).await.unwrap();

        let open = json!({ "cmd": "consoleLogStream", "params": { "filter": "" }, "id": 1_000_001 });
        console.send(Message::Text(open.to_string().into())).await.unwrap();
        let stream_id = loop {
            let msg = next_json(&mut console, 2000).await.expect("stream opened");
            if msg["cmd"] == "response" && msg["to"] == 1_000_001 {
                break msg["result"]["stream_id"].as_i64().expect("a stream id");
            }
        };
        assert_eq!(state.console_log_stream_count().await, 1);

        state.log("INFO", "node log line").await;
        loop {
            let msg = next_json(&mut console, 2000).await.expect("the console gets the line");
            if msg["cmd"] == "logLineAdd" {
                assert_eq!(msg["params"]["stream_id"], stream_id);
                break;
            }
        }
        while let Some(msg) = next_json(&mut page, 300).await {
            assert_ne!(msg["cmd"], "logLineAdd", "another page received a log line: {msg}");
        }

        // The console goes away: its stream ends with it.
        console.close(None).await.unwrap();
        for _ in 0..100 {
            if state.console_log_stream_count().await == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(state.console_log_stream_count().await, 0);
        server.abort();
    }
}
