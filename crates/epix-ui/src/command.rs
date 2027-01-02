//! The EpixFrame WebSocket command API: a trait-based registry that xites call.
//!
//! This is the seam the plugin system extends - each command is a [`WsCommand`],
//! and plugins register additional commands into the [`CommandRegistry`].

mod creator;
mod purchases;
mod download_removal;
#[cfg(any(unix, windows))]
mod file_import;
pub(crate) mod file_join;
mod file_upload;
mod file_range;
mod file_sharing;
mod hybrid;
mod manifest_get;
mod prerequisite;
pub(super) mod public_file;
mod user_sync;

use crate::state::{AppState, PRIVATE_CHANNELS};
use crate::state::avatar_cache::AvatarCommand;
use crate::state::shared_asset;
use crate::state::local_profile::LocalProfileCommand;
use crate::state::{merger_setting, xid_box, xid_secret};
use crate::state::mobile_notifications::MobileNotificationCommand;
use async_trait::async_trait;
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

/// The wrapper chrome (all.js) numbers its own WebSocket commands from this
/// base; the inner xite page numbers from 1. On a wrapper socket (one opened
/// with the xite's secret `wrapper_key`), commands at or above this id come
/// from the chrome itself and may run ADMIN actions; the wrapper forwards a
/// page's messages with the page's own small ids and drops any inner message
/// that claims an elevated one. The id alone proves nothing: a socket opened
/// by anything other than the wrapper can pick any number, so
/// [`WsSession::elevated`] also requires the socket to be a wrapper socket.
pub const WRAPPER_ID_BASE: i64 = 1_000_000;

/// Whether a request may act as the trusted wrapper chrome: the operator's
/// admin socket, or an elevated-id request on a socket that authenticated as
/// the wrapper with the xite's `wrapper_key`. An inner xite page can reach
/// neither: it runs in an opaque origin (the iframe sandbox has no
/// `allow-same-origin`), so it cannot read the key from the wrapper, and a
/// WebSocket it opens itself carries `Origin: null` and is refused.
pub fn is_wrapper_authority(session: &WsSession, req_id: i64) -> bool {
    session.elevated(req_id)
}

/// Permissions a xite may ask the user to grant through the wrapper's prompt.
/// The grant itself is a user decision made in trusted chrome; this only
/// bounds what can be stored, so an unknown or unbounded string can never
/// reach the persisted grant list or a plugin that matches on prefixes.
pub fn validate_grantable_permission(permission: &str) -> Result<(), String> {
    fn suffix_ok(suffix: &str) -> bool {
        !suffix.is_empty()
            && suffix.len() <= 128
            && suffix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            && suffix.as_bytes()[0].is_ascii_alphanumeric()
    }
    match permission {
        "ADMIN" | "NOSANDBOX" | "LOCAL_PROFILE" | PRIVATE_CHANNELS => Ok(()),
        p if p.starts_with("Merger:") && suffix_ok(&p["Merger:".len()..]) => Ok(()),
        _ => Err(format!("Unknown or malformed permission: {}", permission.chars().take(64).filter(|c| !c.is_control()).collect::<String>())),
    }
}

/// Commands that require the ADMIN permission, mirroring EpixNet's
/// `@flag.admin` set. An inner xite page can only run these once the user has
/// granted that xite ADMIN through the wrapper's permission prompt.
const ADMIN_COMMANDS: &[&str] = &[
    "evxRecoverWorkspace",
    "announcerStats",
    // Blocks a cert node-wide, on every xite, and an xID's cert_sign is
    // public and the same on every hub: an operator action, never a page's.
    "badCert",
    "certList",
    "certSet",
    // Turns channels on or off for any identity the node holds: an operator
    // action (the Config page), never a page's, even a channel client's.
    "channelIdentitySetEnabled",
    "channelJoinAllsite",
    "identityRemove",
    "identitySetDefault",
    // Reverse-resolves every address the node holds against the chain and
    // returns each linked name: the full persona set, sent to the chain RPC
    // on a page's demand. The node's own picker does
    // discovery itself.
    "identityDiscover",
    "chartDbQuery",
    "chartGetPeerLocations",
    "configList",
    "configSet",
    "connectionStatus",
    "consoleLogRead",
    "consoleLogStream",
    "consoleLogStreamRemove",
    "dbRebuild",
    "dbReload",
    "feedQuery",
    "muteList",
    "notificationCount",
    "notificationDismiss",
    "notificationMute",
    "notificationMuteStatus",
    "feedSearch",
    "notificationQuery",
    "optionalLimitSet",
    "optionalLimitStats",
    "peerAdd",
    // permissionAdd is intentionally NOT admin-gated (matches EpixNet): a xite
    // grants itself a permission after the user confirms it in the wrapper,
    // over its own non-admin WS. This is how a merger xite (Git Epix) gets its
    // Merger:<type> permission.
    "permissionDetails",
    "permissionRemove",
    "pluginConfigSet",
    "pluginList",
    "serverErrors",
    "serverGetWrapperNonce",
    "serverPortcheck",
    "serverShowdirectory",
    "serverShutdown",
    "serverUpdate",
    "sidebarGetHtmlTag",
    "sidebarCancelOptionalDownload",
    "sidebarGetPeers",
    "siteAdd",
    "siteDelete",
    "siteFavourite",
    "siteList",
    "sitePause",
    "siteRecoverPrivatekey",
    "siteSignMessage",
    "siteSignHybridMessage",
    "siteReload",
    "siteResume",
    "siteSetAutodownloadBigfileLimit",
    "siteDownloadOptionalPrevious",
    "siteSetAutodownloadoptional",
    "siteSetDownloadoptional",
    "siteSetLimit",
    "siteSetOwned",
    "siteSetPeerLimit",
    "siteSetSettingsValue",
    "siteUnfavourite",
    "siteblockAdd",
    "siteblockGet",
    "siteblockIgnoreAddSite",
    "siteblockList",
    "siteblockRemove",
    "userList",
    "userLogin",
    "userLogout",
    "userSelectForm",
    "userSet",
    "userSetGlobalSettings",
    "userSetSitePrivatekey",
    "userShowMasterSeed",
    "xidClearCache",
];

/// Whether a command requires ADMIN.
pub fn is_admin_command(cmd: &str) -> bool {
    ADMIN_COMMANDS.contains(&cmd)
}

/// The EVX management commands only the wrapper's consent dialog or the
/// operator socket may send (`docs/evx-milestone-2.md` section 4,
/// `docs/evx-milestone-3.md` section 2). They mint, widen, narrow or spend a
/// xite's execution grant, or start, pause and resume its scheduled jobs,
/// so they are gated in [`CommandRegistry::dispatch`] exactly like
/// `permissionAdd`: an elevated id
/// on a socket that authenticated with the xite's `wrapper_key`, or the
/// operator socket; refused on a restricted gateway except from the operator
/// socket. A page's forwarded command keeps its small id and never passes,
/// and a socket a page opened itself never has wrapper authority whatever
/// id it picks. The list is checked here rather than inside each handler so
/// a handler can never be reached by a page id, even through `as`.
pub const EVX_WRAPPER_COMMANDS: &[&str] = &[
    "evxActivity",
    "evxWorkspaceUsage",
    "evxSource",
    "evxCheckBuild",
    "evxSetSourcePolicy",
    "evxGrant",
    "evxRevoke",
    "evxSetLimits",
    "evxRunOnce",
    "evxResumeTerminal",
    "evxJobPause",
    "evxJobResume",
    "evxRunJob",
    "evxRecoverWorkspace",
];

/// One-way publisher enrollment is a separate command so older nodes cannot
/// ignore an unfamiliar flag and return a classical signature instead.
const ENROLL_PUBLISHER: &str = "siteSignHybrid";

/// Commands that create or clone a new xite - blocked by NoNewSites.
const NEW_XITE_COMMANDS: &[&str] = &["siteAdd", "siteClone", "mergerSiteAdd"];

/// The `target_address` of a `siteClone`: the existing xite an "Upgrade code"
/// copies the source over and signs with that xite's stored key. One reading
/// shared by the gate in [`CommandRegistry::dispatch`] and the handler, so the
/// two can never disagree about whether a call is an upgrade.
fn clone_target(params: &Value) -> Option<&str> {
    params
        .get("target_address")
        .or_else(|| params.as_array().and_then(|a| a.get(2)))
        .and_then(Value::as_str)
}

/// Commands that remove a xite - also blocked by NoNewSites, so an operator can
/// lock the node's xite set (no adds and no deletes) with one switch.
const DELETE_XITE_COMMANDS: &[&str] = &["siteDelete", "mergerSiteDelete"];

/// Commands that write or delete a xite's files/content. On a restricted
/// (public gateway) node these need genuine ownership of the bound xite, never
/// just the wrapper's elevated id - otherwise any visitor could rewrite or
/// delete files on a xite the gateway only serves.
const WRITE_COMMANDS: &[&str] = &[
    "communityIndexPut",
    "communityIndexVote",
    "communityIndexSetModeration",
    "fileWrite",
    file_join::COMMAND,
    file_upload::COMMAND,
    #[cfg(any(unix, windows))]
    file_import::COMMAND,
    "fileWriteSign",
    "fileDelete",
    "siteSign",
    "sitePublish",
    "sitePublishStatus",
    "identitySelect",
    "identitySetDefault",
    "identityLinkComplete",
    "identityLinkProof",
    "identityRemove",
];

/// The commands that change or sign a xite's files and take a path. None of
/// them accepts a `cors-<address>/` path: the Cors permission only lets a
/// xite read another's files (see [`CommandRegistry::dispatch`]).
const CORS_REFUSED_COMMANDS: &[&str] = &[
    "communityIndexPut",
    "communityIndexVote",
    "communityIndexSetModeration",
    "fileWrite",
    file_join::COMMAND,
    file_upload::COMMAND,
    #[cfg(any(unix, windows))]
    file_import::COMMAND,
    "fileWriteSign",
    "fileDelete",
    "siteSign",
    "sitePublish",
    "sitePublishStatus",
    "optionalFileDelete",
];

/// The xite a `cors-<address>/<path>` route names, when `inner_path` is one
/// (the shape [`WsSession::cors_target`] routes).
fn cors_route(inner_path: &str) -> Option<&str> {
    inner_path
        .strip_prefix("cors-")?
        .split_once('/')
        .map(|(address, _)| address)
}

/// A `cors-` route among a command's top-level string arguments: callers
/// pass the path bare, positionally or as `inner_path`. The other string
/// arguments of [`CORS_REFUSED_COMMANDS`] (base64 content, keys, addresses)
/// never start with `cors-`.
fn cors_route_in(params: &Value) -> Option<&str> {
    match params {
        Value::String(path) => cors_route(path),
        Value::Array(items) => items.iter().filter_map(Value::as_str).find_map(cors_route),
        Value::Object(fields) => fields
            .values()
            .filter_map(Value::as_str)
            .find_map(cors_route),
        _ => None,
    }
}

/// ADMIN commands that are read-only and expose nothing sensitive, so a
/// restricted (public gateway) node still answers them - the read-only
/// dashboard a visitor sees needs the xite list, network stats, peer info, and
/// the news feed. Everything else in `ADMIN_COMMANDS` (mutations, node config,
/// identities, logs, the master seed) stays server-side only. An allow-list, so
/// a newly added admin command is refused on a gateway until it is vetted here.
const GATEWAY_READ_COMMANDS: &[&str] = &[
    "announcerStats",
    "channelJoinAllsite",
    "chartDbQuery",
    "chartGetPeerLocations",
    "connectionStatus",
    "feedQuery",
    "feedSearch",
    "notificationCount",
    "notificationQuery",
    "optionalLimitStats",
    "serverPortcheck",
    "sidebarGetHtmlTag",
    "sidebarGetPeers",
    "siteList",
];

/// Only the most recent root publication on this socket can authorize a
/// follow-up operation. Do not let an older in-flight push restore a receipt.
#[derive(Default)]
struct Publication {
    attempt: u64,
    confirmed: Option<(String, String)>,
    pending: Option<(String, String, crate::state::PendingPublication)>,
}

/// Per-connection context handed to every command.
pub struct WsSession {
    pub state: Arc<AppState>,
    /// Unique id of this connection, for per-connection event routing: events
    /// caused by this connection's own commands are not echoed back to it
    /// (EpixNet's `ws != self`), and progress/notification replies to a
    /// command go only to it (EpixNet's `self.cmd`). A session rebound
    /// through `as` keeps its caller's id.
    pub id: u64,
    /// The xite address this WebSocket connection is bound to (if any).
    pub xite: Option<String>,
    /// Channels this connection has joined (`channelJoin`), e.g. `siteChanged`.
    /// Server-pushed events are delivered only for joined channels.
    pub channels: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Channels joined via `channelJoinAllsite`: for these, the connection
    /// receives events for *every* xite, not just its bound one (the dashboard
    /// uses this so its Xites panel updates for all xites).
    pub allsite_channels: std::sync::Mutex<std::collections::HashSet<String>>,
    /// A trusted local operator session (the admin Unix socket, reachable only
    /// with filesystem access to the data dir). Trusted sessions bypass the
    /// restricted-gateway gates and NoNewSites, since server-side admin is how
    /// a locked-down node is meant to be changed.
    pub trusted: bool,
    /// The connection authenticated as the wrapper chrome of its bound xite:
    /// the WebSocket upgrade presented that xite's secret `wrapper_key`, which
    /// only the wrapper page receives. Only on such a socket do elevated ids
    /// (>= [`WRAPPER_ID_BASE`]) carry the chrome's authority.
    pub wrapper: bool,
    /// Which listener accepted the socket. This carries no command authority.
    pub(crate) browser_proxy: bool,
    /// The latest wallet signing prompt belongs to this wrapper socket.
    signer_prompt: std::sync::Mutex<Option<crate::state::xite_signers::WalletPrompt>>,
    staging: std::sync::Mutex<file_join::Receipts>,
    #[cfg(any(unix, windows))]
    import_pages: Arc<file_import::Pages>,
    publication: Arc<tokio::sync::Mutex<Publication>>,
    /// Bind an in-flight thumbnail fill to the user who looked it up.
    pub(crate) avatar_user: std::sync::OnceLock<String>,
    /// Bind native profile commands to the original local user and canonical xite.
    pub(crate) local_profile_scope: std::sync::OnceLock<String>,
    /// One signer-scoped setting on one owned merged Xite for this connection.
    pub(crate) merger_setting: tokio::sync::Mutex<Option<merger_setting::Approval>>,
    /// A single revocable decryption scope, independent of the setting grant.
    pub(crate) xid_box: std::sync::Mutex<xid_box::BoxSession>,
    /// The session was rebound through `as` by a caller whose own bound
    /// xite holds ADMIN. It passes the admin gate the way the caller would
    /// have, and nothing more: it is a page-level session with the page's
    /// own id, so neither `permissionAdd` nor the EVX grant commands, which
    /// need the wrapper's prompt, are reachable through it. ADMIN confers no
    /// wrapper authority.
    pub admin: bool,
}

impl WsSession {
    /// A page-level session: no operator trust, no wrapper authority. This is
    /// what a WebSocket without a valid `wrapper_key` gets.
    pub fn new(state: Arc<AppState>, xite: Option<String>) -> Self {
        Self::build(state, xite, false, false)
    }

    /// A trusted session for the local admin socket: full admin, no gateway
    /// restrictions. Only ever created for the filesystem-guarded Unix socket.
    pub fn new_trusted(state: Arc<AppState>, xite: Option<String>) -> Self {
        Self::build(state, xite, true, false)
    }

    /// The wrapper chrome's own socket for `xite`: created only when the
    /// upgrade presented the xite's `wrapper_key`.
    pub fn new_wrapper(state: Arc<AppState>, xite: Option<String>) -> Self {
        Self::build(state, xite, false, true)
    }

    fn build(state: Arc<AppState>, xite: Option<String>, trusted: bool, wrapper: bool) -> Self {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            state,
            id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            xite,
            channels: std::sync::Mutex::new(std::collections::HashSet::new()),
            allsite_channels: std::sync::Mutex::new(std::collections::HashSet::new()),
            trusted,
            wrapper,
            browser_proxy: false,
            signer_prompt: Default::default(),
            staging: Default::default(),
            #[cfg(any(unix, windows))]
            import_pages: Default::default(),
            publication: Default::default(),
            avatar_user: Default::default(),
            local_profile_scope: Default::default(),
            merger_setting: Default::default(),
            xid_box: Default::default(),
            admin: false,
        }
    }

    #[cfg(any(unix, windows))]
    pub(crate) async fn publication_guard(
        &self,
        address: &str,
        root_bytes: &[u8],
    ) -> Result<impl Send + 'static, String> {
        let digest = epix_xite::XiteStorage::hash_bytes(root_bytes);
        let publication = self.publication.clone().lock_owned().await;
        if !publication.confirmed.as_ref().is_some_and(|(site, hash)| {
            site == address && hash == &digest
        }) {
            return Err("Publish this signed root to a peer before removing the import".into());
        }
        Ok(publication)
    }

    #[cfg(all(test, any(unix, windows)))]
    async fn record_test_publication(&self, address: &str, root_bytes: &[u8]) {
        let digest = epix_xite::XiteStorage::hash_bytes(root_bytes);
        self.publication.lock().await.confirmed = Some((address.to_owned(), digest));
    }

    pub(crate) fn direct_desktop(&self) -> bool {
        !self.browser_proxy && self.state.desktop_browser()
    }

    pub(crate) fn scope_browser_info(&self, info: &mut Value) {
        if self.direct_desktop() {
            info["epix_browser"] = json!(false);
            info["browser_tor_clearnet"] = json!(false);
        }
    }

    /// Whether a request carries the chrome's authority: the operator socket
    /// always does; a wrapper socket does for its own (elevated-id) commands
    /// and never for the page commands it forwards with small ids.
    pub fn elevated(&self, req_id: i64) -> bool {
        self.trusted || (self.wrapper && req_id >= WRAPPER_ID_BASE)
    }

    /// The xite address bound to this connection, or an error if none.
    pub fn address(&self) -> Result<&str, String> {
        self.xite.as_deref().ok_or_else(|| "no xite bound to this connection".to_string())
    }

    /// Resolve a possibly cross-origin `inner_path` to `(address, inner_path)`.
    /// A `cors-<address>/<path>` prefix routes to `<address>` when the bound xite
    /// holds the `Cors:<address>` permission (the Cors plugin); otherwise the
    /// bound xite + path is returned unchanged. Reads only: the dispatcher
    /// refuses such a path for every command that changes or signs files.
    pub async fn cors_target(&self, inner_path: &str) -> Result<(String, String), String> {
        let bound = self.address()?.to_string();
        if let Some(rest) = inner_path.strip_prefix("cors-") {
            if let Some((addr, inner)) = rest.split_once('/') {
                let perm = format!("Cors:{addr}");
                if self.state.xite_permissions(&bound).await.iter().any(|p| *p == perm) {
                    return Ok((addr.to_string(), inner.to_string()));
                }
                return Err(format!("This xite has no permission to access xite {addr}"));
            }
        }
        Ok((bound, inner_path.to_string()))
    }

    /// Resolve an `inner_path` for a file/optional command to its real target
    /// `(address, inner_path)`, applying both cross-origin routings: a
    /// `cors-<address>/…` prefix (Cors permission) and a
    /// `merged-<type>/<address>/…` prefix (MergerSite, permission-checked by
    /// [`AppState::resolve_merged`]). So fileGet, fileRules, fileNeed, and
    /// optionalFileInfo all reach a merged/cors xite the same way.
    pub async fn resolve_target(&self, inner_path: &str) -> Result<(String, String), String> {
        let (address, inner) = self.cors_target(inner_path).await?;
        match self.state.resolve_merged(&address, &inner).await? {
            Some(target) => Ok(target),
            None => Ok((address, inner)),
        }
    }

    /// [`Self::resolve_target`] for a command that writes or signs, plus the
    /// xite whose identity selection the write acts as. A merger page writing
    /// into one of its merged xites acts as the identity its own siteInfo
    /// shows (Switch xID on the merger picks it for this page), whatever the
    /// merged xite selected for its own pages. Everything else acts as its
    /// target, as before. The path is spelled once, the way the storage
    /// resolves it ([`crate::page_path::canonical`]), before any routing, so
    /// the checks after this read the folder the write reaches.
    pub async fn resolve_write_target(
        &self,
        inner_path: &str,
    ) -> Result<(String, String, String), String> {
        let bound = self.address()?.to_string();
        let inner_path = crate::page_path::canonical(inner_path)?;
        let (address, inner) = self.cors_target(&inner_path).await?;
        match self.state.resolve_merged(&address, &inner).await? {
            Some((target, inner)) if address == bound => Ok((target, inner, bound)),
            Some((target, inner)) => Ok((target.clone(), inner, target)),
            None => Ok((address.clone(), inner, address)),
        }
    }

    /// Whether this connection has joined `channel`.
    pub fn in_channel(&self, channel: &str) -> bool {
        self.channels.lock().unwrap().contains(channel)
    }

    /// Whether this connection joined `channel` for *all* xites.
    pub fn in_allsite(&self, channel: &str) -> bool {
        self.allsite_channels.lock().unwrap().contains(channel)
    }

    /// Record joined channel(s) from a `channelJoin`/`channelJoinAllsite` param
    /// (accepts `{channels: [...]}`, `{channel: "…"}`, a bare string, or array).
    /// `allsite` also marks them as all-xite subscriptions.
    pub fn join_channels(&self, params: &Value, allsite: bool) {
        let names = channel_names(params);
        self.channels.lock().unwrap().extend(names.iter().cloned());
        if allsite {
            self.allsite_channels.lock().unwrap().extend(names);
        }
    }
}

/// Extract channel names from a `channelJoin`/`channelJoinAllsite` param
/// (`{channels: [...]}`, `{channel: "…"}`, a bare string, or array).
fn channel_names(params: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |v: &Value| {
        if let Some(s) = v.as_str() {
            out.push(s.to_string());
        }
    };
    match params {
        Value::String(_) => add(params),
        Value::Array(a) => a.iter().for_each(&mut add),
        Value::Object(o) => {
            if let Some(Value::Array(a)) = o.get("channels") {
                a.iter().for_each(&mut add);
            }
            if let Some(v) = o.get("channel") {
                add(v);
            }
        }
        _ => {}
    }
    out
}

#[async_trait]
pub trait WsCommand: Send + Sync {
    /// The command name as sent by the xite (e.g. `siteInfo`).
    fn name(&self) -> &'static str;
    async fn handle(&self, session: &WsSession, params: &Value) -> Result<Value, String>;
}

/// Maps command names to handlers. Plugins register more.
pub struct CommandRegistry {
    commands: HashMap<&'static str, Arc<dyn WsCommand>>,
    /// Which plugin a command belongs to (built-ins are absent = always on).
    command_plugin: HashMap<&'static str, String>,
}

impl CommandRegistry {
    pub fn empty() -> Self {
        Self { commands: HashMap::new(), command_plugin: HashMap::new() }
    }

    /// The built-in command set (enough for the wrapper + a xite to load).
    pub fn with_defaults() -> Self {
        let mut r = Self::empty();
        for c in default_commands() {
            r.register(c);
        }
        // Multiuser's identity commands only work while the plugin is enabled
        // (it ships disabled; the feature only compiles the code in).
        #[cfg(feature = "multiuser")]
        for cmd in ["userShowMasterSeed", "userList", "userLogin", "userSet", "userLogout"] {
            r.command_plugin.insert(
                r.commands.get(cmd).map(|c| c.name()).unwrap_or(cmd),
                "Multiuser".to_string(),
            );
        }
        r
    }

    pub fn register(&mut self, command: Arc<dyn WsCommand>) {
        self.commands.insert(command.name(), command);
    }

    /// Register a command owned by `plugin`; it is only dispatched while that
    /// plugin is enabled.
    pub fn register_for_plugin(&mut self, plugin: &str, command: Arc<dyn WsCommand>) {
        self.command_plugin.insert(command.name(), plugin.to_string());
        self.register(command);
    }

    pub fn has(&self, cmd: &str) -> bool {
        self.commands.contains_key(cmd)
    }

    /// Dispatch one command. `req_id` is the request id from the xite: the
    /// trusted wrapper chrome sends `id >= 1_000_000` (which the model treats as
    /// ADMIN), while an inner xite page sends small ids and is only as
    /// privileged as the permissions the user has granted that xite.
    pub async fn dispatch(
        &self,
        session: &WsSession,
        cmd: &str,
        params: &Value,
        req_id: i64,
    ) -> Result<Value, String> {
        // A restricted (internet-facing) node has no trusted admin client. A
        // normal node binds the UI to loopback, so only the local wrapper
        // reaches the command API - it proves itself with an elevated request
        // id, and the dashboard xite it drives holds ADMIN. Behind a reverse
        // proxy (the public gateway) neither holds: any visitor can send the
        // same elevated id, and any visitor can bind their socket to the
        // dashboard address to inherit its ADMIN grant. So when restricted,
        // admin is refused outright and only happens server-side.
        // The local admin socket is a trusted operator channel: it bypasses the
        // gateway restrictions entirely (that is the sanctioned way to change a
        // locked-down node).
        let restrict = session.state.ui_restrict().await && !session.trusted;
        // A page may sign ordinary updates, but only the local owner UI or
        // operator socket may opt the bound root into permanent hybrid signing.
        if cmd == ENROLL_PUBLISHER && (restrict || !session.elevated(req_id)) {
            return Err("Hybrid enrollment requires the local signing UI or operator socket".into());
        }
        // Only local chrome may see filenames that have never been published.
        // The page command retains its original declared-files-only view.
        if cmd == "siteListModifiedFiles"
            && params.get("include_new") == Some(&Value::Bool(true))
            && (restrict || !session.elevated(req_id))
        {
            return Err("File discovery requires the local signing UI or operator socket".into());
        }
        // Only the user's local sidebar may control their personal queue.
        // A page forwarded by the wrapper still carries its own small id.
        if (cmd == "sidebarCancelOptionalDownload" && (restrict || !session.elevated(req_id)))
            || (cmd == "sidebarGetHtmlTag" && session.wrapper && !session.elevated(req_id))
        {
            return Err(format!("{cmd} requires the local sidebar"));
        }
        if (crate::state::xite_signers::COMMANDS.contains(&cmd) || creator::wrapper_only(cmd) || purchases::wrapper_only(cmd))
            && (restrict || !session.wrapper || !session.elevated(req_id) || session.xite.is_none())
        {
            return Err("Xite signers require local wrapper authority".into());
        }
        // Thumbnail bytes are produced by our sandboxed image processor.
        // A page (including an ADMIN xite) must never plant pixels for a
        // different xite or enumerate which public avatars the user saw.
        if AvatarCommand::is_cache_command(cmd)
            && (restrict || !session.wrapper || !session.elevated(req_id) || session.xite.is_none())
        {
            return Err("Avatar cache requires local wrapper authority".into());
        }
        if (xid_secret::COMMANDS.contains(&cmd) || xid_box::COMMANDS.contains(&cmd))
            && (restrict || !session.wrapper || session.elevated(req_id) || session.admin)
        {
            return Err(xid_secret::UNAVAILABLE.into());
        }
        if cmd == merger_setting::COMMAND
            && (restrict || !session.wrapper || session.elevated(req_id) || session.admin)
        {
            return Err(merger_setting::UNAVAILABLE.into());
        }
        if cmd == download_removal::COMMAND
            && (restrict || !session.wrapper || session.elevated(req_id) || session.admin)
        {
            return Err(download_removal::SESSION.into());
        }
        #[cfg(any(unix, windows))]
        if cmd == file_import::COMMAND
            && (restrict || (!session.wrapper && !session.trusted) || session.admin)
        {
            return Err("Importing files requires a local Xite session".into());
        }
        if matches!(cmd, file_join::COMMAND | file_upload::COMMAND)
            && (restrict || (!session.wrapper && !session.trusted) || session.admin)
        {
            return Err("Joining files requires a local Xite session".into());
        }
        if cmd == shared_asset::COMMAND
            && (restrict || (!session.wrapper && !session.trusted) || session.xite.is_none())
        {
            return Err(shared_asset::UNAVAILABLE.into());
        }
        if public_file::COMMANDS.contains(&cmd)
            && (restrict || (!session.wrapper && !session.trusted) || session.xite.is_none())
        {
            return Err("Public files require a local Xite session".into());
        }
        if cmd == "networkRetry" && params.get("address").is_none() && !session.trusted {
            let admin = session.admin
                || match session.xite.as_deref() {
                    Some(address) => session.state.xite_has_admin(address).await,
                    None => false,
                };
            if restrict || (!session.elevated(req_id) && !admin) {
                return Err("Global network retry requires wrapper or ADMIN authority".into());
            }
        }
        // Granting a permission is the wrapper's job after the user confirms
        // it in trusted chrome (`wrapperPermissionAdd`). The wrapper sends the
        // resulting `permissionAdd` from its own elevated id range; a page's
        // forwarded `permissionAdd` arrives with the page's small id and is
        // refused here, so a xite can never grant itself ADMIN, a merger type
        // or a channel namespace without the prompt. `corsPermission` prompts
        // inside its handler. On a public gateway every visitor could send an
        // elevated id, so neither is honoured there except from the operator
        // socket.
        // muteAdd / muteRemove change a node-wide list and rebuild every
        // xite's database; non-ADMIN callers confirm in the wrapper (inside
        // the handlers). A gateway shows no such dialog to its visitors, so
        // only the operator socket may change the list there.
        if restrict && matches!(cmd, "muteAdd" | "muteRemove") {
            return Err(format!("{cmd} is disabled on this gateway"));
        }
        // Gateway visitors cannot start bulk downloads or request targeted
        // user directories on the operator's behalf.
        if restrict
            && matches!(cmd, user_sync::COMMAND | "optionalHelp" | "OptionalHelp" | "optionalHelpAll" | "OptionalHelpAll")
        {
            return Err(format!("{cmd} is disabled on this gateway"));
        }
        // siteClone with a `target_address` ("Upgrade code") copies the
        // source xite over an existing one and signs the result with that
        // xite's stored key. It is a decision about the target, so a page of
        // some other xite never makes it: only the wrapper's own command,
        // the operator socket, a xite holding ADMIN (the dashboard's
        // button), or the target's own page, which may already rewrite and
        // sign its own files. Checked here and not in the handler so the
        // rule also holds through `as`. A gateway visitor chooses the xite
        // to bind to and may send any id, and must not make the gateway
        // create and own xites either, so there the whole command belongs
        // to the operator socket.
        if cmd == "siteClone" {
            if restrict {
                return Err(format!("{cmd} is disabled on this gateway"));
            }
            if let Some(target) = clone_target(params) {
                let allowed = session.elevated(req_id)
                    || session.admin
                    || match session.xite.as_deref() {
                        Some(bound) => bound == target || session.state.xite_has_admin(bound).await,
                        None => false,
                    };
                if !allowed {
                    return Err("siteClone into an existing xite requires ADMIN".into());
                }
            } else if !(session.elevated(req_id) || caller_has_admin(session).await) {
                confirm_new_clone(session, params).await?;
            }
        }
        if cmd == "permissionAdd" || cmd == "corsPermission" {
            if restrict {
                return Err(format!("{cmd} is disabled on this gateway"));
            }
            if cmd == "permissionAdd" && !is_wrapper_authority(session, req_id) {
                return Err("permissionAdd requires the wrapper's permission prompt".into());
            }
        }
        // The EVX grant commands follow the same rule: the wrapper sends
        // them from its own elevated id range after the user answered the
        // EVX consent dialog, and a page's `evxRequest` only ever asks. On a
        // public gateway no dialog is shown and no visitor may enable
        // execution, so every one of them is refused there except from the
        // operator socket. The handlers re-check the session shape too, but
        // this gate is what makes the rule hold for every handler at once.
        if EVX_WRAPPER_COMMANDS.contains(&cmd) {
            if restrict {
                return Err(format!("{cmd} is disabled on this gateway"));
            }
            if !is_wrapper_authority(session, req_id) {
                return Err(format!("{cmd} requires the wrapper's EVX consent prompt"));
            }
        }
        // certSet (including a reset to the default) is already ADMIN-only.
        // Direct page selectors need the same user decision as the picker.
        if matches!(cmd, "identitySelect" | "identityLinkComplete" | "certXid" | "certSelect") {
            if restrict {
                return Err(format!("{cmd} is disabled on this gateway"));
            }
            if !session.elevated(req_id) && !session.admin {
                confirm_identity_choice(session, cmd, params).await?;
            }
        }
        if is_admin_command(cmd) {
            if restrict {
                // A locked gateway still answers the safe read-only admin
                // commands the public dashboard needs (xite list, stats, peers,
                // feed); every mutation and sensitive read is server-side only.
                if !GATEWAY_READ_COMMANDS.contains(&cmd) {
                    return Err(format!("{cmd} is disabled on this gateway"));
                }
            } else {
                // Allowed from the trusted admin socket, the wrapper (elevated
                // id), when the bound xite actually holds ADMIN, or when the
                // session was rebound through `as` by a xite that does.
                let elevated = session.elevated(req_id);
                let has_admin = session.admin
                    || match &session.xite {
                        Some(addr) => session.state.xite_has_admin(addr).await,
                        None => false,
                    };
                if !elevated && !has_admin {
                    return Err(format!("You don't have permission to run {cmd}"));
                }
            }
        }
        // Restricted node: writing or deleting a xite's files needs the node to
        // genuinely own it (hold the signing key). Serving a xite never confers
        // write access, and the dashboard's ADMIN grant must not either - the
        // client chooses which xite to bind to.
        if restrict && WRITE_COMMANDS.contains(&cmd) {
            let owns = match &session.xite {
                Some(addr) => session.state.xite_owned(addr).await,
                None => false,
            };
            if !owns {
                let msg = "This node is a read-only gateway; changes are disabled here";
                // Told to the visitor who tried, not to every visitor online.
                session
                    .state
                    .push_notification_to(session.id, "error", msg, 0);
                return Err(msg.into());
            }
        }
        // The Cors permission is read access to another xite's files: the
        // user grants a xite permission "to read files from" it, and
        // EpixNet's Cors plugin routed only read commands. The node serves a
        // xite's local files as they are, so a write, delete or sign routed
        // through `cors-<address>/` would put code on that xite's origin, or
        // sign content as the identity selected for it.
        if CORS_REFUSED_COMMANDS.contains(&cmd) {
            if let Some(address) = cors_route_in(params) {
                return Err(format!(
                    "The Cors permission lets this xite read the files of xite {address}, not change them"
                ));
            }
        }
        // UiConfig / UiPluginManager: turning the plugin off removes the feature
        // itself, not just its dashboard link - the pages stop loading (see the
        // route handlers) and their commands are declined here, so the only way
        // to change these is server-side (CLI/config file). Without this a
        // client that navigates straight to the command still reaches it.
        if !session.trusted
            && matches!(cmd, "configSet" | "configList")
            && !session.state.plugin_enabled("UiConfig").await
        {
            return Err("The configuration page is disabled on this node".into());
        }
        if !session.trusted
            && matches!(cmd, "pluginConfigSet" | "pluginList")
            && !session.state.plugin_enabled("UiPluginManager").await
        {
            return Err("The plugin manager is disabled on this node".into());
        }
        // NoNewSites: when the operator sets `no_new_xites`, lock the node's xite
        // set - refuse commands that add/clone a new xite or delete an existing
        // one.
        if !session.trusted
            && NEW_XITE_COMMANDS.contains(&cmd)
            && session.state.no_new_xites().await
        {
            let msg = "Adding new xites is disabled on this node";
            // Also push a toast: the dashboard fires these without a callback,
            // so the plain error response alone is invisible to the user. It
            // answers this request, so only the connection that sent it.
            session
                .state
                .push_notification_to(session.id, "error", msg, 0);
            return Err(msg.into());
        }
        if !session.trusted
            && DELETE_XITE_COMMANDS.contains(&cmd)
            && session.state.no_new_xites().await
        {
            let msg = "Deleting xites is disabled on this node";
            session
                .state
                .push_notification_to(session.id, "error", msg, 0);
            return Err(msg.into());
        }
        // `as`: run another command in the context of a different xite
        // (EpixNet's actionAs). Allowed for the bound xite itself, for the
        // wrapper's own elevated-id command or the operator socket, or when
        // the CALLER's bound xite holds ADMIN; the inner command re-enters
        // this dispatcher on a rebound session, so its own gates still apply.
        if cmd == "as" {
            let target = params
                .get("address")
                .or_else(|| params.as_array().and_then(|a| a.first()))
                .and_then(|v| v.as_str())
                .ok_or("Missing address")?
                .to_string();
            let inner_cmd = params
                .get("cmd")
                .or_else(|| params.as_array().and_then(|a| a.get(1)))
                .and_then(|v| v.as_str())
                .ok_or("Missing cmd")?
                .to_string();
            if matches!(inner_cmd.as_str(), "mobileNotificationStatus" | "mobileNotificationSet") {
                return Err("Mobile notification preferences cannot be accessed through as".into());
            }
            // Rebinding converts an operator into a wrapper session. Only the
            // original compiler wrapper may submit a local build for comparison.
            if inner_cmd == "evxCheckBuild" {
                return Err("EVX compiler output cannot be submitted through as".into());
            }
            if inner_cmd.starts_with("hybrid")
                || matches!(inner_cmd.as_str(), "siteSignHybridMessage" | ENROLL_PUBLISHER)
            {
                return Err("Hybrid credentials cannot be accessed through as".into());
            }
            if LocalProfileCommand::is_command(&inner_cmd) {
                return Err("Local profiles cannot be accessed through as".into());
            }
            if xid_secret::COMMANDS.contains(&inner_cmd.as_str())
                || xid_box::COMMANDS.contains(&inner_cmd.as_str())
            {
                return Err(xid_secret::UNAVAILABLE.into());
            }
            if inner_cmd == merger_setting::COMMAND {
                return Err(merger_setting::UNAVAILABLE.into());
            }
            if inner_cmd == download_removal::COMMAND {
                return Err(download_removal::SESSION.into());
            }
            if file_sharing::COMMANDS.contains(&inner_cmd.as_str()) {
                return Err("File sharing cannot be accessed through as".into());
            }
            if inner_cmd == prerequisite::COMMAND {
                return Err("Xite prerequisites cannot be requested through as".into());
            }
            if inner_cmd == shared_asset::COMMAND {
                return Err(shared_asset::UNAVAILABLE.into());
            }
            if inner_cmd == user_sync::COMMAND || public_file::COMMANDS.contains(&inner_cmd.as_str()) {
                return Err("User directories cannot be synced through as".into());
            }
            if crate::state::xite_signers::COMMANDS.contains(&inner_cmd.as_str()) || creator::wrapper_only(&inner_cmd) || purchases::wrapper_only(&inner_cmd) {
                return Err("Xite signers cannot be accessed through as".into());
            }
            if AvatarCommand::is_cache_command(&inner_cmd) {
                return Err("Avatar cache cannot be accessed through as".into());
            }
            let inner_params = params
                .get("params")
                .or_else(|| params.as_array().and_then(|a| a.get(2)))
                .cloned()
                .unwrap_or_else(|| Value::Array(Vec::new()));
            // Wrapper authority comes from exactly two places: a real wrapper
            // socket's own elevated-id command, or the operator socket. ADMIN
            // on the caller's bound xite is not one of them: on a normal node
            // the dashboard holds ADMIN by default, and were ADMIN to rebind
            // as a wrapper, any ADMIN xite's page could reach `permissionAdd`
            // and the EVX grant commands through `as` without a prompt.
            let wrapper_authority = session.elevated(req_id);
            let caller_admin = !wrapper_authority
                && (session.admin
                    || match &session.xite {
                        Some(addr) => session.state.xite_has_admin(addr).await,
                        None => false,
                    });
            let allowed =
                wrapper_authority || caller_admin || session.xite.as_deref() == Some(target.as_str());
            if !allowed {
                return Err(format!("No permission to run commands as {target}"));
            }
            // The rebound session carries the caller's authority and nothing
            // more: the wrapper or operator keeps wrapper authority and an
            // elevated id; an ADMIN caller gets a page-level session that
            // remembers only the ADMIN (for the admin gate) and keeps the
            // page's id; a page-level caller stays one.
            let mut rebound = WsSession::build(session.state.clone(), Some(target), false, wrapper_authority);
            rebound.admin = caller_admin;
            // Still the caller's connection, as EpixNet's actionAs ran the
            // command on `copy.copy(self)`: whatever answers this request
            // alone (publish progress and "Changes published.", deletion
            // progress, a console stream, siteClone's redirect, a toast or a
            // dialog) goes to the socket it came in on, where a fresh id
            // reached no socket at all. The echo rule follows the request as
            // well: like a direct write, a write run through `as` is not
            // echoed back to the connection that sent it, and every other
            // connection still hears of it.
            rebound.id = session.id;
            #[cfg(any(unix, windows))]
            {
                rebound.import_pages = session.import_pages.clone();
            }
            rebound.browser_proxy = session.browser_proxy;
            let inner_id = if wrapper_authority { req_id.max(WRAPPER_ID_BASE) } else { req_id };
            return Box::pin(self.dispatch(&rebound, &inner_cmd, &inner_params, inner_id)).await;
        }
        // The operator may still inspect retained EVX runs and disk usage
        // after disabling execution. The wrapper/gateway gate above applies.
        if let Some(plugin) = self.command_plugin.get(cmd) {
            let evx_accounting = plugin == "Evx" && matches!(cmd, "evxActivity" | "evxWorkspaceUsage");
            if !evx_accounting && !session.state.plugin_enabled(plugin).await {
                return Ok(Value::Null);
            }
        }
        match self.commands.get(cmd) {
            Some(command) => command.handle(session, params).await,
            None => {
                // Log unimplemented commands so we can see what a xite needs,
                // but don't hard-error (that would break the page mid-load).
                eprintln!("[epix-ui] unhandled ws command: {cmd}");
                Ok(Value::Null)
            }
        }
    }
}

fn default_commands() -> Vec<Arc<dyn WsCommand>> {
    #[allow(unused_mut)]
    let mut cmds: Vec<Arc<dyn WsCommand>> = vec![
        Arc::new(Ping),
        Arc::new(shared_asset::SharedAssetGet),
        Arc::new(download_removal::RemoveLocal::default()),
        Arc::new(file_sharing::SharingCommand::Get),
        Arc::new(file_sharing::SharingCommand::Set(Default::default())),
        Arc::new(prerequisite::XitePrerequisite::default()),
        Arc::new(public_file::PublicFile::Get),
        Arc::new(public_file::PublicFile::GetLocal),
        Arc::new(public_file::PublicFile::Publish),
        Arc::new(AvatarCommand::Get),
        Arc::new(AvatarCommand::Put),
        Arc::new(merger_setting::MergerSetting),
        Arc::new(xid_secret::XidSecret::Seal),
        Arc::new(xid_secret::XidSecret::Open),
        Arc::new(xid_box::XidBox::Unlock),
        Arc::new(xid_box::XidBox::Lock),
        Arc::new(xid_box::XidBox::Open),
        Arc::new(xid_box::XidBox::Seal),
        Arc::new(LocalProfileCommand::Info),
        Arc::new(LocalProfileCommand::Create),
        Arc::new(LocalProfileCommand::PublicPost),
        Arc::new(LocalProfileCommand::GroupCreate),
        Arc::new(LocalProfileCommand::Seal),
        Arc::new(LocalProfileCommand::Open),
        Arc::new(LocalProfileCommand::Verify),
        Arc::new(LocalProfileCommand::List),
        Arc::new(LocalProfileCommand::LinkXid),
        Arc::new(ServerInfo),
        Arc::new(ResolveStatusCmd),
        Arc::new(NetworkRetry),
        Arc::new(XiteInfo),
        Arc::new(ChannelJoin { cmd: "channelJoin" }),
        Arc::new(ChannelJoin { cmd: "channelJoinAllsite" }),
        Arc::new(AnnouncerInfo),
        Arc::new(PermissionAdd),
        Arc::new(PermissionRemove),
        Arc::new(PermissionDetails),
        Arc::new(MergerXiteList),
        Arc::new(MergerXiteAdd),
        Arc::new(MergerXiteDelete),
        Arc::new(ConfigSet),
        Arc::new(XiteListModifiedFiles),
        Arc::new(XiteAdd),
        Arc::new(XiteClone),
        Arc::new(ServerPortcheck),
        Arc::new(ServerUpdate),
        Arc::new(ServerShutdown),
        Arc::new(FileQuery),
        Arc::new(BadCert),
        Arc::new(XiteSetSettingsValue),
        Arc::new(XiteSign),
        Arc::new(XiteSignHybrid),
        Arc::new(XitePublish),
        Arc::new(XitePublishStatus),
        Arc::new(FileWrite),
        Arc::new(FileWriteSign),
        Arc::new(FileDelete),
        Arc::new(file_join::FileJoin),
        Arc::new(file_upload::FileUpload),
        #[cfg(any(unix, windows))]
        Arc::new(file_import::FileImport),
        Arc::new(FileRules),
        Arc::new(CorsPermission),
        Arc::new(XiteSetOwned),
        Arc::new(XiteRecoverPrivatekey),
        Arc::new(UserSetXitePrivatekey),
        Arc::new(XiteUpdate),
        Arc::new(user_sync::UserSync),
        Arc::new(XiteServing { cmd: "sitePause", serving: false }),
        Arc::new(XiteServing { cmd: "siteResume", serving: true }),
        Arc::new(XiteDelete),
        Arc::new(XiteSetAutodownloadoptional),
        Arc::new(XiteSetDownloadoptional),
        // The optionalHelp family answers both casings: EpixNet named the
        // commands lowercase, but the apps call them with a capital O.
        Arc::new(OptionalHelp { cmd: "optionalHelp" }),
        Arc::new(OptionalHelp { cmd: "OptionalHelp" }),
        Arc::new(OptionalHelpRemove { cmd: "optionalHelpRemove" }),
        Arc::new(OptionalHelpRemove { cmd: "OptionalHelpRemove" }),
        Arc::new(OptionalHelpList { cmd: "optionalHelpList" }),
        Arc::new(OptionalHelpList { cmd: "OptionalHelpList" }),
        Arc::new(OptionalHelpAll { cmd: "optionalHelpAll" }),
        Arc::new(OptionalHelpAll { cmd: "OptionalHelpAll" }),
        Arc::new(DbReload),
        Arc::new(XiteDownloadOptionalPrevious),
        Arc::new(DbRebuild { cmd: "dbRebuild" }),
        Arc::new(XiteFavourite { cmd: "siteFavourite", favorite: true }),
        Arc::new(XiteFavourite { cmd: "siteUnfavourite", favorite: false }),
        Arc::new(PeerAdd),
        Arc::new(ServerShowdirectory),
        Arc::new(XidClearCache),
        Arc::new(SiteblockIgnoreAddXite),
        // CryptMessage
        Arc::new(UserPublickey),
        Arc::new(EciesEncrypt),
        Arc::new(EciesDecrypt),
        Arc::new(AesEncrypt),
        Arc::new(AesDecrypt),
        Arc::new(hybrid::Hybrid("hybridSign")),
        Arc::new(hybrid::Hybrid("siteSignHybridMessage")),
        Arc::new(hybrid::Hybrid("hybridVerify")),
        Arc::new(hybrid::Hybrid("hybridVerifyPublisher")),
        Arc::new(hybrid::Hybrid("hybridRecipient")),
        Arc::new(hybrid::Hybrid("hybridEncrypt")),
        Arc::new(hybrid::Hybrid("hybridDecrypt")),
        Arc::new(EcdsaVerify),
        Arc::new(EcdsaSign),
        Arc::new(SiteSignMessage),
        Arc::new(XiteSigner("siteDirectoryList")),
        Arc::new(XiteSigner("siteDirectoryFingerprint")),
        Arc::new(XiteSigner("siteDirectoryChange")),
        Arc::new(XiteSigner("siteDirectorySign")),
        Arc::new(XiteSigner("siteSignerList")),
        Arc::new(XiteSigner("siteSignerReview")),
        Arc::new(XiteSigner("siteSignerChange")),
        Arc::new(XiteSigner("siteSignerSign")),
        Arc::new(XiteSigner("siteSignerAddress")),
        Arc::new(XiteSigner("siteSignerPrepare")),
        Arc::new(XiteSigner("siteSignerComplete")),
        Arc::new(RecordSign),
        Arc::new(RecordSigningKey),
        // Chain: Vrf randomness + XidResolver.
        Arc::new(VrfGetBeacon),
        Arc::new(VrfLatestBeacon),
        Arc::new(VrfMultiBlockBeacon),
        Arc::new(VrfDeriveRandom),
        Arc::new(VrfInvalidateCache),
        Arc::new(creator::Command::Prepare),
        Arc::new(creator::Command::Sign),
        Arc::new(creator::Command::Verify),
        Arc::new(purchases::Purchase::Prepare),
        Arc::new(purchases::Purchase::Register),
        Arc::new(purchases::Purchase::Sync),
        Arc::new(purchases::Purchase::Info),
        Arc::new(XidResolveName),
        Arc::new(EccPrivToPub),
        Arc::new(EccPubToAddr),
        Arc::new(UserGetSettings),
        Arc::new(UserSetSettings),
        // OptionalManager
        Arc::new(FileNeed),
        Arc::new(OptionalFileList),
        Arc::new(OptionalFileInfo),
        Arc::new(FileTransferStats),
        Arc::new(OptionalFileDelete),
        Arc::new(OptionalFilePin { pin: true }),
        Arc::new(OptionalFilePin { pin: false }),
        Arc::new(OptionalLimitStats),
        Arc::new(OptionalLimitSet),
        Arc::new(DbQuery),
        // Derived feed engine (read-only; not admin-gated, like dbQuery).
        Arc::new(FeedItemQuery),
        Arc::new(FeedGalleryRollup),
        Arc::new(FeedSegmentSearch),
        // xID identity resolution (the XidResolver plugin's WS API;
        // xidResolveName is registered with the chain commands above).
        Arc::new(XidResolve { cmd: "xidResolve" }),
        Arc::new(XidResolve { cmd: "xidResolveIdentity" }),
        Arc::new(XidResolveBatch),
        // Dashboard polling / lists - benign empty values.
        Arc::new(ServerErrors),
        Arc::new(ConfigList),
        Arc::new(PluginList),
        Arc::new(PluginConfigSet),
        Arc::new(ConsoleLogRead),
        Arc::new(ConsoleLogStream),
        Arc::new(ConsoleLogStreamRemove),
        Arc::new(ChartGetPeerLocations),
        Arc::new(AnnouncerStats),
        Arc::new(XiteList),
        Arc::new(ChartDbQuery),
        Arc::new(NotificationQuery),
        Arc::new(NotificationCount),
        Arc::new(ConnectionStatus),
        Arc::new(MobileNotificationCommand::Status),
        Arc::new(MobileNotificationCommand::Set),
        Arc::new(NotificationSubscribe),
        Arc::new(NotificationList),
        Arc::new(NotificationMute),
        Arc::new(NotificationMuteStatus),
        Arc::new(NotificationDismiss),
        Arc::new(NotificationDismissSelf),
        Arc::new(FeedQuery),
        Arc::new(FeedSearch),
        Arc::new(FeedFollow),
        Arc::new(FeedListFollow),
        Arc::new(simple("FilterIncludeList", json!([]))),
        Arc::new(simple("filterIncludeList", json!([]))),
        Arc::new(MuteAdd),
        Arc::new(MuteRemove),
        Arc::new(MuteList),
        Arc::new(SiteblockAdd),
        Arc::new(SiteblockRemove),
        Arc::new(SiteblockList),
        Arc::new(SiteblockGet),
        // Stateful - persist global settings so theme changes don't reload-loop.
        Arc::new(UserGetGlobalSettings),
        Arc::new(UserSetGlobalSettings),
        Arc::new(WrapperNonce),
        Arc::new(FileGet),
        Arc::new(manifest_get::ManifestGetVerified),
        Arc::new(crate::state::community::Command::List),
        Arc::new(crate::state::community::Command::Put),
        Arc::new(crate::state::community::Command::Vote),
        Arc::new(crate::state::community::Command::SetModeration),
        Arc::new(file_range::FileReadRange),
        // Identities: link, list and select xIDs, plus the legacy cert*
        // wrappers older xites still call.
        Arc::new(IdentityList),
        Arc::new(IdentitySelect),
        Arc::new(IdentitySetDefault),
        Arc::new(IdentityLinkStart),
        Arc::new(IdentityLinkProof),
        Arc::new(IdentityLinkComplete),
        Arc::new(IdentityRemove),
        Arc::new(IdentityDiscover),
        Arc::new(XidInvalidateCache),
        Arc::new(CertAdd),
        Arc::new(CertSelect),
        Arc::new(CertSet),
        Arc::new(CertList),
        Arc::new(CertXid),
        // File listing + xite maintenance + feed search.
        Arc::new(DirList),
        Arc::new(FileList),
        Arc::new(XiteReload),
        Arc::new(XiteBadFiles),
        Arc::new(GetTrackers),
        // Bigfile authoring.
        Arc::new(BigfileUploadInit),
        Arc::new(XiteSetAutodownloadBigfileLimit),
    ];
    // Multiuser: identity login/switch commands (desktop only).
    #[cfg(feature = "multiuser")]
    {
        cmds.push(Arc::new(UserShowMasterSeed));
        cmds.push(Arc::new(UserList));
        cmds.push(Arc::new(UserLogin));
        cmds.push(Arc::new(UserSet));
        cmds.push(Arc::new(UserLogout));
    }
    cmds
}

struct UserGetGlobalSettings;
#[async_trait]
impl WsCommand for UserGetGlobalSettings {
    fn name(&self) -> &'static str {
        "userGetGlobalSettings"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(s.state.global_settings().await)
    }
}

struct UserSetGlobalSettings;
#[async_trait]
impl WsCommand for UserSetGlobalSettings {
    fn name(&self) -> &'static str {
        "userSetGlobalSettings"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // Called as `userSetGlobalSettings([settings])` or with a bare object.
        let settings = p
            .as_array()
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or_else(|| p.clone());
        s.state.set_global_settings_checked(settings).await?;
        Ok(Value::from("ok"))
    }
}

struct FileGet;
#[async_trait]
impl WsCommand for FileGet {
    fn name(&self) -> &'static str {
        "fileGet"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // Params: a bare inner_path string, EpixNet's positional form
        // `[inner_path, required, format, timeout]` (what EpixFS sends), or an
        // object with those keys.
        let arr = p.as_array();
        let inner_path = p
            .as_str()
            .or_else(|| arr.and_then(|a| a.first()).and_then(|v| v.as_str()))
            .or_else(|| p.get("inner_path").and_then(|v| v.as_str()))
            .ok_or("fileGet: missing inner_path")?
            .to_string();
        // required defaults true when ABSENT, but an explicit null is falsy
        // (Python's `if required:`). EpixFS sends it positionally, often as
        // null, and xites probe maybe-missing files that way (git.js reads
        // packed-refs, which many repos don't have) - treating null as true
        // made every probe wait out the miss timeout, turning an instant page
        // into a tens-of-seconds load.
        let required_param = arr.and_then(|a| a.get(1)).or_else(|| p.get("required"));
        let required = match required_param {
            Some(v) => v.as_bool().unwrap_or(false),
            None => true,
        };
        let format = arr
            .and_then(|a| a.get(2))
            .and_then(|v| v.as_str())
            .or_else(|| p.get("format").and_then(|v| v.as_str()))
            .unwrap_or("text")
            .to_string();
        // Route `cors-…` (Cors permission) and `merged-…` (MergerSite) paths.
        let (target, inner) = s.resolve_target(&inner_path).await?;
        // A grant alone must not fetch anything. Load the root on the
        // first explicit, permitted cross-Xite read, including cold nodes.
        let limit = public_file::read_limit(p)?;
        if required && inner == "content.json" && inner_path.starts_with("cors-")
            && (!s.state.has_xite(&target).await || !s.state.xite_core_complete(&target).await)
        {
            if (!s.wrapper && !s.trusted) || (!s.trusted && s.state.ui_restrict().await)
                || !epix_crypt::is_xite_address(&target)
                || !s.state.ensure_xite(&target).await
            {
                return Err("Requested Xite unavailable".into());
            }
            // The user may have revoked access during the network request.
            s.cors_target(&inner_path).await?;
        }
        if let Some(max) = limit {
            if inner_path.starts_with("cors-") && inner == "content.json" {
                let bytes = s.state.edx_read_verified_signed(&target, &inner, max).await
                    .ok_or("Signed manifest unavailable")?;
                s.cors_target(&inner_path).await?;
                return Ok(file_result(&bytes, &format));
            }
        }
        // A publisher must inspect the new tree before signing its parent
        // pin. Drafts are local to an owned Xite and never exposed over Cors.
        if p["draft"] == true {
            if required || inner_path.starts_with("cors-") || !s.state.xite_owned(&target).await
                || !inner.rsplit_once("/pages/").is_some_and(|(_, name)| {
                    epix_xite::optional_tree::Page::parse(&format!("pages/{name}")).is_some()
                })
            {
                return Err("Expected a local owner index page".into());
            }
            let max = (epix_xite::optional_tree::MAX_PAGE as u64).min(limit.unwrap_or(u64::MAX));
            let data = s.state.read_xite_file_bounded(&target, &inner, max).await?;
            return Ok(file_result(&data, &format));
        }
        let read = || public_file::read_local(&s.state, &target, &inner, limit);
        let mut bytes = read().await?;
        if bytes.is_none() && required {
            // EpixNet's needFile blocks (up to `timeout`, default 300s) until
            // the file arrives. Our command handling is serial per connection,
            // so a long wait here would freeze the session's other commands -
            // wait briefly (covers a file landing mid-clone), then answer null.
            // A file the xite doesn't declare can never arrive: answer now.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while bytes.is_none() && std::time::Instant::now() < deadline {
                if matches!(
                    s.state.loading_file(&target, &inner),
                    crate::state::LoadingFile::NotInXite
                ) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                bytes = read().await?;
            }
        }
        match bytes {
            // base64 is how xites read binary files (git packs, images) over
            // the WS; lossy text corrupts them.
            Some(b) => Ok(file_result(&b, &format)),
            None => Ok(Value::Null),
        }
    }
}

fn file_result(bytes: &[u8], format: &str) -> Value {
    if format == "base64" {
        Value::from(b64_encode(bytes))
    } else {
        Value::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

// ---- built-in commands ----

struct Ping;
#[async_trait]
impl WsCommand for Ping {
    fn name(&self) -> &'static str {
        "ping"
    }
    async fn handle(&self, _s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(Value::from("Pong!"))
    }
}

/// `configList` - editable node config keys with value + default.
struct ConfigList;
#[async_trait]
impl WsCommand for ConfigList {
    fn name(&self) -> &'static str {
        "configList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(s.state.config_list().await)
    }
}

/// `notificationSubscribe(subscriptions)` - save the current xite's notification
/// queries (`{name: [query, params]}`).
struct NotificationSubscribe;
#[async_trait]
impl WsCommand for NotificationSubscribe {
    fn name(&self) -> &'static str {
        "notificationSubscribe"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let xite = s.address()?.to_string();
        let subs = p
            .get("subscriptions")
            .cloned()
            .or_else(|| p.as_array().and_then(|a| a.first()).cloned())
            .unwrap_or_else(|| p.clone());
        s.state.notification_subscribe(&xite, subs).await;
        Ok(Value::from("ok"))
    }
}

/// `notificationList()` - the current xite's notification subscriptions.
struct NotificationList;
#[async_trait]
impl WsCommand for NotificationList {
    fn name(&self) -> &'static str {
        "notificationList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let xite = s.address()?.to_string();
        Ok(s.state.notification_list(&xite).await)
    }
}

/// `notificationMute(muted, xite_address=None)` - global or per-xite mute.
struct NotificationMute;
#[async_trait]
impl WsCommand for NotificationMute {
    fn name(&self) -> &'static str {
        "notificationMute"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let muted = p
            .get("muted")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let xite = p
            .get("site_address")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_str());
        s.state.notification_mute(muted, xite).await;
        Ok(Value::from("ok"))
    }
}

/// `notificationMuteStatus()` - `{global_muted, xite_mutes}`.
struct NotificationMuteStatus;
#[async_trait]
impl WsCommand for NotificationMuteStatus {
    fn name(&self) -> &'static str {
        "notificationMuteStatus"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(s.state.notification_mute_status().await)
    }
}

/// `notificationDismiss(xite_address, name)` - mark a xite's notification as
/// seen (admin; the dashboard bell's clear button).
struct NotificationDismiss;
#[async_trait]
impl WsCommand for NotificationDismiss {
    fn name(&self) -> &'static str {
        "notificationDismiss"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let xite = arg_str(p, "site_address", 0)
            .ok_or("notificationDismiss: site_address required")?
            .to_string();
        let name =
            arg_str(p, "name", 1).ok_or("notificationDismiss: name required")?.to_string();
        s.state.notification_mark_dismissed(&xite, &name).await;
        Ok(Value::from("ok"))
    }
}

/// `notificationDismissSelf(name)` - a xite marks its own notification as seen
/// (non-admin: only its own subscriptions).
struct NotificationDismissSelf;
#[async_trait]
impl WsCommand for NotificationDismissSelf {
    fn name(&self) -> &'static str {
        "notificationDismissSelf"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let xite = s.address()?.to_string();
        let name =
            arg_str(p, "name", 0).ok_or("notificationDismissSelf: name required")?.to_string();
        s.state.notification_mark_dismissed(&xite, &name).await;
        Ok(Value::from("ok"))
    }
}

/// `userGetSettings()` - the current xite's stored per-user settings.
struct UserGetSettings;
#[async_trait]
impl WsCommand for UserGetSettings {
    fn name(&self) -> &'static str {
        "userGetSettings"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let xite = s.address()?.to_string();
        Ok(s.state.user_xite_settings(&xite).await)
    }
}

/// `userSetSettings(settings)` - store the current xite's per-user settings
/// (EpixNet keeps them in users.json; xites use this for notification_seen
/// baselines, visited markers, and other private state).
struct UserSetSettings;
#[async_trait]
impl WsCommand for UserSetSettings {
    fn name(&self) -> &'static str {
        "userSetSettings"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let xite = s.address()?.to_string();
        let settings = p
            .get("settings")
            .cloned()
            .or_else(|| p.as_array().and_then(|a| a.first()).cloned())
            .unwrap_or_else(|| p.clone());
        s.state.set_user_xite_settings(&xite, settings).await?;
        Ok(Value::from("ok"))
    }
}

/// `notificationQuery()` - notification counts across subscribed xites.
struct NotificationQuery;
#[async_trait]
impl WsCommand for NotificationQuery {
    fn name(&self) -> &'static str {
        "notificationQuery"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(s.state.notification_query().await)
    }
}

/// `notificationCount()` - the aggregate unread count as a single integer,
/// the wrapper polls it to paint the nav-icon badge and tab title/favicon.
/// Admin (like `notificationQuery`) so an untrusted inner page can't read the
/// count, but the wrapper's own requests are elevated (id >= WRAPPER_ID_BASE),
/// and it is gateway-read so a public gateway's chrome still gets it.
struct NotificationCount;
#[async_trait]
impl WsCommand for NotificationCount {
    fn name(&self) -> &'static str {
        "notificationCount"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(json!({ "count": s.state.notification_total().await }))
    }
}

/// Network connectivity is shared across Xites. No peer identifiers leave the node.
struct ConnectionStatus;
#[async_trait]
impl WsCommand for ConnectionStatus {
    fn name(&self) -> &'static str {
        "connectionStatus"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let connected = s.state.live_peer_counts().await.total > 0;
        Ok(json!({ "connected": connected }))
    }
}

/// `pluginList` - loaded plugins with their enabled state.
struct PluginList;
#[async_trait]
impl WsCommand for PluginList {
    fn name(&self) -> &'static str {
        "pluginList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let plugins: Vec<Value> = s
            .state
            .plugin_states()
            .await
            .into_iter()
            .map(|(name, enabled, default_enabled)| {
                json!({ "name": name, "enabled": enabled, "default_enabled": default_enabled, "source": "builtin" })
            })
            .collect();
        Ok(json!({ "plugins": plugins }))
    }
}

/// `pluginConfigSet(plugin, enabled)` - enable/disable a plugin at runtime
/// (persisted, no restart).
struct PluginConfigSet;
#[async_trait]
impl WsCommand for PluginConfigSet {
    fn name(&self) -> &'static str {
        "pluginConfigSet"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let name = p
            .get("plugin")
            .or_else(|| p.get("name"))
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_str())
            .ok_or("pluginConfigSet: plugin required")?;
        let enabled = p
            .get("enabled")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        s.state.set_plugin_enabled(name, enabled).await;
        // The plugin list changed - push updated serverInfo to the dashboard.
        s.state.push_server_info().await;
        Ok(Value::from("ok"))
    }
}

/// `serverErrors` - recent node log lines for the dashboard console, each
/// `[date_added, level, message]`.
struct ServerErrors;
#[async_trait]
impl WsCommand for ServerErrors {
    fn name(&self) -> &'static str {
        "serverErrors"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(Value::Array(s.state.server_errors().await))
    }
}

/// Extract the console tab's level filter from a request. The sidebar sends
/// `{filter, read_size}`; accept the positional array form too. Empty (the
/// "All" tab) means no filtering.
fn console_log_filter(p: &Value) -> &str {
    p.get("filter")
        .or_else(|| p.as_array().and_then(|a| a.first()))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// `consoleLogRead` - recent log lines for the sidebar console (formatted
/// strings + byte-position metadata).
struct ConsoleLogRead;
#[async_trait]
impl WsCommand for ConsoleLogRead {
    fn name(&self) -> &'static str {
        "consoleLogRead"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let filter = console_log_filter(p);
        Ok(s.state.console_log_read(filter).await)
    }
}

/// `consoleLogStream` - open a live log stream; returns `{stream_id}`. New lines
/// arrive as `logLineAdd` events.
struct ConsoleLogStream;
#[async_trait]
impl WsCommand for ConsoleLogStream {
    fn name(&self) -> &'static str {
        "consoleLogStream"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let filter = console_log_filter(p);
        Ok(json!({ "stream_id": s.state.console_log_stream_open(filter, s.id).await }))
    }
}

/// `consoleLogStreamRemove(stream_id)` - stop a live log stream.
struct ConsoleLogStreamRemove;
#[async_trait]
impl WsCommand for ConsoleLogStreamRemove {
    fn name(&self) -> &'static str {
        "consoleLogStreamRemove"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let id = p
            .get("stream_id")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_i64())
            .ok_or("consoleLogStreamRemove: stream_id required")?;
        s.state.console_log_stream_remove(id, s.id).await;
        Ok(Value::from("ok"))
    }
}

/// `configSet(key, value)` - persist a node config value. Mirrors EpixNet's
/// actionConfigSet: saves it, and for `language` pushes the "language changed"
/// notification the dashboard expects.
struct ConfigSet;
#[async_trait]
impl WsCommand for ConfigSet {
    fn name(&self) -> &'static str {
        "configSet"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // Accept [key, value] or {key, value}.
        let (key, value) = match p {
            Value::Array(a) => (
                a.first().and_then(|v| v.as_str()),
                a.get(1).cloned().unwrap_or(Value::Null),
            ),
            Value::Object(o) => (
                o.get("key").and_then(|v| v.as_str()),
                o.get("value").cloned().unwrap_or(Value::Null),
            ),
            _ => (None, Value::Null),
        };
        let key = key.ok_or("configSet: key required")?;
        // Keep form and WebSocket values in the same canonical string representation.
        let value = match key {
            "peer_limit" if !value.is_null() => {
                let limit = crate::config_schema::peer_limit(&value)
                    .ok_or(crate::config_schema::PEER_LIMIT_ERROR)?;
                Value::from(limit.to_string())
            }
            "mobile_sync_interval_minutes" if !value.is_null() => {
                let minutes = crate::config_schema::mobile_sync_minutes(&value)
                    .ok_or(crate::config_schema::SYNC_INTERVAL_ERROR)?;
                Value::from(minutes.to_string())
            }
            _ => value,
        };
        if key == "ui_port" && crate::config_schema::ui_port(&value).is_none() {
            return Err("ui_port must be an integer from 1 to 65535".into());
        }
        // data_dir queues an offline move for the next start, not
        // config.json - config.json lives inside the directory it would name.
        if key == "data_dir" {
            let dir = value.as_str().unwrap_or_default();
            let message = s.state.set_data_dir(dir).await?;
            // It names the folder: text, in a toast rendered as markup.
            let message = crate::state::html_escape(&message);
            s.state.push_notification("done", &message, 15000);
            return Ok(Value::from("ok"));
        }
        s.state.config_set(key, value).await;
        if key == "language" {
            s.state.push_notification(
                "done",
                "You have successfully changed the web interface's language!<br>\
                 Due to the browser's caching, the full change may take a moment.",
                10000,
            );
        }
        Ok(Value::from("ok"))
    }
}

struct ServerInfo;
#[async_trait]
impl WsCommand for ServerInfo {
    fn name(&self) -> &'static str {
        "serverInfo"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let mut info = s.state.server_info().await;
        s.scope_browser_info(&mut info);
        Ok(info)
    }
}

/// `resolveStatus {host}` - where the on-demand resolution of a name stands,
/// for the wrapper's loading screen while the name has no address yet. Not
/// admin-gated and needs no bound xite: the page asking has none.
struct ResolveStatusCmd;
#[async_trait]
impl WsCommand for ResolveStatusCmd {
    fn name(&self) -> &'static str {
        "resolveStatus"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let host = p
            .get("host")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(Value::as_str)
            .map(|h| h.trim().to_lowercase())
            .filter(|h| !h.is_empty())
            .ok_or("Missing host")?;
        Ok(s.state.resolve_status_json(&host).await)
    }
}

/// `networkRetry` - the user (or the OS, through the shells) says the network
/// is back: retry everything parked on it right away instead of waiting out
/// the backoff timers.
struct NetworkRetry;
#[async_trait]
impl WsCommand for NetworkRetry {
    fn name(&self) -> &'static str {
        "networkRetry"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        if let Some(address) = p.get("address").and_then(Value::as_str) {
            let address = s.state.canonical_key(address).await;
            if !s.trusted {
                let bound = s.state.canonical_key(s.address()?).await;
                let admin = !s.state.ui_restrict().await && s.state.xite_has_admin(&bound).await;
                if address != bound && !admin {
                    return Err("Forbidden".into());
                }
            }
            s.state.request_clone_retry(&address).await?;
        } else if p.get("address").is_some() {
            return Err("address must be a string".into());
        } else {
            s.state.network_changed().await;
        }
        Ok(json!("ok"))
    }
}

/// `announcerStats` - per-tracker announce status for the dashboard.
/// `{planned: true}` also includes overlay-gated trackers (waiting on
/// Tor/I2P), so the health drawer can list everything the node will try.
/// The default answer stays gated-free: dashboards that predate the flag
/// count every returned entry in their health ratio.
struct AnnouncerStats;
#[async_trait]
impl WsCommand for AnnouncerStats {
    fn name(&self) -> &'static str {
        "announcerStats"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let planned = p
            .get("planned")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if planned {
            Ok(s.state.announcer_stats_planned().await)
        } else {
            Ok(s.state.announcer_stats().await)
        }
    }
}

/// `siteAdd(address)` - ADMIN: start serving + downloading a xite by
/// address (EpixNet's `SiteManager.need`).
struct XiteAdd;
#[async_trait]
impl WsCommand for XiteAdd {
    fn name(&self) -> &'static str {
        "siteAdd"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = p
            .get("address")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_str())
            .ok_or("Missing address")?
            .to_string();
        if s.state.has_xite(&address).await {
            return Ok(json!({ "error": "Xite already added" }));
        }
        // A trusted operator (the admin socket) may add a xite even when
        // NoNewSites locks the set - that is the server-side `siteDownload`.
        let added = if s.trusted {
            s.state.ensure_xite_admin(&address).await
        } else {
            s.state.ensure_xite(&address).await
        };
        if added {
            Ok(Value::from("ok"))
        } else {
            Ok(json!({ "error": "Invalid address" }))
        }
    }
}

/// `siteClone(address, root_inner_path?, target_address?, redirect?)` - copy a
/// xite's template into a new xite we own (EpixNet's Site.clone). A new clone
/// navigates the asking tab to it unless `redirect` is `false`.
struct XiteClone;
#[async_trait]
impl WsCommand for XiteClone {
    fn name(&self) -> &'static str {
        "siteClone"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let source = p
            .get("address")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_str())
            .ok_or("Missing address")?
            .to_string();
        // Don't reveal whether an unserved address exists (EpixNet returns
        // silently); serving it is the precondition anyway.
        if !s.state.has_any_alias(&source).await {
            return Ok(Value::Null);
        }
        let root = p
            .get("root_inner_path")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let target = clone_target(p).map(str::to_string);
        // `redirect: false` (EpixNet's fourth parameter) creates the clone
        // without navigating: the page goes on with the address it gets back.
        let redirect = p
            .get("redirect")
            .or_else(|| p.as_array().and_then(|a| a.get(3)))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        // A `target_address` is a source-code upgrade of an existing xite, not a
        // brand-new one; only the new-xite path navigates the browser (matching
        // EpixNet's `cbSiteClone`, which redirects only when target is unset).
        let is_new = target.is_none();
        let address = s.state.clone_xite(&source, &root, target).await?;
        if is_new {
            if redirect {
                // Forward the asking tab to the freshly created xite, like
                // EpixNet's `self.cmd("redirect", "/<new_address>")`. A page's
                // commands ride its own tab's wrapper socket, so this connection
                // is that tab's wrapper, and it alone navigates. Routed to the
                // source xite, the redirect reached every tab open on the source
                // and, through merger routing, every tab of every merger of it.
                s.state.push_redirect_to(s.id, &format!("/{address}/"));
            }
        } else {
            s.state
                .push_notification_to(s.id, "done", "Xite source code upgraded!", 8000);
        }
        Ok(json!({ "address": address }))
    }
}

/// `serverPortcheck` - ADMIN: report whether our fileserver port is reachable
/// (the runtime's port checker keeps this current; UPnP retries in its loop).
struct ServerPortcheck;
#[async_trait]
impl WsCommand for ServerPortcheck {
    fn name(&self) -> &'static str {
        "serverPortcheck"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let (opened, _ip) = s.state.port_status().await;
        Ok(Value::from(opened))
    }
}

/// `serverUpdate` - ADMIN. This node has no self-updater: updates ship
/// through the platform packages (installer, app store, cargo). Answer
/// honestly instead of pretending to restart.
struct ServerUpdate;
#[async_trait]
impl WsCommand for ServerUpdate {
    fn name(&self) -> &'static str {
        "serverUpdate"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let msg = "This node updates through its installer or package, not in place; \
                   install the new version and restart";
        s.state.push_notification("info", msg, 12000);
        Ok(json!({ "error": msg }))
    }
}

/// `serverShutdown` - ADMIN: stop the node process. The shells supervise the
/// process, so exit is the shutdown; state persists continuously. With
/// `{restart: true}` (the Config page after a restart-only setting changed) a
/// detached helper starts the node again once this process is gone.
struct ServerShutdown;
#[async_trait]
impl WsCommand for ServerShutdown {
    fn name(&self) -> &'static str {
        "serverShutdown"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let restart = p
            .get("restart")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let msg = if restart { "Restarting..." } else { "Shutting down..." };
        s.state.push_notification("info", msg, 5000);
        s.state.shutdown(restart).await;
        Ok(Value::from("ok"))
    }
}

/// `fileQuery(dir_inner_path, query?)` - rows from JSON files under a xite
/// directory, with the one-`*` wildcard and `dotted.path=val` filter of
/// EpixNet's QueryJson.
struct FileQuery;
#[async_trait]
impl WsCommand for FileQuery {
    fn name(&self) -> &'static str {
        "fileQuery"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let dir = p
            .get("dir_inner_path")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_str())
            .ok_or("Missing dir_inner_path")?;
        let query = p
            .get("query")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(Value::Array(s.state.query_json_files(&address, dir, query).await))
    }
}

/// `badCert(sign)` - mark a cert signature bad; inbound user content carrying
/// it is rejected from then on.
struct BadCert;
#[async_trait]
impl WsCommand for BadCert {
    fn name(&self) -> &'static str {
        "badCert"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let sign = p
            .get("sign")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_str())
            .ok_or("Missing sign")?;
        s.state.add_bad_cert(sign);
        Ok(Value::from("ok"))
    }
}

/// `siteSetSettingsValue(key, value)` - ADMIN; EpixNet whitelists exactly one
/// key.
struct XiteSetSettingsValue;
#[async_trait]
impl WsCommand for XiteSetSettingsValue {
    fn name(&self) -> &'static str {
        "siteSetSettingsValue"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let key = p
            .get("key")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if key != "modified_files_notification" {
            return Ok(json!({ "error": "Can't change this key" }));
        }
        let value = p
            .get("value")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let address = s.address()?.to_string();
        s.state.set_modified_files_notification(&address, value).await;
        Ok(Value::from("ok"))
    }
}

/// `siteListModifiedFiles` - files whose on-disk bytes differ from the signed
/// content.json (possibly-unsigned local changes).
struct XiteListModifiedFiles;
#[async_trait]
impl WsCommand for XiteListModifiedFiles {
    fn name(&self) -> &'static str {
        "siteListModifiedFiles"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?;
        if p.get("include_new") == Some(&Value::Bool(true)) {
            return s.state.list_owner_changes(address).await;
        }
        Ok(json!({ "modified_files": s.state.list_modified_files(address).await }))
    }
}

struct WrapperNonce;
#[async_trait]
impl WsCommand for WrapperNonce {
    fn name(&self) -> &'static str {
        "serverGetWrapperNonce"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(json!({ "wrapper_nonce": s.state.issue_wrapper_nonce() }))
    }
}

struct XiteInfo;
#[async_trait]
impl WsCommand for XiteInfo {
    fn name(&self) -> &'static str {
        "siteInfo"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // A xite being cloned on demand is registered (empty) before the
        // download starts, so this is real - never null - during loading.
        let address = s.address()?;
        let mut info = s.state.xite_info(address).await;
        // file_status (EpixNet's actionSiteInfo): the loading-screen wrapper
        // asks about its index.html on connect. If the file already landed
        // AND the core set is complete, answer with its file_done event - the
        // live event is missed when the WS connects after it fired, which
        // left the loading screen up forever. The core-complete gate matters
        // on a refresh mid-clone: index.html downloads first, and dismissing
        // on it alone drops the user into a xite with its styles and scripts
        // still missing.
        let file_status = p
            .get("file_status")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_str());
        if let (Some(path), Value::Object(m)) = (file_status, &mut info) {
            if s.state.xite_file_exists(address, path).await
                && s.state.xite_core_complete(address).await
            {
                m.insert("event".to_string(), json!(["file_done", path]));
            }
        }
        Ok(info)
    }
}

/// `announcerInfo` - per-tracker announce stats for the loading screen's
/// discovery status line (EpixNet's `actionAnnouncerInfo`).
struct AnnouncerInfo;
#[async_trait]
impl WsCommand for AnnouncerInfo {
    fn name(&self) -> &'static str {
        "announcerInfo"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        // EpixNet blanks the stats unless the asking xite holds ADMIN.
        let stats = if s.state.xite_has_admin(&address).await {
            s.state.announcer_stats().await
        } else {
            json!({})
        };
        Ok(json!({ "address": address, "stats": stats }))
    }
}

/// `chartDbQuery(query, params)` - run a read-only query against the node's
/// network-stats chart database (the dashboard's Stats page). EpixFrame passes
/// either a bare query string or `[query, params]`.
struct ChartDbQuery;
#[async_trait]
impl WsCommand for ChartDbQuery {
    fn name(&self) -> &'static str {
        "chartDbQuery"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // Accept `"SELECT …"`, `["SELECT …", params]`, or `{query, params}`.
        let (query, params) = match p {
            Value::String(q) => (Some(q.as_str()), Value::Null),
            Value::Array(a) => (
                a.first().and_then(|v| v.as_str()),
                a.get(1).cloned().unwrap_or(Value::Null),
            ),
            Value::Object(o) => (
                o.get("query").and_then(|v| v.as_str()),
                o.get("params").cloned().unwrap_or(Value::Null),
            ),
            _ => (None, Value::Null),
        };
        let query = query.ok_or("chartDbQuery: query required")?;
        match s.state.chart_query(query, &params).await {
            Ok(rows) => Ok(Value::Array(rows)),
            Err(e) => Ok(json!({ "error": e })),
        }
    }
}

/// `channelJoin` / `channelJoinAllsite` - subscribe the connection to server
/// push channels (`siteChanged`, `serverChanged`, `announcerChanged`), so it
/// receives the matching `setSiteInfo`/`setServerInfo`/`setAnnouncerInfo` events.
struct ChannelJoin {
    cmd: &'static str,
}
#[async_trait]
impl WsCommand for ChannelJoin {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // An ADMIN xite's joins carry all-xite scope. The dashboard sends
        // channelJoinAllsite only once at page load; after a node restart the
        // wrapper auto-rejoins with plain channelJoin, and without this the
        // dashboard silently stops receiving other xites' events (rows frozen,
        // spinners stuck) until a manual refresh.
        let admin = match s.address() {
            Ok(addr) => s.state.xite_has_admin(addr).await,
            Err(_) => false,
        };
        s.join_channels(p, self.cmd == "channelJoinAllsite" || admin);
        Ok(Value::from("ok"))
    }
}

/// `chartGetPeerLocations` - geolocated peer positions for the world map.
struct ChartGetPeerLocations;
#[async_trait]
impl WsCommand for ChartGetPeerLocations {
    fn name(&self) -> &'static str {
        "chartGetPeerLocations"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(Value::Array(s.state.peer_locations().await))
    }
}

/// `siteList` - every served xite's siteInfo, for the dashboard's Xites panel.
struct XiteList;
#[async_trait]
impl WsCommand for XiteList {
    fn name(&self) -> &'static str {
        "siteList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(Value::Array(s.state.xite_list().await))
    }
}

/// `dbQuery(query, params)` - run a read query against the xite's database.
/// EpixFrame passes `[query, params]`; we also accept a bare string or
/// `{query, params}`.
struct DbQuery;
#[async_trait]
impl WsCommand for DbQuery {
    fn name(&self) -> &'static str {
        "dbQuery"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?;
        let (query, params) = match p {
            Value::Array(a) => (
                a.first().and_then(|v| v.as_str()).ok_or("dbQuery: missing query")?,
                a.get(1).cloned().unwrap_or(Value::Null),
            ),
            Value::String(q) => (q.as_str(), Value::Null),
            Value::Object(o) => (
                o.get("query").and_then(|v| v.as_str()).ok_or("dbQuery: missing query")?,
                o.get("params").cloned().unwrap_or(Value::Null),
            ),
            _ => return Err("dbQuery: invalid params".into()),
        };
        let rows = s.state.db_query(address, query, &params).await?;
        Ok(Value::Array(rows))
    }
}

/// Cap on `feedItemQuery` records. `item_query` serializes every live record
/// attached to the target into one response, so an uncapped call against a
/// heavily commented post would peg the node (self-DoS from the bound page),
/// the same reason the sibling feed commands cap. Callers that want older
/// records page with `before_clock`.
const FEED_ITEM_MAX_RECORDS: usize = 500;

/// Clamp a caller-supplied `feedItemQuery` limit, defaulting to the cap when it
/// is absent or not a number.
fn feed_item_limit(v: Option<&Value>) -> usize {
    v.and_then(|v| v.as_u64())
        .map(|n| (n as usize).min(FEED_ITEM_MAX_RECORDS))
        .unwrap_or(FEED_ITEM_MAX_RECORDS)
}

/// `feedItemQuery({feed, target, limit?, before_clock?})` - the live records
/// attached to `target` (a post's comments, or the post itself) plus its
/// reaction counts, from the derived feed cache. Read-only; not admin-gated, so
/// a bound app page calls it directly like `dbQuery`. Merger-aware via the
/// bound address.
struct FeedItemQuery;
#[async_trait]
impl WsCommand for FeedItemQuery {
    fn name(&self) -> &'static str {
        "feedItemQuery"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?;
        let arg = |key: &str, idx: usize| -> Option<Value> {
            p.get(key).cloned().or_else(|| p.as_array().and_then(|a| a.get(idx).cloned()))
        };
        let feed = arg("feed", 0)
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or("feedItemQuery: feed required")?;
        let target = arg("target", 1)
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or("feedItemQuery: target required")?;
        let limit = feed_item_limit(arg("limit", 2).as_ref());
        let before_clock = arg("before_clock", 3).and_then(|v| v.as_u64());
        s.state.feed_item_query(address, &feed, &target, Some(limit), before_clock).await
    }
}

/// Cap on caller-supplied `feedGalleryRollup` items. `gallery_rollup` is
/// O(items * records), so an unbounded list against a large feed would peg the
/// node (self-DoS from the bound page). A gallery landing page shows far fewer
/// than this; beyond it is abuse, so reject rather than churn.
const FEED_ROLLUP_MAX_ITEMS: usize = 500;

/// `feedGalleryRollup({feed, items})` - per-item comment/reaction counts and
/// newest-activity clock for a gallery landing page, in one blob. Read-only;
/// not admin-gated.
struct FeedGalleryRollup;
#[async_trait]
impl WsCommand for FeedGalleryRollup {
    fn name(&self) -> &'static str {
        "feedGalleryRollup"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?;
        let feed = p
            .get("feed")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_str())
            .ok_or("feedGalleryRollup: feed required")?
            .to_string();
        let items_val = p
            .get("items")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .ok_or("feedGalleryRollup: items required")?;
        let items_arr = items_val
            .as_array()
            .ok_or("feedGalleryRollup: items must be an array")?;
        if items_arr.len() > FEED_ROLLUP_MAX_ITEMS {
            return Err(format!(
                "feedGalleryRollup: too many items ({}, max {FEED_ROLLUP_MAX_ITEMS})",
                items_arr.len()
            ));
        }
        let items: Vec<String> =
            items_arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
        s.state.feed_gallery_rollup(address, &feed, &items).await
    }
}

/// Cap on `feedSegmentSearch` results and query terms. Each extra term is
/// another filter probe per segment and another per-record term scan, so an
/// unbounded term list is a self-DoS from the bound page.
const FEED_SEARCH_MAX_HITS: usize = 200;
pub(crate) const FEED_SEARCH_MAX_TERMS: usize = 16;

/// Cap on the bytes of any one term string. The term count alone does not bound
/// the work: `segment_search` runs the frozen tokenizer over each string, so one
/// multi-megabyte string expands into as many query tokens as it holds words and
/// reopens the very self-DoS the count cap exists to close.
const FEED_SEARCH_MAX_TERM_BYTES: usize = 256;

/// Parse the caller-supplied `terms` argument (a list or a single query string)
/// and hold it to both caps.
fn feed_search_terms(v: &Value) -> Result<Vec<String>, String> {
    let terms: Vec<String> = match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => return Err("feedSegmentSearch: terms must be a string or array".into()),
    };
    if terms.len() > FEED_SEARCH_MAX_TERMS {
        return Err(format!(
            "feedSegmentSearch: too many terms ({}, max {FEED_SEARCH_MAX_TERMS})",
            terms.len()
        ));
    }
    if let Some(t) = terms.iter().find(|t| t.len() > FEED_SEARCH_MAX_TERM_BYTES) {
        return Err(format!(
            "feedSegmentSearch: term too long ({} bytes, max {FEED_SEARCH_MAX_TERM_BYTES})",
            t.len()
        ));
    }
    Ok(terms)
}

/// `feedSegmentSearch({feed, terms, limit?})` - skip-filter search across the
/// derived feed's sealed segments. Returns POINTERS (`segment_root`, `offset`,
/// `len`, record address) that the caller fetches and verifies against the
/// segment root; it never returns record bodies. Distinct from the legacy SQL
/// newsfeed's `feedQuery`/`feedSearch`, which search the local xite db.
/// Read-only; not admin-gated, like `dbQuery`.
struct FeedSegmentSearch;
#[async_trait]
impl WsCommand for FeedSegmentSearch {
    fn name(&self) -> &'static str {
        "feedSegmentSearch"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?;
        let arg = |key: &str, idx: usize| -> Option<Value> {
            p.get(key).cloned().or_else(|| p.as_array().and_then(|a| a.get(idx).cloned()))
        };
        let feed = arg("feed", 0)
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or("feedSegmentSearch: feed required")?;
        // `terms` takes a list or a single query string (split by the frozen
        // tokenizer either way).
        let terms_val = arg("terms", 1).ok_or("feedSegmentSearch: terms required")?;
        let terms = feed_search_terms(&terms_val)?;
        let limit = arg("limit", 2)
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).min(FEED_SEARCH_MAX_HITS))
            .unwrap_or(FEED_SEARCH_MAX_HITS);
        s.state.feed_segment_search(address, &feed, &terms, limit).await
    }
}

// ---- xID resolution --------------------------------------------------------

/// The plugin's response shape: `{name, tld, owner, active, revoked_at,
/// revoked_at_time, avatar, bio}`.
fn xid_info_value(info: &epix_chain::xid_identity::XidInfo) -> Value {
    json!({
        "name": info.name,
        "tld": info.tld,
        "owner": info.owner,
        "active": info.active,
        "revoked_at": info.revoked_at,
        "revoked_at_time": info.revoked_at_time,
        "avatar": info.avatar,
        "bio": info.bio,
    })
}

/// First string out of `[value]` / `{key: value}` params (xites use both).
/// `peer_address` is the key the xID xite's link flow sends.
fn xid_param<'a>(p: &'a Value, key: &str) -> Option<&'a str> {
    p.as_array()
        .and_then(|a| a.first())
        .or_else(|| p.get(key))
        .or_else(|| p.get("peer_address"))
        .and_then(|v| v.as_str())
}

/// `xidResolve(address)` - reverse-resolve a linked identity address to its
/// xID name (chain-verified, cached). When the queried address is one of the
/// user's own and it isn't linked, the user's other addresses (master,
/// identities, per-xite keys) are tried too, matching EpixNet.
/// Also registered as `xidResolveIdentity`, the name some apps call.
struct XidResolve {
    cmd: &'static str,
}
#[async_trait]
impl WsCommand for XidResolve {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = xid_param(p, "address").ok_or("xidResolve: address required")?;
        // Dotted values are xID directory names (e.g. "mud.epix"), not linked
        // addresses: xites pass the per-user data directory here. Forward-
        // resolve them, like xidResolveBatch does; the reverse lookup below
        // would just negative-cache a name.
        if address.contains('.') {
            return Ok(epix_chain::xid_identity::resolve_name(address)
                .await
                .map(|i| xid_info_value(&i))
                .unwrap_or(Value::Null));
        }
        if let Some(info) = epix_chain::xid_identity::resolve_identity(address).await {
            return Ok(xid_info_value(&info));
        }
        let held = s.state.user_all_addresses().await;
        if held.iter().any(|a| a == address) {
            for other in held {
                if other == address {
                    continue;
                }
                if let Some(info) = epix_chain::xid_identity::resolve_identity(&other).await {
                    return Ok(xid_info_value(&info));
                }
            }
        }
        Ok(Value::Null)
    }
}

/// How many xID lookups may be in flight at once. Enough to turn a page's
/// worth of names into roughly one round trip, without pointing a burst of
/// sockets at the chain endpoint.
pub(crate) const XID_RESOLVE_CONCURRENCY: usize = 8;

/// `xidResolveBatch(addresses)` - resolve up to 50 addresses / dotted names
/// in one call; returns `{key: result-or-null}`.
struct XidResolveBatch;
#[async_trait]
impl WsCommand for XidResolveBatch {
    fn name(&self) -> &'static str {
        "xidResolveBatch"
    }
    async fn handle(&self, _s: &WsSession, p: &Value) -> Result<Value, String> {
        let list = p
            .as_array()
            .and_then(|a| a.first())
            .or_else(|| p.get("addresses"))
            .and_then(|v| v.as_array())
            .ok_or("xidResolveBatch: addresses must be a list")?;
        // Resolve CONCURRENTLY. This was a serial loop, so a page that asked
        // for its feed's authors paid one full chain round trip after another
        // - measured at about a second each, so twelve names took twelve
        // seconds before anything rendered. `buffered` preserves the caller's
        // order in the response; the cap keeps a 50-name request from opening
        // 50 sockets to the chain at once.
        use futures_util::StreamExt as _;
        let keys: Vec<String> =
            list.iter().take(50).filter_map(|v| v.as_str().map(str::to_string)).collect();
        let resolved: Vec<(String, Value)> = futures_util::stream::iter(keys)
            .map(|key| async move {
                let info = if key.contains('.') {
                    epix_chain::xid_identity::resolve_name(&key).await
                } else {
                    epix_chain::xid_identity::resolve_identity(&key).await
                };
                (key, info.map(|i| xid_info_value(&i)).unwrap_or(Value::Null))
            })
            .buffered(XID_RESOLVE_CONCURRENCY)
            .collect()
            .await;
        let mut out = serde_json::Map::new();
        for (key, value) in resolved {
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

// ---- publish / sign --------------------------------------------------------

/// `fileWrite(inner_path, content_base64)` - write a file into the xite.
struct FileWrite;
#[async_trait]
impl WsCommand for FileWrite {
    fn name(&self) -> &'static str {
        "fileWrite"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let a = p.as_array();
        let inner_path = a
            .and_then(|a| a.first())
            .or_else(|| p.get("inner_path"))
            .and_then(|v| v.as_str())
            .ok_or("fileWrite: inner_path required")?;
        let b64 = a
            .and_then(|a| a.get(1))
            .or_else(|| p.get("content_base64"))
            .and_then(|v| v.as_str())
            .ok_or("fileWrite: content_base64 required")?;
        let bytes = b64_decode(b64).ok_or("fileWrite: invalid base64")?;
        // Route a merged- prefixed path to its real xite (a merger page
        // writes into its merged xites, e.g. starring a repo in the index).
        let (target, inner, identity_xite) = s.resolve_write_target(inner_path).await?;
        require_file_permission(s, &target, &inner, &identity_xite).await?;
        s.state
            .write_file_as(&target, &inner, &bytes, &identity_xite)
            .await?;
        file_join::record_staged_write(s, &target, &inner, &bytes);
        // Offer written data files to the xite's database ingest (like
        // EpixNet's storage.onUpdated). Indexing is gated on accepted input:
        // on a xite with an accepted (signed) db authority a file is indexed
        // only as its signed manifests declare it, so an unsigned write to a
        // hash-declared file reaches dbQuery after siteSign / fileWriteSign,
        // not before. Only an owned xite with no accepted authority yet
        // indexes its draft paths straight away. The writing connection is
        // excluded from the file_done echo (EpixNet notifies `ws != self`).
        if inner.ends_with(".json") && !inner.ends_with("content.json") {
            s.state.ingest_file_from(&target, &inner, Some(s.id)).await;
        }
        Ok(Value::from("ok"))
    }
}

/// Atomically replace an existing child file and sign its governing manifest.
/// The caller supplies the exact bytes it read, so a concurrent edit is rejected.
struct FileWriteSign;
#[async_trait]
impl WsCommand for FileWriteSign {
    fn name(&self) -> &'static str {
        "fileWriteSign"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = p.get("inner_path").and_then(Value::as_str)
            .ok_or("fileWriteSign: inner_path required")?;
        let encoded = p.get("content_base64").and_then(Value::as_str)
            .ok_or("fileWriteSign: content_base64 required")?;
        let expected = p.get("expected_base64").and_then(Value::as_str)
            .ok_or("fileWriteSign: expected_base64 required")?;
        let bytes = b64_decode(encoded).ok_or("fileWriteSign: invalid content_base64")?;
        let expected = b64_decode(expected).ok_or("fileWriteSign: invalid expected_base64")?;
        let (target, inner, identity_xite) = s.resolve_write_target(inner_path).await?;
        // The dispatcher checks the bound xite. Cross-xite routing must also
        // check the resolved target, even when the caller owns its own xite.
        if s.state.ui_restrict().await && !s.trusted && !s.state.xite_owned(&target).await {
            return Err("This node is a read-only gateway; changes are disabled here".into());
        }
        let privatekey = resolve_signing_privatekey(s, &target, sign_privatekey(p)).await?;
        s.state
            .write_file_signed_as(
                &target,
                &inner,
                &bytes,
                &expected,
                privatekey,
                Some(s.id),
                &identity_xite,
            )
            .await?;
        s.state.push_xite_info(&target).await;
        Ok(Value::from("ok"))
    }
}

/// `fileDelete(inner_path)` - delete a file from the xite (optional files are
/// also removed from content.json's `files_optional`, like EpixNet).
struct FileDelete;
#[async_trait]
impl WsCommand for FileDelete {
    fn name(&self) -> &'static str {
        "fileDelete"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = p
            .as_str()
            .or_else(|| p.get("inner_path").and_then(|v| v.as_str()))
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()))
            .ok_or("fileDelete: inner_path required")?;
        let (address, inner_path, identity_xite) = s.resolve_write_target(inner_path).await?;
        require_file_permission(s, &address, &inner_path, &identity_xite).await?;
        let missing = match p.get("only_if_missing") {
            None => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return Err("fileDelete: only_if_missing must be a boolean".into()),
        };
        s.state
            .delete_optional_or_file(&address, &inner_path, Some(s.id), &identity_xite, missing)
            .await?;
        Ok(Value::from("ok"))
    }
}

/// A page may change files only of a xite the node owns, in its identity's
/// own user folder, or where that identity is a listed signer (EpixNet's
/// hasFilePermission, see [`AppState::require_file_permission`]). The
/// operator socket and ADMIN callers keep their reach: they may already
/// claim ownership with siteSetOwned.
async fn require_file_permission(
    s: &WsSession,
    target: &str,
    inner_path: &str,
    identity_xite: &str,
) -> Result<(), String> {
    if caller_has_admin(s).await {
        return Ok(());
    }
    s.state
        .require_file_permission(target, identity_xite, inner_path)
        .await
}

/// `siteSetOwned(owned)` - claim/relinquish ownership (reveals the owner
/// sidebar sections; signing still needs the key).
struct XiteSetOwned;
#[async_trait]
impl WsCommand for XiteSetOwned {
    fn name(&self) -> &'static str {
        "siteSetOwned"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let owned = p
            .as_bool()
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_bool()))
            .unwrap_or(true);
        s.state.set_owned_checked(&address, owned).await?;
        Ok(Value::from("ok"))
    }
}

/// `fileRules(inner_path)` - content rules (signers) for a path.
struct FileRules;
#[async_trait]
impl WsCommand for FileRules {
    fn name(&self) -> &'static str {
        "fileRules"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = p
            .as_str()
            .or_else(|| p.get("inner_path").and_then(|v| v.as_str()))
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()))
            .filter(|path| !path.is_empty())
            .unwrap_or("content.json");
        let (address, inner_path, identity_xite) = s.resolve_write_target(inner_path).await?;
        Ok(s.state
            .file_rules_for(&address, &inner_path, &identity_xite)
            .await)
    }
}

/// `corsPermission(address)` - grant this xite read access to another xite's
/// files (the `Cors:<address>` permission), so it can load `cors-<address>/…`.
struct CorsPermission;
#[async_trait]
impl WsCommand for CorsPermission {
    fn name(&self) -> &'static str {
        "corsPermission"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let xite = s.address()?.to_string();
        // Accept a single address or a list.
        let addresses: Vec<String> = match p {
            Value::String(a) => vec![a.clone()],
            Value::Array(a) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
            Value::Object(o) => o
                .get("address")
                .map(|v| match v {
                    Value::String(a) => vec![a.clone()],
                    Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                    _ => vec![],
                })
                .unwrap_or_default(),
            _ => vec![],
        };
        if addresses.is_empty() {
            return Err("corsPermission: address required".into());
        }
        let granted = s.state.xite_permissions(&xite).await;
        for addr in addresses {
            let addr = require_address(&addr)?;
            if addr.is_empty()
                || addr.len() > 128
                || !addr.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err("corsPermission: malformed address".into());
            }
            let permission = format!("Cors:{addr}");
            if granted.iter().any(|p| *p == permission) {
                continue;
            }
            // Reading another xite's files is a grant the user makes in the
            // wrapper's confirm dialog, exactly like permissionAdd. Only the
            // operator socket skips the dialog; a timeout or dismissal grants
            // nothing.
            if !s.trusted {
                let body = format!(
                    "This xite requests permission to read files from xite {}",
                    crate::state::html_escape(&addr)
                );
                let asker = s.state.dialog_conn(s.id);
                if !s.state.confirm_to(asker, &xite, &body, "Grant").await {
                    return Err(format!("corsPermission: access to {addr} was not granted"));
                }
            }
            s.state.add_permission(&xite, &permission).await;
        }
        Ok(Value::from("ok"))
    }
}

/// `siteRecoverPrivatekey()` - recover the xite key from the master seed.
struct XiteRecoverPrivatekey;
#[async_trait]
impl WsCommand for XiteRecoverPrivatekey {
    fn name(&self) -> &'static str {
        "siteRecoverPrivatekey"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        Ok(s.state.recover_privatekey(&address).await)
    }
}

/// `userSetSitePrivatekey(privatekey)` - save the xite key (marks owned).
struct UserSetXitePrivatekey;
#[async_trait]
impl WsCommand for UserSetXitePrivatekey {
    fn name(&self) -> &'static str {
        "userSetSitePrivatekey"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let pk = p
            .as_str()
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()))
            .ok_or("userSetSitePrivatekey: privatekey required")?;
        s.state.set_xite_privatekey(&address, pk).await?;
        Ok(Value::from("ok"))
    }
}

/// `siteUpdate(address)` - force a re-sync now.
struct XiteUpdate;
#[async_trait]
impl WsCommand for XiteUpdate {
    fn name(&self) -> &'static str {
        "siteUpdate"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = match p
            .get("address")
            .and_then(|v| v.as_str())
            .or_else(|| p.as_str())
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()))
        {
            Some(a) => require_address(a)?,
            None => s.address()?.to_string(),
        };
        if !s.state.has_xite(&address).await {
            return Err(format!("Unknown xite: {address}"));
        }
        // A page updates its own xite; any other needs ADMIN (EpixNet's
        // actionSiteUpdate answered "Unknown site" otherwise).
        let own = match s.xite.as_deref() {
            Some(bound) => {
                s.state.canonical_key(bound).await == s.state.canonical_key(&address).await
            }
            None => false,
        };
        if !own && !caller_has_admin(s).await {
            return Err(format!("Unknown xite: {address}"));
        }
        let update_request_id = p.get("update_request_id").map(|value| {
            value.as_str().filter(|id| !id.is_empty() && id.len() <= 128)
                .map(str::to_string).ok_or("update_request_id must be a nonempty string of at most 128 bytes")
        }).transpose()?;
        if s.state.queue_manual_update(&address, update_request_id.as_deref()).await? {
            // Compatibility acknowledgement. Only the correlated event
            // reports the outcome of the pass.
            return Ok(Value::from("Updated"));
        }
        // Standalone UI hosts without the runtime still service the command.
        let state = s.state.clone();
        let generation = state.xite_membership_generation(&address).await.ok_or("Unknown xite")?;
        tokio::spawn(async move {
            state.begin_xite_update(&address);
            state.push_xite_info_event(&address, crate::state::UPDATE_PHASE_CHECKING).await;
            let joined = tokio::spawn({
                let state = state.clone();
                let address = address.clone();
                async move { state.run_update_pass(&address, generation, false).await }
            }).await;
            state.end_xite_update(&address);
            if state.xite_update_is_current(&address, generation).await {
                let outcome = joined.ok().flatten().unwrap_or(crate::state::UpdateOutcome::Failed);
                state.complete_pass(&address, generation, outcome, Some(Arc::new(update_request_id))).await;
            }
        });
        Ok(Value::from("Updated"))
    }
}

/// `siteSign(privatekey, inner_path)` - rebuild + sign content.json.
/// `siteSign(privatekey, inner_path)` - sign the content.json governing
/// `inner_path`: the root one with the xite's own key, a user/include one as
/// the current user (cert + auth key), like EpixNet's `actionSiteSign`.
struct XiteSign;
#[async_trait]
impl WsCommand for XiteSign {
    fn name(&self) -> &'static str {
        "siteSign"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = p
            .get("inner_path")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_str())
            .filter(|path| !path.is_empty())
            .unwrap_or("content.json");
        // Merger xites sign into their merged xite (`merged-…/` paths).
        let (address, inner_path, identity_xite) = s.resolve_write_target(inner_path).await?;
        let enroll = p.get("hybrid").and_then(Value::as_bool).unwrap_or(false);
        if enroll && (!s.trusted || inner_path != "content.json" || s.address()? != address) {
            return Err("Only a local operator can enroll the bound Xite root".into());
        }
        sign_for(
            s,
            &address,
            &inner_path,
            sign_privatekey(p),
            sign_opts(p),
            &identity_xite,
            enroll,
        )
        .await?;
        // Push fresh siteInfo so the page re-renders with the new signed state -
        // EpixNet's `updateWebsocket(file_done=…)` after actionSiteSign. Without
        // it the sidebar keeps showing the pre-sign modified-files/sign panel.
        s.state.push_xite_info(&address).await;
        Ok(Value::from(if enroll { "hybrid-v1" } else { "ok" }))
    }
}

/// The wrapper confirms enrollment before invoking this command. Require the
/// exact bound root and an explicit owner key or the saved-key sentinel.
struct XiteSignHybrid;
#[async_trait]
impl WsCommand for XiteSignHybrid {
    fn name(&self) -> &'static str {
        ENROLL_PUBLISHER
    }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?;
        let fields = p.as_object().ok_or("Expected hybrid signing parameters")?;
        if p["inner_path"] != "content.json"
            || fields.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "inner_path" | "privatekey" | "update_changed_files" | "keep_missing"
                )
            })
        {
            return Err("Hybrid enrollment only accepts the bound Xite's content.json".into());
        }
        let key = sign_privatekey(p).ok_or("Choose the owner key to enable hybrid signing")?;
        sign_for(
            s,
            address,
            "content.json",
            Some(key),
            sign_opts(p),
            address,
            true,
        )
        .await?;
        s.state.push_xite_info(address).await;
        Ok(Value::from("hybrid-v1"))
    }
}

/// `sitePublish(privatekey, inner_path, sign)` - sign (unless told not to) then
/// push the governing content.json to peers.
struct XitePublish;
#[async_trait]
impl WsCommand for XitePublish {
    fn name(&self) -> &'static str {
        "sitePublish"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = p
            .get("inner_path")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_str())
            .filter(|path| !path.is_empty())
            .unwrap_or("content.json");
        let (address, inner_path, identity_xite) = s.resolve_write_target(inner_path).await?;
        let sign = p.get("sign").and_then(|v| v.as_bool()).unwrap_or(true);
        let inner_path = s.state.content_inner_path(&address, &inner_path).await;
        let receipt = p.get("publish_receipt").and_then(Value::as_bool) == Some(true);
        let attempt = if inner_path == "content.json" {
            let mut publication = s.publication.lock().await;
            publication.confirmed = None;
            publication.pending = None;
            publication.attempt = publication.attempt.wrapping_add(1);
            Some(publication.attempt)
        } else {
            None
        };
        let progress = |message: &str, percent: i64| {
            s.state.push_event_routed(
                "progress",
                json!(["publish", message, percent]),
                None,
                Some(address.clone()),
                None,
                Some(s.id),
            );
        };
        if sign {
            // Signing re-registers the xite's objects and rebuilds its
            // database, a second or two on a big xite, and the page hears
            // nothing until the publish starts. Open the publish toast now,
            // under the key publish_progress uses, so its "Publishing"
            // message replaces this one in place.
            progress("Signing changes...", 0);
            let signed = sign_before_publish(s, &address, &inner_path, &identity_xite, sign_privatekey(p)).await;
            if let Err(error) = signed {
                // A negative percent closes the toast as a failure; the
                // command's error reaches the page as well.
                progress("Signing failed.", -1);
                return Err(error);
            }
        }
        // Exhaustive: a user is watching this publish fail, so walk past the
        // first batch of dead candidates instead of giving up at 20.
        let result = s.state.publish_with_receipt(&address, &inner_path, Some(s.id), true).await;
        s.state.push_xite_info(&address).await;
        let outcome = result.inspect_err(|_| {
            if sign {
                progress("Publication failed.", -1);
            }
        })?;
        let queued = outcome.queued();
        let peers = outcome.peers;
        let published = peers > 0;
        let sha512 = outcome.sha512;
        if let Some(attempt) = attempt.filter(|_| receipt && (published || queued)) {
            let target = s.state.canonical_key(&address).await;
            let mut publication = s.publication.lock().await;
            if publication.attempt != attempt {
                return Err("A newer publish has replaced this receipt".into());
            }
            if let Some(pending) = outcome.pending {
                publication.pending = Some((target, sha512.clone(), pending));
            } else {
                publication.confirmed = Some((target, sha512.clone()));
            }
        }
        let (level, message) = if published {
            ("done", "Changes published.")
        } else if queued {
            ("info", "No peer confirmed yet. EpixNet will retry automatically.")
        } else {
            ("error", "Saved locally. No peer confirmed this publication. Retry publishing.")
        };
        s.state.push_notification_to(s.id, level, message, 6000);
        if receipt || p.get("publish_status").and_then(Value::as_bool) == Some(true) {
            let mut reply = json!({ "published": published, "peers": peers, "sha512": sha512 });
            if queued {
                reply["queued"] = Value::Bool(true);
            }
            Ok(reply)
        } else if published {
            Ok(Value::from("ok"))
        } else {
            Err(message.into())
        }
    }
}

/// The queue can outlive a browser. Authority to consume an inbox file cannot.
/// Only the initiating session can collect its last requested root receipt.
struct XitePublishStatus;
#[async_trait]
impl WsCommand for XitePublishStatus {
    fn name(&self) -> &'static str {
        "sitePublishStatus"
    }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let path = p["inner_path"].as_str().ok_or("Missing publication path")?;
        let digest = p["sha512"].as_str().ok_or("Missing publication digest")?;
        let (address, inner_path, _) = s.resolve_write_target(path).await?;
        if inner_path != "content.json" {
            return Err("Only signed root receipts can be collected".into());
        }
        let target = s.state.canonical_key(&address).await;
        let mut publication = s.publication.lock().await;
        if let Some((_, _, pending)) = publication.pending.as_ref()
            .filter(|(site, hash, _)| site == &target && hash == digest)
        {
            match pending.delivered() {
                None => return Ok(json!({
                    "published": false, "queued": true, "peers": 0, "sha512": digest
                })),
                Some(true) => {
                    publication.pending = None;
                    publication.confirmed = Some((target.clone(), digest.to_owned()));
                }
                Some(false) => publication.pending = None,
            }
        }
        if publication.confirmed.as_ref().is_some_and(|(site, hash)| site == &target && hash == digest) {
            // One is the guaranteed lower bound, even if other dials succeeded.
            Ok(json!({ "published": true, "queued": false, "peers": 1, "sha512": digest }))
        } else {
            Err("This session has no current receipt for that publication".into())
        }
    }
}

/// Sign the content.json governing `inner_path` and return its path: the root
/// content.json needs the xite's own key (explicit or stored); any other one
/// is user/include content signed as the current user, the identity selected
/// for `identity_xite` (see [`WsSession::resolve_write_target`]).
async fn sign_for(
    s: &WsSession,
    address: &str,
    inner_path: &str,
    privatekey: Option<String>,
    opts: epix_xite::SignOpts,
    identity_xite: &str,
    enroll: bool,
) -> Result<String, String> {
    let privatekey = resolve_signing_privatekey(s, address, privatekey).await?;
    let content_path = s.state.content_inner_path(address, inner_path).await;
    if content_path == "content.json" {
        let key = match privatekey {
            Some(pk) => pk,
            None => s
                .state
                .xite_privatekey(address)
                .await
                .ok_or("siteSign: privatekey required")?,
        };
        s.state.sign_xite_with_hybrid(address, &key, opts, enroll).await?;
    } else {
        s.state
            .sign_user_content_for(
                address,
                &content_path,
                privatekey,
                Some(s.id),
                identity_xite,
            )
            .await?;
    }
    Ok(content_path)
}

/// A root may already be signed, so publishing it without a key is valid.
/// Included content still needs the caller's linked identity.
async fn sign_before_publish(
    s: &WsSession,
    address: &str,
    inner_path: &str,
    identity_xite: &str,
    privatekey: Option<String>,
) -> Result<(), String> {
    let privatekey = resolve_signing_privatekey(s, address, privatekey).await?;
    if inner_path == "content.json" {
        let key = match privatekey {
            Some(key) => Some(key),
            None => s.state.xite_privatekey(address).await,
        };
        if let Some(key) = key {
            s.state.sign_xite(address, &key).await?;
        }
    } else {
        s.state
            .sign_user_content_for(address, inner_path, privatekey, Some(s.id), identity_xite)
            .await?;
    }
    Ok(())
}

async fn resolve_signing_privatekey(
    s: &WsSession,
    address: &str,
    privatekey: Option<String>,
) -> Result<Option<String>, String> {
    // `"stored"` is EpixNet's sentinel for "use the xite key saved in
    // users.json" (the sidebar and wrapper infopanel send it when
    // xite_info.privatekey is true) - never a literal key.
    match privatekey {
        Some(pk) if pk == "stored" => Ok(Some(
            s.state
                .xite_privatekey(address)
                .await
                .ok_or("Xite sign failed: Private key not found in users.json")?,
        )),
        other => Ok(other),
    }
}

/// The sign options of a sign command: `full` re-hashes every file instead
/// of trusting the stat cache (object key, or positional after inner_path);
/// `keep_missing` keeps declared optional entries whose file is gone (the
/// default prunes them).
fn sign_opts(p: &Value) -> epix_xite::SignOpts {
    let flag = |key: &str, pos: usize| {
        p.get(key)
            .or_else(|| p.as_array().and_then(|a| a.get(pos)))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    };
    epix_xite::SignOpts {
        full: flag("full", 2),
        keep_missing_optional: flag("keep_missing", 3),
    }
}

/// Pull the private key out of `[privatekey, ...]` or `{privatekey}` (a JSON
/// null means "use the xite's own key", which we don't hold - treated as none).
fn sign_privatekey(p: &Value) -> Option<String> {
    p.get("privatekey")
        .or_else(|| p.as_array().and_then(|a| a.first()))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

fn b64_encode(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

// ---- CryptMessage: ECIES + AES + ECC helpers -------------------------------

/// The public key to encrypt to: an explicit base64 SEC1 key, or the user's own
/// per-xite encrypt key when the arg is an index (int) / absent.
async fn resolve_pubkey(s: &WsSession, address: &str, arg: Option<&Value>) -> Result<Vec<u8>, String> {
    match arg {
        Some(Value::String(b64)) => b64_decode(b64).ok_or("eciesEncrypt: bad public key".into()),
        other => {
            let index = other.and_then(|v| v.as_u64()).unwrap_or(0);
            s.state.user_encrypt_publickey(address, index).await
        }
    }
}

/// The private key to decrypt with: an explicit WIF/hex, or the user's own
/// per-xite encrypt key when the arg is an index (int) / absent.
async fn resolve_privkey(s: &WsSession, address: &str, arg: Option<&Value>) -> Result<String, String> {
    match arg {
        Some(Value::String(pk)) if !pk.is_empty() => Ok(pk.clone()),
        other => {
            let index = other.and_then(|v| v.as_u64()).unwrap_or(0);
            s.state.user_encrypt_privatekey(address, index).await
        }
    }
}

/// `userPublickey(index)` - the user's encrypt public key (base64) for this xite.
struct UserPublickey;
#[async_trait]
impl WsCommand for UserPublickey {
    fn name(&self) -> &'static str {
        "userPublickey"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let index = p.as_array().and_then(|a| a.first()).or(Some(p)).and_then(|v| v.as_u64()).unwrap_or(0);
        let pk = s.state.user_encrypt_publickey(&address, index).await?;
        Ok(Value::from(b64_encode(&pk)))
    }
}

/// `eciesEncrypt(text, publickey=0, return_aes_key=false)`.
struct EciesEncrypt;
#[async_trait]
impl WsCommand for EciesEncrypt {
    fn name(&self) -> &'static str {
        "eciesEncrypt"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let a = p.as_array();
        let text = a.and_then(|a| a.first()).and_then(|v| v.as_str()).ok_or("eciesEncrypt: text required")?;
        let pubkey = resolve_pubkey(s, &address, a.and_then(|a| a.get(1))).await?;
        let return_key = a.and_then(|a| a.get(2)).and_then(|v| v.as_bool()).unwrap_or(false);

        let (blob, k_enc) = epix_crypt::ecies::ecies_encrypt(text.as_bytes(), &pubkey)?;
        if return_key {
            Ok(json!([b64_encode(&blob), b64_encode(&k_enc)]))
        } else {
            Ok(Value::from(b64_encode(&blob)))
        }
    }
}

/// `eciesDecrypt(param, privatekey=0)` - `param` is one base64 blob or a list.
struct EciesDecrypt;
#[async_trait]
impl WsCommand for EciesDecrypt {
    fn name(&self) -> &'static str {
        "eciesDecrypt"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let a = p.as_array();
        let param = a.and_then(|a| a.first()).ok_or("eciesDecrypt: param required")?;
        let privatekey = resolve_privkey(s, &address, a.and_then(|a| a.get(1))).await?;

        let decode_one = |b64: &str| -> Value {
            b64_decode(b64)
                .and_then(|blob| epix_crypt::ecies::ecies_decrypt(&blob, &privatekey).ok())
                .and_then(|pt| String::from_utf8(pt).ok())
                .map(Value::from)
                .unwrap_or(Value::Null)
        };

        match param {
            Value::Array(items) => {
                Ok(Value::Array(items.iter().filter_map(|v| v.as_str()).map(decode_one).collect()))
            }
            Value::String(b64) => Ok(decode_one(b64)),
            _ => Err("eciesDecrypt: invalid param".into()),
        }
    }
}

/// `aesEncrypt(text, key=null)` → `[key_b64, iv_b64, ciphertext_b64]`.
struct AesEncrypt;
#[async_trait]
impl WsCommand for AesEncrypt {
    fn name(&self) -> &'static str {
        "aesEncrypt"
    }
    async fn handle(&self, _s: &WsSession, p: &Value) -> Result<Value, String> {
        let a = p.as_array();
        let text = a.and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("");
        let key = match a.and_then(|a| a.get(1)).and_then(|v| v.as_str()) {
            Some(b64) => b64_decode(b64).ok_or("aesEncrypt: bad key")?,
            None => epix_crypt::ecies::aes_new_key().to_vec(),
        };
        let iv = epix_crypt::ecies::aes_new_iv();
        let ct = epix_crypt::ecies::aes_encrypt(text.as_bytes(), &key, &iv)?;
        Ok(json!([b64_encode(&key), b64_encode(&iv), b64_encode(&ct)]))
    }
}

/// `aesDecrypt(iv, ciphertext, key)` → decrypted text (or null on failure).
struct AesDecrypt;
#[async_trait]
impl WsCommand for AesDecrypt {
    fn name(&self) -> &'static str {
        "aesDecrypt"
    }
    async fn handle(&self, _s: &WsSession, p: &Value) -> Result<Value, String> {
        let a = p.as_array().ok_or("aesDecrypt: expected params array")?;
        // Single form: [iv, ciphertext, key] (all strings).
        if a.len() == 3 && a.iter().all(|v| v.is_string()) {
            let get = |i: usize| a.get(i).and_then(|v| v.as_str()).and_then(b64_decode);
            let (iv, ct, key) = (
                get(0).ok_or("aesDecrypt: iv")?,
                get(1).ok_or("aesDecrypt: ciphertext")?,
                get(2).ok_or("aesDecrypt: key")?,
            );
            return Ok(aes_try_keys(&iv, &ct, std::slice::from_ref(&key)));
        }
        // Batch form: [ [[iv, ciphertext], …], [key, …] ]. For each ciphertext,
        // try every key and return the text of the first that decrypts (or null).
        let items = a.first().and_then(|v| v.as_array()).ok_or("aesDecrypt: encrypted_texts")?;
        let keys: Vec<Vec<u8>> = a
            .get(1)
            .and_then(|v| v.as_array())
            .ok_or("aesDecrypt: keys")?
            .iter()
            .filter_map(|k| k.as_str().and_then(b64_decode))
            .collect();
        let mut out = Vec::with_capacity(items.len());
        for pair in items {
            let iv = pair.get(0).and_then(|v| v.as_str()).and_then(b64_decode);
            let ct = pair.get(1).and_then(|v| v.as_str()).and_then(b64_decode);
            match (iv, ct) {
                (Some(iv), Some(ct)) => out.push(aes_try_keys(&iv, &ct, &keys)),
                _ => out.push(Value::Null),
            }
        }
        Ok(Value::Array(out))
    }
}

/// Try each key against `(iv, ciphertext)`, returning the first valid-UTF-8
/// plaintext as a JSON string, else `Null`.
fn aes_try_keys(iv: &[u8], ct: &[u8], keys: &[Vec<u8>]) -> Value {
    for key in keys {
        if let Ok(pt) = epix_crypt::ecies::aes_decrypt(ct, key, iv) {
            if let Ok(text) = String::from_utf8(pt) {
                return Value::from(text);
            }
        }
    }
    Value::Null
}

/// `ecdsaSign(data, privatekey?)` - sign `data`. With no key, the bound
/// xite's identity key is used (the same key that signs its user content);
/// with no identity selected the command fails with `XID_REQUIRED`.
struct EcdsaSign;
#[async_trait]
impl WsCommand for EcdsaSign {
    fn name(&self) -> &'static str {
        "ecdsaSign"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let data = arg_str(p, "data", 0).ok_or("ecdsaSign: data required")?;
        // A bare string is the data alone: it must never double as the key.
        let privatekey = match arg_str(p, "privatekey", 1) {
            Some(pk) => pk.to_string(),
            None => {
                // The identity key also signs the user's content.json and
                // merge records on every hub, with this same signature over a
                // canonical JSON object and nothing binding it to a xite. Any
                // page may call this, so it never signs a JSON object with
                // that key: those signatures come only from siteSign and
                // recordSign.
                if data.trim_start().starts_with('{') {
                    return Err("ecdsaSign: the identity key does not sign JSON objects \
                                (they would be valid user content); use recordSign"
                        .into());
                }
                // Nor the domain-separated content.json payload, which is a
                // manifest signature in the same way.
                if data.starts_with(epix_content::CONTENT_SIGN_DOMAIN)
                    || data.starts_with(epix_content::signers::DOMAIN)
                    || data.starts_with(creator::DOMAIN)
                    || is_xite_signer_list(data)
                {
                    return Err("ecdsaSign: the identity key does not sign content.json \
                                payloads"
                        .into());
                }
                let address = s.address()?.to_string();
                s.state.user_cert_auth_privatekey(&address).await?
            }
        };
        Ok(Value::from(epix_crypt::sign(data, &privatekey)?))
    }
}

/// Publishing is a native wrapper action bound to the current Xite.
/// Directory paths are validated against its signed root.
struct XiteSigner(&'static str);
#[async_trait]
impl WsCommand for XiteSigner {
    fn name(&self) -> &'static str {
        self.0
    }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        if self.0.starts_with("siteDirectory") {
            return s.state.directory_command(s.address()?, self.0, p).await;
        }
        s.state
            .signer_command(s.address()?, self.0, p, &s.signer_prompt)
            .await
    }
}

fn is_xite_signer_list(message: &str) -> bool {
    message.split_once(":epix1").is_some_and(|(n, _)| {
        !n.is_empty() && n.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// `siteSignMessage(message)` proves control of the bound legacy Xite.
/// Native Xites require both keys and use `siteSignHybridMessage`.
///
/// This is how a xite owner answers an ownership challenge (a directory
/// listing claim, say) without their key ever being typed, pasted, or passed
/// on a command line where a shell would record it. The key never leaves the
/// node: only the signature comes back.
///
/// Admin-gated on purpose. Signing as the xite is exactly the authority that
/// signs its content, so an ordinary page must never be able to ask for it.
struct SiteSignMessage;
#[async_trait]
impl WsCommand for SiteSignMessage {
    fn name(&self) -> &'static str {
        "siteSignMessage"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let message = arg_str(p, "message", 0).ok_or("siteSignMessage: message required")?;
        if message.starts_with(epix_content::signers::DOMAIN)
            || message.starts_with(epix_content::CONTENT_SIGN_DOMAIN)
            || message.starts_with(creator::DOMAIN)
            || is_xite_signer_list(message)
            // A bare JSON manifest is also a valid root signature. Continue
            // accepting ordinary JSON challenges for ownership verification.
            || (message.starts_with('{')
                && serde_json::from_str::<Value>(message).is_ok_and(|value| {
                    value.get(epix_content::signers::POLICY).is_some()
                        || (value.get("files").is_some() && value.get("address").is_some())
                }))
        {
            return Err("Use the wrapper to authorize xite signers".into());
        }
        let address = s.address()?;
        if epix_crypt::is_pq_xite(address) {
            return Err("Use siteSignHybridMessage to prove ownership of this Xite".into());
        }
        let key = s
            .state
            .xite_privatekey(address)
            .await
            .ok_or("No stored private key for this xite on this node")?;
        Ok(Value::from(epix_crypt::sign(message, &key)?))
    }
}

/// Top-level content.json fields `recordSign` refuses in a record: the cert a
/// user folder needs and the fields that name signers or other manifests.
const RECORD_REFUSED_FIELDS: &[&str] = &[
    "cert_auth_type",
    "cert_sign",
    "cert_user_id",
    // Set only by the node, from the `inner_path` the page may write to:
    // a page-chosen ctx could name any hub.
    "ctx",
    epix_content::record::hybrid::PROOF,
    epix_content::record::hybrid::KEYS,
    epix_content::user_proof::PROOF,
    epix_content::user_proof::PINS,
    epix_content::user_proof::LEGACY,
    epix_content::publisher::POLICY,
    "files_merged",
    "files_optional",
    "includes",
    "inner_path",
    "signers",
    "signers_sign",
    "signs",
    "signs_required",
    "user_contents",
];

/// Canonicalize the hub only after resolving the page's access to it.
async fn record_hub(s: &WsSession, target: &str) -> Result<(String, Value), String> {
    require_xite_permission(s, target).await?;
    let root = s.state.content(target).await.ok_or_else(|| format!("Unknown Xite {target}"))?;
    let canonical = root["address"].as_str().unwrap_or(target).to_owned();
    Ok((canonical, root))
}

/// Public enrollment material for this page's selected signer on one hub.
struct RecordSigningKey;
#[async_trait]
impl WsCommand for RecordSigningKey {
    fn name(&self) -> &'static str {
        "recordSigningKey"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?;
        let target = arg_str(p, "address", 0).unwrap_or(address);
        let (canonical, _) = record_hub(s, target).await?;
        s.state.record_signing_key(address, &canonical).await
    }
}

/// `recordSign(record, inner_path?, address?)` signs one merge-file record
/// with the current user's cert-aware auth key over the canonical
/// record payload. Returns the record with `sign` embedded. Canonicalization
/// happens only here (server side), so there is no JS/Rust byte-parity risk.
struct RecordSign;
#[async_trait]
impl WsCommand for RecordSign {
    fn name(&self) -> &'static str {
        "recordSign"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let mut record = p
            .get("record")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .cloned()
            .ok_or("recordSign: record required")?;
        // A record's payload is the same signature over a canonical JSON
        // object that a user content.json carries, so a "record" holding a
        // manifest's cert and authority fields would come back as a valid
        // content.json for the user. No record needs those fields.
        if let Some(field) = record
            .as_object()
            .and_then(|obj| RECORD_REFUSED_FIELDS.iter().find(|f| obj.contains_key(**f)))
        {
            return Err(format!("recordSign: a record cannot carry the content.json field {field}"));
        }
        let address = s.address()?.to_string();
        // `recordSign(record, inner_path, address?)`: the merge file (and, for
        // a merger, the merged hub) the record is for. The node then signs a
        // `ctx` naming exactly that file, so the record verifies nowhere else:
        // not in another user's folder, not on another hub.
        // Without a path the proof still binds this page's own hub.
        // A strict hub continues to require an explicit merge file.
        let path = arg_str(p, "inner_path", 1);
        if let Some(origin) = record.get("xid_edit_of") {
            if origin.as_str().is_none_or(|v| v.trim().is_empty())
                || record["post_id"].as_i64().is_none()
                || !path.is_some_and(epix_content::verify::is_valid_relative_path)
            {
                return Err("Linked edits require an original signature, post_id and canonical file path".into());
            }
        }
        let Some(inner_path) = path else {
            return s.state.sign_record(&address, record).await;
        };
        let target = arg_str(p, "address", 2).unwrap_or(&address);
        let (canonical, root) = record_hub(s, target).await?;
        if !epix_content::verify::is_valid_relative_path(inner_path) {
            return Err("recordSign requires a canonical merge file path".into());
        }
        let user = s.state.accepted_record_manifest(&canonical, inner_path);
        let context = epix_content::RecordContext::of(&canonical, inner_path, Some(&root))
            .with_user_manifest(user.as_ref());
        let Value::Object(fields) = &mut record else {
            return Err("recordSign: record must be an object".into());
        };
        fields.insert(
            epix_content::RECORD_CONTEXT_FIELD.to_string(),
            Value::from(context.expected.clone()),
        );
        s.state.sign_record_in(&address, record, &canonical, &context).await
    }
}

// ---- Chain: Vrf randomness beacon + XidResolver ----------------------------

/// Read a positional-or-named integer arg.
fn arg_u64(p: &Value, key: &str, idx: usize) -> Option<u64> {
    p.get(key)
        .or_else(|| p.as_array().and_then(|a| a.get(idx)))
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
}

/// Serialize a Vrf beacon for the wire.
fn beacon_json(b: &epix_chain::Beacon) -> Value {
    json!({
        "height": b.height,
        "beacon": b.beacon,
        "proposer": b.proposer,
        "timestamp": b.timestamp,
        "verified": b.verified,
    })
}

/// `vrfGetBeacon(height)` - the randomness beacon at a block height.
struct VrfGetBeacon;
#[async_trait]
impl WsCommand for VrfGetBeacon {
    fn name(&self) -> &'static str {
        "vrfGetBeacon"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // A bare number (or numeric string) is the height.
        let height = arg_u64(p, "height", 0)
            .or_else(|| p.as_u64().or_else(|| p.as_str().and_then(|s| s.trim().parse().ok())))
            .ok_or("vrfGetBeacon: height required")?;
        let vrf = epix_chain::Vrf::new_multi(s.state.chain_rpc_urls().await);
        match vrf.beacon(height).await {
            Ok(b) => Ok(beacon_json(&b)),
            Err(e) => Ok(json!({ "error": e.to_string() })),
        }
    }
}

/// `vrfLatestBeacon()` - the most recent finalized beacon.
struct VrfLatestBeacon;
#[async_trait]
impl WsCommand for VrfLatestBeacon {
    fn name(&self) -> &'static str {
        "vrfLatestBeacon"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let vrf = epix_chain::Vrf::new_multi(s.state.chain_rpc_urls().await);
        match vrf.latest_beacon().await {
            Ok(b) => Ok(beacon_json(&b)),
            Err(e) => Ok(json!({ "error": e.to_string() })),
        }
    }
}

/// `vrfMultiBlockBeacon(end_height, blocks)` - a beacon combined over a window.
struct VrfMultiBlockBeacon;
#[async_trait]
impl WsCommand for VrfMultiBlockBeacon {
    fn name(&self) -> &'static str {
        "vrfMultiBlockBeacon"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let end = arg_u64(p, "end_height", 0).ok_or("vrfMultiBlockBeacon: end_height required")?;
        let blocks = arg_u64(p, "blocks", 1).unwrap_or(1);
        let vrf = epix_chain::Vrf::new_multi(s.state.chain_rpc_urls().await);
        match vrf.multi_block_beacon(end, blocks).await {
            Ok((combined, verified)) => Ok(json!({ "beacon": combined, "verified": verified })),
            Err(e) => Ok(json!({ "error": e.to_string() })),
        }
    }
}

/// The most values one `vrfDeriveRandom` returns (about 670 KB of JSON). The
/// Python VrfPlugin allowed 100.
const VRF_DERIVE_MAX_COUNT: u64 = 10_000;

/// `vrfDeriveRandom(beacon, seed, count)` - deterministic values from a beacon.
/// Pure (no RPC): `sha256(beacon ‖ seed ‖ i)` per the reference derivation.
struct VrfDeriveRandom;
#[async_trait]
impl WsCommand for VrfDeriveRandom {
    fn name(&self) -> &'static str {
        "vrfDeriveRandom"
    }
    async fn handle(&self, _s: &WsSession, p: &Value) -> Result<Value, String> {
        let beacon = arg_str(p, "beacon", 0).ok_or("vrfDeriveRandom: beacon required")?;
        let seed = arg_str(p, "seed", 1).unwrap_or("");
        // Any page may send this, and the values are allocated up front: an
        // unbounded count lets one message abort the node on allocation.
        let count = arg_u64(p, "count", 2).unwrap_or(1);
        if count > VRF_DERIVE_MAX_COUNT {
            return Err(format!(
                "vrfDeriveRandom: count must be at most {VRF_DERIVE_MAX_COUNT}"
            ));
        }
        Ok(json!(epix_chain::derive_random(beacon, seed, count as usize)))
    }
}

/// `vrfInvalidateCache()` - the node builds a fresh Vrf client per request, so
/// there is no persistent cache to clear; a successful no-op.
struct VrfInvalidateCache;
#[async_trait]
impl WsCommand for VrfInvalidateCache {
    fn name(&self) -> &'static str {
        "vrfInvalidateCache"
    }
    async fn handle(&self, _s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(Value::from("ok"))
    }
}

/// `xidResolveName(name, tld)` - resolve a chain name to its attested snapshot
/// (owner, identities, DNS records) via the Merkle-proof-verified resolver.
struct XidResolveName;
#[async_trait]
impl WsCommand for XidResolveName {
    fn name(&self) -> &'static str {
        "xidResolveName"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let raw = arg_str(p, "name", 0)
            .or_else(|| arg_str(p, "xid_name", 0))
            .ok_or("xidResolveName: name required")?;
        // A bare "name.tld" string is the name alone; its tld comes from the
        // suffix, never from the same string.
        let (name, tld) = match arg_str(p, "tld", 1) {
            Some(tld) => (raw, tld),
            None => raw.rsplit_once('.').unwrap_or((raw, "epix")),
        };
        // Typo-space guard (same rule as the serving paths): an address-shaped
        // label with a bad checksum is never resolved as a name.
        if tld == "epix"
            && epix_core::classify_label(name) == epix_core::LabelClass::AddressShaped
        {
            return Ok(json!({
                "error": format!("{name}.{tld} looks like a mistyped epix1 address (bad checksum)")
            }));
        }
        let resolver = epix_chain::XidResolver::new_multi(s.state.chain_rpc_urls().await);
        match resolver.resolve(name, tld).await {
            Ok(snap) => Ok(serde_json::to_value(snap).unwrap_or(Value::Null)),
            Err(e) => Ok(json!({ "error": e.to_string() })),
        }
    }
}

/// `ecdsaVerify(data, address, signature)` → bool.
struct EcdsaVerify;
#[async_trait]
impl WsCommand for EcdsaVerify {
    fn name(&self) -> &'static str {
        "ecdsaVerify"
    }
    async fn handle(&self, _s: &WsSession, p: &Value) -> Result<Value, String> {
        let a = p.as_array().ok_or("ecdsaVerify: expected [data, address, signature]")?;
        let data = a.first().and_then(|v| v.as_str()).ok_or("ecdsaVerify: data")?;
        let address = a.get(1).and_then(|v| v.as_str()).ok_or("ecdsaVerify: address")?;
        let sig = a.get(2).and_then(|v| v.as_str()).ok_or("ecdsaVerify: signature")?;
        Ok(Value::from(
            epix_crypt::verify(data, address, sig)
                || epix_content::verify_root_message(data, address, sig),
        ))
    }
}

/// `eccPrivToPub(privatekey)` → base64 compressed public key.
struct EccPrivToPub;
#[async_trait]
impl WsCommand for EccPrivToPub {
    fn name(&self) -> &'static str {
        "eccPrivToPub"
    }
    async fn handle(&self, _s: &WsSession, p: &Value) -> Result<Value, String> {
        let pk = p.as_array().and_then(|a| a.first()).or(Some(p)).and_then(|v| v.as_str()).ok_or("eccPrivToPub: privatekey")?;
        Ok(Value::from(b64_encode(&epix_crypt::private_to_compressed_pubkey(pk)?)))
    }
}

/// `eccPubToAddr(publickey_hex)` → epix1 address.
struct EccPubToAddr;
#[async_trait]
impl WsCommand for EccPubToAddr {
    fn name(&self) -> &'static str {
        "eccPubToAddr"
    }
    async fn handle(&self, _s: &WsSession, p: &Value) -> Result<Value, String> {
        let hexkey = p.as_array().and_then(|a| a.first()).or(Some(p)).and_then(|v| v.as_str()).ok_or("eccPubToAddr: publickey")?;
        let bytes = hex::decode(hexkey).map_err(|e| e.to_string())?;
        Ok(Value::from(epix_crypt::pubkey_to_address(&bytes)?))
    }
}

// ---- Newsfeed: aggregate followed xites' feeds -----------------------------

/// `feedFollow(feeds)` - save `{feed_name: [query, params]}` for the current xite.
struct FeedFollow;
#[async_trait]
impl WsCommand for FeedFollow {
    fn name(&self) -> &'static str {
        "feedFollow"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let feeds = p.as_array().and_then(|a| a.first()).cloned().unwrap_or_else(|| p.clone());
        s.state.set_feed_follow(&address, feeds).await;
        Ok(Value::from("ok"))
    }
}

/// `feedListFollow()` - the current xite's follows.
struct FeedListFollow;
#[async_trait]
impl WsCommand for FeedListFollow {
    fn name(&self) -> &'static str {
        "feedListFollow"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(s.state.feed_follow(s.address()?).await)
    }
}

/// `feedQuery(limit, day_limit)` - run each followed xite's feed queries against
/// that xite's db and merge the rows by `date_added` (newest first).
struct FeedQuery;
#[async_trait]
impl WsCommand for FeedQuery {
    fn name(&self) -> &'static str {
        "feedQuery"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let (limit, day_limit) = feed_limits(p);
        // A restart's first feed query races the boot re-index: xite DBs are
        // in-memory and rebuilt during restore, and the dashboard re-queries
        // only when a NEW file lands - so answering early with an empty merge
        // freezes an empty feed on screen. Hold the answer until the boot
        // restore settles (bounded); commands run on their own tasks, so
        // nothing else on the connection waits behind this.
        let gate_started = std::time::Instant::now();
        while s.state.boot_restore_pending()
            && gate_started.elapsed() < std::time::Duration::from_secs(45)
        {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let follows = s.state.all_follows().await;

        let mut queries: Vec<(&String, &String, String)> = Vec::new();
        let mut num_xites = 0;
        for (xite, feeds) in &follows {
            let Some(feeds) = feeds.as_object() else { continue };
            num_xites += 1;
            for (name, query_set) in feeds {
                let (raw, params) = split_feed(query_set);
                if !is_safe_feed_sql(raw) {
                    continue;
                }
                let full = build_feed_query(raw, day_limit, limit, params);
                if !is_safe_feed_sql(&full) {
                    continue;
                }
                queries.push((xite, name, full));
            }
        }
        // All followed feeds run concurrently, each under its own deadline:
        // one sick xite (db mid-churn, schema outlived by the follow's SQL)
        // must not serialize-stall the merged view every other xite feeds.
        let query_started = std::time::Instant::now();
        let results =
            futures_util::future::join_all(queries.iter().map(|(xite, name, full)| async move {
                let res = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    s.state.db_query(xite, full, &Value::Null),
                )
                .await;
                (*xite, *name, res)
            }))
            .await;

        let mut rows: Vec<Value> = Vec::new();
        let mut answered = 0usize;
        for (xite, name, res) in results {
            let Ok(Ok(res)) = res else { continue };
            answered += 1;
            for mut row in res {
                let Some(obj) = row.as_object_mut() else { continue };
                // Normalize + sanity-check date_added (ms -> s; drop future items).
                let Some(mut date) = obj.get("date_added").and_then(|v| v.as_f64()) else { continue };
                if date > 1e12 {
                    date /= 1000.0;
                }
                if date > now_secs() + 120.0 {
                    continue;
                }
                obj.insert("date_added".into(), json!(date));
                obj.insert("site".into(), json!(xite));
                obj.insert("feed_name".into(), json!(name));
                rows.push(row);
            }
        }

        // Fold in generic local (never-shared) feed sources — e.g. decrypted
        // mail — computed and rendered only on this node (zero shared footprint).
        // They get the same day window as the followed feeds: the dashboard
        // widens to "all time" only when a window comes back short, so rows
        // outside it would make a quiet window look full and pin the first
        // paint to old mail.
        let cutoff = (day_limit > 0).then(|| now_secs() - day_limit as f64 * 86_400.0);
        rows.extend(s.state.local_feed_rows(limit as i64).await.into_iter().filter(|row| {
            let date = row["date_added"].as_f64().unwrap_or(0.0);
            cutoff.is_none_or(|c| date > c)
        }));

        rows.sort_by(|a, b| {
            let da = a["date_added"].as_f64().unwrap_or(0.0);
            let db = b["date_added"].as_f64().unwrap_or(0.0);
            db.partial_cmp(&da).unwrap_or(std::cmp::Ordering::Equal)
        });
        // Boot-latency instrumentation: an empty or partial merged feed right
        // after start is the symptom users report; name which followed feeds
        // answered so the stall (db not ready, query timeout, no follows) is
        // attributable from the log.
        s.state
            .log(
                "DEBUG",
                format!(
                    "feedQuery: {} row(s) from {} feed(s) across {num_xites} followed xite(s) ({} answered) in {:.1}s",
                    rows.len(),
                    queries.len(),
                    answered,
                    query_started.elapsed().as_secs_f32()
                ),
            )
            .await;
        // No global cap: `limit` applies per feed query (in build_feed_query),
        // like EpixNet - a global truncate would let one busy feed crowd every
        // other xite out of the merged view.
        Ok(json!({ "rows": rows, "num": rows.len(), "sites": num_xites }))
    }
}

/// `feedSearch(search, limit, day_limit)` - search every served xite's
/// dbschema-declared feeds (EpixNet's `actionFeedSearch`): the text becomes a
/// LIKE over the outer `body`/`title` aliases, with `xite:` and `type:`
/// filters parsed out of the search string.
struct FeedSearch;
#[async_trait]
impl WsCommand for FeedSearch {
    fn name(&self) -> &'static str {
        "feedSearch"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let search = arg_str(p, "search", 0).unwrap_or("").to_string();
        let lookup = |key: &str, idx: usize| -> Option<&Value> {
            p.get(key).or_else(|| p.as_array().and_then(|a| a.get(idx)))
        };
        let as_num = |v: &Value| v.as_i64().or_else(|| v.as_str().and_then(|t| t.parse().ok()));
        let limit = lookup("limit", 1).and_then(as_num).unwrap_or(30).max(0) as usize;
        // Explicit null = no day filter, same as feedQuery.
        let day_limit = match lookup("day_limit", 2) {
            None => 30,
            Some(Value::Null) => 0,
            Some(v) => as_num(v).unwrap_or(30),
        };
        let (text, filters) = parse_search(&search);

        let mut rows: Vec<Value> = Vec::new();
        let mut num_xites = 0;
        for (address, title, feeds) in s.state.feed_sources().await {
            if let Some(want) = filters.get("site") {
                let want = want.to_lowercase();
                if want != address.to_lowercase() && want != title.to_lowercase() {
                    continue;
                }
            }
            num_xites += 1;
            for (feed_name, query) in feeds {
                if !is_safe_feed_sql(&query) {
                    continue;
                }
                // The type filter matches the literal query text, like EpixNet.
                if let Some(t) = filters.get("type") {
                    if !query.contains(t.as_str()) {
                        continue;
                    }
                }
                // Filters go on the wrapped aliases: `body`/`title` exist on
                // every feed's outer SELECT, and the CAST keeps the TEXT
                // strftime comparable to integer timestamps (see feedQuery).
                let mut wheres = vec!["1".to_string()];
                if day_limit > 0 {
                    wheres.push(format!(
                        "date_added > CAST(strftime('%s','now','-{day_limit} day') AS INTEGER)"
                    ));
                }
                let mut params: Vec<Value> = Vec::new();
                if !text.is_empty() {
                    wheres.push("(body LIKE ? OR title LIKE ?)".to_string());
                    let like = format!("%{}%", text.replace(' ', "%"));
                    params.push(json!(like));
                    params.push(json!(like));
                }
                let full = format!(
                    "SELECT * FROM ({query}) WHERE {} ORDER BY date_added DESC LIMIT {limit}",
                    wheres.join(" AND ")
                );
                if !is_safe_feed_sql(&full) {
                    continue;
                }
                let Ok(res) = s.state.db_query(&address, &full, &json!(params)).await else {
                    continue;
                };
                for mut row in res {
                    let Some(obj) = row.as_object_mut() else { continue };
                    let Some(mut date) = obj.get("date_added").and_then(|v| v.as_f64()) else {
                        continue;
                    };
                    if date > 1e12 {
                        date /= 1000.0;
                    }
                    if date > now_secs() + 120.0 {
                        continue;
                    }
                    obj.insert("date_added".into(), json!(date));
                    obj.insert("site".into(), json!(address));
                    obj.insert("feed_name".into(), json!(feed_name));
                    rows.push(row);
                }
            }
        }
        rows.sort_by(|a, b| {
            let da = a["date_added"].as_f64().unwrap_or(0.0);
            let db = b["date_added"].as_f64().unwrap_or(0.0);
            db.partial_cmp(&da).unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(json!({ "rows": rows, "num": rows.len(), "sites": num_xites }))
    }
}

/// Split `xite:`/`type:` filters out of a feedSearch string (EpixNet's
/// `parseSearch`): everything before the first marker is the search text.
fn parse_search(search: &str) -> (String, std::collections::HashMap<String, String>) {
    let mut markers: Vec<(usize, &str)> = ["site:", "type:"]
        .iter()
        .flat_map(|m| search.match_indices(m).map(|(i, _)| (i, *m)).collect::<Vec<_>>())
        .collect();
    let mut filters = std::collections::HashMap::new();
    if markers.is_empty() {
        return (search.trim().to_string(), filters);
    }
    markers.sort();
    let text = search[..markers[0].0].trim().to_string();
    for (i, (pos, marker)) in markers.iter().enumerate() {
        let start = pos + marker.len();
        let end = markers.get(i + 1).map(|(p, _)| *p).unwrap_or(search.len());
        filters.insert(
            marker.trim_end_matches(':').to_string(),
            search[start..end].trim().to_string(),
        );
    }
    (text, filters)
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Parse `feedQuery`'s `(limit, day_limit)` from `[limit, day_limit]` or
/// `{limit, day_limit}` (defaults 10 / 3). An explicit `null` day_limit means
/// NO day filter (0) - the dashboard sends that to page back to the beginning
/// of the feed's history, and EpixNet's plugin treats None as unfiltered.
/// Only an absent key gets the 3-day default.
fn feed_limits(p: &Value) -> (usize, i64) {
    let lookup = |key: &str, idx: usize| -> Option<&Value> {
        p.get(key).or_else(|| p.as_array().and_then(|a| a.get(idx)))
    };
    let as_num = |v: &Value| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok()));
    let limit = lookup("limit", 0).and_then(as_num).unwrap_or(10).max(0) as usize;
    let day_limit = match lookup("day_limit", 1) {
        None => 3,
        Some(Value::Null) => 0,
        Some(v) => as_num(v).unwrap_or(3),
    };
    (limit, day_limit)
}

/// A follow entry is `[query, params]` (or a bare query string).
fn split_feed(query_set: &Value) -> (&str, &Value) {
    match query_set {
        Value::Array(a) => (
            a.first().and_then(|v| v.as_str()).unwrap_or(""),
            a.get(1).unwrap_or(&Value::Null),
        ),
        Value::String(s) => (s.as_str(), &Value::Null),
        _ => ("", &Value::Null),
    }
}

/// Wrap a feed query as a subquery with the day filter, ordering, and limit,
/// inlining `:params` (quoted) if present. Wrapping keeps `UNION` feeds intact.
fn build_feed_query(raw: &str, day_limit: i64, limit: usize, params: &Value) -> String {
    // CAST matters: strftime returns TEXT, and the subquery's date_added is an
    // expression with no column affinity - SQLite orders every INTEGER below
    // every TEXT, so without the cast the comparison is false for ALL rows and
    // the whole feed comes back empty.
    let day_filter = if day_limit > 0 {
        format!(
            "WHERE date_added > CAST(strftime('%s','now','-{day_limit} day') AS INTEGER)"
        )
    } else {
        String::new()
    };
    let mut q = format!("SELECT * FROM ({raw}) {day_filter} ORDER BY date_added DESC LIMIT {limit}");
    if q.contains(":params") {
        let inlined = params
            .as_array()
            .map(|a| a.iter().map(sqlquote).collect::<Vec<_>>().join(","))
            .unwrap_or_default();
        q = q.replace(":params", &inlined);
    }
    q
}

/// SQL-literal-quote a JSON scalar (numbers verbatim, strings single-quoted).
fn sqlquote(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => (*b as i64).to_string(),
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        _ => "null".into(),
    }
}

// ---- OptionalManager -------------------------------------------------------

/// `fileNeed(inner_path)` - download a file (optional or required) on demand.
struct FileNeed;
#[async_trait]
impl WsCommand for FileNeed {
    fn name(&self) -> &'static str {
        "fileNeed"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = arg_str(p, "inner_path", 0).ok_or("fileNeed: inner_path required")?;
        let (address, inner_path) = s.resolve_target(inner_path).await?;
        if epix_content::verify::is_child_manifest_path(&inner_path) {
            let limit = public_file::read_limit(p)?;
            let asker = s.state.dialog_conn(s.id);
            if let Some(result) = s.state.need_optional_page(&address, &inner_path, limit, asker).await {
                result?;
                return Ok(Value::from("ok"));
            }
        }
        let limit = public_file::read_limit(p)?;
        if let Some(result) = s.state.need_optional_tree_page(
            &address, &inner_path, limit, s.state.dialog_conn(s.id),
        ).await {
            result?;
            return Ok(Value::from("ok"));
        }
        s.state.need_file_proof(&address, &inner_path).await?;
        if let Some(max) = limit {
            let (entry, _) = s.state.file_info_any(&address, &inner_path).await
                .ok_or("File has no signed declaration")?;
            if u64::try_from(entry.size).map_or(true, |size| size > max) {
                return Err("File exceeds max_bytes".into());
            }
        }
        // Optional files are opt-in: a page can't bypass the user's toggle by
        // calling fileNeed directly - same prompt-once flow as the media path.
        // Already-present files pass (file_need just verifies them).
        if let Some((info, true)) = s.state.file_info_any(&address, &inner_path).await {
            if !s.state.optional_fetch_allowed(&address).await
                && !s.state.xite_file_exists(&address, &inner_path).await
            {
                let asker = s.state.dialog_conn(s.id);
                s.state
                    .prompt_optional_download(&address, &inner_path, info.size, asker);
                return Err(s.state.optional_downloads_off(&address, asker).await);
            }
        }
        s.state.file_need(&address, &inner_path).await?;
        Ok(Value::from("ok"))
    }
}

/// `optionalFileList(address, orderby, limit, filter, filter_inner_path)` -
/// this xite's optional files. `filter` is comma-separated
/// ("downloaded", "downloaded,bigfile"); `filter_inner_path` is the search
/// box's LIKE pattern.
struct OptionalFileList;
#[async_trait]
impl WsCommand for OptionalFileList {
    fn name(&self) -> &'static str {
        "optionalFileList"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // The dashboard's Files tab queries other xites by address; honor it
        // with the same permission gate the optionalHelp commands use.
        let address = match p.get("address").and_then(|v| v.as_str()) {
            Some(a) => {
                require_xite_permission(s, a).await?;
                a.to_string()
            }
            None => s.address()?.to_string(),
        };
        let filter = p.get("filter").and_then(|v| v.as_str()).unwrap_or("downloaded");
        // The search box's LIKE pattern ("%name%"), applied per xite.
        let filter_inner_path = p.get("filter_inner_path").and_then(|v| v.as_str());
        let orderby =
            p.get("orderby").and_then(|v| v.as_str()).unwrap_or("time_downloaded DESC");
        let limit = p.get("limit").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        // The dashboard's Files tab asks for every xite at once (the legacy
        // `address: "all"` contract; only admins get past the gate with it).
        // Answering an error here crashed the tab outright - the page maps
        // over the rows unchecked. Aggregate the per-xite lists, tag each row
        // with its xite, and order and trim the union.
        if address == "all" {
            let mut rows = Vec::new();
            for addr in s.state.xite_addresses().await {
                let Ok(mut list) = s
                    .state
                    .optional_file_list_filtered(&addr, filter, orderby, 0, filter_inner_path)
                    .await
                else {
                    continue;
                };
                for r in &mut list {
                    if let Value::Object(o) = r {
                        o.insert("address".into(), Value::from(addr.clone()));
                    }
                }
                rows.extend(list);
            }
            sort_optional_rows(&mut rows, orderby);
            if limit > 0 {
                rows.truncate(limit);
            }
            return Ok(Value::Array(rows));
        }
        Ok(Value::Array(
            s.state
                .optional_file_list_filtered(&address, filter, orderby, limit, filter_inner_path)
                .await?,
        ))
    }
}

/// Order an aggregated optional-file list by the first `orderby` clause
/// (`field [DESC]`) - the per-xite lists come back sorted, but the union
/// needs one more pass.
fn sort_optional_rows(rows: &mut [Value], orderby: &str) {
    let mut parts = orderby.split_whitespace();
    let Some(field) = parts.next() else { return };
    let desc = parts.next().is_some_and(|d| d.eq_ignore_ascii_case("DESC"));
    let key = |v: &Value| -> (i64, String) {
        match v.get(field) {
            Some(Value::Number(n)) => (
                n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
                String::new(),
            ),
            Some(Value::String(t)) => (0, t.clone()),
            _ => (0, String::new()),
        }
    };
    rows.sort_by(|a, b| key(a).cmp(&key(b)));
    if desc {
        rows.reverse();
    }
}

/// `optionalFileInfo(inner_path)`.
struct OptionalFileInfo;
#[async_trait]
impl WsCommand for OptionalFileInfo {
    fn name(&self) -> &'static str {
        "optionalFileInfo"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = arg_str(p, "inner_path", 0).ok_or("optionalFileInfo: inner_path required")?;
        let (address, inner_path) = s.resolve_target(inner_path).await?;
        if p["need_proof"] == true {
            s.state.need_file_proof(&address, &inner_path).await?;
        }
        s.state.optional_file_info(&address, &inner_path).await
    }
}

/// `fileTransferStats(inner_path)` - the live per-peer picture of how this
/// node is pulling one file: rates, bytes, requests in flight, failures.
///
/// Read-only and xite-scoped (`resolve_target` binds it to the caller's own
/// xite), so a page can show its own transfer without any grant. A media
/// player polls it to explain a stall - which is the only way, from inside
/// the page, to tell "no peers" from "one slow onion circuit" from "this
/// film's bitrate is above what the swarm delivers".
struct FileTransferStats;
#[async_trait]
impl WsCommand for FileTransferStats {
    fn name(&self) -> &'static str {
        "fileTransferStats"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path =
            arg_str(p, "inner_path", 0).ok_or("fileTransferStats: inner_path required")?;
        let (address, inner_path) = s.resolve_target(inner_path).await?;
        // Where the caller is reading from, so the reply can say how far
        // ahead of it the node already holds.
        let offset = p.get("offset").and_then(|v| v.as_u64());
        let mut stats = s.state.edx_transfer_stats(&address, &inner_path, offset).await;
        // Peers known for the xite at all, so "0 peers serving" can be told
        // apart from "nothing was ever discovered".
        let known = s.state.connectable_peers(&address, 20).await.len();
        if let Some(obj) = stats.as_object_mut() {
            obj.insert("peers_known".into(), json!(known));
        } else {
            // Nothing tracked yet (nothing fetched this run): still answer
            // with the file's identity so the panel has something to show.
            stats = json!({
                "address": address,
                "inner_path": inner_path,
                "peers": [],
                "peers_known": known,
            });
        }
        Ok(stats)
    }
}

/// `optionalFileDelete(inner_path, address?)`. The optional `address` (the
/// dashboard's Files tab deletes other xites' files) targets that xite with
/// the same permission gate as `optionalFileList`; without it the path
/// resolves against the session's own xite as before (cors-/merged-
/// prefixes included).
struct OptionalFileDelete;
#[async_trait]
impl WsCommand for OptionalFileDelete {
    fn name(&self) -> &'static str {
        "optionalFileDelete"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = arg_str(p, "inner_path", 0).ok_or("optionalFileDelete: inner_path required")?;
        let inner_path = crate::page_path::canonical(inner_path)?;
        let (address, inner_path) = match arg_str(p, "address", 1) {
            Some(a) => {
                require_xite_permission(s, a).await?;
                (a.to_string(), inner_path)
            }
            None => s.resolve_target(&inner_path).await?,
        };
        s.state.optional_file_delete(&address, &inner_path).await
    }
}

/// `optionalFilePin` / `optionalFileUnpin` - `inner_path` is a single path or
/// an ARRAY of paths (the dashboard's bulk selectbar sends
/// `[inner_paths, address]`), and the optional `address` targets another
/// xite's files with the same permission gate as `optionalFileList`
/// (own xite / admin / merger). No address = the session's own xite,
/// single-string behavior unchanged.
struct OptionalFilePin {
    pin: bool,
}
#[async_trait]
impl WsCommand for OptionalFilePin {
    fn name(&self) -> &'static str {
        if self.pin { "optionalFilePin" } else { "optionalFileUnpin" }
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = match arg_str(p, "address", 1) {
            Some(a) => {
                require_xite_permission(s, a).await?;
                a.to_string()
            }
            None => s.address()?.to_string(),
        };
        let inner_paths = arg_str_list(p, "inner_path", 0).ok_or("inner_path required")?;
        s.state.set_pins(&address, &inner_paths, self.pin).await;
        Ok(Value::from("ok"))
    }
}

/// Read a positional-or-named arg that is either one string or an array of
/// strings, as a list. `None` when absent or when the array holds no strings.
fn arg_str_list(p: &Value, key: &str, idx: usize) -> Option<Vec<String>> {
    let raw = p
        .get(key)
        .or_else(|| p.as_array().and_then(|a| a.get(idx)))
        .unwrap_or(p);
    match raw {
        Value::String(one) => Some(vec![one.clone()]),
        Value::Array(items) => {
            let list: Vec<String> =
                items.iter().filter_map(|v| v.as_str().map(String::from)).collect();
            (!list.is_empty()).then_some(list)
        }
        _ => None,
    }
}

/// `optionalLimitStats` - optional-file storage usage (`{limit, used, free}`).
struct OptionalLimitStats;
#[async_trait]
impl WsCommand for OptionalLimitStats {
    fn name(&self) -> &'static str {
        "optionalLimitStats"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(s.state.optional_limit_stats().await)
    }
}

/// `optionalLimitSet(limit)` - set the optional-files cap (`"10%"` or a GB
/// number). Anything else is refused with an error.
struct OptionalLimitSet;
#[async_trait]
impl WsCommand for OptionalLimitSet {
    fn name(&self) -> &'static str {
        "optionalLimitSet"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let limit = arg_str(p, "limit", 0).ok_or("optionalLimitSet: limit required")?;
        s.state.set_optional_limit(limit).await?;
        Ok(Value::from("ok"))
    }
}

// ---- MergerSite ------------------------------------------------------------

async fn require_channels_enabled(s: &WsSession) -> Result<(), String> {
    if !s.state.private_channels_enabled().await {
        return Err("Private channels are disabled in Settings".into());
    }
    Ok(())
}

/// `permissionAdd(permission)` - grant a permission to the current xite (e.g.
/// `Merger:EpixPost`, which makes it a merger xite).
struct PermissionAdd;
#[async_trait]
impl WsCommand for PermissionAdd {
    fn name(&self) -> &'static str {
        "permissionAdd"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let permission = p
            .as_str()
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()))
            .ok_or("permissionAdd: permission required")?;
        validate_grantable_permission(permission)?;
        if permission == PRIVATE_CHANNELS {
            require_channels_enabled(s).await?;
        }
        s.state.grant_permission(&address, permission).await?;
        // A Merger grant rebuilds the merger dbs inline (not spawned) so the
        // page's grant callback already queries populated data - EpixNet's
        // MergerSite actionPermissionAdd rebuilds before responding too.
        if permission.starts_with("Merger:") {
            s.state.rebuild_merger_dbs().await;
        }
        s.state.push_permission_info(&address, permission).await;
        Ok(Value::from("ok"))
    }
}

/// `permissionRemove(permission)` - revoke a permission from the current xite.
struct PermissionRemove;
#[async_trait]
impl WsCommand for PermissionRemove {
    fn name(&self) -> &'static str {
        "permissionRemove"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let permission = p
            .as_str()
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()))
            .ok_or("permissionRemove: permission required")?;
        s.state.remove_permission(&address, permission).await;
        s.state.push_permission_info(&address, permission).await;
        Ok(Value::from("ok"))
    }
}

/// `permissionDetails(permission)` - the human-readable description the wrapper
/// shows in the grant prompt. ADMIN carries an explicit trust warning.
struct PermissionDetails;
#[async_trait]
impl WsCommand for PermissionDetails {
    fn name(&self) -> &'static str {
        "permissionDetails"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let permission = p
            .as_str()
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()))
            .unwrap_or("");
        let details = match permission {
            "ADMIN" => "Allow this xite to administrate your Epix node \
                <span style='color: red'>(Make sure you trust the xite developer before accepting!)</span>"
                .to_string(),
            "NOSANDBOX" => "Allow this xite to run any code on your machine \
                <span style='color: red'>(Make sure you trust the xite developer before accepting!)</span>"
                .to_string(),
            PRIVATE_CHANNELS => {
                require_channels_enabled(s).await?;
                if s.state.private_channel_address(s.address()?).await.is_none() {
                    return Err("This xite has no active private channel".into());
                }
                "Allow this xite to read and send private messages in its own channel using your selected identity.".to_string()
            }
            "LOCAL_PROFILE" => "Allow this xite to create a local profile, publish public messages, and read and send private group messages for this xite. Your signing and encryption keys stay in EpixNet.".to_string(),
            p if p.starts_with("Merger:") => {
                "Allow this xite to read and list other xites of a given type".to_string()
            }
            _ => String::new(),
        };
        Ok(Value::from(details))
    }
}

/// `mergerSiteList(query_xite_info)` - the xites merged into this merger xite.
struct MergerXiteList;
#[async_trait]
impl WsCommand for MergerXiteList {
    fn name(&self) -> &'static str {
        "mergerSiteList"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let query_info = p
            .as_bool()
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(|v| v.as_bool()))
            .unwrap_or(false);
        s.state.merger_list(&address, query_info).await
    }
}

/// Collect one or more addresses from a param (string or array).
fn arg_addresses(p: &Value) -> Vec<String> {
    match p {
        Value::String(a) => vec![a.clone()],
        // Positional call: the addresses are the first argument, which is
        // itself a list - `cmd("mergerSiteAdd", [needed])` sends
        // `[["addr", ...]]`. Unwrap that single nested array.
        Value::Array(a) if a.len() == 1 && a[0].is_array() => a[0]
            .as_array()
            .map(|inner| inner.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        Value::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => p
            .get("addresses")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .or_else(|| p.get("address").and_then(|v| v.as_str()).map(|s| vec![s.to_string()]))
            .unwrap_or_default(),
    }
}

/// `mergerSiteAdd(addresses)` - clone the requested xites into the node and
/// link them into this merger's database (EpixNet's actionMergerSiteAdd,
/// which needs each address via SiteManager). One address adds without
/// asking; several ask the user first. Responds "ok" right away and clones
/// in the background, like EpixNet. Its toasts and its confirm answer this
/// request, so they go to the connection that sent it (EpixNet's
/// `self.cmd`); pushed to every connection, "Adding X failed" and "Added N
/// new xite" reached every tab of every xite on the node.
struct MergerXiteAdd;
#[async_trait]
impl WsCommand for MergerXiteAdd {
    fn name(&self) -> &'static str {
        "mergerSiteAdd"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        if s.state.merger_types(&address).await.is_empty() {
            return Err("Not a merger xite".into());
        }
        let mut targets = Vec::new();
        for a in arg_addresses(p) {
            targets.push(require_address(&a)?);
        }
        if targets.is_empty() {
            return Err("mergerSiteAdd: addresses required".into());
        }
        let state = s.state.clone();
        let merger = address.clone();
        let origin = s.id;
        let asker = s.state.dialog_conn(s.id);
        tokio::spawn(async move {
            if targets.len() > 1 {
                let body = format!("Add <b>{}</b> new xite?", targets.len());
                if !state.confirm_to(asker, &merger, &body, "Add").await {
                    return;
                }
            }
            let mut added = 0;
            for target in &targets {
                // Only the call that brings the xite in announces it. A merger
                // page re-asks for its hub on every file that lands while the
                // hub's clone is still running, and each answer used to pop
                // "Added 1 new xite" again (see `begin_merger_add`).
                let owns_add = state.begin_merger_add(target).await;
                if owns_add {
                    // New to this node: until a content.json arrives, this
                    // merger may take the add back (`mergerSiteDelete`).
                    state.record_merger_add(target, &merger).await;
                }
                let ok = state.ensure_xite(target).await;
                // Removed while it was being added (the page gave up on an
                // address nobody serves, or the user deleted it): taken back,
                // which is neither a failure nor an addition to announce.
                let withdrawn = owns_add && !state.merger_add_recorded(target, &merger).await;
                if owns_add {
                    state.end_merger_add(target);
                    if !ok {
                        // Nothing was registered: nothing to take back either.
                        state.forget_merger_add(target).await;
                    }
                }
                if withdrawn {
                    continue;
                }
                if ok {
                    if owns_add {
                        added += 1;
                    }
                } else {
                    state.push_notification_to(
                        origin,
                        "error",
                        &format!("Adding <b>{}</b> failed", crate::state::html_escape(target)),
                        0,
                    );
                }
            }
            if added > 0 {
                state.rebuild_merger_dbs().await;
                state.push_notification_to(
                    origin,
                    "done",
                    &format!("Added <b>{added}</b> new xite"),
                    5000,
                );
                state.push_xite_info(&merger).await;
            }
            // The add is over (succeeded or not): say so per target, AFTER the
            // db rebuild so a page that re-queries on this signal sees the
            // rows. A merger's progress indicator otherwise has only silence
            // to go on, and a download's own gaps - a slow file mid-clone, the
            // dial before the user-content pass - are longer than any sane
            // idle timeout, so it reads "finished, and empty" while the
            // download is still running.
            for target in &targets {
                state.push_clone_event(
                    target,
                    serde_json::json!(["site_done", target]),
                    serde_json::json!({}),
                );
            }
        });
        Ok(Value::from("ok"))
    }
}

/// `mergerSiteDelete(address)` - remove a merged xite from the node. Only a
/// xite whose content.json declares a `merged_type` this merger holds a
/// `Merger:<type>` permission for may be removed (EpixNet's
/// actionMergerSiteDelete check); any other xite needs `siteDelete`. The one
/// exception is this merger's own add of an address the node did not have
/// that never received a content.json (nobody serves it, or it is
/// mistyped): the page may take that back, which also stops its download
/// and its retries. Without it the empty folder stayed and the node retried
/// it forever. A take-back shows no deletion progress
/// ([`AppState::take_back_merger_add`]).
struct MergerXiteDelete;
#[async_trait]
impl WsCommand for MergerXiteDelete {
    fn name(&self) -> &'static str {
        "mergerSiteDelete"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let merger_types = s.state.merger_types(&address).await;
        if merger_types.is_empty() {
            return Err("Not a merger xite".into());
        }
        // Check every target before removing any, so a refused address in a
        // batch never leaves the earlier ones half-applied.
        let mut targets = Vec::new();
        for target in arg_addresses(p) {
            let target = require_address(&target)?;
            let key = s.state.canonical_key(&target).await;
            let merged_type = s.state.xite_merged_type(&key).await;
            let merged = merged_type
                .as_ref()
                .is_some_and(|t| merger_types.contains(t));
            let take_back = !merged && s.state.merger_may_discard(&address, &key).await;
            if !merged && !take_back {
                return Err(format!(
                    "Merged type ({}) of {target} not in {merger_types:?}",
                    merged_type.as_deref().unwrap_or("none")
                ));
            }
            targets.push((key, take_back));
        }
        for (target, take_back) in targets {
            if take_back {
                // Its own add that never got content: no deletion toasts.
                s.state.take_back_merger_add(&target, &address).await?;
            } else {
                s.state.try_remove_xite_from(&target, s.id).await?;
            }
        }
        s.state.rebuild_merger_dbs().await;
        Ok(Value::from("ok"))
    }
}

// ---- Multiuser: identity login / switch ------------------------------------

/// `userShowMasterSeed()` - reveal the active identity's master seed.
#[cfg(feature = "multiuser")]
struct UserShowMasterSeed;
#[cfg(feature = "multiuser")]
#[async_trait]
impl WsCommand for UserShowMasterSeed {
    fn name(&self) -> &'static str {
        "userShowMasterSeed"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(json!({ "master_seed": s.state.multiuser_current_seed().await }))
    }
}

/// `userList()` - master addresses of every known identity (active first).
#[cfg(feature = "multiuser")]
struct UserList;
#[cfg(feature = "multiuser")]
#[async_trait]
impl WsCommand for UserList {
    fn name(&self) -> &'static str {
        "userList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(json!(s.state.multiuser_list().await))
    }
}

/// `userLogin(master_seed)` - add/select an identity from a master seed.
#[cfg(feature = "multiuser")]
struct UserLogin;
#[cfg(feature = "multiuser")]
#[async_trait]
impl WsCommand for UserLogin {
    fn name(&self) -> &'static str {
        "userLogin"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let seed = arg_str(p, "master_seed", 0).ok_or("master_seed required")?;
        let addr = s.state.multiuser_login(seed).await?;
        Ok(json!({ "master_address": addr }))
    }
}

/// `userSet(master_address)` - switch the active identity.
#[cfg(feature = "multiuser")]
struct UserSet;
#[cfg(feature = "multiuser")]
#[async_trait]
impl WsCommand for UserSet {
    fn name(&self) -> &'static str {
        "userSet"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let addr = arg_str(p, "master_address", 0).ok_or("master_address required")?;
        s.state.multiuser_select(addr).await?;
        Ok(Value::from("ok"))
    }
}

/// `userLogout()` - revert to the primary identity.
#[cfg(feature = "multiuser")]
struct UserLogout;
#[cfg(feature = "multiuser")]
#[async_trait]
impl WsCommand for UserLogout {
    fn name(&self) -> &'static str {
        "userLogout"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        s.state.multiuser_logout().await?;
        Ok(Value::from("ok"))
    }
}

// ---- Xite management actions (sidebar controls) ----------------------------

/// The target xite for a xite action: an explicit `address` param, else the
/// bound xite.
/// Xite commands reference a xite by its bech32 address only. A `.epix` name
/// (xID) is rejected so commands, events, grants, and persistence all key off
/// one identity; names are translated to addresses at the HTTP/WS edges.
fn require_address(addr: &str) -> Result<String, String> {
    if addr.contains('.') {
        return Err(format!("Xite commands take the epix1 address, not a name: {addr}"));
    }
    Ok(addr.to_string())
}

fn target_address(s: &WsSession, p: &Value) -> Result<String, String> {
    match arg_str(p, "address", 0) {
        Some(a) => require_address(a),
        None => Ok(s.address()?.to_string()),
    }
}

/// `sitePause`/`siteResume` - stop or resume re-syncing a xite.
struct XiteServing {
    cmd: &'static str,
    serving: bool,
}
#[async_trait]
impl WsCommand for XiteServing {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = target_address(s, p)?;
        s.state.set_serving_checked(&address, self.serving).await?;
        Ok(Value::from("ok"))
    }
}

/// `siteDelete` - remove a xite from the node and delete its files.
struct XiteDelete;
#[async_trait]
impl WsCommand for XiteDelete {
    fn name(&self) -> &'static str {
        "siteDelete"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = target_address(s, p)?;
        if s.state.try_remove_xite_from(&address, s.id).await? {
            Ok(Value::from("ok"))
        } else {
            Err(format!("Unknown xite: {address}"))
        }
    }
}

/// The optionalHelp family may target another xite (a hub the app helps
/// distribute): allowed for the bound xite itself, for anything while the
/// bound xite holds ADMIN, or for a xite merged into the bound merger -
/// MergerSite's `hasSitePermission`. Everything else is Forbidden.
async fn require_xite_permission(s: &WsSession, address: &str) -> Result<(), String> {
    let bound = s.address()?;
    if address == bound || s.state.xite_has_admin(bound).await {
        return Ok(());
    }
    if let Some(merged_type) = s.state.xite_merged_type(address).await {
        if s.state.merger_types(bound).await.contains(&merged_type) {
            return Ok(());
        }
    }
    Err("Forbidden".into())
}

/// `siteSetAutodownloadoptional` - toggle auto-downloading optional files.
/// `optionalHelp(directory, title, address?)` - opt into helping distribute
/// the optional files under a directory. Returns the count and total size.
/// Registered under both casings: the apps call `OptionalHelp` (capital O).
struct OptionalHelp {
    cmd: &'static str,
}
#[async_trait]
impl WsCommand for OptionalHelp {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = match arg_str(p, "address", 2) {
            Some(a) => a.to_string(),
            None => s.address()?.to_string(),
        };
        require_xite_permission(s, &address).await?;
        let directory = arg_str(p, "directory", 0).ok_or("optionalHelp: directory required")?;
        let title = arg_str(p, "title", 1).unwrap_or_default();
        let helped = s
            .state
            .optional_help_list(&address)
            .await
            .is_some_and(|list| list.contains_key(directory));
        // The user's own folder holds files the user authored, which this
        // node has anyway: helping distribute it needs no dialog. EpixPost
        // switches it on for every profile.
        let own_directory = match s.address() {
            Ok(bound) => s.state.own_user_directory(bound).await,
            Err(_) => None,
        };
        let own = own_directory
            .is_some_and(|own| directory.trim_end_matches('/') == own);
        if !helped && !own && !caller_has_admin(s).await {
            // A "no" is remembered, so a page cannot ask again on every visit.
            if s.state.optional_help_declined(&address, directory).await {
                return Err("You declined to help distribute these files on this node; the \
                            dashboard can still turn it on"
                    .into());
            }
            let what = if directory.is_empty() {
                "every optional file".to_string()
            } else {
                format!(
                    "the optional files under <b>{}</b>",
                    crate::state::html_escape(directory)
                )
            };
            let asked = confirm_optional_download(
                s,
                &format!(
                    "Download and help distribute {what} of <b>{}</b>?",
                    crate::state::html_escape(&address)
                ),
            )
            .await;
            if asked.is_err() {
                s.state.set_optional_help_declined(&address, directory, true).await;
            }
            asked?;
        }
        s.state.set_optional_help_declined(&address, directory, false).await;
        let (num, size) = s
            .state
            .optional_help_add(&address, &directory, &title)
            .await
            .ok_or("Unknown xite")?;
        // It answers this request, so the tab that sent it; a caller with no
        // screen (the operator socket) keeps the node-wide toast.
        let message = format!(
            "You started to help distribute {}. Directory: {}",
            crate::state::html_escape(title),
            crate::state::html_escape(directory)
        );
        match s.state.dialog_conn(s.id) {
            Some(conn) => s.state.push_notification_to(conn, "done", &message, 10000),
            None => s.state.push_notification("done", &message, 10000),
        }
        Ok(json!({ "num": num, "size": size }))
    }
}

/// `optionalHelpRemove(directory, address?)` - stop helping a directory.
struct OptionalHelpRemove {
    cmd: &'static str,
}
#[async_trait]
impl WsCommand for OptionalHelpRemove {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = match arg_str(p, "address", 1) {
            Some(a) => a.to_string(),
            None => s.address()?.to_string(),
        };
        require_xite_permission(s, &address).await?;
        let directory = arg_str(p, "directory", 0).ok_or("optionalHelpRemove: directory required")?;
        if s.state.optional_help_remove(&address, &directory).await {
            Ok(Value::from("ok"))
        } else {
            Ok(json!({ "error": "Not found" }))
        }
    }
}

/// `optionalHelpList(address?)` - the directories being helped on a xite,
/// as the `{directory: title}` map optionalHelp recorded.
struct OptionalHelpList {
    cmd: &'static str,
}
#[async_trait]
impl WsCommand for OptionalHelpList {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = match arg_str(p, "address", 0) {
            Some(a) => a.to_string(),
            None => s.address()?.to_string(),
        };
        require_xite_permission(s, &address).await?;
        let map = s.state.optional_help_list(&address).await.ok_or("Unknown xite")?;
        Ok(Value::Object(map))
    }
}

/// `optionalHelpAll(value, address?)` - toggle auto-downloading every new
/// optional file on the xite.
struct OptionalHelpAll {
    cmd: &'static str,
}
#[async_trait]
impl WsCommand for OptionalHelpAll {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = match arg_str(p, "address", 1) {
            Some(a) => a.to_string(),
            None => s.address()?.to_string(),
        };
        require_xite_permission(s, &address).await?;
        let value = p
            .get("value")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if value {
            confirm_optional_download(
                s,
                &format!(
                    "Download every optional file of <b>{}</b>, now and whenever new ones \
                     are published, and help distribute them?",
                    crate::state::html_escape(&address)
                ),
            )
            .await?;
        }
        s.state.set_autodownloadoptional_checked(&address, value).await?;
        Ok(Value::from(value))
    }
}

/// Ask the user, through the bound xite's wrapper, before a non-ADMIN caller
/// starts a bulk optional download: the sidebar toggles for the same thing
/// are ADMIN-only and fileNeed honours the user's switch, so a page must not
/// turn it on silently. The body is built by the node from escaped values.
/// A dismissal or timeout changes nothing.
async fn confirm_optional_download(s: &WsSession, body: &str) -> Result<(), String> {
    if caller_has_admin(s).await {
        return Ok(());
    }
    let xite = s.address()?;
    let asker = s.state.dialog_conn(s.id);
    if s.state.confirm_to(asker, xite, body, "Help distribute").await {
        Ok(())
    } else {
        Err("Optional downloads were not changed".into())
    }
}

struct XiteSetDownloadoptional;
#[async_trait]
impl WsCommand for XiteSetDownloadoptional {
    fn name(&self) -> &'static str {
        "siteSetDownloadoptional"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let on = p
            .get("value")
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        // This grants on-demand fetching. Bulk downloading still requires
        // the separate predownload toggle or explicit one-shot action.
        s.state.set_download_optional_checked(&address, on, true).await?;
        Ok(Value::from("ok"))
    }
}

struct XiteSetAutodownloadoptional;
#[async_trait]
impl WsCommand for XiteSetAutodownloadoptional {
    fn name(&self) -> &'static str {
        "siteSetAutodownloadoptional"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        // Named form reads `value` (this used to read `owned` - a copy-paste
        // from the siteSetOwned handler - so `{value: true}` silently became
        // false); the legacy key and the positional form keep working.
        let on = p
            .get("value")
            .or_else(|| p.get("owned"))
            .or_else(|| p.as_array().and_then(|a| a.first()))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        s.state.set_autodownloadoptional_checked(&address, on).await?;
        Ok(Value::from("ok"))
    }
}

/// `dbRebuild` - verify and rebuild the xite's database from its files.
///
/// Forced: the operator asked for a rebuild because the database looks
/// wrong, and the usual cause is an installed verified index that withheld
/// children while the chain was unreachable. Reusing that index (the plain
/// rebuild) reproduces exactly the rows they are looking at; only a fresh
/// walk can bring the missing manifests back.
struct DbRebuild {
    cmd: &'static str,
}
#[async_trait]
impl WsCommand for DbRebuild {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = target_address(s, p)?;
        s.state.rebuild_xite_db_checked(&address).await?;
        Ok(Value::from("ok"))
    }
}

struct DbReload;
#[async_trait]
impl WsCommand for DbReload {
    fn name(&self) -> &'static str { "dbReload" }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = target_address(s, p)?;
        s.state.reload_xite_db_schema(&address).await?;
        Ok(Value::from("ok"))
    }
}

struct XiteDownloadOptionalPrevious;
#[async_trait]
impl WsCommand for XiteDownloadOptionalPrevious {
    fn name(&self) -> &'static str { "siteDownloadOptionalPrevious" }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = target_address(s, p)?;
        s.state.download_previous_optional(&address).await
    }
}

/// `siteFavourite`/`siteUnfavourite` - toggle the sidebar favourite star.
struct XiteFavourite {
    cmd: &'static str,
    favorite: bool,
}
#[async_trait]
impl WsCommand for XiteFavourite {
    fn name(&self) -> &'static str {
        self.cmd
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = target_address(s, p)?;
        s.state.set_favorite_checked(&address, self.favorite).await?;
        Ok(Value::from("ok"))
    }
}

/// `peerAdd(ip, port, site_address?)` or `{peer, site_address?}`.
struct PeerAdd;
#[async_trait]
impl WsCommand for PeerAdd {
    fn name(&self) -> &'static str {
        "peerAdd"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = match arg_str(p, "site_address", 2) {
            Some(a) => a.to_string(),
            None => s.address()?.to_string(),
        };
        if let Some(peer) = p.get("peer") {
            let peer = peer.as_str().ok_or("peer must be an endpoint string")?;
            s.state.add_peer_endpoint(&address, peer).await?;
            return Ok(Value::from("updated"));
        }
        let ip = arg_str(p, "ip", 0).ok_or("ip required")?;
        let port = p
            .get("port")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .ok_or("port required")?;
        let port = u16::try_from(port).map_err(|_| "port must be between 1 and 65535")?;
        s.state.add_peer_ipport(&address, ip, port).await?;
        Ok(Value::from("updated"))
    }
}

/// `serverShowdirectory(directory, address?)` - open a xite's folder (or the
/// data dir) in the OS file manager. Local, desktop-oriented.
struct ServerShowdirectory;
#[async_trait]
impl WsCommand for ServerShowdirectory {
    fn name(&self) -> &'static str {
        "serverShowdirectory"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let directory = arg_str(p, "directory", 0).unwrap_or("backup");
        let path = if directory == "backup" {
            s.state.data_dir().ok_or("no data directory")?
        } else {
            let address = match arg_str(p, "address", 1) {
                Some(a) => a.to_string(),
                None => s.address()?.to_string(),
            };
            s.state.xite_root(&address).await.ok_or_else(|| format!("Unknown xite: {address}"))?
        };
        open_path(&path).await?;
        Ok(Value::from("ok"))
    }
}

/// Request an OS file manager and report known launch/exit failures.
async fn open_path(path: &std::path::Path) -> Result<(), String> {
    if !tokio::fs::metadata(path).await.is_ok_and(|metadata| metadata.is_dir()) {
        return Err(format!("Directory does not exist: {}", path.display()));
    }
    #[cfg(target_os = "macos")]
    let program = "open";
    #[cfg(target_os = "windows")]
    let program = "explorer";
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let program = "xdg-open";
    launch_directory_opener(program, path).await
}

async fn launch_directory_opener(program: &str, path: &std::path::Path) -> Result<(), String> {
    let program = program.to_string();
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || launch_directory_opener_blocking(&program, &path))
        .await
        .map_err(|error| format!("Could not observe the file manager launch: {error}"))?
}

fn launch_directory_opener_blocking(program: &str, path: &std::path::Path) -> Result<(), String> {
    let mut child = std::process::Command::new(program).arg(path)
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped())
        .spawn().map_err(|error| format!("Could not launch the file manager: {error}"))?;
    // Some managers stay attached to their window. Observe immediate launch
    // errors, but do not wait for the user to close a successfully opened app.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait().map_err(|error| format!("Could not check file manager launch: {error}"))? {
            if status.success() { return Ok(()); }
            let output = child.wait_with_output().map_err(|error| error.to_string())?;
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(format!("The file manager could not open the directory ({}): {}", status, detail.trim().chars().take(500).collect::<String>()));
        }
        if std::time::Instant::now() >= deadline {
            // Reap it when it eventually exits, without blocking this command.
            std::thread::spawn(move || { let _ = child.wait_with_output(); });
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// `xidClearCache` - clear every xID resolution cache (the on-disk resolve
/// cache, the display-name bindings, and the chain layer's in-memory caches),
/// so the next visit to any `.epix` name re-resolves on chain.
struct XidClearCache;
#[async_trait]
impl WsCommand for XidClearCache {
    fn name(&self) -> &'static str {
        "xidClearCache"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        s.state.xid_clear_cache().await;
        Ok(Value::from("ok"))
    }
}

/// `siteblockIgnoreAddSite(xite_address)` - unblock a xite so it can be added.
struct SiteblockIgnoreAddXite;
#[async_trait]
impl WsCommand for SiteblockIgnoreAddXite {
    fn name(&self) -> &'static str {
        "siteblockIgnoreAddSite"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = arg_str(p, "site_address", 0).ok_or("site_address required")?;
        s.state.siteblock_remove_checked(address).await?;
        Ok(Value::from("ok"))
    }
}

// ---- ContentFilter: mute + siteblock lists ---------------------------------

/// Read a positional-or-named string arg from the command params. A bare
/// string parameter (`cmd("x", "value")`) stands only for the FIRST
/// positional argument (`idx == 0`), so it can never also fill a later
/// parameter such as an optional target address, key, seed or title.
fn arg_str<'a>(p: &'a Value, key: &str, idx: usize) -> Option<&'a str> {
    p.get(key)
        .or_else(|| p.as_array().and_then(|a| a.get(idx)))
        .and_then(|v| v.as_str())
        .or_else(|| if idx == 0 { p.as_str() } else { None })
}

/// The legacy `certList` row shape over the identity model: every linked
/// identity as an `xid.epix` cert, `selected` for the one this xite acts as.
async fn legacy_cert_rows(state: &AppState, address: &str) -> Vec<Value> {
    state
        .identity_rows(address)
        .await
        .into_iter()
        .map(|row| {
            json!({
                "auth_address": row["auth_address"],
                "auth_type": "xid",
                "auth_user_name": row["name"],
                "domain": epix_user::XID_CERT_DOMAIN,
                "selected": row["selected"],
            })
        })
        .collect()
}

/// `identityList` - the linked identities with this xite's selection state:
/// `{identities: [{xid, name, auth_address, directory, cert_user_id, selected,
/// default, linked_at}], selected, default, scope, unlinked}`.
struct IdentityList;
#[async_trait]
impl WsCommand for IdentityList {
    fn name(&self) -> &'static str {
        "identityList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let xite = s.address()?;
        let all = s.trusted || s.admin || s.state.xite_sees_all_identities(xite).await;
        Ok(s.state.identity_list_scoped(xite, all).await)
    }
}

/// Read the choice once for both the consent gate and the mutation. A bare
/// string is the address, and only a null or missing choice means default.
fn identity_choice(p: &Value) -> Result<Option<&str>, String> {
    let raw = p.get("auth_address")
        .or_else(|| p.as_array().and_then(|a| a.first()))
        .or_else(|| p.is_string().then_some(p));
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_str().map(Some)
            .ok_or_else(|| "identitySelect: auth_address must be a string or null".to_string()),
    }
}

fn direct_xid_name(p: &Value) -> Option<&str> {
    arg_str(p, "xid_name", 0).filter(|name| !name.is_empty())
}

/// Describe a direct request without looking up the user's identities. A
/// page cannot probe which names or addresses are held before the decision.
fn identity_choice_question(cmd: &str, p: &Value) -> Result<Option<String>, String> {
    let question = match cmd {
        "identitySelect" => match identity_choice(p)? {
            Some("") => return Ok(None), // Disconnecting confers no authority.
            Some(addr) if epix_crypt::is_valid_address(addr) => {
                format!("Let this xite act as <b>{addr}</b>?")
            }
            Some(_) => return Err("identitySelect: unknown identity".into()),
            None => "Let this xite use your default identity?".to_string(),
        },
        "identityLinkComplete" => {
            let addr = arg_str(p, "auth_address", 0)
                .filter(|addr| epix_crypt::is_valid_address(addr))
                .ok_or("identityLinkComplete: valid auth_address required")?;
            format!("Link <b>{addr}</b> and let this xite act as that identity?")
        }
        "certXid" => {
            let Some(name) = direct_xid_name(p) else { return Ok(None) };
            let name = name.trim().to_ascii_lowercase();
            let label = name.strip_suffix(".epix").unwrap_or(&name);
            if label.is_empty() || label.len() > 253
                || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err("Invalid xID name".into());
            }
            format!("Let this xite use <b>{label}.epix</b> and link it if necessary?")
        }
        _ => return Ok(None), // The normal picker asks for a choice itself.
    };
    Ok(Some(question))
}

async fn confirm_identity_choice(s: &WsSession, cmd: &str, p: &Value) -> Result<(), String> {
    let xite = s.address()?;
    // The identity manager, Mail and ADMIN pages already act across identities.
    if s.state.xite_sees_all_identities(xite).await {
        return Ok(());
    }
    let Some(question) = identity_choice_question(cmd, p)? else { return Ok(()) };
    let asker = s.state.dialog_conn(s.id)
        .filter(|_| s.wrapper)
        .ok_or("Changing identity requires the xite's wrapper")?;
    if s.state.confirm_to(Some(asker), xite, &question, "Use identity").await {
        Ok(())
    } else {
        Err("Identity change cancelled".into())
    }
}

/// `identitySelect {auth_address}` - choose an identity for this xite, browse
/// anonymously with `""`, or use `null` to inherit the node-wide default.
struct IdentitySelect;
#[async_trait]
impl WsCommand for IdentitySelect {
    fn name(&self) -> &'static str {
        "identitySelect"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let changed = s.state.identity_select(s.address()?, identity_choice(p)?).await?;
        Ok(Value::from(if changed { "ok" } else { "Not changed" }))
    }
}

/// `identitySetDefault {auth_address}` - the node-wide default identity every
/// xite without an override acts as; `""` clears it. Admin.
struct IdentitySetDefault;
#[async_trait]
impl WsCommand for IdentitySetDefault {
    fn name(&self) -> &'static str {
        "identitySetDefault"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let addr = arg_str(p, "auth_address", 0).unwrap_or("");
        let choice = (!addr.is_empty()).then_some(addr);
        let changed = s.state.identity_set_default(choice).await?;
        Ok(Value::from(if changed { "ok" } else { "Not changed" }))
    }
}

/// `identityLinkStart` - pick (or mint) a spare identity address and return
/// `{auth_address, url}`: the xID xite URL that links it on chain and comes
/// back to this xite. The node completes the link itself when the xID xite's
/// poll (`xidInvalidateCache`) confirms the transaction.
struct IdentityLinkStart;
#[async_trait]
impl WsCommand for IdentityLinkStart {
    fn name(&self) -> &'static str {
        "identityLinkStart"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let (auth_address, url) = s.state.identity_link_start(&address).await?;
        Ok(json!({ "auth_address": auth_address, "url": url }))
    }
}

/// `identityLinkProof {auth_address, chain_id, name, tld, owner}` - the
/// identity's signature over the chain's link statement, which `linkIdentity`
/// carries from EpixChain v0.7.6 on: `{auth_address, signature}` (base64).
/// It lets `owner` link this identity to `name.tld`, so only the xID xite
/// (which sends the link), the admin socket and ADMIN pages may ask, and a
/// read-only gateway refuses it ([`WRITE_COMMANDS`]): there the identities are
/// the operator's, not the visitor's.
struct IdentityLinkProof;
#[async_trait]
impl WsCommand for IdentityLinkProof {
    fn name(&self) -> &'static str {
        "identityLinkProof"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let allowed = s.trusted
            || s.admin
            || match s.xite.as_deref() {
                Some(xite) => {
                    xite == crate::state::XID_XITE_ADDRESS || s.state.xite_has_admin(xite).await
                }
                None => false,
            };
        if !allowed {
            return Err("identityLinkProof: only the xID xite may ask for a link proof".into());
        }
        let field = |key: &str| {
            p.get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("identityLinkProof: {key} required"))
        };
        let auth_address = field("auth_address")?.to_lowercase();
        let chain_id = field("chain_id")?;
        let name = field("name")?.to_lowercase();
        let tld = field("tld")?.to_lowercase();
        let owner = field("owner")?.to_lowercase();
        let signature = s
            .state
            .identity_link_proof(&auth_address, chain_id, &name, &tld, &owner)
            .await?;
        Ok(json!({ "auth_address": auth_address, "signature": signature }))
    }
}

/// `identityLinkComplete {auth_address, name?}` - record a linked identity
/// once the chain lists `auth_address` as active for `name` (reverse-resolved
/// when omitted), and select it for this xite. Returns `{xid, auth_address,
/// cert_user_id, added}` or `{error: "identity_not_linked", auth_address}`.
struct IdentityLinkComplete;
#[async_trait]
impl WsCommand for IdentityLinkComplete {
    fn name(&self) -> &'static str {
        "identityLinkComplete"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let auth_address = arg_str(p, "auth_address", 0)
            .ok_or("identityLinkComplete: auth_address required")?;
        // A bare string is the auth_address alone, never also the name.
        let name = arg_str(p, "name", 1).filter(|n| !n.is_empty());
        let asker = s.state.dialog_conn(s.id);
        s.state
            .identity_link_complete(auth_address, name, Some(&address), asker)
            .await
    }
}

/// `identityRemove {auth_address}` - forget a linked identity. Its key stays
/// in users.json and content it published stays valid. Admin.
struct IdentityRemove;
#[async_trait]
impl WsCommand for IdentityRemove {
    fn name(&self) -> &'static str {
        "identityRemove"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let auth_address =
            arg_str(p, "auth_address", 0).ok_or("identityRemove: auth_address required")?;
        let removed = s.state.identity_remove(auth_address).await;
        Ok(Value::from(if removed { "ok" } else { "Not changed" }))
    }
}

/// `identityDiscover` - every xID name the chain links to one of the user's
/// addresses: `[{name, tld, auth_address, active, held_locally}]`.
struct IdentityDiscover;
#[async_trait]
impl WsCommand for IdentityDiscover {
    fn name(&self) -> &'static str {
        "identityDiscover"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(json!(s.state.identity_discover(&[]).await))
    }
}

/// `xidInvalidateCache {peer_address|address}` - drop the cached reverse
/// lookup for one address so the next `xidResolve` asks the chain. The xID
/// xite polls this right after its linking transaction; when the address is
/// the link this node started, the node completes the link in the background.
struct XidInvalidateCache;
#[async_trait]
impl WsCommand for XidInvalidateCache {
    fn name(&self) -> &'static str {
        "xidInvalidateCache"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = xid_param(p, "address").ok_or("xidInvalidateCache: address required")?;
        s.state.xid_invalidate_cache(address).await;
        Ok(Value::from("ok"))
    }
}

/// `certAdd` - provider-issued certs are gone; identities are linked xIDs.
struct CertAdd;
#[async_trait]
impl WsCommand for CertAdd {
    fn name(&self) -> &'static str {
        "certAdd"
    }
    async fn handle(&self, _s: &WsSession, _p: &Value) -> Result<Value, String> {
        Err("certAdd is not supported: link an xID identity instead (identityLinkComplete)".into())
    }
}

/// `certSelect {accepted_domains?, accept_any?}` - legacy picker entry: when
/// xID identities are acceptable, opens the account picker and waits for the
/// choice; returns the legacy cert rows either way.
struct CertSelect;
#[async_trait]
impl WsCommand for CertSelect {
    fn name(&self) -> &'static str {
        "certSelect"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let accepted: Vec<String> = p
            .get("accepted_domains")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let accept_any = p.get("accept_any").and_then(|v| v.as_bool()).unwrap_or(accepted.is_empty());
        if accept_any || accepted.iter().any(|d| d == epix_user::XID_CERT_DOMAIN) {
            let asker = s.state.dialog_conn(s.id);
            let _ = s.state.cert_xid(&address, None, asker).await?;
        }
        Ok(json!(legacy_cert_rows(&s.state, &address).await))
    }
}

/// `certSet {domain}` - legacy: `""` browses this xite anonymously (the
/// sidebar's disconnect button), anything else inherits the default identity
/// again. Per-xite now, not global. Admin.
struct CertSet;
#[async_trait]
impl WsCommand for CertSet {
    fn name(&self) -> &'static str {
        "certSet"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let domain = arg_str(p, "domain", 0).unwrap_or("");
        let address = s.address()?.to_string();
        let choice = if domain.is_empty() { Some("") } else { None };
        s.state.identity_select(&address, choice).await?;
        Ok(Value::from("ok"))
    }
}

/// `certXid` - the xID identity flow (EpixNet's `actionCertXid`). With no
/// name, shows the account picker (held identities, names the chain links to
/// the user's addresses, and a "New" link) and acts on the choice; with a
/// name, selects or links that identity directly.
struct CertXid;
#[async_trait]
impl WsCommand for CertXid {
    fn name(&self) -> &'static str {
        "certXid"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        // Optional direct name: positional `[name]` or `{xid_name}`.
        let xid_name = direct_xid_name(p);
        let asker = s.state.dialog_conn(s.id);
        s.state.cert_xid(&address, xid_name, asker).await
    }
}

/// `certList` - legacy: the linked identities as `xid.epix` cert rows with
/// which is selected for this xite. Admin.
struct CertList;
#[async_trait]
impl WsCommand for CertList {
    fn name(&self) -> &'static str {
        "certList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        Ok(json!(legacy_cert_rows(&s.state, &address).await))
    }
}

/// `bigfileUploadInit {inner_path, size}` - start a Bigfile upload; returns the
/// POST URL, piece size, and the file's path relative to content.json. The
/// browser then POSTs the bytes to that URL.
struct BigfileUploadInit;
#[async_trait]
impl WsCommand for BigfileUploadInit {
    fn name(&self) -> &'static str {
        "bigfileUploadInit"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        let inner_path = arg_str(p, "inner_path", 0).ok_or("bigfileUploadInit: inner_path required")?;
        let size = p
            .get("size")
            .or_else(|| p.as_array().and_then(|a| a.get(1)))
            .and_then(|v| v.as_u64())
            .ok_or("bigfileUploadInit: size required")?;
        let (nonce, piece_size, file_relative_path) =
            s.state.bigfile_upload_init(&address, inner_path, size).await?;
        Ok(json!({
            "url": format!("/EpixNet-Internal/BigfileUpload?upload_nonce={nonce}"),
            "piece_size": piece_size,
            "inner_path": inner_path,
            "file_relative_path": file_relative_path,
        }))
    }
}

/// `siteSetAutodownloadBigfileLimit {limit}` - the max big-file size (MB) to
/// auto-download; persisted with this xite's settings. Zero is unlimited. Admin.
struct XiteSetAutodownloadBigfileLimit;
#[async_trait]
impl WsCommand for XiteSetAutodownloadBigfileLimit {
    fn name(&self) -> &'static str {
        "siteSetAutodownloadBigfileLimit"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let raw = p.get("limit")
            .or_else(|| p.as_array().and_then(|a| a.first())).unwrap_or(p);
        let limit = raw.as_i64().or_else(|| raw.as_str().and_then(|s| s.trim().parse().ok()))
            .ok_or("Automatic file limit must be a whole number of MB")?;
        let address = s.address()?.to_string();
        s.state.set_optional_file_limit(&address, limit).await?;
        Ok(Value::from("ok"))
    }
}

/// `dirList {inner_path, stats?}` - list a directory's entries. With `stats`,
/// returns `[{name, is_dir, size}]`; otherwise just the names. Alias-/cors-/
/// merger-aware via resolve_target.
struct DirList;
#[async_trait]
impl WsCommand for DirList {
    fn name(&self) -> &'static str {
        "dirList"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = arg_str(p, "inner_path", 0).unwrap_or("");
        let stats = p.get("stats").and_then(|v| v.as_bool()).unwrap_or(false);
        let (address, inner) = s.resolve_target(inner_path).await?;
        let entries = s.state.list_dir(&address, &inner).await.ok_or("dir not found")?;
        if stats {
            Ok(Value::Array(entries))
        } else {
            // Names only.
            Ok(Value::Array(
                entries.iter().filter_map(|e| e.get("name").cloned()).collect(),
            ))
        }
    }
}

/// `fileList {inner_path}` - recursively list every file under a directory as
/// inner paths.
struct FileList;
#[async_trait]
impl WsCommand for FileList {
    fn name(&self) -> &'static str {
        "fileList"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let inner_path = arg_str(p, "inner_path", 0).unwrap_or("");
        let (address, inner) = s.resolve_target(inner_path).await?;
        let files = s.state.walk_files(&address, &inner).await.ok_or("dir not found")?;
        Ok(json!(files))
    }
}

/// `siteReload {inner_path?}` - re-check the xite for a newer content.json and
/// download changes (EpixNet reloads content + downloads). Admin.
struct XiteReload;
#[async_trait]
impl WsCommand for XiteReload {
    fn name(&self) -> &'static str {
        "siteReload"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let address = s.address()?.to_string();
        s.state.resync_xite(&address).await?;
        s.state.push_xite_info(&address).await;
        Ok(Value::from("ok"))
    }
}

/// `siteBadFiles` - inner paths still missing/failed for this xite.
struct XiteBadFiles;
#[async_trait]
impl WsCommand for XiteBadFiles {
    fn name(&self) -> &'static str {
        "siteBadFiles"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(json!(s.state.bad_files(s.address()?).await))
    }
}

/// `getTrackers` - the trackers this node announces to (AnnounceShare's shared
/// set), as address strings.
struct GetTrackers;
#[async_trait]
impl WsCommand for GetTrackers {
    fn name(&self) -> &'static str {
        "getTrackers"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        let mut trackers: Vec<String> =
            s.state.shared_trackers().await.iter().map(|t| t.to_string()).collect();
        for t in s.state.extra_trackers().await {
            let t = t.to_string();
            if !trackers.contains(&t) {
                trackers.push(t);
            }
        }
        Ok(json!(trackers))
    }
}

/// Whether the caller may change node-wide state without the user's
/// confirmation: the operator socket, a session rebound through `as` by an
/// ADMIN xite, or a bound xite that holds ADMIN.
async fn caller_has_admin(s: &WsSession) -> bool {
    s.trusted
        || s.admin
        || match s.xite.as_deref() {
            Some(address) => s.state.xite_has_admin(address).await,
            None => false,
        }
}

/// Ask the user before a page creates a new xite with `siteClone` (no
/// `target_address`): the clone is a xite this node then owns, serves and
/// keeps a signing key for, so a page must not mint them silently, as
/// EpixNet's Site.clone asked too. The wrapper's own ids,
/// the operator and ADMIN xites (the dashboard) are not asked; the caller
/// checks that. A source the node does not serve answers nothing in the
/// handler, so it is not asked about either. A dismissal or timeout creates
/// nothing.
async fn confirm_new_clone(s: &WsSession, p: &Value) -> Result<(), String> {
    let Some(source) = p
        .get("address")
        .or_else(|| p.as_array().and_then(|a| a.first()))
        .and_then(|v| v.as_str())
    else {
        return Ok(());
    };
    if !s.state.has_any_alias(source).await {
        return Ok(());
    }
    // New xites are disabled on this node: the handler refuses the clone, so
    // the user is not asked about one that cannot happen.
    if s.state.no_new_xites().await {
        return Ok(());
    }
    let root = p
        .get("root_inner_path")
        .or_else(|| p.as_array().and_then(|a| a.get(1)))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let part = if root.is_empty() {
        String::new()
    } else {
        format!(" (<b>{}</b>)", crate::state::html_escape(root))
    };
    let body = format!(
        "Create a new xite of your own from <b>{}</b>{part}? This node will serve it \
         and keep its signing key.",
        crate::state::html_escape(source)
    );
    let xite = s.address()?;
    let asker = s.state.dialog_conn(s.id);
    if s.state.confirm_to(asker, xite, &body, "Create xite").await {
        Ok(())
    } else {
        Err("No xite was created".into())
    }
}

/// Ask the user, through the bound xite's wrapper, before a non-ADMIN caller
/// changes the node-wide mute list (EpixNet's ContentFilter asked too). A
/// dismissal or timeout changes nothing.
async fn confirm_mute_change(s: &WsSession, body: &str, button: &str) -> Result<(), String> {
    if caller_has_admin(s).await {
        return Ok(());
    }
    let xite = s.address()?;
    let asker = s.state.dialog_conn(s.id);
    if s.state.confirm_to(asker, xite, body, button).await {
        Ok(())
    } else {
        Err("The mute list was not changed".into())
    }
}

struct MuteAdd;
#[async_trait]
impl WsCommand for MuteAdd {
    fn name(&self) -> &'static str {
        "muteAdd"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let auth = arg_str(p, "auth_address", 0).ok_or("muteAdd: auth_address required")?;
        let cert = arg_str(p, "cert_user_id", 1).unwrap_or("");
        let reason = arg_str(p, "reason", 2).unwrap_or("");
        let who = if cert.is_empty() { auth } else { cert };
        let body = format!(
            "Remove all content from <b>{}</b>?",
            crate::state::html_escape(who)
        );
        confirm_mute_change(s, &body, "Mute").await?;
        s.state.mute_add(auth, cert, reason).await;
        Ok(Value::from("ok"))
    }
}

struct MuteRemove;
#[async_trait]
impl WsCommand for MuteRemove {
    fn name(&self) -> &'static str {
        "muteRemove"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let auth = arg_str(p, "auth_address", 0).ok_or("muteRemove: auth_address required")?;
        let cert = s.state.mute_list().await[auth]["cert_user_id"]
            .as_str()
            .filter(|c| !c.is_empty())
            .unwrap_or(auth)
            .to_string();
        let body = format!("Unmute <b>{}</b>?", crate::state::html_escape(&cert));
        confirm_mute_change(s, &body, "Unmute").await?;
        s.state.mute_remove(auth).await;
        Ok(Value::from("ok"))
    }
}

struct MuteList;
#[async_trait]
impl WsCommand for MuteList {
    fn name(&self) -> &'static str {
        "muteList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(s.state.mute_list().await)
    }
}

struct SiteblockAdd;
#[async_trait]
impl WsCommand for SiteblockAdd {
    fn name(&self) -> &'static str {
        "siteblockAdd"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let xite = arg_str(p, "site_address", 0).ok_or("siteblockAdd: site_address required")?;
        let xite = require_address(xite)?;
        let reason = arg_str(p, "reason", 1).unwrap_or("");
        // A held xite is paused with the block; the user is then asked
        // whether to delete its files too. The operator
        // socket has no screen and keeps the paused files.
        let paused = s.state.siteblock_add_checked(&xite, reason).await?;
        if let Ok(bound) = s.address() {
            let asker = s.state.dialog_conn(s.id);
            for held in paused {
                let body = format!(
                    "<b>{}</b> is blocked and paused: this node no longer serves, updates or \
                     shares it. Also delete its files from this computer?",
                    crate::state::html_escape(&held)
                );
                if s.state.confirm_to(asker, bound, &body, "Delete files").await {
                    s.state.try_remove_xite_from(&held, s.id).await?;
                }
            }
        }
        Ok(Value::from("ok"))
    }
}

struct SiteblockRemove;
#[async_trait]
impl WsCommand for SiteblockRemove {
    fn name(&self) -> &'static str {
        "siteblockRemove"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let xite = arg_str(p, "site_address", 0).ok_or("siteblockRemove: site_address required")?;
        let xite = require_address(xite)?;
        s.state.siteblock_remove_checked(&xite).await?;
        Ok(Value::from("ok"))
    }
}

struct SiteblockList;
#[async_trait]
impl WsCommand for SiteblockList {
    fn name(&self) -> &'static str {
        "siteblockList"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(s.state.siteblock_list().await)
    }
}

struct SiteblockGet;
#[async_trait]
impl WsCommand for SiteblockGet {
    fn name(&self) -> &'static str {
        "siteblockGet"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let xite = arg_str(p, "site_address", 0).ok_or("siteblockGet: site_address required")?;
        Ok(s.state.siteblock_get(xite).await)
    }
}

/// Reject SQL that could break out of a single SELECT (matches EpixNet's
/// `is_safe_feed_sql`): no statement terminators/comments, no mutation/admin
/// keywords in statement position.
fn is_safe_feed_sql(sql: &str) -> bool {
    if sql.is_empty()
        || sql.contains(';')
        || sql.contains("--")
        || sql.contains("/*")
        || sql.contains("*/")
        || sql.contains('\0')
    {
        return false;
    }
    const FORBIDDEN: &[&str] = &[
        "insert", "update", "delete", "drop", "attach", "detach", "pragma", "begin", "commit",
        "rollback", "create", "alter", "vacuum", "reindex",
    ];
    let lower = sql.to_lowercase();
    for tok in lower.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if FORBIDDEN.contains(&tok) {
            return false;
        }
    }
    true
}

/// A command that always returns a fixed value (for stubs the xite tolerates).
fn simple(name: &'static str, value: Value) -> SimpleCommand {
    SimpleCommand { name, value }
}

struct SimpleCommand {
    name: &'static str,
    value: Value,
}

#[async_trait]
impl WsCommand for SimpleCommand {
    fn name(&self) -> &'static str {
        self.name
    }
    async fn handle(&self, _s: &WsSession, _p: &Value) -> Result<Value, String> {
        Ok(self.value.clone())
    }
}

#[cfg(test)]
#[path = "command/tests/peer_add.rs"]
mod peer_add_tests;

#[cfg(test)]
#[path = "command/tests/file_write_sign.rs"]
mod file_write_sign_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::XiteEntry;
    use epix_xite::XiteStorage;

    #[tokio::test]
    async fn connection_status_is_a_wrapper_read_and_ignores_client_values() {
        let state = AppState::new("test");
        let commands = CommandRegistry::with_defaults();
        let page = WsSession::new(state.clone(), Some("unregistered.epix".into()));
        let name = "connectionStatus";
        let params = json!({ "address": crate::state::DASHBOARD_XITE_ADDRESS, "connected": true });
        assert!(commands.dispatch(&page, name, &params, WRAPPER_ID_BASE).await.is_err());
        assert!(GATEWAY_READ_COMMANDS.contains(&name));
        let wrapper = WsSession::new_wrapper(state, page.xite.clone());
        assert_eq!(
            commands.dispatch(&wrapper, name, &params, WRAPPER_ID_BASE).await.unwrap(),
            json!({ "connected": false })
        );
    }

    #[tokio::test]
    async fn wrapper_nonce_command_issues_fresh_one_time_tokens() {
        let state = AppState::new("test");
        // Only the wrapper chrome (a wrapper socket with an elevated id) may
        // ask for recovery nonces; a page-level socket is refused.
        let session = WsSession::new_wrapper(state.clone(), Some(crate::state::DASHBOARD_XITE_ADDRESS.into()));
        let commands = CommandRegistry::with_defaults();
        let mut issued = Vec::new();
        for _ in 0..2 {
            let response = commands.dispatch(&session, "serverGetWrapperNonce", &json!([]), WRAPPER_ID_BASE)
                .await.unwrap();
            assert_eq!(response.as_object().unwrap().len(), 1, "preserve the object response contract");
            let nonce = response["wrapper_nonce"].as_str().unwrap();
            assert!(!nonce.is_empty() && nonce.bytes().all(|c| c.is_ascii_alphanumeric()));
            assert!(state.consume_wrapper_nonce(nonce), "the recovered inner request must accept the token");
            assert!(!state.consume_wrapper_nonce(nonce), "tokens must be single use");
            issued.push(nonce.to_owned());
        }
        assert_ne!(issued[0], issued[1]);
    }

    #[tokio::test]
    async fn clone_retry_command_targets_only_the_requested_xite() {
        struct Recorder(tokio::sync::mpsc::UnboundedSender<String>);
        #[async_trait::async_trait]
        impl crate::state::OnDemandResolver for Recorder {
            async fn ensure(&self, host: &str) -> Result<(), String> {
                let _ = self.0.send(host.to_string());
                Err("offline seeder".into())
            }
            async fn resolve(&self, host: &str) -> Option<crate::state::ResolvedHost> {
                Some(crate::state::ResolvedHost { address: host.to_string(), verified: true })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let target = crate::state::DASHBOARD_XITE_ADDRESS;
        let other = crate::state::XID_XITE_ADDRESS;
        for address in [target, other] {
            state.add_xite(address, XiteEntry {
                storage: XiteStorage::new(dir.path().join(address)), content: None,
            }).await;
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        state.set_on_demand(Arc::new(Recorder(tx))).await;
        let session = WsSession::new(state.clone(), Some(target.into()));
        assert_eq!(NetworkRetry.handle(&session, &json!({"address":target})).await.unwrap(), "ok");
        tokio::task::yield_now().await;
        let mut attempted = vec![];
        while let Ok(address) = rx.try_recv() { attempted.push(address); }
        assert_eq!(attempted, vec![target.to_string()]);
    }

    #[tokio::test]
    async fn clone_retry_global_command_requires_wrapper_or_admin_authority() {
        let state = AppState::new("test");
        let session = WsSession::new(state, Some(crate::state::DASHBOARD_XITE_ADDRESS.into()));
        let commands = CommandRegistry::with_defaults();
        let result = commands.dispatch(&session, "networkRetry", &Value::Null, 1).await;
        assert!(result.is_err(), "an unprivileged page cannot wake every other download");
        // An elevated id on a page-level socket (one opened without the
        // wrapper_key) is just a number the client chose.
        assert!(commands.dispatch(&session, "networkRetry", &Value::Null, WRAPPER_ID_BASE).await.is_err());
        let wrapper = WsSession::new_wrapper(session.state.clone(), session.xite.clone());
        assert_eq!(commands.dispatch(&wrapper, "networkRetry", &Value::Null, WRAPPER_ID_BASE)
            .await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn clone_retry_gateway_admin_address_cannot_target_another_xite() {
        let state = AppState::new("test");
        let dir = tempfile::tempdir().unwrap();
        let dashboard = crate::state::DASHBOARD_XITE_ADDRESS;
        let other = crate::state::XID_XITE_ADDRESS;
        for address in [dashboard, other] {
            state.add_xite(address, XiteEntry {
                storage: XiteStorage::new(dir.path().join(address)), content: None,
            }).await;
        }
        state.add_permission(dashboard, "ADMIN").await;
        state.config_set("ui_restrict", json!(true)).await;
        let session = WsSession::new(state.clone(), Some(dashboard.into()));
        let result = CommandRegistry::with_defaults().dispatch(&session, "networkRetry",
            &json!({"address":other}), WRAPPER_ID_BASE).await;
        assert!(result.is_err(), "a public gateway visitor cannot inherit dashboard ADMIN authority");
    }

    #[tokio::test]
    async fn clone_retry_command_rejects_an_unrelated_xite() {
        let state = AppState::new("test");
        let session = WsSession::new(state, Some(crate::state::DASHBOARD_XITE_ADDRESS.into()));
        let result = NetworkRetry.handle(&session,
            &json!({"address":crate::state::XID_XITE_ADDRESS})).await;
        assert!(result.is_err(), "an unprivileged page cannot wake a different xite");
    }

    /// The admin socket rejects a command `has()` does not know, so an operator
    /// typo is reported instead of dispatching to `null`. `as` is the one live
    /// command handled inside `dispatch` rather than through the registry, so
    /// that guard has to except it by name - this pins the coupling.
    #[test]
    fn registry_knows_its_commands_and_as_is_not_one_of_them() {
        let r = CommandRegistry::with_defaults();
        assert!(r.has("siteInfo"));
        assert!(r.has("feedSegmentSearch"));
        assert!(!r.has("notARealCommand"));
        assert!(!r.has("as"), "`as` is dispatched specially; the admin guard must except it");
    }

    /// The term-count cap alone is vacuous for the single-string form (one
    /// element however long), and `segment_search` tokenizes each string into a
    /// query token per word. The byte bound is what actually holds the query
    /// down, so both caps are pinned here.
    #[test]
    fn feed_search_terms_holds_count_and_byte_caps() {
        assert_eq!(feed_search_terms(&json!("hello world")).unwrap(), vec!["hello world"]);
        let two = feed_search_terms(&json!(["hello", "world"])).unwrap();
        assert_eq!(two, vec!["hello", "world"]);

        let many: Vec<String> =
            (0..=FEED_SEARCH_MAX_TERMS).map(|i| format!("term{i}")).collect();
        let err = feed_search_terms(&json!(many)).unwrap_err();
        assert!(err.contains("too many terms"), "{err}");

        // One huge string: the count cap sees a single element, the byte cap
        // rejects it.
        let huge = "word ".repeat(FEED_SEARCH_MAX_TERM_BYTES);
        let err = feed_search_terms(&json!(huge.as_str())).unwrap_err();
        assert!(err.contains("term too long"), "{err}");
        let err = feed_search_terms(&json!([huge.as_str()])).unwrap_err();
        assert!(err.contains("term too long"), "{err}");

        let err = feed_search_terms(&json!(7)).unwrap_err();
        assert!(err.contains("must be a string or array"), "{err}");
    }

    /// An absent `feedItemQuery` limit used to mean "every live record attached
    /// to the target"; it now clamps to the cap, and so does an oversized one.
    #[test]
    fn feed_item_limit_defaults_and_clamps() {
        assert_eq!(feed_item_limit(None), FEED_ITEM_MAX_RECORDS);
        assert_eq!(feed_item_limit(Some(&json!(10))), 10);
        assert_eq!(feed_item_limit(Some(&json!(1_000_000))), FEED_ITEM_MAX_RECORDS);
        assert_eq!(feed_item_limit(Some(&json!("all"))), FEED_ITEM_MAX_RECORDS);
    }

    /// The dashboard's Files tab contracts: optionalFilePin/Unpin take
    /// `[inner_paths_ARRAY, address]` (bulk, cross-xite, gated like
    /// optionalFileList), optionalFileDelete honors a positional address,
    /// and the old single-string session-bound shapes keep working.
    #[tokio::test]
    async fn optional_pin_unpin_delete_accept_arrays_and_cross_xite_address() {
        use tempfile::tempdir;
        let dash_dir = tempdir().unwrap();
        let files_dir = tempdir().unwrap();
        let state = AppState::new("test");
        let storage = XiteStorage::new(files_dir.path());
        storage.write("a.bin", b"aaaa").unwrap();
        let target_key = epix_crypt::new_seed();
        let target = &epix_crypt::privatekey_to_address(&target_key).unwrap();
        let mut content = json!({
            "address": target, "modified": 1.0, "files": {},
            "files_optional": {
                "a.bin": { "size": 4, "sha512": XiteStorage::hash_bytes(b"aaaa") },
                "b.bin": { "size": 4, "sha512": XiteStorage::hash_bytes(b"bbbb") },
            },
        });
        epix_content::sign(&mut content, &target_key).unwrap();
        storage
            .write("content.json", &serde_json::to_vec(&content).unwrap())
            .unwrap();
        state.add_xite(target, XiteEntry { storage, content: Some(content) }).await;
        // The dashboard runs on an ADMIN xite.
        state
            .add_xite(
                "1dash",
                XiteEntry {
                    storage: XiteStorage::new(dash_dir.path()),
                    content: Some(json!({ "address": "1dash", "files": {} })),
                },
            )
            .await;
        state.add_permission("1dash", "ADMIN").await;
        let session = WsSession::new(state.clone(), Some("1dash".into()));

        // Bulk pin on another xite: [paths_array, address].
        OptionalFilePin { pin: true }
            .handle(&session, &json!([["a.bin", "b.bin"], target]))
            .await
            .unwrap();
        let list = state.optional_file_list(target, "all", "", 0).await.unwrap();
        assert!(list.iter().all(|f| f["is_pinned"] == true), "both pinned in one call");

        // Bulk unpin mirrors it.
        OptionalFilePin { pin: false }
            .handle(&session, &json!([["a.bin", "b.bin"], target]))
            .await
            .unwrap();
        let list = state.optional_file_list(target, "all", "", 0).await.unwrap();
        assert!(list.iter().all(|f| f["is_pinned"] == false));

        // Old shape: single string, no address = the session's own xite.
        let own = WsSession::new(state.clone(), Some(target.into()));
        OptionalFilePin { pin: true }.handle(&own, &json!(["a.bin"])).await.unwrap();
        let list = state.optional_file_list(target, "all", "", 0).await.unwrap();
        let a = list.iter().find(|f| f["inner_path"] == "a.bin").unwrap();
        assert_eq!(a["is_pinned"], true);

        // A non-admin bystander xite cannot touch another xite's pins/files.
        let outsider = WsSession::new(state.clone(), Some("1random".into()));
        let err = OptionalFilePin { pin: true }
            .handle(&outsider, &json!([["a.bin"], target]))
            .await
            .unwrap_err();
        assert_eq!(err, "Forbidden");
        let err = OptionalFileDelete
            .handle(&outsider, &json!(["a.bin", target]))
            .await
            .unwrap_err();
        assert_eq!(err, "Forbidden");

        // The Files search: `address: "all"` honors filter_inner_path and
        // tags each row with its xite.
        let rows = OptionalFileList
            .handle(
                &session,
                &json!({ "address": "all", "filter": "downloaded", "filter_inner_path": "%A%" }),
            )
            .await
            .unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 1, "only the downloaded a.bin matches");
        assert_eq!(rows[0]["inner_path"], "a.bin");
        assert_eq!(rows[0]["address"].as_str(), Some(target.as_str()));

        // optionalFileDelete honors the positional address with the same gate.
        OptionalFileDelete.handle(&session, &json!(["a.bin", target])).await.unwrap();
        let list = state.optional_file_list(target, "downloaded", "", 0).await.unwrap();
        assert!(list.is_empty(), "the downloaded copy is gone");
    }

    #[tokio::test]
    async fn aes_decrypt_handles_single_and_batch_forms() {
        let state = AppState::new("test");
        let session = WsSession::new(state, Some("1site".into()));
        let iv = [7u8; 16];
        let key1 = [1u8; 32];
        let key2 = [2u8; 32];
        let ct1 = epix_crypt::ecies::aes_encrypt(b"hello", &key1, &iv).unwrap();
        let ct2 = epix_crypt::ecies::aes_encrypt(b"world", &key2, &iv).unwrap();

        // Single form: [iv, ct, key].
        let single = AesDecrypt
            .handle(&session, &json!([b64_encode(&iv), b64_encode(&ct1), b64_encode(&key1)]))
            .await
            .unwrap();
        assert_eq!(single, json!("hello"));

        // Batch form: two ciphertexts, two candidate keys; each finds its key.
        let batch = AesDecrypt
            .handle(
                &session,
                &json!([
                    [[b64_encode(&iv), b64_encode(&ct1)], [b64_encode(&iv), b64_encode(&ct2)]],
                    [b64_encode(&key1), b64_encode(&key2)]
                ]),
            )
            .await
            .unwrap();
        assert_eq!(batch, json!(["hello", "world"]));
    }

    #[tokio::test]
    async fn vrf_derive_random_wires_through_the_command() {
        let state = AppState::new("test");
        let session = WsSession::new(state, Some("1site".into()));
        let out = VrfDeriveRandom
            .handle(&session, &json!(["deadbeef", "myseed", 3]))
            .await
            .unwrap();
        // Returns `count` deterministic values, matching the pure derivation.
        let arr = out.as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(out, json!(epix_chain::derive_random("deadbeef", "myseed", 3)));
    }

    /// Any page may send `vrfDeriveRandom`, so its `count` is
    /// bounded before anything is allocated. Unbounded, a count of 10^12 asks
    /// for a 24 TB vector and the allocation failure aborts the whole node.
    #[tokio::test]
    async fn vrf_derive_random_count_is_bounded() {
        let state = AppState::new("test");
        let session = WsSession::new(state, Some("1site".into()));
        let registry = CommandRegistry::with_defaults();
        // Just over the bound: refused (checked first, so the unfixed node
        // fails here instead of attempting the huge count below).
        let over = registry
            .dispatch(&session, "vrfDeriveRandom", &json!(["deadbeef", "s", 10_001]), 1)
            .await;
        assert!(over.is_err(), "count 10001 answered: {} values", over.map(|v| v.as_array().map_or(0, Vec::len)).unwrap_or(0));
        let huge = registry
            .dispatch(&session, "vrfDeriveRandom", &json!(["deadbeef", "s", 1_000_000_000_000u64]), 2)
            .await
            .unwrap_err();
        assert!(huge.contains("count"), "{huge}");
        // Up to the bound still answers in full.
        let most = registry
            .dispatch(&session, "vrfDeriveRandom", &json!(["deadbeef", "s", 10_000]), 3)
            .await
            .unwrap();
        assert_eq!(most.as_array().unwrap().len(), 10_000);
    }

    #[tokio::test]
    async fn native_xite_requires_a_hybrid_ownership_proof() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let (address, _) = state.create_xite().await.unwrap();
        let session = WsSession::new_trusted(state, Some(address));
        let err = SiteSignMessage.handle(&session, &json!(["challenge"])).await.unwrap_err();
        assert!(err.contains("siteSignHybridMessage"), "{err}");
    }

    #[tokio::test]
    async fn ecdsa_sign_then_verify_roundtrips() {
        let state = AppState::new("test");
        let session = WsSession::new(state.clone(), Some("1site".into()));
        // No identity: nothing signs (browsing is anonymous).
        let err = EcdsaSign.handle(&session, &json!(["a message"])).await.unwrap_err();
        assert_eq!(err, epix_user::XID_REQUIRED);
        // With an identity, the signature verifies against its address - the
        // same key that signs the user's content, not the derived xite key.
        let addr = state.test_link_identity("alice").await;
        let sig = EcdsaSign.handle(&session, &json!(["a message"])).await.unwrap();
        let sig = sig.as_str().unwrap();
        assert_eq!(session.state.user_auth_address("1site").await.unwrap(), addr);
        assert!(epix_crypt::verify("a message", &addr, sig));
    }

    #[tokio::test]
    async fn server_info_reflects_upnp_port_status() {
        let state = AppState::new("test");
        let session = WsSession::new(state.clone(), Some("1site".into()));

        // Closed by default: port_opened false, ip_external false, port 0.
        let info = ServerInfo.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(info["port_opened"], false);
        assert_eq!(info["ip_external"], false);
        assert_eq!(info["fileserver_port"], 0);

        // The bound seeding port is reported.
        state.set_fileserver_port(26552).await;
        let info = ServerInfo.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(info["fileserver_port"], 26552);

        // Once UPnP opens the port, serverInfo shows it + the external IP string.
        state.set_port_status(true, Some("203.0.113.7".into())).await;
        let info = ServerInfo.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(info["port_opened"], true);
        assert_eq!(info["ip_external"], "203.0.113.7");

        // If we learn the IP but the port isn't open, ip_external stays false.
        state.set_port_status(false, Some("203.0.113.7".into())).await;
        let info = ServerInfo.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(info["port_opened"], false);
        assert_eq!(info["ip_external"], false);

        // A configured ip_external is a manual override, reported even when the
        // port isn't open.
        state.config_set("ip_external", json!("198.51.100.9")).await;
        let info = ServerInfo.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(info["ip_external"], "198.51.100.9");

        // The bittorrent capability bit is always a bool for xites to
        // feature-detect, and matches how this build was compiled (true with
        // the `bittorrent` feature - desktop/Android; false on iOS).
        assert_eq!(info["bittorrent"], cfg!(feature = "bittorrent"));
        assert!(info["bittorrent"].is_boolean());
    }

    #[tokio::test]
    async fn server_info_network_status_per_network_reachability() {
        let state = AppState::new("test");
        let session = WsSession::new(state.clone(), Some("1site".into()));

        // Nothing set up: no network reachable, clearnet disabled (port 0).
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["reachable"], false);
        assert_eq!(ns["clearnet"]["enabled"], false);
        assert_eq!(ns["tor"]["enabled"], false, "initial state is off, not a phase");
        assert_eq!(ns["tor"]["reachable"], false);
        assert_eq!(ns["i2p"]["reachable"], false);

        // Tor bootstrapping (enabled in settings, not yet connected): the
        // dashboard must badge the phase, not "Off" - enabled with the phase
        // in `status`, not reachable yet. Same for a failed attempt between
        // retries.
        state.set_tor_status(false, "Bootstrapping").await;
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["tor"]["enabled"], true, "bootstrapping is a phase of enabled, not off");
        assert_eq!(ns["tor"]["reachable"], false);
        assert_eq!(ns["tor"]["status"], "Bootstrapping");
        state.set_tor_status(false, "Failed").await;
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["tor"]["enabled"], true, "a failed bootstrap still shows as trying");
        assert_eq!(ns["tor"]["status"], "Failed");
        // Mode turned off: back to disabled.
        state.set_tor_status(false, "Disabled").await;
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["tor"]["enabled"], false);

        // Clearnet port open -> clearnet reachable -> node reachable.
        state.set_fileserver_port(26552).await;
        state.set_port_status(true, Some("203.0.113.7".into())).await;
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["reachable"], true);
        assert_eq!(ns["clearnet"]["reachable"], true);
        assert_eq!(ns["clearnet"]["port"], 26552);
        assert_eq!(ns["clearnet"]["ip"], "203.0.113.7");

        // Clearnet closed, but Tor up with a published onion -> still reachable.
        state.set_port_status(false, None).await;
        state.set_tor_status(true, "OK").await;
        state.set_onion_address("abcdef").await;
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["clearnet"]["reachable"], false);
        assert_eq!(ns["tor"]["reachable"], true);
        assert_eq!(ns["tor"]["address"], "abcdef.onion");
        assert_eq!(ns["reachable"], true);

        // I2P with a built tunnel and address -> reachable, address suffixed.
        // Enabled but still starting (empty b32): not reachable, no address.
        state.set_i2p_status(json!({ "mode": "both", "phase": "Starting\u{2026}", "tunnels_built": 2, "b32": "" })).await;
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["i2p"]["enabled"], true);
        assert_eq!(ns["i2p"]["reachable"], false);
        assert_eq!(ns["i2p"]["address"], Value::Null);

        // Inbound destination published: reachable, exactly one `.i2p`
        // suffix. The runtime feeds the session's FULL `<hash>.b32.i2p`
        // (this fixture previously used the bare form, which is how the
        // doubled `.i2p.i2p` on the dashboard slipped past).
        state.set_i2p_status(json!({ "mode": "both", "phase": "ready", "tunnels_built": 2, "b32": "xyz.b32.i2p" })).await;
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["i2p"]["reachable"], true);
        assert_eq!(ns["i2p"]["address"], "xyz.b32.i2p");

        // A bare-form feed still gets the suffix added.
        state.set_i2p_status(json!({ "mode": "both", "phase": "ready", "tunnels_built": 2, "b32": "xyz.b32" })).await;
        let ns = ServerInfo.handle(&session, &Value::Null).await.unwrap()["network_status"].clone();
        assert_eq!(ns["i2p"]["address"], "xyz.b32.i2p");
    }

    #[tokio::test]
    async fn server_info_exposes_ui_restrict() {
        let state = AppState::new("test");
        let session = WsSession::new(state.clone(), Some("1site".into()));

        // Off by default.
        let info = ServerInfo.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(info["ui_restrict"], false);

        // Reflects the config (accepts the string "true", like ui_restrict()).
        state.config_set("ui_restrict", json!("true")).await;
        let info = ServerInfo.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(info["ui_restrict"], true);
    }

    #[tokio::test]
    async fn config_set_validates_peer_limits_and_can_restore_the_default() {
        let state = AppState::new("test");
        let session = WsSession::new(state.clone(), Some("1site".into()));
        for value in [json!(0), json!(-1), json!(1.5), json!("129"), json!(""), json!(false)] {
            assert!(ConfigSet.handle(&session, &json!(["peer_limit", value])).await.is_err());
            assert_eq!(state.config_get("peer_limit").await, None);
        }
        for (input, stored) in [(json!(1), "1"), (json!(" 128 "), "128")] {
            ConfigSet.handle(&session, &json!(["peer_limit", input])).await.unwrap();
            assert_eq!(state.config_get("peer_limit").await, Some(json!(stored)));
        }
        ConfigSet.handle(&session, &json!(["peer_limit", null])).await.unwrap();
        assert_eq!(state.config_get("peer_limit").await, None);
    }

    #[tokio::test]
    async fn config_set_rejects_unusable_dashboard_ports() {
        let state = AppState::new("test");
        let session = WsSession::new(state.clone(), Some("1site".into()));
        for value in [json!(0), json!(65536), json!("wrong"), json!(false), json!(null)] {
            assert!(ConfigSet.handle(&session, &json!(["ui_port", value])).await.is_err());
            assert_eq!(state.config_get("ui_port").await, None);
        }
        for value in [json!(44990), json!("44991")] {
            ConfigSet.handle(&session, &json!(["ui_port", value])).await.unwrap();
            assert_eq!(state.config_get("ui_port").await, Some(value));
        }
    }

    #[tokio::test]
    async fn config_set_saves_and_notifies_on_language() {
        let state = AppState::new("test");
        let mut events = state.subscribe_events();
        let session = WsSession::new(state.clone(), Some("1site".into()));

        ConfigSet.handle(&session, &json!(["language", "de"])).await.unwrap();
        // Saved.
        assert_eq!(state.config_get("language").await, Some(json!("de")));
        // serverInfo reflects it.
        let info = ServerInfo.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(info["language"], "de");
        // A notification was pushed.
        let ev = events.try_recv().unwrap();
        let payload: Value = serde_json::from_str(&ev.payload).unwrap();
        assert_eq!(payload["cmd"], "notification");
        assert_eq!(payload["params"][0], "done");

        // A non-language key saves but pushes nothing.
        ConfigSet.handle(&session, &json!(["fileserver_port", 26552])).await.unwrap();
        assert_eq!(state.config_get("fileserver_port").await, Some(json!(26552)));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn channel_join_records_subscriptions() {
        let session = WsSession::new(AppState::new("test"), Some("1site".into()));
        assert!(!session.in_channel("siteChanged"));

        // The wrapper form: {channels: [...]}.
        ChannelJoin { cmd: "channelJoin" }
            .handle(&session, &json!({ "channels": ["siteChanged", "serverChanged"] }))
            .await
            .unwrap();
        assert!(session.in_channel("siteChanged"));
        assert!(session.in_channel("serverChanged"));
        assert!(!session.in_channel("announcerChanged"));

        // channelJoin is xite-scoped: not an all-xite subscription.
        assert!(!session.in_allsite("siteChanged"));

        // channelJoinAllsite's {channel: "…"} form records + marks all-xite, so
        // the connection receives that channel's events for every xite.
        ChannelJoin { cmd: "channelJoinAllsite" }
            .handle(&session, &json!({ "channel": "siteChanged" }))
            .await
            .unwrap();
        assert!(session.in_channel("siteChanged"));
        assert!(session.in_allsite("siteChanged"));
    }

    #[tokio::test]
    async fn cors_routes_only_with_permission() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        state
            .add_xite("1A", XiteEntry { storage: XiteStorage::new(dir.path().join("a")), content: None })
            .await;
        let session = WsSession::new(state.clone(), Some("1A".into()));

        // No Cors permission: a cors- path is rejected.
        assert!(session.cors_target("cors-1B/data.json").await.is_err());
        // A normal path resolves to the bound xite.
        assert_eq!(
            session.cors_target("index.html").await.unwrap(),
            ("1A".to_string(), "index.html".to_string())
        );

        // Grant Cors:1B from the operator socket (a page's corsPermission
        // first waits for the user's answer; see cors_permission_waits_for_the_users_answer),
        // then the cors- path routes to 1B.
        let operator = WsSession::new_trusted(state.clone(), Some("1A".into()));
        CorsPermission.handle(&operator, &json!("1B")).await.unwrap();
        assert_eq!(
            session.cors_target("cors-1B/data.json").await.unwrap(),
            ("1B".to_string(), "data.json".to_string())
        );
    }

    /// The user grants Cors to "read files from" another xite, and that is
    /// all it does: every command that changes or signs files refuses a
    /// `cors-` path, in each of the shapes pages send it, also through `as`.
    /// The node serves local files as they are, so a write there would have
    /// put code on the other xite's origin.
    #[tokio::test]
    async fn a_cors_grant_reads_the_other_xite_but_never_changes_it() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        for xite in ["1A", "1B"] {
            let storage = XiteStorage::new(dir.path().join("data").join(xite));
            storage.write("js/app.js", b"original();").unwrap();
            state
                .add_xite(
                    xite,
                    XiteEntry {
                        storage,
                        content: Some(json!({ "address": xite, "files": {} })),
                    },
                )
                .await;
        }
        let operator = WsSession::new_trusted(state.clone(), Some("1A".into()));
        CorsPermission
            .handle(&operator, &json!("1B"))
            .await
            .unwrap();
        let page = WsSession::new(state.clone(), Some("1A".into()));
        let registry = CommandRegistry::with_defaults();
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

        let read = registry
            .dispatch(&page, "fileGet", &json!(["cors-1B/js/app.js", false]), 1)
            .await
            .unwrap();
        assert_eq!(read, "original();");
        let rules = registry
            .dispatch(&page, "fileRules", &json!(["cors-1B/content.json"]), 2)
            .await;
        assert!(rules.is_ok(), "{rules:?}");

        let planted = b64(b"planted();");
        for (id, cmd, params) in [
            (3, "fileWrite", json!(["cors-1B/js/new.js", planted])),
            (
                4,
                "fileWrite",
                json!({ "inner_path": "cors-1B/js/app.js", "content_base64": planted }),
            ),
            (
                5,
                "fileWriteSign",
                json!({ "inner_path": "cors-1B/js/app.js", "content_base64": planted, "expected_base64": b64(b"original();") }),
            ),
            (6, "fileDelete", json!("cors-1B/js/app.js")),
            (7, "fileDelete", json!(["cors-1B/js/app.js"])),
            (
                8,
                "siteSign",
                json!({ "privatekey": "stored", "inner_path": "cors-1B/content.json" }),
            ),
            (9, "siteSign", json!([null, "cors-1B/content.json"])),
            (
                10,
                "sitePublish",
                json!({ "inner_path": "cors-1B/content.json", "sign": false }),
            ),
            (11, "optionalFileDelete", json!(["cors-1B/js/app.js"])),
            (
                12,
                "as",
                json!(["1A", "fileWrite", ["cors-1B/js/new.js", planted]]),
            ),
        ] {
            let error = registry
                .dispatch(&page, cmd, &params, id)
                .await
                .unwrap_err();
            assert!(
                error.contains("read the files of xite 1B, not change them"),
                "{cmd} {params}: {error}"
            );
        }
        let target = XiteStorage::new(dir.path().join("data").join("1B"));
        assert_eq!(target.read("js/app.js").unwrap(), b"original();");
        assert!(!target.exists("js/new.js"));
        // The page's own files are not cors- routes (for a xite the node owns:
        // a page may not change the code of one it does not).
        state.set_owned("1A", true).await;
        registry
            .dispatch(&page, "fileWrite", &json!(["js/app.js", planted]), 13)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn no_new_xites_blocks_add_and_delete_commands() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        state
            .add_xite("1Existing", XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        let registry = CommandRegistry::with_defaults();
        let session = WsSession::new(state.clone(), Some("1Existing".into()));
        state.add_permission("1Existing", "ADMIN").await;
        state.set_plugin_enabled("NoNewSites", true).await;

        // Deleting is refused while the node's xite set is locked.
        let del = registry
            .dispatch(&session, "siteDelete", &json!({ "address": "1Existing" }), 1)
            .await;
        assert!(del.unwrap_err().contains("disabled"));
        assert!(state.has_xite("1Existing").await, "site survived the refused delete");

        // Unlocked again: the delete goes through.
        state.set_plugin_enabled("NoNewSites", false).await;
        let del = registry
            .dispatch(&session, "siteDelete", &json!({ "address": "1Existing" }), 2)
            .await;
        assert!(del.is_ok());
        assert!(!state.has_xite("1Existing").await);
    }

    #[cfg(feature = "multiuser")]
    #[tokio::test]
    async fn multiuser_commands_follow_the_plugin_toggle() {
        let state = AppState::new("test");
        let registry = CommandRegistry::with_defaults();
        // userList is an ADMIN command, so the elevated ids below only carry
        // authority on a real wrapper socket.
        let session = WsSession::new_wrapper(state.clone(), Some("1Wrapper".into()));

        // Plugin off (the default): the command behaves as if unregistered.
        let off = registry.dispatch(&session, "userList", &json!([]), 1_000_001).await;
        assert_eq!(off.unwrap(), Value::Null);

        // Toggled on: it answers.
        state.set_plugin_enabled("Multiuser", true).await;
        let on = registry.dispatch(&session, "userList", &json!([]), 1_000_002).await;
        assert!(on.unwrap().is_array());
    }

    #[tokio::test]
    async fn a_page_cannot_grant_itself_permissions_without_the_wrapper_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1SelfGrant";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        let registry = CommandRegistry::with_defaults();
        let session = WsSession::new(state.clone(), Some(addr.into()));

        // The forwarded inner-page shape: small id, no prompt happened.
        for permission in ["ADMIN", "Merger:EpixPost", "LOCAL_PROFILE", "NOSANDBOX", PRIVATE_CHANNELS] {
            let denied = registry.dispatch(&session, "permissionAdd", &json!(permission), 7).await;
            assert!(denied.is_err(), "{permission}: a page granted itself a permission");
            assert!(denied.unwrap_err().contains("prompt"));
        }
        assert!(!state.xite_has_admin(addr).await);
        assert!(state.xite_permissions(addr).await.is_empty(), "nothing was persisted");

        // Rebinding to itself through `as` keeps the page's id, so it is refused too.
        let via_as = registry
            .dispatch(&session, "as", &json!([addr, "permissionAdd", ["ADMIN"]]), 8)
            .await;
        assert!(via_as.is_err());
        assert!(!state.xite_has_admin(addr).await);

        // A socket the page opened itself can claim the elevated range, but
        // it never presented the wrapper_key, so the id proves nothing.
        let forged = registry.dispatch(&session, "permissionAdd", &json!("ADMIN"), WRAPPER_ID_BASE + 3).await;
        assert!(forged.unwrap_err().contains("prompt"));
        assert!(!state.xite_has_admin(addr).await);

        // The wrapper, after the user tapped Grant, sends from its own range
        // over the socket it authenticated with the xite's wrapper_key.
        let wrapper = WsSession::new_wrapper(state.clone(), Some(addr.into()));
        assert!(registry.dispatch(&wrapper, "permissionAdd", &json!("ADMIN"), 7).await.is_err(),
            "a page command forwarded by the wrapper keeps its small id and is still refused");
        assert_eq!(
            registry.dispatch(&wrapper, "permissionAdd", &json!("ADMIN"), WRAPPER_ID_BASE + 3).await.unwrap(),
            "ok"
        );
        assert!(state.xite_has_admin(addr).await);

        // So does the operator's admin socket.
        let trusted = WsSession::new_trusted(state.clone(), Some(addr.into()));
        assert_eq!(
            registry.dispatch(&trusted, "permissionAdd", &json!("Merger:EpixPost"), 1).await.unwrap(),
            "ok"
        );
        assert!(state.xite_permissions(addr).await.iter().any(|p| p == "Merger:EpixPost"));
    }

    #[tokio::test]
    async fn a_page_cannot_reach_the_evx_grant_commands_without_the_wrapper_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1EvxSelfGrant";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        // The default registry has no EVX handlers (they are the Evx plugin's),
        // so a request that passes the gate dispatches to `null` and one the
        // gate refuses never gets that far. That is the distinction this test
        // pins: a page hits the gate, never a handler.
        let registry = CommandRegistry::with_defaults();
        let session = WsSession::new(state.clone(), Some(addr.into()));
        let params = json!({ "xite": addr, "declaration_digest": "0".repeat(64), "mode": "enable" });

        for cmd in EVX_WRAPPER_COMMANDS {
            // The forwarded inner-page shape: small id, no dialog happened.
            let denied = registry.dispatch(&session, cmd, &params, 7).await;
            assert!(denied.as_ref().unwrap_err().contains("prompt"), "{cmd}: {denied:?}");
            // A socket the page opened itself can claim the elevated range,
            // but it never presented the wrapper_key, so the id proves nothing.
            let forged = registry.dispatch(&session, cmd, &params, WRAPPER_ID_BASE + 3).await;
            assert!(forged.as_ref().unwrap_err().contains("prompt"), "{cmd}: {forged:?}");
            // Rebinding to itself through `as` keeps the page's id.
            let via_as = registry.dispatch(&session, "as", &json!([addr, cmd, params.clone()]), 8).await;
            assert!(via_as.is_err(), "{cmd} reached through as");
            // The wrapper forwarding a page command keeps the small id too.
            let wrapper = WsSession::new_wrapper(state.clone(), Some(addr.into()));
            assert!(registry.dispatch(&wrapper, cmd, &params, 7).await.is_err(), "{cmd}");
            // The wrapper's own dialog answer, and the operator socket, pass
            // the gate (and reach the plugin's handler on a real node).
            assert!(registry.dispatch(&wrapper, cmd, &params, WRAPPER_ID_BASE + 3).await.is_ok(), "{cmd}");
            let trusted = WsSession::new_trusted(state.clone(), Some(addr.into()));
            assert!(registry.dispatch(&trusted, cmd, &params, 1).await.is_ok(), "{cmd}");
        }
        // The inert commands are not gated: a page may inspect and ask.
        for cmd in ["evxInspect", "evxStatus", "evxRequest"] {
            assert!(!EVX_WRAPPER_COMMANDS.contains(&cmd));
            assert!(registry.dispatch(&session, cmd, &json!({}), 7).await.is_ok(), "{cmd}");
        }
    }

    #[tokio::test]
    async fn an_admin_xite_page_gains_no_wrapper_authority_through_as() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let dashboard = "1AdminDashboard";
        let target = "1EvxTarget";
        for addr in [dashboard, target] {
            state
                .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path().join(addr)), content: None })
                .await;
        }
        // The dashboard holds ADMIN, as it does by default on a normal node.
        state.add_permission(dashboard, "ADMIN").await;
        assert!(state.xite_has_admin(dashboard).await);
        let registry = CommandRegistry::with_defaults();
        let page = WsSession::new(state.clone(), Some(dashboard.into()));
        let params = json!({ "xite": target, "declaration_digest": "0".repeat(64), "mode": "enable" });

        // ADMIN cannot bypass the prompt. Compiler results have a stricter
        // rule and are rejected before the dispatcher rebinds the session.
        for &cmd in EVX_WRAPPER_COMMANDS {
            let refusal = if cmd == "evxCheckBuild" { "cannot be submitted through as" } else { "prompt" };
            for rebound_to in [target, dashboard] {
                let via_as = registry.dispatch(&page, "as", &json!([rebound_to, cmd, params.clone()]), 8).await;
                assert!(via_as.as_ref().unwrap_err().contains(refusal), "{cmd} as {rebound_to}: {via_as:?}");
                let keyed = registry
                    .dispatch(&page, "as", &json!({ "address": rebound_to, "cmd": cmd, "params": params.clone() }), 9)
                    .await;
                assert!(keyed.as_ref().unwrap_err().contains(refusal), "{cmd} as {rebound_to}: {keyed:?}");
            }
        }
        // Nor does ADMIN stand in for the permission prompt on another xite.
        let via_as = registry.dispatch(&page, "as", &json!([target, "permissionAdd", ["ADMIN"]]), 10).await;
        assert!(via_as.unwrap_err().contains("prompt"));
        assert!(!state.xite_has_admin(target).await);
        assert!(state.xite_permissions(target).await.is_empty());

        // What ADMIN did confer before still holds: admin commands run as
        // another xite, and a xite that holds no ADMIN still cannot.
        let detail = registry.dispatch(&page, "as", &json!([target, "permissionDetails", ["ADMIN"]]), 11).await;
        assert!(detail.unwrap().as_str().unwrap().contains("administrate"));
        let plain = WsSession::new(state.clone(), Some(target.into()));
        assert!(registry.dispatch(&plain, "as", &json!([dashboard, "permissionDetails", ["ADMIN"]]), 12).await.is_err());
        assert!(registry.dispatch(&plain, "permissionDetails", &json!(["ADMIN"]), 13).await.is_err());

        // The wrapper's own command and the operator socket keep wrapper
        // authority through `as`: they are the only two sources of it.
        let wrapper = WsSession::new_wrapper(state.clone(), Some(dashboard.into()));
        assert!(registry.dispatch(&wrapper, "as", &json!([target, "permissionAdd", ["Merger:EpixPost"]]), 7).await.is_err(),
            "a page command forwarded by the wrapper keeps its small id");
        let granted = registry
            .dispatch(&wrapper, "as", &json!([target, "permissionAdd", ["Merger:EpixPost"]]), WRAPPER_ID_BASE + 2)
            .await;
        assert_eq!(granted.unwrap(), "ok");
        assert!(state.xite_permissions(target).await.iter().any(|p| p == "Merger:EpixPost"));
        let operator = WsSession::new_trusted(state.clone(), None);
        for &cmd in EVX_WRAPPER_COMMANDS {
            let result = registry.dispatch(&operator, "as", &json!([target, cmd, params.clone()]), 1).await;
            if cmd == "evxCheckBuild" {
                // Only the original compiler wrapper can submit a build.
                assert!(result.unwrap_err().contains("cannot be submitted through as"));
            } else {
                assert!(result.is_ok(), "{cmd}: {result:?}");
            }
        }
    }

    /// The Milestone 3 job commands are gated by name, exactly like the
    /// grant commands: the page may read a job's status, never start, pause
    /// or resume one. Pinned on the names so a rename or an omission from
    /// the list fails here rather than in the plugin's suite alone.
    #[tokio::test]
    async fn a_page_cannot_reach_the_evx_job_commands_without_the_wrapper_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1EvxJobs";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        let registry = CommandRegistry::with_defaults();
        let page = WsSession::new(state.clone(), Some(addr.into()));
        let params = json!({ "xite": addr, "job": "sync" });
        for cmd in ["evxJobPause", "evxJobResume", "evxRunJob"] {
            assert!(EVX_WRAPPER_COMMANDS.contains(&cmd), "{cmd} is not gated");
            let denied = registry.dispatch(&page, cmd, &params, 7).await;
            assert!(denied.as_ref().unwrap_err().contains("prompt"), "{cmd}: {denied:?}");
            let forged = registry.dispatch(&page, cmd, &params, WRAPPER_ID_BASE + 3).await;
            assert!(forged.as_ref().unwrap_err().contains("prompt"), "{cmd}: {forged:?}");
            let via_as = registry.dispatch(&page, "as", &json!([addr, cmd, params.clone()]), 8).await;
            assert!(via_as.is_err(), "{cmd} reached through as");
            let wrapper = WsSession::new_wrapper(state.clone(), Some(addr.into()));
            assert!(registry.dispatch(&wrapper, cmd, &params, 7).await.is_err(), "{cmd}: forwarded page command");
            assert!(registry.dispatch(&wrapper, cmd, &params, WRAPPER_ID_BASE + 3).await.is_ok(), "{cmd}: the wrapper's own");
            let trusted = WsSession::new_trusted(state.clone(), Some(addr.into()));
            assert!(registry.dispatch(&trusted, cmd, &params, 1).await.is_ok(), "{cmd}: the operator");
        }
        // Status, which carries the jobs, stays readable by the page.
        assert!(!EVX_WRAPPER_COMMANDS.contains(&"evxStatus"));
        assert!(registry.dispatch(&page, "evxStatus", &json!({}), 7).await.is_ok());
    }

    #[tokio::test]
    async fn evx_grant_commands_are_refused_on_a_public_gateway_even_with_an_elevated_id() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1EvxGateway";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        state.config_set("ui_restrict", json!(true)).await;
        let registry = CommandRegistry::with_defaults();
        let params = json!({ "xite": addr });
        for cmd in EVX_WRAPPER_COMMANDS {
            // Any visitor can send an elevated id to a reverse-proxied node,
            // and the wrapper page (with its key) is served to every visitor.
            let page = WsSession::new(state.clone(), Some(addr.into()));
            let denied = registry.dispatch(&page, cmd, &params, WRAPPER_ID_BASE + 1).await;
            assert!(denied.unwrap_err().contains("gateway"), "{cmd}");
            let wrapper = WsSession::new_wrapper(state.clone(), Some(addr.into()));
            let denied = registry.dispatch(&wrapper, cmd, &params, WRAPPER_ID_BASE + 1).await;
            assert!(denied.unwrap_err().contains("gateway"), "{cmd}");
            // The operator socket is the sanctioned way to change a locked node.
            let trusted = WsSession::new_trusted(state.clone(), Some(addr.into()));
            assert!(registry.dispatch(&trusted, cmd, &params, 1).await.is_ok(), "{cmd}");
        }
    }

    /// `EVX` is consent recorded by the Evx plugin's own grant store, never a
    /// permission string: were `permissionAdd` to accept it, the generic
    /// permission prompt would stand in for the EVX dialog and a stored
    /// string would look like execution consent to anything matching on it.
    #[test]
    fn evx_is_never_a_grantable_permission() {
        for spelling in ["EVX", "evx", "Evx", "EVX:run", "EVX:enable", "Evx:once"] {
            assert!(validate_grantable_permission(spelling).is_err(), "accepted {spelling:?}");
        }
    }

    #[tokio::test]
    async fn permission_grants_are_refused_on_a_public_gateway_even_with_an_elevated_id() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1Gateway";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        state.config_set("ui_restrict", json!(true)).await;
        let registry = CommandRegistry::with_defaults();
        let session = WsSession::new(state.clone(), Some(addr.into()));
        // Any visitor can send an elevated id to a reverse-proxied node.
        let denied = registry.dispatch(&session, "permissionAdd", &json!("ADMIN"), WRAPPER_ID_BASE + 1).await;
        assert!(denied.unwrap_err().contains("gateway"));
        let denied = registry.dispatch(&session, "corsPermission", &json!("1Other"), WRAPPER_ID_BASE + 2).await;
        assert!(denied.unwrap_err().contains("gateway"));
        assert!(state.xite_permissions(addr).await.is_empty());
        // The operator socket is the sanctioned way to change a locked node.
        let trusted = WsSession::new_trusted(state.clone(), Some(addr.into()));
        assert_eq!(registry.dispatch(&trusted, "permissionAdd", &json!("ADMIN"), 1).await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn only_known_well_formed_permissions_can_be_granted() {
        for ok in ["ADMIN", "NOSANDBOX", "LOCAL_PROFILE", PRIVATE_CHANNELS, "Merger:EpixPost", "Merger:a.b-c_1"] {
            assert!(validate_grantable_permission(ok).is_ok(), "{ok}");
        }
        let long = format!("Merger:{}", "x".repeat(129));
        for bad in [
            "", "admin", "ADMIN ", "ADMIN\n", "Merger:", "Channels:", "Channels:<img src=x>",
            "Merger:../x", "Cors:1Target", "EVX", "Merger:a b", long.as_str(),
            // Neither old grants nor target-bearing spellings are valid.
            "CHANNELS", "Channels:talk", "Channels:mail", "PRIVATE_CHANNELS:other", "private_channels",
        ] {
            assert!(validate_grantable_permission(bad).is_err(), "accepted {bad:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1Shapes";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        let registry = CommandRegistry::with_defaults();
        let session = WsSession::new(state.clone(), Some(addr.into()));
        let denied = registry.dispatch(&session, "permissionAdd", &json!("Cors:1Target"), WRAPPER_ID_BASE + 1).await;
        assert!(denied.is_err(), "Cors grants go through corsPermission's own prompt");
        assert!(state.xite_permissions(addr).await.is_empty());
    }

    #[tokio::test]
    async fn cors_permission_waits_for_the_users_answer() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1Reader";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        let registry = CommandRegistry::with_defaults();
        let session = WsSession::new(state.clone(), Some(addr.into()));
        let mut events = state.subscribe_events();
        state.register_bound_conn(addr, 1);

        // The page asks; the handler pushes a confirm to the wrapper and waits.
        let (s2, r2) = (state.clone(), registry);
        let pending = tokio::spawn(async move {
            let session = WsSession::new(s2, Some(addr.into()));
            r2.dispatch(&session, "corsPermission", &json!("1Target"), 3).await
        });
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv()).await.unwrap().unwrap();
        let payload: Value = serde_json::from_str(&ev.payload).unwrap();
        assert_eq!(payload["cmd"], "confirm");
        assert!(payload["params"][0].as_str().unwrap().contains("1Target"));
        assert!(state.xite_permissions(addr).await.is_empty(), "nothing granted before the answer");

        // The user declines: no grant, the command errors.
        let to = payload["id"].as_i64().unwrap();
        assert!(state.resolve_callback(to, json!(false)));
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), pending).await.unwrap().unwrap();
        assert!(outcome.is_err());
        assert!(state.xite_permissions(addr).await.is_empty());

        // Malformed targets never reach the prompt.
        let bad = CorsPermission.handle(&session, &json!("../1Target")).await;
        assert!(bad.is_err());
        // The operator socket needs no dialog.
        let trusted = WsSession::new_trusted(state.clone(), Some(addr.into()));
        assert_eq!(CorsPermission.handle(&trusted, &json!("1Target")).await.unwrap(), "ok");
        assert!(state.xite_permissions(addr).await.iter().any(|p| p == "Cors:1Target"));
    }

    #[tokio::test]
    async fn mute_changes_from_a_page_wait_for_the_users_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1Forum";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        let registry = Arc::new(CommandRegistry::with_defaults());
        let mut events = state.subscribe_events();
        state.register_bound_conn(addr, 1);
        let ask = |cmd: &'static str, params: Value| {
            let (state, registry) = (state.clone(), registry.clone());
            tokio::spawn(async move {
                let session = WsSession::new(state, Some(addr.into()));
                registry.dispatch(&session, cmd, &params, 3).await
            })
        };
        async fn next_confirm(events: &mut tokio::sync::broadcast::Receiver<crate::state::UiEvent>) -> Value {
            loop {
                let ev = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv())
                    .await
                    .expect("a pushed confirm")
                    .unwrap();
                let payload: Value = serde_json::from_str(&ev.payload).unwrap();
                if payload["cmd"] == "confirm" {
                    return payload;
                }
            }
        }

        // A page's muteAdd asks first; declining changes nothing.
        let pending = ask("muteAdd", json!(["1Author", "<b>al</b>@xid.epix", "spam"]));
        let payload = next_confirm(&mut events).await;
        assert!(payload["params"][0].as_str().unwrap().contains("&lt;b&gt;al&lt;/b&gt;@xid.epix"));
        assert_eq!(state.mute_list().await, json!({}), "nothing muted before the answer");
        assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(false)));
        assert!(pending.await.unwrap().is_err());
        assert_eq!(state.mute_list().await, json!({}));

        // Accepting applies it.
        let pending = ask("muteAdd", json!(["1Author", "al@xid.epix", "spam"]));
        let payload = next_confirm(&mut events).await;
        assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(true)));
        assert_eq!(pending.await.unwrap().unwrap(), "ok");
        assert!(state.mute_list().await.get("1Author").is_some());

        // muteRemove from a page asks too, naming the muted user.
        let pending = ask("muteRemove", json!(["1Author"]));
        let payload = next_confirm(&mut events).await;
        assert!(payload["params"][0].as_str().unwrap().contains("al@xid.epix"));
        assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(false)));
        assert!(pending.await.unwrap().is_err());
        assert!(state.mute_list().await.get("1Author").is_some(), "still muted");

        // An ADMIN xite changes the list without a dialog.
        state.add_permission(addr, "ADMIN").await;
        while events.try_recv().is_ok() {}
        let session = WsSession::new(state.clone(), Some(addr.into()));
        assert_eq!(registry.dispatch(&session, "muteRemove", &json!(["1Author"]), 4).await.unwrap(), "ok");
        assert_eq!(state.mute_list().await, json!({}));
        let pushed: Vec<Value> = std::iter::from_fn(|| events.try_recv().ok())
            .map(|ev| serde_json::from_str(&ev.payload).unwrap())
            .collect();
        assert!(pushed.iter().all(|p| p["cmd"] != "confirm"), "no dialog for ADMIN");

        // A public gateway refuses both for any page, ADMIN or not; the
        // operator socket still can.
        state.config_set("ui_restrict", json!(true)).await;
        for cmd in ["muteAdd", "muteRemove"] {
            let denied = registry.dispatch(&session, cmd, &json!(["1Author", "", ""]), 5).await;
            assert!(denied.unwrap_err().contains("gateway"), "{cmd}");
        }
        assert_eq!(state.mute_list().await, json!({}));
        let trusted = WsSession::new_trusted(state.clone(), Some(addr.into()));
        assert_eq!(registry.dispatch(&trusted, "muteAdd", &json!(["1Author", "", ""]), 6).await.unwrap(), "ok");
        assert!(state.mute_list().await.get("1Author").is_some());
    }

    #[tokio::test]
    async fn site_update_reaches_another_xite_only_with_admin() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        for addr in ["1Own", "1Other"] {
            state
                .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path().join(addr)), content: None })
                .await;
        }
        let page = WsSession::new(state.clone(), Some("1Own".into()));
        // Its own xite, by default or by name.
        assert!(XiteUpdate.handle(&page, &json!([])).await.is_ok());
        assert!(XiteUpdate.handle(&page, &json!({ "address": "1Own" })).await.is_ok());
        // Another xite is out of reach, and answers like an unknown one.
        let denied = XiteUpdate.handle(&page, &json!({ "address": "1Other" })).await;
        assert_eq!(denied.unwrap_err(), "Unknown xite: 1Other");
        // ADMIN (the dashboard) and the operator socket may update any xite.
        let operator = WsSession::new_trusted(state.clone(), None);
        assert!(XiteUpdate.handle(&operator, &json!({ "address": "1Other" })).await.is_ok());
        state.add_permission("1Own", "ADMIN").await;
        assert!(XiteUpdate.handle(&page, &json!({ "address": "1Other" })).await.is_ok());
    }

    #[test]
    fn pushed_prompt_answers_need_wrapper_authority() {
        // The wrapper answers a server confirm over its own socket (one that
        // presented the xite's wrapper_key) from the elevated id range; a
        // forwarded inner-page answer carries a small id, and a socket opened
        // by anything else can pick any id without gaining authority.
        let state = AppState::new("test");
        let wrapper = WsSession::new_wrapper(state.clone(), Some("1site".into()));
        let page = WsSession::new(state.clone(), Some("1site".into()));
        let operator = WsSession::new_trusted(state, Some("1site".into()));
        assert!(is_wrapper_authority(&wrapper, WRAPPER_ID_BASE));
        assert!(!is_wrapper_authority(&wrapper, WRAPPER_ID_BASE - 1));
        assert!(!is_wrapper_authority(&wrapper, 1));
        assert!(is_wrapper_authority(&operator, 1));
        assert!(!is_wrapper_authority(&page, WRAPPER_ID_BASE));
        assert!(!is_wrapper_authority(&page, i64::MAX));
        assert!(!is_wrapper_authority(&page, 0));
    }

    #[tokio::test]
    async fn admin_commands_are_gated_until_granted() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1SomeXite";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        let registry = CommandRegistry::with_defaults();
        let session = WsSession::new(state.clone(), Some(addr.into()));

        // Inner page (small id), no ADMIN yet: an admin command is refused.
        let denied = registry.dispatch(&session, "siteList", &json!([]), 5).await;
        assert!(denied.is_err(), "siteList must be denied without ADMIN");
        assert!(denied.unwrap_err().contains("permission"));

        // An elevated id on a page-level socket is not the wrapper.
        assert!(registry.dispatch(&session, "siteList", &json!([]), 1_000_001).await.is_err());
        // The wrapper (elevated id on its authenticated socket) may run it
        // even without a xite grant.
        let wrapper = WsSession::new_wrapper(state.clone(), Some(addr.into()));
        assert!(registry.dispatch(&wrapper, "siteList", &json!([]), 1_000_001).await.is_ok());
        assert!(registry.dispatch(&wrapper, "siteList", &json!([]), 5).await.is_err(),
            "a forwarded page command keeps the page's authority");

        // Granting the xite ADMIN (as the wrapper does after the user confirms)
        // then lets the inner page run admin commands too.
        state.add_permission(addr, "ADMIN").await;
        assert!(registry.dispatch(&session, "siteList", &json!([]), 6).await.is_ok());

        // A non-admin command is always allowed for the bound xite.
        assert!(registry.dispatch(&session, "siteInfo", &json!([]), 7).await.is_ok());
    }

    #[tokio::test]
    async fn merger_xite_lists_and_routes_merged_files() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");

        // A merger xite granted `Merger:EpixPost`.
        let merger = "1Merger";
        state.add_xite(merger, XiteEntry { storage: XiteStorage::new(dir.path().join("m")), content: None }).await;
        state.add_permission(merger, "Merger:EpixPost").await;

        // A merged xite of that type, with a file.
        let merged = "1Merged";
        let mstore = XiteStorage::new(dir.path().join("d"));
        mstore.write("data.txt", b"merged file").unwrap();
        state
            .add_xite(merged, XiteEntry { storage: mstore, content: Some(json!({ "merged_type": "EpixPost" })) })
            .await;
        // A xite of a different merged type is excluded.
        state
            .add_xite("1Other", XiteEntry { storage: XiteStorage::new(dir.path().join("o")), content: Some(json!({ "merged_type": "OtherApp" })) })
            .await;

        let session = WsSession::new(state.clone(), Some(merger.into()));
        let list = MergerXiteList.handle(&session, &json!([false])).await.unwrap();
        assert_eq!(list["1Merged"], "EpixPost");
        assert!(list.get("1Other").is_none(), "different merged type excluded");

        // fileGet routes a merged-<type>/<address>/<path> read to the merged xite.
        let f = FileGet.handle(&session, &json!("merged-EpixPost/1Merged/data.txt")).await.unwrap();
        assert_eq!(f, "merged file");

        // A non-merger xite can't list.
        let s2 = WsSession::new(state, Some(merged.into()));
        assert!(MergerXiteList.handle(&s2, &json!([false])).await.is_err());
    }

    #[tokio::test]
    async fn merger_site_delete_only_removes_xites_of_the_mergers_own_type() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let registry = CommandRegistry::with_defaults();
        let merger = "1Merger";
        state.add_xite(merger, XiteEntry { storage: XiteStorage::new(dir.path().join("m")), content: None }).await;
        state.add_permission(merger, "Merger:EpixPost").await;
        state
            .add_xite("1Merged", XiteEntry { storage: XiteStorage::new(dir.path().join("d")), content: Some(json!({ "merged_type": "EpixPost" })) })
            .await;
        state
            .add_xite("1Other", XiteEntry { storage: XiteStorage::new(dir.path().join("o")), content: Some(json!({ "merged_type": "OtherApp" })) })
            .await;
        state
            .add_xite("1Plain", XiteEntry { storage: XiteStorage::new(dir.path().join("p")), content: Some(json!({ "title": "Plain" })) })
            .await;
        let session = WsSession::new(state.clone(), Some(merger.into()));

        // A xite of another merged type, a xite with no merged type, and the
        // merger itself are all out of reach.
        for target in ["1Other", "1Plain", merger] {
            let denied = registry.dispatch(&session, "mergerSiteDelete", &json!([target]), 3).await;
            assert!(denied.unwrap_err().contains("not in"), "{target} was deletable");
            assert!(state.has_xite(target).await, "{target} survived");
        }
        // A refused address in a batch removes nothing.
        let denied = registry.dispatch(&session, "mergerSiteDelete", &json!([["1Merged", "1Other"]]), 4).await;
        assert!(denied.is_err());
        assert!(state.has_xite("1Merged").await, "batch refused before any removal");

        // The merger's own type is still removable.
        registry.dispatch(&session, "mergerSiteDelete", &json!(["1Merged"]), 5).await.unwrap();
        assert!(!state.has_xite("1Merged").await);
    }

    #[tokio::test]
    async fn cryptmessage_commands_round_trip() {
        let state = AppState::new("test");
        let addr = "1CryptSite";
        let session = WsSession::new(state.clone(), Some(addr.into()));

        // ECIES to my own key (index 0), then decrypt with my own key.
        let enc = EciesEncrypt.handle(&session, &json!(["secret 🔒", 0])).await.unwrap();
        let ct = enc.as_str().unwrap().to_string();
        let dec = EciesDecrypt.handle(&session, &json!([ct, 0])).await.unwrap();
        assert_eq!(dec, "secret 🔒");

        // AES round trip: aesEncrypt -> [key, iv, ct]; aesDecrypt([iv, ct, key]).
        let aes = AesEncrypt.handle(&session, &json!(["aes data"])).await.unwrap();
        let a = aes.as_array().unwrap();
        let dec = AesDecrypt.handle(&session, &json!([a[1], a[2], a[0]])).await.unwrap();
        assert_eq!(dec, "aes data");

        // ECC helpers + ecdsaVerify against a real signature.
        let pk = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
        let address = epix_crypt::privatekey_to_address(pk).unwrap();
        let sig = epix_crypt::sign("hello", pk).unwrap();
        assert_eq!(EcdsaVerify.handle(&session, &json!(["hello", address, sig])).await.unwrap(), true);

        // eccPrivToPub (base64 compressed) -> hex -> eccPubToAddr == address.
        let pub_b64 = EccPrivToPub.handle(&session, &json!([pk])).await.unwrap();
        let pub_bytes = b64_decode(pub_b64.as_str().unwrap()).unwrap();
        let derived = EccPubToAddr.handle(&session, &json!([hex::encode(&pub_bytes)])).await.unwrap();
        assert_eq!(derived, address);
    }

    #[tokio::test]
    async fn content_filter_mutes_and_siteblocks() {
        let state = AppState::new("test");
        let session = WsSession::new(state.clone(), Some("1site".into()));
        // The operator socket changes the mute list without a dialog; a
        // page's confirmation is covered by
        // mute_changes_from_a_page_wait_for_the_users_confirmation.
        let operator = WsSession::new_trusted(state.clone(), Some("1site".into()));

        MuteAdd
            .handle(&operator, &json!(["1AuthorAddr", "bob@xid.epix", "spam"]))
            .await
            .unwrap();
        let list = MuteList.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(list["1AuthorAddr"]["cert_user_id"], "bob@xid.epix");
        assert_eq!(list["1AuthorAddr"]["reason"], "spam");

        MuteRemove.handle(&operator, &json!(["1AuthorAddr"])).await.unwrap();
        assert!(MuteList.handle(&session, &Value::Null).await.unwrap().as_object().unwrap().is_empty());

        SiteblockAdd.handle(&session, &json!(["1BadSite", "malware"])).await.unwrap();
        assert_eq!(SiteblockGet.handle(&session, &json!(["1BadSite"])).await.unwrap()["reason"], "malware");
        assert_eq!(SiteblockGet.handle(&session, &json!(["1GoodSite"])).await.unwrap(), Value::Bool(false));
        let blocks = SiteblockList.handle(&session, &Value::Null).await.unwrap();
        assert!(blocks["1BadSite"].is_object());
    }

    #[tokio::test]
    async fn bigfile_upload_init_and_finish() {
        let state = AppState::new("test");
        let dir = tempfile::tempdir().unwrap();
        let storage = epix_xite::XiteStorage::new(dir.path());
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let mut content = json!({
            "address": address,
            "modified": 1.0,
            "files": {},
            "files_optional": {},
        });
        epix_content::sign(&mut content, &key).unwrap();
        storage
            .write("content.json", &serde_json::to_vec(&content).unwrap())
            .unwrap();
        state
            .add_xite(
                &address,
                crate::state::XiteEntry {
                    storage,
                    // Owned xite so the upload permission check passes.
                    content: Some(content),
                },
            )
            .await;
        state.set_owned(&address, true).await;

        // A multi-piece file (3 pieces of 4 bytes) via the state path.
        let body = b"AAAABBBBCCCC";
        let (nonce, piece_size, rel) =
            state.bigfile_upload_init(&address, "data/movie.bin", body.len() as u64).await.unwrap();
        assert_eq!(piece_size, 1024 * 1024);
        assert_eq!(rel, "movie.bin");

        // Finish with a small forced piece size by re-initing won't change piece
        // size; instead exercise finish with the real 1MB piece (single piece).
        let result = state.bigfile_upload_finish(&nonce, body).await.unwrap();
        assert_eq!(result.piece_num, 1, "12 bytes < 1MB is a single piece");
        assert_eq!(result.merkle_root, epix_xite::XiteStorage::hash_bytes(body));

        // The file was written and content.json gained a files_optional entry.
        assert_eq!(state.read_file(&address, "data/movie.bin").await.as_deref(), Some(&body[..]));
        let content = state.content(&address).await.unwrap();
        let entry = &content["files_optional"]["data/movie.bin"];
        assert_eq!(entry["size"], body.len());
        assert_eq!(entry["sha512"], result.merkle_root);

        // The nonce is single-use.
        assert!(state.bigfile_upload_finish(&nonce, body).await.is_err());
    }

    #[tokio::test]
    async fn dir_and_file_listing() {
        let state = AppState::new("test");
        let dir = tempfile::tempdir().unwrap();
        let storage = epix_xite::XiteStorage::new(dir.path());
        storage.write("index.html", b"<html>").unwrap();
        storage.write("js/app.js", b"1").unwrap();
        storage.write("js/lib/x.js", b"2").unwrap();
        state
            .add_xite(
                "1Files",
                crate::state::XiteEntry { storage, content: Some(json!({ "address": "1Files" })) },
            )
            .await;
        let session = WsSession::new(state, Some("1Files".into()));

        // dirList of the root: names only (dirs first).
        let names = DirList.handle(&session, &json!({ "inner_path": "" })).await.unwrap();
        let names: Vec<String> =
            names.as_array().unwrap().iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
        assert!(names.contains(&"index.html".to_string()));
        assert!(names.contains(&"js".to_string()));

        // dirList with stats: objects with name/is_dir/size.
        let stats = DirList.handle(&session, &json!({ "inner_path": "", "stats": true })).await.unwrap();
        assert!(stats[0].get("is_dir").is_some());

        // fileList recurses.
        let files = FileList.handle(&session, &json!({ "inner_path": "" })).await.unwrap();
        let files: Vec<String> =
            files.as_array().unwrap().iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
        assert!(files.contains(&"js/lib/x.js".to_string()), "recursive: {files:?}");
        assert_eq!(files.len(), 3);
    }

    #[tokio::test]
    async fn file_delete_removes_files_and_optional_entries() {
        let state = AppState::new("test");
        let dir = tempfile::tempdir().unwrap();
        let storage = epix_xite::XiteStorage::new(dir.path());
        storage.write("data/post.json", b"{}").unwrap();
        storage.write("movie.mp4", b"xxxx").unwrap();
        let content = json!({
            "address": "1Del",
            "files": { "data/post.json": { "size": 2, "sha512": "aa" } },
            "files_optional": { "movie.mp4": { "size": 4, "sha512": "bb" } },
        });
        storage.write("content.json", &serde_json::to_vec(&content).unwrap()).unwrap();
        state
            .add_xite(
                "1Del",
                crate::state::XiteEntry { storage: storage.clone(), content: Some(content) },
            )
            .await;
        // The node owns it: a page may not delete files of a xite it does
        // not own.
        state.set_owned("1Del", true).await;
        let session = WsSession::new(state, Some("1Del".into()));

        // A required file: deleted from disk.
        let out = FileDelete.handle(&session, &json!(["data/post.json"])).await.unwrap();
        assert_eq!(out, json!("ok"));
        assert!(!storage.exists("data/post.json"));

        // An optional file: deleted AND dropped from content.json files_optional.
        FileDelete.handle(&session, &json!(["movie.mp4"])).await.unwrap();
        assert!(!storage.exists("movie.mp4"));
        let on_disk: Value =
            serde_json::from_slice(&storage.read("content.json").unwrap()).unwrap();
        assert!(on_disk["files_optional"].get("movie.mp4").is_none());

        // A missing non-optional file errors.
        assert!(FileDelete.handle(&session, &json!(["nope.txt"])).await.is_err());
    }

    /// A merger page re-asks for its hub on every file that lands while the
    /// hub's clone is still running; each answer popped "Added 1 new xite".
    /// Only the call that brought the xite in announces it.
    #[tokio::test]
    async fn merger_site_add_announces_a_xite_once() {
        struct Adder {
            state: std::sync::Weak<AppState>,
            dir: std::path::PathBuf,
        }
        #[async_trait::async_trait]
        impl crate::state::OnDemandResolver for Adder {
            async fn ensure(&self, host: &str) -> Result<(), String> {
                let state = self.state.upgrade().unwrap();
                if !state.has_xite(host).await {
                    state
                        .add_xite(
                            host,
                            crate::state::XiteEntry {
                                storage: epix_xite::XiteStorage::new(self.dir.join(host)),
                                content: Some(json!({ "address": host, "files": {} })),
                            },
                        )
                        .await;
                }
                Ok(())
            }
            async fn resolve(&self, _: &str) -> Option<crate::state::ResolvedHost> {
                None
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let merger = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        state
            .add_xite(
                &merger,
                crate::state::XiteEntry {
                    storage: epix_xite::XiteStorage::new(dir.path().join("merger")),
                    content: Some(json!({ "address": merger, "files": {} })),
                },
            )
            .await;
        state.add_permission(&merger, "Merger:EpixPost").await;
        state
            .set_on_demand(Arc::new(Adder { state: Arc::downgrade(&state), dir: dir.path().to_path_buf() }))
            .await;
        let hub = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        let mut events = state.subscribe_events();
        let session = WsSession::new(state.clone(), Some(merger.clone()));

        // The page asks four times, as it did once per landed hub file.
        for _ in 0..4 {
            assert_eq!(MergerXiteAdd.handle(&session, &json!([hub.clone()])).await.unwrap(), "ok");
        }
        // Every add ends with a site_done for its target; wait for all four.
        let mut site_done = 0;
        let mut announced = 0;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while site_done < 4 && std::time::Instant::now() < deadline {
            match events.try_recv() {
                Ok(ev) => {
                    let payload: Value = serde_json::from_str(&ev.payload).unwrap();
                    if payload["cmd"] == "notification"
                        && payload["params"][1].as_str().is_some_and(|m| m.contains("new xite"))
                    {
                        announced += 1;
                    }
                    if payload["cmd"] == "setSiteInfo"
                        && payload["params"]["event"][0] == "site_done"
                    {
                        site_done += 1;
                    }
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
        assert_eq!(site_done, 4, "every add reports it finished");
        assert_eq!(announced, 1, "only the add that brought the hub in announces it");
        assert!(state.has_xite(&hub).await);
    }

    #[tokio::test]
    async fn identity_commands_flow() {
        let state = AppState::new("test");
        let dir = tempfile::tempdir().unwrap();
        state
            .add_xite(
                "talk.epix",
                crate::state::XiteEntry {
                    storage: epix_xite::XiteStorage::new(dir.path()),
                    content: Some(json!({ "address": "talk.epix" })),
                },
            )
            .await;
        // The flow manages identities (set default, remove), which only an
        // ADMIN xite may do, and an ADMIN xite sees every identity. What a
        // plain page sees is covered by the page authority tests.
        state.add_permission("talk.epix", "ADMIN").await;
        let session = WsSession::new(state.clone(), Some("talk.epix".into()));
        async fn info(session: &WsSession) -> Value {
            XiteInfo.handle(session, &Value::Null).await.unwrap()
        }

        // No identities yet: browsing is anonymous, the legacy list is empty,
        // and provider certs are gone.
        let list = IdentityList.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(list["identities"], json!([]));
        assert!(list["selected"].is_null());
        assert_eq!(list["scope"], "inherit");
        assert_eq!(CertList.handle(&session, &Value::Null).await.unwrap(), json!([]));
        assert!(info(&session).await["cert_user_id"].is_null());
        assert!(CertAdd.handle(&session, &json!({ "domain": "xid.epix" })).await.is_err());

        // Link an identity through the WS command (the chain stand-in lists
        // the minted address as active for the name).
        let alice = state.test_mint_identity_address().await;
        crate::state::xid_test::link("alice", &alice);
        let res = IdentityLinkComplete
            .handle(&session, &json!({ "auth_address": alice, "name": "alice" }))
            .await
            .unwrap();
        assert_eq!(res["xid"], "alice.epix");
        assert_eq!(res["cert_user_id"], "alice@xid.epix");
        assert_eq!(res["added"], true);

        // It became the default, so this xite inherits it; the legacy list
        // renders it as an xid.epix cert.
        let list = IdentityList.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(list["identities"][0]["selected"], true);
        assert_eq!(list["default"], alice);
        assert_eq!(list["scope"], "inherit");
        let legacy = CertList.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(legacy[0]["domain"], "xid.epix");
        assert_eq!(legacy[0]["auth_user_name"], "alice");
        assert_eq!(legacy[0]["selected"], true);
        let i = info(&session).await;
        assert_eq!(i["cert_user_id"], "alice@xid.epix");
        assert_eq!(i["xid_directory"], "alice.epix");
        assert_eq!(i["identities"][0]["xid"], "alice.epix");

        // A second identity linked from this xite becomes its override (alice
        // stays the default), and the selection commands move it around.
        let bob = state.test_mint_identity_address().await;
        crate::state::xid_test::link("bob", &bob);
        IdentityLinkComplete
            .handle(&session, &json!({ "auth_address": bob, "name": "bob" }))
            .await
            .unwrap();
        let i = info(&session).await;
        assert_eq!(i["cert_user_id"], "bob@xid.epix");
        assert_eq!(i["identity_scope"], "xite");
        assert_eq!(
            IdentitySelect.handle(&session, &json!({ "auth_address": null })).await.unwrap(),
            "ok"
        );
        assert_eq!(info(&session).await["cert_user_id"], "alice@xid.epix");
        assert_eq!(
            IdentitySetDefault.handle(&session, &json!({ "auth_address": bob })).await.unwrap(),
            "ok"
        );
        assert_eq!(info(&session).await["cert_user_id"], "bob@xid.epix");
        assert_eq!(
            IdentitySelect.handle(&session, &json!({ "auth_address": alice })).await.unwrap(),
            "ok"
        );
        let i = info(&session).await;
        assert_eq!(i["cert_user_id"], "alice@xid.epix");
        assert_eq!(i["identity_scope"], "xite");
        assert_eq!(
            IdentitySelect.handle(&session, &json!({ "auth_address": alice })).await.unwrap(),
            "Not changed"
        );

        // certSet "" browses this xite anonymously; the default is untouched.
        CertSet.handle(&session, &json!([""])).await.unwrap();
        let i = info(&session).await;
        assert!(i["cert_user_id"].is_null());
        assert_eq!(i["identity_scope"], "none");
        assert_eq!(IdentityList.handle(&session, &Value::Null).await.unwrap()["default"], bob);

        // Unknown identities are refused; removing the default clears it.
        assert!(IdentitySelect
            .handle(&session, &json!({ "auth_address": "epix1nobody" }))
            .await
            .is_err());
        assert_eq!(
            IdentityRemove.handle(&session, &json!({ "auth_address": bob })).await.unwrap(),
            "ok"
        );
        let list = IdentityList.handle(&session, &Value::Null).await.unwrap();
        assert_eq!(list["identities"].as_array().unwrap().len(), 1);
        assert!(list["default"].is_null());
        assert_eq!(list["unlinked"], json!([bob]));
    }

    #[tokio::test]
    async fn xid_resolve_accepts_peer_address() {
        // The xID xite's link flow sends `{peer_address}`; dotted names are
        // forward-resolved, so the parameter is read without any chain call.
        assert_eq!(xid_param(&json!({ "peer_address": "epix1abc" }), "address"), Some("epix1abc"));
        assert_eq!(xid_param(&json!({ "address": "epix1abc" }), "address"), Some("epix1abc"));
        assert_eq!(xid_param(&json!(["epix1abc"]), "address"), Some("epix1abc"));
        assert_eq!(xid_param(&json!({}), "address"), None);
    }

    #[tokio::test]
    async fn permission_details_refuse_legacy_and_unavailable_channels() {
        let state = AppState::new("test");
        let session = WsSession::new(state, Some("talk.epix".into()));
        assert!(PermissionDetails.handle(&session, &json!([PRIVATE_CHANNELS])).await.is_err());
        for removed in ["CHANNELS", "Channels:talk", "Channels:mail", "Channels:<img src=x>"] {
            assert_eq!(
                PermissionDetails.handle(&session, &json!(removed)).await.unwrap(),
                json!(""),
                "{removed}"
            );
        }
        assert_eq!(PermissionDetails.handle(&session, &json!("Nope")).await.unwrap(), json!(""));
    }

    #[test]
    fn feed_sql_safety() {
        assert!(is_safe_feed_sql("SELECT post_id, title, date_added FROM post"));
        assert!(is_safe_feed_sql("SELECT * FROM post WHERE body LIKE '%hi%'"));
        assert!(!is_safe_feed_sql("SELECT 1; DROP TABLE post"));
        assert!(!is_safe_feed_sql("SELECT 1 -- comment"));
        assert!(!is_safe_feed_sql("DELETE FROM post"));
        assert!(!is_safe_feed_sql("SELECT 1 /* x */"));
        assert!(!is_safe_feed_sql("INSERT INTO post VALUES (1)"));
    }

    #[test]
    fn parse_search_splits_xite_and_type_filters() {
        // EpixNet's parseSearch: everything before the first marker is the
        // text; marker values run to the next marker or the end.
        let (text, filters) = parse_search("hello world");
        assert_eq!(text, "hello world");
        assert!(filters.is_empty());

        let (text, filters) = parse_search("exploit site: EpixTalk type: comment");
        assert_eq!(text, "exploit");
        assert_eq!(filters["site"], "EpixTalk");
        assert_eq!(filters["type"], "comment");

        let (text, filters) = parse_search("site:talk.epix");
        assert_eq!(text, "");
        assert_eq!(filters["site"], "talk.epix");
    }

    #[test]
    fn feed_limits_null_day_limit_means_unfiltered() {
        // Absent -> the 3-day default.
        assert_eq!(feed_limits(&json!({ "limit": 20 })), (20, 3));
        // Explicit null -> no day filter (the dashboard pages back to the
        // beginning of history this way; EpixNet treats None the same).
        assert_eq!(feed_limits(&json!({ "limit": 20, "day_limit": null })), (20, 0));
        assert_eq!(feed_limits(&json!([20, null])), (20, 0));
        // A real value passes through.
        assert_eq!(feed_limits(&json!({ "limit": 50, "day_limit": 8 })), (50, 8));
    }

    #[test]
    fn build_feed_query_wraps_and_inlines_params() {
        let q = build_feed_query("SELECT * FROM post", 3, 10, &Value::Null);
        assert!(q.starts_with("SELECT * FROM (SELECT * FROM post)"));
        // CAST is load-bearing: strftime is TEXT and the subquery column has no
        // affinity, so an uncast comparison is false for every integer row.
        assert!(q.contains("date_added > CAST(strftime"), "cast day filter: {q}");
        assert!(q.ends_with("ORDER BY date_added DESC LIMIT 10"));

        let q = build_feed_query("SELECT * FROM post WHERE id IN (:params)", 0, 5, &json!([1, "a'b"]));
        assert!(q.contains("IN (1,'a''b')"), "params inlined + escaped: {q}");
        assert!(!q.contains("strftime"), "no day filter when day_limit=0");
    }

    #[tokio::test]
    async fn feed_query_aggregates_followed_xites() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        storage
            .write(
                "dbschema.json",
                br#"{ "db_name":"Blog","db_file":"db.db","version":2,
                     "maps": { "data/.*/data.json": { "to_table": [{"node":"posts","table":"post"}] } },
                     "tables": { "post": { "cols": [["post_id","INTEGER"],["title","TEXT"],["date_added","INTEGER"],["json_id","INTEGER"]] } } }"#,
            )
            .unwrap();
        storage
            .write(
                "data/alice/data.json",
                br#"{ "posts": [ {"post_id":1,"title":"Old","date_added":100},
                                 {"post_id":2,"title":"New","date_added":300} ] }"#,
            )
            .unwrap();

        let xite = "1BlogAddr";
        let state = AppState::new("test");
        state
            .add_xite(
                xite,
                XiteEntry {
                    storage,
                    content: Some(json!({
                        "files": {
                            "dbschema.json": {},
                            "data/alice/data.json": {}
                        }
                    })),
                },
            )
            .await;
        state.set_owned(xite, true).await;
        state
            .set_feed_follow(
                xite,
                json!({ "posts": ["SELECT post_id, title, date_added FROM post", []] }),
            )
            .await;

        let session = WsSession::new(state, Some(xite.to_string()));
        // day_limit = 0 so ancient test timestamps aren't filtered.
        let out = FeedQuery.handle(&session, &json!([10, 0])).await.unwrap();

        assert_eq!(out["sites"], 1);
        assert_eq!(out["num"], 2);
        let rows = out["rows"].as_array().unwrap();
        // Newest first, tagged with xite + feed_name.
        assert_eq!(rows[0]["title"], "New");
        assert_eq!(rows[1]["title"], "Old");
        assert_eq!(rows[0]["site"], xite);
        assert_eq!(rows[0]["feed_name"], "posts");
    }

    /// A local source's rows sit under the same day window as every followed
    /// feed. When they ignored it, a mailbox of old threads filled the first
    /// `limit` rows on its own, so the dashboard (which widens only when a
    /// window comes back short) never widened and showed nothing but mail.
    #[tokio::test]
    async fn feed_query_applies_day_limit_to_local_rows() {
        struct Mailbox;
        #[async_trait]
        impl crate::local_feed::LocalFeedSource for Mailbox {
            async fn feed_rows(&self, _limit: i64) -> Vec<Value> {
                let day = 86_400.0;
                vec![
                    json!({ "type": "channel", "title": "recent", "date_added": now_secs() - day }),
                    json!({ "type": "channel", "title": "old", "date_added": now_secs() - 40.0 * day }),
                ]
            }
            async fn notification_entry(&self) -> Option<Value> {
                None
            }
        }

        let state = AppState::new("test");
        state.register_local_source(std::sync::Arc::new(Mailbox)).await;
        let session = WsSession::new(state, None);
        let titles = |out: &Value| -> Vec<String> {
            out["rows"].as_array().unwrap().iter().map(|r| r["title"].as_str().unwrap().to_string()).collect()
        };

        let windowed = FeedQuery.handle(&session, &json!({ "limit": 20, "day_limit": 3 })).await.unwrap();
        assert_eq!(titles(&windowed), ["recent"], "3-day window drops the 40-day-old row");

        let unbounded = FeedQuery.handle(&session, &json!({ "limit": 20, "day_limit": null })).await.unwrap();
        assert_eq!(titles(&unbounded), ["recent", "old"], "no window keeps both");
    }
}

#[cfg(test)]
#[path = "command/tests/sidebar_maintenance.rs"]
mod sidebar_maintenance_tests;

#[cfg(test)]
#[path = "command/tests/bare_params.rs"]
mod bare_params_tests;

#[cfg(test)]
#[path = "command/tests/merger_requests.rs"]
mod merger_requests_tests;

#[cfg(test)]
#[path = "command/tests/merged_identity.rs"]
mod merged_identity_tests;

#[cfg(test)]
#[path = "command/tests/page_authority.rs"]
mod page_authority_tests;
