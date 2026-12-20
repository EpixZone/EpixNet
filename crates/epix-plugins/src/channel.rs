//! The Channel plugin: metadata-private channels (mail / DMs today, forum
//! categories later), as a *consumer* of the generic anonymous-envelope-pool
//! primitive (`epix_ui::pool`).
//!
//! The core node knows nothing about channels. This plugin owns everything
//! channel-specific — the private index ([`epix_channel::ChannelDb`]), the crypto
//! engine ([`epix_envelope::Engine`]), the trial-decrypt indexer, and the
//! `channel*` WS commands — and reaches the node only through generic seams: it
//! subscribes to
//! the pool-delta bus, appends records via [`AppState::append_pool_record`],
//! derives its identity secret via [`AppState::derive_consumer_seed`] (the
//! master seed never leaves the node), and stashes its state in the generic
//! capability registry so its commands can retrieve it.
//!
//! ## Engine
//! The plugin runs `epix_pairwise_engine::PairwiseEngine`: a hybrid handshake
//! (X25519 with ML-KEM-1024) and a Triple Ratchet. There is no other engine.

mod cutover;
mod ratchet_control;
mod rescan;
mod registry;
pub(crate) use registry::{
    active_channels, channel_active, channel_granted, channel_state, identity_channel_state,
};
pub(crate) mod prekeys;
mod sent_history;
mod signing;
pub(crate) mod siblings;
pub(crate) mod unclaimed;
mod waiting;

use async_trait::async_trait;
use base64::Engine as _;
use epix_channel::{ChannelDb, IdentityDb, RevokedDevice};
use epix_envelope::{Engine, IdentitySecret, PendingOutbound, ProcessOutcome};
use epix_plugin::Plugin;
use epix_ui::state::AppState;
use epix_ui::{WsCommand, WsSession};
use serde_json::{json, Value};
use std::sync::Arc;

/// The one kind of thread a channel holds. The tag predates one private file
/// per channel xite and is still what pages name.
const DEFAULT_APP: &str = "mail";

/// Capability-registry key under which this plugin stashes [`ChannelState`].
pub const CHANNEL_CAP: &str = "channel";
/// Anti-entropy sweep cadence for the current-week pool shards.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// Failed durable-outbox appends are retried after this delay.
const OUTBOX_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// The channel-specific state a running node holds — installed once at startup and
/// retrieved by the `channel*` commands from the bound `AppState`.
/// The directory: the xite that holds every identity's key bundle
/// (`data/users/<name>.epix/`). It is the xID xite, so linking an identity and
/// publishing its channel keys land in one place. It holds no messages: each
/// channel xite owns its own pool.
pub const DIRECTORY_XITE: &str = epix_ui::state::XID_XITE_ADDRESS;

/// The optional first-party Mail client. Its address also identifies the
/// private file used for existing mail and the legacy operator API.
pub const EPIX_MAIL_XITE: &str = "epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa";

/// Environment variable that names another xite as Epix Mail, for test
/// networks. A sealed lab cannot hold the real Mail xite: its root is signed
/// with the owner's key, which a lab does not have, so a lab's Mail is its
/// own signed copy at another address. With this set to that address the node
/// treats the copy as the mail client: no permission prompt, the feed and the
/// dashboard link to it, and `channelSessionInfo` names it.
///
/// It gives nothing that the operator of the node cannot already give: the
/// `ADMIN` permission on any xite gives a page the same access. Whoever can
/// set the node's environment can also replace its data directory.
pub const MAIL_XITE_ENV: &str = "EPIX_LAB_MAIL_XITE";

/// Environment variable that names another xite as the directory, for test
/// networks, for the same reason as [`MAIL_XITE_ENV`]: a lab cannot sign the
/// real xID xite. A bundle is trusted through the chain, never through the
/// xite it was read from, so this moves no trust.
pub const DIRECTORY_XITE_ENV: &str = "EPIX_LAB_DIRECTORY_XITE";

/// The xite a value of a lab variable selects: `default` when it is unset or
/// blank, the named xite when it is a well-formed address (in the lowercase
/// form addresses are compared in), and an error otherwise.
fn lab_xite_from(var: &str, default: &str, value: Option<&str>) -> Result<String, String> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default.to_string());
    };
    if !epix_crypt::is_valid_address(value) {
        return Err(format!("{var} is not a xite address: {value:?}"));
    }
    Ok(value.to_ascii_lowercase())
}

#[cfg(test)]
fn mail_xite_from(value: Option<&str>) -> Result<String, String> {
    lab_xite_from(MAIL_XITE_ENV, EPIX_MAIL_XITE, value)
}

/// The outcome of reading a lab variable, kept for the life of the process.
struct LabXite {
    address: String,
    /// Why the variable's value was not used, if it was refused.
    refused: Option<String>,
}

/// What the node does with a lab variable as the process sees it. Fails
/// closed: a value the node cannot use never moves a role anywhere; the real
/// address keeps it and the reason is kept for the log.
fn lab_xite_resolve(
    var: &str,
    default: &str,
    value: Result<String, std::env::VarError>,
) -> LabXite {
    let resolved = match value {
        Ok(value) => lab_xite_from(var, default, Some(&value)),
        Err(std::env::VarError::NotPresent) => lab_xite_from(var, default, None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{var} is not valid UTF-8")),
    };
    match resolved {
        Ok(address) => LabXite { address, refused: None },
        Err(reason) => LabXite { address: default.to_string(), refused: Some(reason) },
    }
}

fn mail_xite_resolve(var: Result<String, std::env::VarError>) -> LabXite {
    lab_xite_resolve(MAIL_XITE_ENV, EPIX_MAIL_XITE, var)
}

fn mail_xite_setting() -> &'static LabXite {
    static SETTING: std::sync::OnceLock<LabXite> = std::sync::OnceLock::new();
    SETTING.get_or_init(|| mail_xite_resolve(std::env::var(MAIL_XITE_ENV)))
}

fn directory_xite_setting() -> &'static LabXite {
    static SETTING: std::sync::OnceLock<LabXite> = std::sync::OnceLock::new();
    SETTING.get_or_init(|| {
        lab_xite_resolve(DIRECTORY_XITE_ENV, DIRECTORY_XITE, std::env::var(DIRECTORY_XITE_ENV))
    })
}

/// The xite this node treats as Epix Mail: [`EPIX_MAIL_XITE`], unless a test
/// network named its own copy through [`MAIL_XITE_ENV`]. Read once.
pub fn mail_xite() -> &'static str {
    &mail_xite_setting().address
}

/// The xite this node reads and publishes key bundles in: [`DIRECTORY_XITE`],
/// unless a test network named its own through [`DIRECTORY_XITE_ENV`]. Read
/// once.
pub fn directory_xite() -> &'static str {
    &directory_xite_setting().address
}

pub struct ChannelState {
    /// Weak so the registry can own both active and parked channels.
    registry: std::sync::OnceLock<std::sync::Weak<registry::Registry>>,
    pub db: Arc<ChannelDb>,
    /// What belongs to an identity and not to one channel: prekey
    /// generations, peer pins, consumed openers.
    pub identity_db: Arc<IdentityDb>,
    pub engine: Arc<dyn Engine>,
    /// The directory: where key bundles are read and published.
    pub directory: String,
    /// The channel xite this state serves: its pool holds the records and
    /// its address names the private file.
    pub xite: String,
    /// Set once the directory is on the node with its verified user rules.
    /// Gates bundle publishing and key lookups, nothing else.
    pub directory_ready: Arc<std::sync::atomic::AtomicBool>,
    pub directory_ready_notify: Arc<tokio::sync::Notify>,
    /// Set once the channel xite is on the node and declares its pool.
    pub channel_ready: std::sync::atomic::AtomicBool,
    /// Wakes the per-identity setup worker (see `channel_setup`).
    pub setup_wake: Arc<tokio::sync::Notify>,
    /// Per identity: when this device signs its name's folder again because a
    /// sibling's bundle in it is one no sender can use (see [`siblings`]).
    pub(crate) sibling_nudges: Arc<std::sync::Mutex<std::collections::HashMap<i64, siblings::Nudge>>>,
    /// Serializes the send path. Detection tags and AEAD nonces are a pure
    /// deterministic function of ratchet state, so two concurrent sends that read
    /// the SAME session before either persists would seal from identical state —
    /// reusing a ChaCha20-Poly1305 (key, nonce) pair (catastrophic) and emitting
    /// two records with the same tag. Holding this across the whole seal→persist
    /// critical section makes each send read the previous send's advanced state.
    pub send_lock: tokio::sync::Mutex<()>,
    /// Serializes SQLite staging with RLN usage reconciliation/finalization.
    /// Network delivery never holds this lock.
    pub outbox_lock: Arc<tokio::sync::Mutex<()>>,
    /// Coalesces immediate and background delivery attempts without blocking a
    /// new logical send from sealing and staging while a peer dial is slow.
    pub delivery_lock: tokio::sync::Mutex<()>,
    /// When the outbox worker last tried the messages that wait for a
    /// recipient's keys (ms since the epoch).
    pub(crate) waiting_retry_ms: std::sync::atomic::AtomicI64,
    /// False while provisional RLN usage has not been durably reconciled. No
    /// queued record may become externally visible and be acknowledged then.
    pub rln_usage_ready: Arc<std::sync::atomic::AtomicBool>,
    /// Coalesces failed index attempts into one persistent retained-shard scan
    /// worker. Notify keeps one wakeup while the worker is already retrying.
    pub index_retry: tokio::sync::Notify,
    /// The mobile barrier joins the same cold scan as the boot task.
    initial_scan: tokio::sync::OnceCell<()>,
    /// Earlier shard records that have become decryptable.
    rescans: rescan::Rescans,
    /// Full rescans run, for the rescan test.
    #[cfg(test)]
    full_rescans: std::sync::atomic::AtomicUsize,
}

impl ChannelState {
    pub fn new(
        db: Arc<ChannelDb>,
        identity_db: Arc<IdentityDb>,
        engine: Arc<dyn Engine>,
        directory: String,
        xite: String,
    ) -> Self {
        Self {
            registry: Default::default(),
            db,
            identity_db,
            engine,
            directory,
            xite,
            directory_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            directory_ready_notify: Arc::new(tokio::sync::Notify::new()),
            channel_ready: std::sync::atomic::AtomicBool::new(false),
            setup_wake: Arc::new(tokio::sync::Notify::new()),
            sibling_nudges: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            send_lock: tokio::sync::Mutex::new(()),
            outbox_lock: Arc::new(tokio::sync::Mutex::new(())),
            delivery_lock: tokio::sync::Mutex::new(()),
            waiting_retry_ms: std::sync::atomic::AtomicI64::new(0),
            rln_usage_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            index_retry: tokio::sync::Notify::new(),
            initial_scan: tokio::sync::OnceCell::new(),
            rescans: rescan::Rescans::default(),
            #[cfg(test)]
            full_rescans: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(db: Arc<ChannelDb>, engine: Arc<dyn Engine>, xite: String) -> Self {
        let identity_db = Arc::new(IdentityDb::memory().expect("in-memory identity database"));
        // One test xite plays both roles.
        let state = Self::new(db, identity_db, engine, xite.clone(), xite);
        // Unit tests stage sends without the RLN reconciliation pass.
        state.rln_usage_ready.store(true, std::sync::atomic::Ordering::Release);
        state
    }
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn active_rln_outbox_reservations(
    db: &ChannelDb,
    xite: &str,
) -> Result<Vec<(String, u64, [u8; 32])>, String> {
    db.pending_outbound(usize::MAX)
        .map_err(|error| error.to_string())?
        .into_iter()
        .filter(|row| row.recovery.rln.is_some())
        .map(|row| {
            let epoch = row
                .record
                .get("epoch")
                .and_then(Value::as_i64)
                .ok_or("queued RLN record has no epoch")?;
            let ct = row
                .record
                .get("ct")
                .and_then(Value::as_str)
                .ok_or("queued RLN record has no ciphertext")
                .and_then(|value| {
                    base64::engine::general_purpose::STANDARD
                        .decode(value)
                        .map_err(|_| "queued RLN record has invalid ciphertext")
                })?;
            Ok((
                xite.to_string(),
                epoch.max(0) as u64,
                epix_content::pool::rln_reservation_id(epoch, &ct),
            ))
        })
        .collect::<Result<Vec<_>, &str>>()
        .map_err(str::to_string)
}

fn reconcile_rln_usage(ms: &ChannelState, rln: &crate::rln::RlnAdmission) -> Result<(), String> {
    // Include parked channels so disabling a client never frees a
    // reservation for an already staged message.
    let mut active = Vec::new();
    for (address, db) in ms.databases() {
        active.extend(active_rln_outbox_reservations(&db, &address)?);
    }
    rln.reconcile_outbox_reservations(&active)
}

#[cfg(not(test))]
fn rln_reconcile_retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(1u64 << attempt.saturating_sub(1).min(6))
}

#[cfg(test)]
fn rln_reconcile_retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_millis(u64::from(attempt.min(64)))
}

async fn run_rln_reconcile_retry<F, Fut>(ready: &std::sync::atomic::AtomicBool, mut reconcile: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let mut attempt = 0u32;
    while !ready.load(std::sync::atomic::Ordering::Acquire) {
        attempt = attempt.saturating_add(1);
        match reconcile().await {
            Ok(()) => {
                ready.store(true, std::sync::atomic::Ordering::Release);
                return;
            }
            Err(_) => tokio::time::sleep(rln_reconcile_retry_delay(attempt)).await,
        }
    }
}

async fn monitor_rln_usage_reconciliation(
    state: Arc<AppState>,
    ms: Arc<ChannelState>,
    rln: Arc<crate::rln::RlnAdmission>,
) {
    loop {
        {
            // A cancelled reservation batch can poison the usage ledger if its
            // rollback cannot be persisted. Detect that state under the same
            // staging lock used by ChannelSend, then force the normal durable
            // reload and reconciliation loop before another send can stage.
            let _staging_guard = ms.outbox_lock.lock().await;
            if !rln.usage_ledger_healthy() {
                ms.rln_usage_ready
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }
        run_rln_reconcile_retry(&ms.rln_usage_ready, || {
            let state = state.clone();
            let ms = ms.clone();
            let rln = rln.clone();
            async move {
                let result = {
                    let _staging_guard = ms.outbox_lock.lock().await;
                    reconcile_rln_usage(&ms, &rln)
                };
                if let Err(error) = &result {
                    state
                        .log(
                            "ERROR",
                            &format!("could not reconcile RLN outbox reservations: {error}"),
                        )
                        .await;
                }
                result
            }
        })
        .await;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

async fn channel_staging_guard(
    ms: &ChannelState,
) -> Result<tokio::sync::MutexGuard<'_, ()>, String> {
    let guard = ms.outbox_lock.lock().await;
    if !ms
        .rln_usage_ready
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err("RLN usage reconciliation is incomplete; channel send was not staged".into());
    }
    Ok(guard)
}

/// Normalize a recipient id to its user directory name (`name.epix`).
pub(crate) fn norm_xid(x: &str) -> String {
    let x = x.trim().trim_end_matches('.');
    if x.ends_with(".epix") {
        x.to_string()
    } else {
        format!("{x}.epix")
    }
}

fn normalized_recipients(values: &[Value]) -> Vec<String> {
    let mut recipients: Vec<_> = values
        .iter()
        .filter_map(Value::as_str)
        .map(norm_xid)
        .collect();
    recipients.sort();
    recipients.dedup();
    recipients
}

/// Node-wide identity administration remains restricted to trusted clients.
async fn channel_client_ok(s: &WsSession) -> Result<(), String> {
    if s.trusted {
        return Ok(());
    }
    // A public gateway serves its pages to every visitor, so a page there
    // would read and send as the gateway node's own identities. Channels are
    // reachable only from the operator socket on such a node, like local
    // profiles.
    if s.state.ui_restrict().await {
        return Err("Channels are unavailable on public gateways".to_string());
    }
    let xite = s.address().map_err(|_| "channels: no xite bound".to_string())?;
    if xite == mail_xite() && registry::event_allowed(&s.state, xite).await {
        return Ok(());
    }
    // A private channel grant never grants identity administration.
    if s.state.xite_permissions(xite).await.iter().any(|p| p == "ADMIN") {
        return Ok(());
    }
    Err("channels: this xite has no channel permission".to_string())
}

/// The identity a command acts as: its private-index row, linked address,
/// directory name and channel secret.
pub(crate) struct IdentityCtx {
    pub identity_id: i64,
    pub auth: String,
    pub xid: String,
    pub secret: IdentitySecret,
}

/// The first object parameter of a command (`[{...}]` or `{...}`).
fn first_param_object(p: &Value) -> Option<&Value> {
    p.as_array()
        .and_then(|a| a.first())
        .filter(|v| v.is_object())
        .or_else(|| p.is_object().then_some(p))
}

/// The identity a command acts as: an explicit `{auth_address}` / `{xid}`
/// parameter naming a held identity, else the calling xite's effective one.
/// `Ok(None)` means the xite is browsed anonymously - reads return empty.
pub(crate) async fn resolve_identity(
    s: &WsSession,
    ms: &ChannelState,
    p: &Value,
) -> Result<Option<IdentityCtx>, String> {
    let explicit = registry::identity_selector(p)?;
    if !registry::can_choose_identity(s).await {
        let current = s.state.identity_for(s.address()?).await;
        if let Some(key) = explicit {
            let key = key.trim().to_lowercase();
            let bare = key.strip_suffix(".epix").unwrap_or(&key);
            if !current.as_ref().is_some_and(|id| id.auth_address == key || id.name == bare) {
                return Err("channels: only the selected identity is available".into());
            }
        }
        return match current {
            Some(identity) => identity_ctx_for(&s.state, ms, &identity).await.map(Some),
            None => Ok(None),
        };
    }
    let identity = match explicit {
        Some(key) => {
            let key = key.trim().to_lowercase();
            let bare = key.strip_suffix(".epix").unwrap_or(&key).to_string();
            let named = s
                .state
                .identities()
                .await
                .into_iter()
                .find(|i| i.auth_address == key || i.name == bare)
                .ok_or_else(|| format!("unknown identity {key}"))?;
            Some(named)
        }
        None => s.state.identity_for(s.address().unwrap_or("")).await,
    };
    match identity {
        Some(identity) => identity_ctx_for(&s.state, ms, &identity).await.map(Some),
        None => Ok(None),
    }
}

/// [`resolve_identity`] for commands that act as an identity: sends, marks,
/// deletions. Anonymous callers get `XID_REQUIRED`.
pub(crate) async fn require_identity(
    s: &WsSession,
    ms: &ChannelState,
    p: &Value,
) -> Result<IdentityCtx, String> {
    resolve_identity(s, ms, p)
        .await?
        .ok_or_else(|| epix_user::XID_REQUIRED.to_string())
}

pub(crate) async fn identity_ctx_for(
    state: &Arc<AppState>,
    ms: &ChannelState,
    identity: &epix_user::Identity,
) -> Result<IdentityCtx, String> {
    let identity_id = ensure_identity_row(ms, identity)?;
    let seed = state.derive_consumer_seed("channel", &identity.auth_address).await;
    Ok(IdentityCtx {
        identity_id,
        auth: identity.auth_address.clone(),
        xid: identity.xid(),
        secret: IdentitySecret::new(seed),
    })
}

/// The row of a linked identity, created on first use. `identity.db` gives
/// the identity its id and keeps its setup state; the channel file keeps a
/// copy under the same id, which is what its own rows refer to.
pub(crate) fn ensure_identity_row(
    ms: &ChannelState,
    identity: &epix_user::Identity,
) -> Result<i64, String> {
    let db_err = |e: epix_core::Error| e.to_string();
    let xid = identity.xid();
    let auth = identity.auth_address.as_str();
    let (identity_id, enabled) = match ms.identity_db.identity_by_auth(auth).map_err(db_err)? {
        Some(row) => {
            if row.xid != xid {
                // The upsert would clear a stored bundle; pass it back.
                ms.identity_db
                    .upsert_identity(&xid, auth, 0, row.bundle_json.as_deref())
                    .map_err(db_err)?;
            }
            (row.identity_id, row.enabled)
        }
        None => (
            ms.identity_db.upsert_identity(&xid, auth, 0, None).map_err(db_err)?,
            true,
        ),
    };
    // The node setup worker also covers identities linked after activation.
    if ms.is_setup_context() {
        for (_, db) in ms.databases() {
            db.mirror_identity(identity_id, &xid, auth, enabled).map_err(db_err)?;
        }
    } else {
        ms.db.mirror_identity(identity_id, &xid, auth, enabled).map_err(db_err)?;
    }
    Ok(identity_id)
}

/// Turn one identity's channels on or off, in `identity.db` and in the
/// channel file's copy (its unread counts skip an identity that is off).
pub(crate) fn set_identity_enabled(
    ms: &ChannelState,
    identity_id: i64,
    enabled: bool,
) -> Result<(), String> {
    let db_err = |e: epix_core::Error| e.to_string();
    ms.identity_db.set_identity_enabled(identity_id, enabled).map_err(db_err)?;
    for (_, db) in ms.databases() {
        db.set_identity_enabled(identity_id, enabled).map_err(db_err)?;
    }
    Ok(())
}

/// Forget the identity and its messages in every active and parked file.
pub(crate) fn delete_identity(ms: &ChannelState, identity_id: i64) -> Result<(), String> {
    let db_err = |e: epix_core::Error| e.to_string();
    for (_, db) in ms.databases() {
        db.delete_identity(identity_id).map_err(db_err)?;
    }
    ms.identity_db.delete_identity(identity_id).map_err(db_err)
}

/// Weeks a new prekey generation may be used to start a thread.
pub(crate) const PREKEY_LIFETIME_WEEKS: i64 = 16;

/// The week of a clock value, as pool shards count weeks.
pub(crate) fn week_of_ms(now_ms: i64) -> i64 {
    epix_content::pool::week_of(epix_content::pool::epoch_now(now_ms))
}

/// Up to 32 fresh random bytes from the operating system.
fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    hex::decode(epix_crypt::new_seed())
        .ok()
        .and_then(|bytes| bytes.get(..N)?.try_into().ok())
        .ok_or_else(|| "no randomness from the operating system".to_string())
}

/// What this device holds for one identity: its incarnation and its prekey
/// generations, each with the week it expires in.
pub(crate) struct LocalKeys {
    pub inst: [u8; 16],
    pub prekeys: Vec<(epix_envelope::HeldPrekey, i64)>,
}

/// Read what the device holds for an identity. Generations that were never
/// published (no bundle hash yet) cannot have been written to, and are left
/// out.
pub(crate) fn local_keys(ms: &ChannelState, identity_id: i64) -> Result<Option<LocalKeys>, String> {
    let Some(inst) = ms.identity_db.inst(identity_id).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let prekeys = ms
        .identity_db
        .prekeys(identity_id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter_map(|row| {
            Some((
                epix_envelope::HeldPrekey {
                    pk_idx: row.pk_idx,
                    secret: epix_envelope::PrekeySecret {
                        secret: row.secret.clone(),
                    },
                    bundle_hash: row.bundle_hash?,
                },
                row.exp_week,
            ))
        })
        .collect();
    Ok(Some(LocalKeys { inst, prekeys }))
}

/// Build one identity's signed device bundle for its newest prekey
/// generation, creating the device's incarnation and its first generation when
/// it has none. Address, signing key, channel seed and directory name all
/// come from the same linked identity. A generation this call makes gets a
/// `pk_idx` of `at_least` or more: the caller passes one more than the highest
/// it has seen published for this device.
pub(crate) fn ensure_identity_bundle(
    ms: &ChannelState,
    ctx: &IdentityCtx,
    auth_privatekey: &str,
    at_least: u32,
    now_ms: i64,
) -> Result<Value, String> {
    let signer = epix_crypt::privatekey_to_address(auth_privatekey).map_err(|e| e.to_string())?;
    if signer != ctx.auth {
        return Err("channel auth key does not match the linked address".into());
    }
    let identity_id = ctx.identity_id;
    let db_err = |e: epix_core::Error| e.to_string();
    let inst = match ms.identity_db.inst(identity_id).map_err(db_err)? {
        Some(inst) => inst,
        None => {
            let inst = random_bytes::<16>()?;
            ms.identity_db.set_inst(identity_id, &inst).map_err(db_err)?;
            inst
        }
    };
    if ms.identity_db.prekeys(identity_id).map_err(db_err)?.is_empty() {
        prekeys::add_generation(ms, identity_id, &ctx.secret, at_least, now_ms)?;
    }
    let (bundle, hash) = sign_newest_generation(ms, ctx, &inst, auth_privatekey)?;
    let newest_hash = newest_generation(ms, identity_id)?.bundle_hash;
    if newest_hash == Some(hash) {
        return Ok(bundle);
    }
    if newest_hash.is_none() {
        ms.identity_db
            .set_prekey_bundle_hash(identity_id, newest_generation(ms, identity_id)?.pk_idx, &hash)
            .map_err(db_err)?;
        return Ok(bundle);
    }
    // The generation was published under another signed payload: the name or
    // the incarnation or the signing scheme changed since. One `pk_idx` names one bundle, so the
    // changed bundle is a new generation.
    let pk_idx = prekeys::add_generation(ms, identity_id, &ctx.secret, at_least, now_ms)?;
    let (bundle, hash) = sign_newest_generation(ms, ctx, &inst, auth_privatekey)?;
    ms.identity_db
        .set_prekey_bundle_hash(identity_id, pk_idx, &hash)
        .map_err(db_err)?;
    Ok(bundle)
}

fn newest_generation(ms: &ChannelState, identity_id: i64) -> Result<epix_channel::PrekeyRow, String> {
    ms.identity_db
        .prekeys(identity_id)
        .map_err(|e| e.to_string())?
        .pop()
        .ok_or_else(|| "the device holds no prekey generation".to_string())
}

/// The signed bundle of an identity's newest generation, and its hash.
fn sign_newest_generation(
    ms: &ChannelState,
    ctx: &IdentityCtx,
    inst: &[u8; 16],
    auth_privatekey: &str,
) -> Result<(Value, [u8; 32]), String> {
    let newest = newest_generation(ms, ctx.identity_id)?;
    let mut bundle = ms.engine.build_bundle(
        &ctx.secret,
        &ctx.xid,
        &epix_envelope::PrekeySecret {
            secret: newest.secret.clone(),
        },
        newest.pk_idx,
        newest.exp_week,
        inst,
    );
    ms.engine
        .sign_bundle(&ctx.secret, &mut bundle, auth_privatekey)
        .map_err(|_| "could not sign the device key bundle")?;
    if !ms.engine.verify_bundle(&bundle) {
        return Err("generated channel bundle failed authenticated verification".into());
    }
    let info = ms
        .engine
        .bundle_info(&bundle)
        .ok_or("generated channel bundle has no usable keys")?;
    // This binding comes from our own linked device and locally derived
    // signing key. It needs no network lookup, even on the first publish.
    if !ms.identity_db.check_signing_pin(
        &ctx.xid, &ctx.auth, &info.ik, &info.signing_key_hash, true,
    ).map_err(|e| e.to_string())? {
        return Err("local device keys disagree with the trusted xID signing key".into());
    }
    Ok((bundle, info.hash))
}

/// Bundles for tests: a device that has published its first generation.
#[cfg(test)]
pub(crate) mod test_support {
    use epix_envelope::{Engine, IdentitySecret};
    use epix_pairwise_engine::PairwiseEngine;
    use serde_json::Value;

    pub(crate) fn device_seed() -> [u8; 32] {
        super::random_bytes().unwrap()
    }

    /// The signed hybrid bundle of a device with this seed, under `xid`,
    /// with the linked auth key given. Returns the bundle and the prekey it
    /// publishes.
    pub(crate) fn signed_bundle_with_key(
        seed: [u8; 32],
        xid: &str,
        auth_key: &str,
        pk_idx: u32,
    ) -> (Value, epix_envelope::HeldPrekey, i64) {
        let exp = super::week_of_ms(super::now_ms()) + super::PREKEY_LIFETIME_WEEKS;
        signed_bundle_until(seed, xid, auth_key, pk_idx, exp)
    }

    /// [`signed_bundle_with_key`] with the week the bundle expires in.
    pub(crate) fn signed_bundle_until(
        seed: [u8; 32],
        xid: &str,
        auth_key: &str,
        pk_idx: u32,
        exp: i64,
    ) -> (Value, epix_envelope::HeldPrekey, i64) {
        let engine = PairwiseEngine;
        let id = IdentitySecret::new(seed);
        let random: [u8; 32] = super::random_bytes().unwrap();
        let secret = engine.new_prekey(&id, &random, pk_idx);
        let mut inst = [0u8; 16];
        inst.copy_from_slice(&seed[..16]);
        let mut bundle = engine.build_bundle(&id, xid, &secret, pk_idx, exp, &inst);
        engine.sign_bundle(&id, &mut bundle, auth_key).unwrap();
        assert!(engine.verify_bundle(&bundle));
        let hash = engine.bundle_info(&bundle).unwrap().hash;
        (
            bundle,
            epix_envelope::HeldPrekey {
                pk_idx,
                secret,
                bundle_hash: hash,
            },
            exp,
        )
    }

    /// [`signed_bundle_with_key`] under a fresh auth key.
    pub(crate) fn signed_bundle(seed: [u8; 32], xid: &str) -> Value {
        signed_bundle_with_key(seed, xid, &epix_crypt::new_seed(), 1).0
    }
}

fn ensure_local_sender_active(
    xid: &str,
    auth: &str,
    tombstoned: bool,
    name_active: Option<bool>,
    active_addrs: &[String],
) -> Result<(), String> {
    if tombstoned || name_active == Some(false) {
        return Err(format!("{xid}'s identity has been revoked"));
    }
    // A non-empty signer set is a positive chain result. If this device is not
    // in it, a sibling may remain active but this local signing identity cannot
    // continue an established channel session. Empty means indeterminate and
    // deliberately preserves offline messaging semantics.
    if !active_addrs.is_empty() && !active_addrs.iter().any(|a| a == auth) {
        return Err(format!("this device's identity for {xid} has been revoked"));
    }
    Ok(())
}

/// The local identities the indexer tries inbound records against (every
/// ENABLED row that has published keys), plus what an event needs to name
/// each of them.
struct LocalIdentities {
    keys: Vec<epix_envelope::LocalIdentity>,
    /// identity_id -> (xid, auth_address)
    meta: std::collections::HashMap<i64, (String, String)>,
}

async fn build_identities(state: &Arc<AppState>, ms: &ChannelState) -> LocalIdentities {
    let mut out = LocalIdentities { keys: Vec::new(), meta: std::collections::HashMap::new() };
    let Ok(rows) = ms.identity_db.identities() else { return out };
    for r in rows.into_iter().filter(|r| r.enabled) {
        // An identity with no generation yet has published nothing a sender
        // could have opened a thread to. Its sessions still receive.
        let prekeys = match local_keys(ms, r.identity_id) {
            Ok(Some(keys)) => keys.prekeys,
            Ok(None) => Vec::new(),
            Err(_) => continue,
        };
        let seed = state.derive_consumer_seed("channel", &r.auth_address).await;
        out.meta.insert(r.identity_id, (r.xid.clone(), r.auth_address.clone()));
        out.keys.push(epix_envelope::LocalIdentity::new(
            ms.engine.as_ref(),
            r.identity_id,
            IdentitySecret::new(seed),
            &r.xid,
            &prekeys,
        ));
    }
    out
}

/// Trial-decrypt a batch of pool records into the private index; push a
/// `channelEvent` per newly-indexed message. Returns whether a NEW session formed
/// (so the caller can re-scan for out-of-order records). Does not itself re-scan.
/// Every user's published key bundle on the xite, keyed by normalized xid. The
/// map is bounded by the number of xite users; used by the first-contact
/// anti-spoof check (sender_xid → bundle.ik).
/// The per-device bundle filename for a linked-identity address. `epix1…`
/// addresses are bech32 (`[0-9a-z]` only), so this is filesystem- and
/// permission-regex-safe: `data-<auth>.json` matches `data-[0-9a-z]+\.json`.
pub(crate) fn device_bundle_file(auth: &str) -> String {
    let safe: String = auth.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).collect();
    format!("data-{safe}.json")
}

/// Whether `path` is a channel key-bundle file (`data/users/<dir>/data.json`
/// or a per-device `.../data-<auth>.json`), returning `(dir, filename)`.
fn bundle_path_parts(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("data/users/")?;
    let (dir, file) = rest.rsplit_once('/')?;
    if dir.contains('/') {
        return None; // only the immediate user directory
    }
    let is_bundle =
        file == "data.json" || (file.starts_with("data-") && file.ends_with(".json"));
    is_bundle.then_some((dir, file))
}

fn bundle_xid_matches_directory(bundle: &Value, canonical_dir: &str) -> bool {
    bundle.get("xid").and_then(Value::as_str) == Some(canonical_dir)
}

/// Bind a secondary filename to the cryptographically authenticated `auth`
/// address carried by a signed bundle. The engine verifies `auth_sig`; this helper
/// only prevents a signed bundle from being copied under another device path.
fn bundle_filename_matches_auth(file: &str, bundle: &Value) -> bool {
    let Some(auth) = bundle.get("auth").and_then(Value::as_str) else {
        return false;
    };
    file == "data.json" || file == device_bundle_file(auth)
}

/// Every currently-published key bundle, grouped by xID name to the name's active
/// device bundles. Revocation decisions come from one fresh, finality-bound
/// identity snapshot per name. Only an address explicitly marked revoked becomes
/// a durable tombstone. An address absent from a definite snapshot is blocked for
/// that refresh, but is not tombstoned, so a newly-linked device can become usable
/// once a later snapshot reports it active. Only previously pinned devices can
/// be used without a finalized chain snapshot.
#[derive(Clone, Default)]
struct PublishedBundles {
    active: std::collections::HashMap<String, Vec<Value>>,
    untrusted: std::collections::HashSet<String>,
    revoked_names: std::collections::HashSet<String>,
    /// Present only when this pass obtained a finalized snapshot for the name.
    confirmed_auths: std::collections::HashMap<String, std::collections::HashSet<String>>,
    confirmed_keys: std::collections::HashSet<(String, String)>,
    /// `(normalized xid, hex identity key)` for a definitely revoked device.
    revoked_devices: std::collections::HashSet<(String, String)>,
}

impl PublishedBundles {
    fn confirm_mail_devices(
        &mut self,
        db: &ChannelDb,
        engine: &dyn Engine,
        name: &str,
        snapshot: &epix_chain::XidIdentitySnapshot,
        retained: &[Value],
    ) -> Result<(), String> {
        use epix_chain::XidIdentityStatus::Active;
        if snapshot.finality.is_none() {
            return Ok(());
        }
        let mut auths = std::collections::HashSet::new();
        for signer in &snapshot.identities {
            if snapshot.status_for(&signer.auth_address) == Some(Active)
                && !db
                    .is_device_revoked(name, Some(&signer.auth_address), "")
                    .map_err(|e| e.to_string())?
            {
                auths.insert(signer.auth_address.clone());
            }
        }
        for bundle in retained {
            if bundle["auth"]
                .as_str()
                .is_some_and(|auth| auths.contains(auth))
            {
                if let Some(ik) = engine.bundle_info(bundle).map(|info| info.ik) {
                    self.confirmed_keys
                        .insert((name.to_string(), hex::encode(ik)));
                }
            }
        }
        self.confirmed_auths.insert(name.to_string(), auths);
        Ok(())
    }

    fn verified_siblings(&self, sender: &LocalChannelSender) -> Vec<Value> {
        let name = norm_xid(&sender.xid);
        let Some(confirmed) = self.confirmed_auths.get(&name) else {
            return Vec::new();
        };
        if !confirmed.contains(&sender.auth) {
            return Vec::new();
        }
        self.active
            .get(&name)
            .into_iter()
            .flatten()
            .filter(|bundle| {
                bundle["auth"].as_str().is_some_and(|auth| {
                    auth != sender.auth
                        && confirmed.contains(auth)
                        && epix_pairwise_engine::PairwiseEngine
                            .bundle_info(bundle)
                            .is_some_and(|info| {
                                self.confirmed_keys
                                    .contains(&(name.clone(), hex::encode(info.ik)))
                            })
                })
            })
            .cloned()
            .collect()
    }
}

type PublishedBundleMap = std::collections::HashMap<String, Vec<Value>>;
type CandidateMap = std::collections::HashMap<String, Vec<signing::Device>>;
type SessionPeerMap =
    std::collections::HashMap<String, Vec<epix_channel::SessionPeer>>;

struct PublishedBundleSources<'a> {
    state: &'a Arc<AppState>,
    ms: &'a ChannelState,
    sessions_by_name: &'a SessionPeerMap,
}

/// Published device bundles from the directory, classified against the chain.
async fn load_published_bundles(
    state: &Arc<AppState>,
    ms: &ChannelState,
) -> Result<PublishedBundles, String> {
    let db = &ms.db;
    let engine = ms.engine.as_ref();
    let mut out = PublishedBundles::default();
    let mut by_name = read_published_bundle_files(state, ms, &mut out).await;
    let sessions_by_name = session_peers_by_name(db, &mut by_name)?;
    include_local_identity_names(db, &mut by_name)?;

    let mut newly_revoked = Vec::<RevokedDevice>::new();
    let sources = PublishedBundleSources {
        state,
        ms,
        sessions_by_name: &sessions_by_name,
    };
    for (name, devs) in by_name {
        classify_published_name(
            &sources,
            name,
            devs,
            &mut out,
            &mut newly_revoked,
        )
        .await?;
    }
    // Never bind a legacy session to a directory file rejected by pinning.
    db.backfill_session_peer_auth(&published_auth_bindings(engine, &out.active))
        .map_err(|error| error.to_string())?;
    db.remember_revoked_devices(&newly_revoked, now_ms())
        .map_err(|error| error.to_string())?;
    if !newly_revoked.is_empty() {
        registry::share_revocations(state, &newly_revoked)?;
    }
    Ok(out)
}

async fn read_candidate_bundle(
    state: &AppState,
    xite: &str,
    path: &str,
) -> Option<(String, Value)> {
    let (dir, file) = bundle_path_parts(path)?;
    let name = norm_xid(dir);
    let bytes = state.read_xite_file(xite, path).await?;
    let bundle = serde_json::from_slice(&bytes).ok()?;
    // The directory supplies the name, and the signed device address must
    // also match its secondary filename when it uses one.
    (bundle_xid_matches_directory(&bundle, &name)
        && bundle_filename_matches_auth(file, &bundle))
        .then_some((name, bundle))
}

async fn read_published_bundle_files(
    state: &AppState,
    ms: &ChannelState,
    out: &mut PublishedBundles,
) -> CandidateMap {
    let mut by_name = CandidateMap::new();
    for path in state.list_xite_files(&ms.directory).await {
        let Some((name, bundle)) = read_candidate_bundle(state, &ms.directory, &path).await else {
            continue;
        };
        // Do not initiate a chain lookup on the strength of a legacy or invalid file.
        if let Some(device) = signing::Device::verified(ms, &name, bundle) {
            by_name.entry(name).or_default().push(device);
        } else {
            out.untrusted.insert(name);
        }
    }
    by_name
}

fn published_auth_bindings(
    engine: &dyn Engine,
    by_name: &PublishedBundleMap,
) -> Vec<(String, String, String)> {
    let mut bindings = Vec::new();
    for (name, bundles) in by_name {
        for bundle in bundles {
            if let (Some(ik), Some(auth)) = (
                engine.bundle_info(bundle).map(|info| info.ik),
                bundle.get("auth").and_then(Value::as_str),
            ) {
                bindings.push((name.clone(), hex::encode(ik), auth.to_string()));
            }
        }
    }
    bindings
}

fn session_peers_by_name(
    db: &ChannelDb,
    by_name: &mut CandidateMap,
) -> Result<SessionPeerMap, String> {
    let mut sessions_by_name = SessionPeerMap::new();
    for peer in db.session_peers().map_err(|e| e.to_string())? {
        let name = norm_xid(&peer.xid);
        sessions_by_name.entry(name.clone()).or_default().push(peer);
        // Query chain status even when every bundle for this established peer
        // was removed or has not synced on this node.
        by_name.entry(name).or_default();
    }
    Ok(sessions_by_name)
}

fn include_local_identity_names(
    db: &ChannelDb,
    by_name: &mut CandidateMap,
) -> Result<(), String> {
    for identity in db.identities().map_err(|error| error.to_string())? {
        by_name.entry(norm_xid(&identity.xid)).or_default();
    }
    Ok(())
}

async fn published_identity_snapshot(
    state: &Arc<AppState>,
    name: &str,
) -> epix_chain::Result<Option<epix_chain::XidIdentitySnapshot>> {
    match state.xid_identity_snapshot(name).await {
        Ok(Some(snapshot)) if norm_xid(&snapshot.canonical_name) == name => Ok(Some(snapshot)),
        Ok(Some(_)) => {
            state
                .log(
                    "WARN",
                    &format!("ignoring mismatched xID identity snapshot for {name}"),
                )
                .await;
            Ok(None)
        }
        Ok(None) => Ok(None),
        Err(error) => {
            state
                .log(
                    "WARN",
                    &format!("xID identity snapshot unavailable for {name}: {error}"),
                )
                .await;
            Err(error)
        }
    }
}

fn record_snapshot_revocations(
    name: &str,
    snapshot: Option<&epix_chain::XidIdentitySnapshot>,
    out: &mut PublishedBundles,
    newly_revoked: &mut Vec<RevokedDevice>,
) {
    let Some(snapshot) = snapshot else { return };
    use epix_chain::XidIdentityStatus::{Active, Revoked};
    if !snapshot
        .identities
        .iter()
        .any(|identity| identity.status == Active)
    {
        out.revoked_names.insert(name.to_string());
    }
    for identity in snapshot
        .identities
        .iter()
        .filter(|identity| identity.status == Revoked)
    {
        newly_revoked.push(RevokedDevice {
            xid: name.to_string(),
            auth_address: identity.auth_address.clone(),
            peer_ik: String::new(),
        });
    }
}

fn classify_session_peer(
    db: &ChannelDb,
    name: &str,
    snapshot: Option<&epix_chain::XidIdentitySnapshot>,
    peer: &epix_channel::SessionPeer,
    out: &mut PublishedBundles,
    newly_revoked: &mut Vec<RevokedDevice>,
) -> Result<(), String> {
    let status_for = |auth: &str| snapshot.and_then(|value| value.status_for(auth));
    let snapshot_has_revocation = snapshot.is_some_and(|value| {
        value
            .identities
            .iter()
            .any(|identity| identity.status == epix_chain::XidIdentityStatus::Revoked)
    });
    let unbound_legacy_leg = peer.peer_auth.is_none() && snapshot_has_revocation;
    let transiently_blocked = peer.peer_auth.as_deref().is_some_and(|auth| {
        snapshot.is_some() && status_for(auth) != Some(epix_chain::XidIdentityStatus::Active)
    });
    let explicitly_revoked = peer.peer_auth.as_deref().is_some_and(|auth| {
        status_for(auth) == Some(epix_chain::XidIdentityStatus::Revoked)
    });
    // The owner can remove a revoked identity from the chain, and it may be
    // removed before this node ever saw it revoked. A device this node had a
    // session with that is missing from a finalized snapshot is such a device:
    // remember it like a revoked one, so the block also holds while the chain
    // is unreachable.
    let removed = peer.peer_auth.as_deref().is_some_and(|auth| {
        snapshot.is_some_and(|value| value.finality.is_some()) && status_for(auth).is_none()
    });
    if explicitly_revoked || removed {
        newly_revoked.push(RevokedDevice {
            xid: name.to_string(),
            auth_address: peer.peer_auth.clone().unwrap_or_default(),
            peer_ik: peer.peer_ik.clone(),
        });
    }
    if unbound_legacy_leg {
        newly_revoked.push(RevokedDevice {
            xid: name.to_string(),
            auth_address: String::new(),
            peer_ik: peer.peer_ik.clone(),
        });
    }
    let should_block = if unbound_legacy_leg || transiently_blocked {
        true
    } else {
        db.is_device_revoked(name, peer.peer_auth.as_deref(), &peer.peer_ik)
            .map_err(|error| error.to_string())?
    };
    if should_block {
        out.revoked_devices
            .insert((name.to_string(), peer.peer_ik.clone()));
    }
    Ok(())
}

fn classify_session_peers(
    sources: &PublishedBundleSources<'_>,
    name: &str,
    snapshot: Option<&epix_chain::XidIdentitySnapshot>,
    trusted: &[Value],
    out: &mut PublishedBundles,
    newly_revoked: &mut Vec<RevokedDevice>,
) -> Result<(), String> {
    for peer in sources.sessions_by_name.get(name).into_iter().flatten() {
        // Apply the same authenticated backfill in memory before deciding if
        // a still-unbound legacy leg must be revoked. Persist after the pass.
        let mut peer = peer.clone();
        if peer.peer_auth.is_none() {
            peer.peer_auth = trusted.iter().find_map(|bundle| {
                let keys = sources.ms.engine.bundle_info(bundle)?;
                let auth = bundle["auth"].as_str()?;
                (hex::encode(keys.ik) == peer.peer_ik).then(|| auth.to_owned())
            });
        }
        classify_session_peer(&sources.ms.db, name, snapshot, &peer, out, newly_revoked)?;
    }
    Ok(())
}

async fn classify_published_name(
    sources: &PublishedBundleSources<'_>,
    name: String,
    devs: Vec<signing::Device>,
    out: &mut PublishedBundles,
    newly_revoked: &mut Vec<RevokedDevice>,
) -> Result<(), String> {
    let snapshot = match published_identity_snapshot(sources.state, &name).await {
        Ok(Some(snapshot)) => Some(snapshot),
        Ok(None) => {
            // A missing name cannot authorize even a pinned device during
            // this refresh. Absence alone is not a durable revocation.
            out.untrusted.insert(name);
            return Ok(());
        }
        Err(_) => None, // During outages only exact pin matches are eligible.
    };
    record_snapshot_revocations(&name, snapshot.as_ref(), out, newly_revoked);
    let engine = sources.ms.engine.as_ref();
    let mut retained = signing::trusted_devices(
        sources.ms, &name, devs, snapshot.as_ref(), out, newly_revoked,
    )?;
    classify_session_peers(sources, &name, snapshot.as_ref(), &retained, out, newly_revoked)?;
    retained.retain(|bundle| {
        engine.bundle_info(bundle).is_some_and(|info| {
            !out.revoked_devices.contains(&(name.clone(), hex::encode(info.ik)))
        })
    });
    if let Some(snapshot) = snapshot.as_ref() {
        out.confirm_mail_devices(&sources.ms.db, engine, &name, snapshot, &retained)?;
    }
    if !retained.is_empty() {
        out.active.insert(name, retained);
    }
    Ok(())
}

/// Filter one name's raw device bundles down to the usable, deduplicated set:
///   - per-device revocation: when `active` is NON-empty (a positively-known
///     active-signer set), drop a bundle whose own `auth` is absent from it; a
///     legacy bundle with no `auth`, or an empty/indeterminate `active`, is kept
///     (fail open — the name-level gate already handled full revocation);
///   - dedup by identity key, keeping the bundle of the newest generation
///     (highest `pk_idx`), so that a new generation wins over an older bundle
///     the device left in another file of the folder.
pub fn refine_device_bundles(mut devs: Vec<Value>, active: &[String]) -> Vec<Value> {
    if !active.is_empty() {
        devs.retain(|b| match b.get("auth").and_then(|a| a.as_str()) {
            Some(auth) => active.iter().any(|a| a == auth),
            None => true,
        });
    }
    devs.sort_by(|a, b| {
        let sk = |v: &Value| v.get("pk_idx").and_then(|x| x.as_u64()).unwrap_or(0);
        sk(b).cmp(&sk(a))
    });
    let mut seen = std::collections::HashSet::new();
    devs.retain(|b| match b.get("ik").and_then(|k| k.as_str()) {
        Some(ik) => seen.insert(ik.to_string()),
        None => false, // a bundle with no IK is unusable
    });
    devs
}

/// Map one process outcome to a `channelEvent` payload; a first-contact hit flags
/// that a NEW session formed (so the caller can re-scan for out-of-order records).
fn indexed_event(
    outcome: ProcessOutcome,
    new_session: &mut bool,
    meta: &std::collections::HashMap<i64, (String, String)>,
) -> Option<Value> {
    let ProcessOutcome::Indexed {
        identity_id, conv_id, sender_xid, subject, snippet, unread, first_contact, sent_copy, pending, ..
    } = outcome
    else {
        return None;
    };
    if first_contact {
        *new_session = true;
    }
    let (xid, auth) = meta.get(&identity_id).cloned().unwrap_or_default();
    Some(json!({
        "type": if sent_copy { "sent_copy" } else { "new_message" },
        // The identity the message landed in, so a client shows it in the
        // right inbox (routing already filters by the xite's identity).
        "identity_id": identity_id,
        "xid": xid,
        "auth": auth,
        "app": DEFAULT_APP,
        "conv_id": conv_id,
        "from_xid": sender_xid,
        "subject": subject,
        "snippet": snippet,
        "unread": unread,
        // >0 means earlier messages in this conversation are still arriving
        // (received out of order) — a delivery-gap hint.
        "pending": pending,
    }))
}

#[derive(Default)]
struct IndexProgress {
    new_session: bool,
    deferred_sent_copy: bool,
    pending_errors: Vec<String>,
}

impl IndexProgress {
    fn add(&mut self, step: &IndexProgress) {
        self.new_session |= step.new_session;
        self.deferred_sent_copy |= step.deferred_sent_copy;
    }
}

/// What a scan of the pool keeps of each record it read: the key the private
/// index files it under, and its day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScannedRecord {
    pub id: [u8; 16],
    pub epoch: i64,
}

impl ScannedRecord {
    pub(crate) fn of(record: &Value) -> Option<Self> {
        Some(ScannedRecord {
            id: epix_envelope::record_id(record.get("sign")?.as_str()?),
            epoch: record.get("epoch")?.as_i64()?,
        })
    }
}

/// The inputs that can be checked against a single directory snapshot.
enum IndexBatch {
    Records(Vec<Value>),
    PendingOpeners,
}

/// A full scan reads the retained pool one shard file at a time.
enum Scan {
    Batch(IndexBatch),
    Pool,
    Shards(Vec<String>),
}

/// What a pass needs besides records and identities: the channel the pool is
/// bound to, and the bundles the directory holds.
struct IndexContext {
    channel: String,
    bundles: PublishedBundles,
}

/// Try a batch of records of one pool against the local identities (the
/// blocking core of a pass, [`epix_envelope::scan_batch`]): records are ruled
/// out without `send_lock`, and what opens is stored under it. Collects a
/// `channelEvent` per message that was stored, and whether a NEW session
/// formed. One record can deliver to SEVERAL local identities (one slot each).
///
/// Runs on a blocking thread: it waits for the lock there.
#[allow(clippy::too_many_arguments)]
fn process_batch_blocking(
    db: &ChannelDb,
    identity_db: &IdentityDb,
    engine: &dyn Engine,
    identities: &[epix_envelope::LocalIdentity],
    channel: &str,
    batch: &IndexBatch,
    now: i64,
    bundles: &PublishedBundles,
    meta: &std::collections::HashMap<i64, (String, String)>,
    send_lock: &tokio::sync::Mutex<()>,
    rescans: &rescan::Rescans,
) -> Result<(Vec<Value>, IndexProgress), String> {
    let ctx = epix_envelope::ProcessContext {
        channel,
        now_ms: now,
        resolve_bundle: |xid: &str| -> Vec<Value> {
            bundles
                .active
                .get(&norm_xid(xid))
                .cloned()
                .unwrap_or_default()
        },
        peer_active: |xid: &str, peer_ik: &str| -> Option<bool> {
            let xid = norm_xid(xid);
            if bundles.revoked_names.contains(&xid)
                || bundles
                    .revoked_devices
                    .contains(&(xid.clone(), peer_ik.to_string()))
            {
                Some(false)
            } else if bundles.confirmed_keys.contains(&(xid, peer_ik.to_string())) {
                Some(true)
            } else {
                None
            }
        },
    };
    let (outcomes, pending_errors) = match batch {
        IndexBatch::Records(records) => {
            epix_envelope::indexer::scan_batch_observed(
                db, identity_db, engine, identities, records, &ctx,
                || send_lock.blocking_lock(), &|event| rescans.observe(event),
            )
            .map(|outcomes| (outcomes, Vec::new()))
        }
        IndexBatch::PendingOpeners => {
            let _guard = send_lock.blocking_lock();
            epix_envelope::retry_pending_openers(db, engine, identities, &ctx)
        }
    }
    .map_err(|error| error.to_string())?;
    let mut events: Vec<Value> = Vec::new();
    let mut progress = IndexProgress { pending_errors, ..Default::default() };
    for outcome in outcomes {
        if matches!(
            outcome,
            ProcessOutcome::DeferredSentCopy | ProcessOutcome::DeferredBlockedPeer
        ) {
            // A staged copy has its own retry. Only an unprocessed pool
            // record needs to keep the retained-shard retry loop running:
            // a sent copy that waits for its sibling's proof, or a record of
            // a peer device that is blocked for now. Each retry looks at the
            // chain again, which ends the block or puts a revocation on
            // record.
            progress.deferred_sent_copy = matches!(batch, IndexBatch::Records(_));
        } else if let Some(ev) = indexed_event(outcome, &mut progress.new_session, meta) {
            events.push(ev);
        }
    }
    if progress.new_session {
        rescans.all();
    }
    Ok((events, progress))
}

/// The channel address of this node's pool: the address its class 2 pool rule
/// is bound to. `None` while the xite is not on the node or declares no such
/// pool; nothing can be sealed or opened then.
pub(crate) async fn channel_address(state: &Arc<AppState>, ms: &ChannelState) -> Option<String> {
    state
        .pool_rules_for(&ms.xite)
        .await
        .into_iter()
        .find(|rule| rule.is_class_2() && rule.is_bound() && rule.channel == ms.xite)
        .map(|rule| rule.channel)
}

/// Where the channel xite stands, for a page: `absent`, `below_floor`,
/// `downloading`, `no_channel_declared` or `ready`, with a sentence saying why
/// it is not ready.
pub(crate) async fn channel_readiness(
    state: &Arc<AppState>,
    ms: &ChannelState,
) -> (&'static str, Option<String>) {
    if channel_address(state, ms).await.is_some() {
        return ("ready", None);
    }
    if !state.has_xite(&ms.xite).await {
        return ("absent", Some(format!("{} is not on this node yet", ms.xite)));
    }
    if let Some(why) = state.pool_floor_refusal(&ms.xite).await {
        return (
            "below_floor",
            Some(format!("this node does not carry the pool of {}: {why}", ms.xite)),
        );
    }
    if state.content(&ms.xite).await.is_none() || !state.xite_core_complete(&ms.xite).await {
        return ("downloading", Some(format!("{} is still downloading", ms.xite)));
    }
    (
        "no_channel_declared",
        Some(format!(
            "the copy of {} on this node declares no channel pool; waiting for its current version",
            ms.xite
        )),
    )
}

/// The channel and the directory's bundles, for a pass. `None` while the
/// channel xite declares no pool.
async fn index_context(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
) -> Result<Option<Arc<IndexContext>>, String> {
    let Some(channel) = channel_address(state, ms).await else {
        return Ok(None);
    };
    // Published bundles, so that the check of a first contact's sender can
    // look a name up inside spawn_blocking.
    let bundles =
        load_published_bundles(state, ms)
            .await
            .map_err(|e| format!("channel revocation refresh failed closed: {e}"))?;
    Ok(Some(Arc::new(IndexContext { channel, bundles })))
}

/// Index records that are already on this node.
async fn index_batch(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    batch: IndexBatch,
) -> Result<IndexProgress, String> {
    let has_work = match &batch {
        IndexBatch::Records(records) => !records.is_empty(),
        IndexBatch::PendingOpeners => {
            let db = ms.db.clone();
            tokio::task::spawn_blocking(move || db.prune_and_check_pending(now_ms()))
                .await
                .map_err(|e| format!("pending mail cleanup task failed: {e}"))?
                .map_err(|e| e.to_string())?
        }
    };
    if !has_work {
        return Ok(IndexProgress::default());
    }
    // Read after the records were: see `index_with`.
    let identities = build_identities(state, ms).await;
    if identities.keys.is_empty() {
        return Ok(IndexProgress::default());
    }
    let Some(context) = index_context(state, ms).await? else {
        return Ok(IndexProgress::default());
    };
    index_with(state, ms, &context, identities, batch).await
}

/// Index the whole retained pool, one shard file at a time, so that a pass
/// holds one file's records in memory and not the pool. `seen` receives what
/// the pass read, for a caller that must know it afterwards.
async fn index_pool(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    seen: Option<&mut Vec<ScannedRecord>>,
) -> Result<IndexProgress, String> {
    let paths = state.pool_scan_paths(&ms.xite).await;
    index_shards(state, ms, paths, seen).await
}

async fn index_shards(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    paths: Vec<String>,
    mut seen: Option<&mut Vec<ScannedRecord>>,
) -> Result<IndexProgress, String> {
    let mut total = IndexProgress::default();
    let mut context = None;
    for path in paths {
        let records = state.pool_shard_records(&ms.xite, &path).await;
        if let Some(seen) = seen.as_deref_mut() {
            seen.extend(records.iter().filter_map(ScannedRecord::of));
        }
        if records.is_empty() {
            continue;
        }
        // Read after this file was: see `index_with`.
        let identities = build_identities(state, ms).await;
        if identities.keys.is_empty() {
            continue;
        }
        if context.is_none() {
            context = index_context(state, ms).await?;
        }
        let Some(context) = &context else {
            return Ok(total);
        };
        let batch = IndexBatch::Records(records);
        total.add(&index_with(state, ms, context, identities, batch).await?);
    }
    Ok(total)
}

async fn index_scan(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    scan: Scan,
) -> Result<IndexProgress, String> {
    match scan {
        Scan::Batch(batch) => index_batch(state, ms, batch).await,
        Scan::Pool => index_pool(state, ms, None).await,
        Scan::Shards(paths) => index_shards(state, ms, paths, None).await,
    }
}

/// One pass over `records`: ruled out without the lock that sending waits
/// on, stored under it ([`process_batch_blocking`]).
///
/// `identities` must have been read after `records` were. A record that is
/// ruled out is never tried as a thread opener again, and that is only right
/// for the generations that existed when the record was on this node: one
/// made later cannot have sealed it.
async fn index_with(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    context: &Arc<IndexContext>,
    identities: LocalIdentities,
    batch: IndexBatch,
) -> Result<IndexProgress, String> {
    let now = now_ms();
    let (events, progress) = {
        let (ms, context) = (ms.clone(), context.clone());
        tokio::task::spawn_blocking(move || {
            process_batch_blocking(
                &ms.db,
                &ms.identity_db,
                ms.engine.as_ref(),
                &identities.keys,
                &context.channel,
                &batch,
                now,
                &context.bundles,
                &identities.meta,
                &ms.send_lock,
                &ms.rescans,
            )
        })
        .await
        .map_err(|error| format!("channel index task failed: {error}"))??
    };
    if let Some(error) = progress.pending_errors.first() {
        let count = progress.pending_errors.len();
        state
            .log("WARN", format!("channels: {count} pending opener(s) failed, retrying: {error}"))
            .await;
    }
    for ev in events {
        deliver_channel_event(state, &ms.xite, ev).await;
    }
    Ok(progress)
}

/// A shared identity update belongs only to clients using that identity.
pub(crate) async fn deliver_identity_event(state: &Arc<AppState>, ev: Value) {
    for ms in active_channels(state).await {
        deliver_channel_event(state, &ms.xite, ev.clone()).await;
    }
}

/// Private events are addressed to the originating Xite, never broadcast.
pub(crate) async fn deliver_channel_event(state: &Arc<AppState>, client: &str, mut ev: Value) {
    if state.ui_restrict().await || !registry::event_allowed(state, client).await {
        return;
    }
    ev["channel"] = json!(client);
    let auth = ev.get("auth").and_then(Value::as_str).filter(|a| !a.is_empty());
    let aliases = state.private_channel_aliases(client).await;
    for page in std::iter::once(client).chain(aliases.iter().map(String::as_str)) {
        if let Some(auth) = auth {
            if !state.identity_for(page).await.is_some_and(|id| id.auth_address == auth) {
                continue;
            }
        }
        state.push_site_event(page, "channelEvent", ev.clone());
    }
    // A message that landed is activity on this Xite even though no
    // content.json of it changed. Advance its "last updated" so its dashboard
    // row says "just now" instead of the age of its last signed release, and
    // push its siteInfo so an open dashboard redraws without a reload.
    if ev.get("type").and_then(Value::as_str) == Some("new_message") {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        state.bump_modified(client, now).await;
        state.push_xite_info(client).await;
    }
}

#[cfg(not(test))]
fn index_retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(1u64 << attempt.saturating_sub(1).min(6))
}

#[cfg(test)]
fn index_retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_millis(u64::from(attempt.min(64)))
}

async fn run_persistent_retry<F, Fut>(mut operation: F)
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut attempt = 0u32;
    loop {
        attempt = attempt.saturating_add(1);
        tokio::time::sleep(index_retry_delay(attempt)).await;
        if operation(attempt).await {
            return;
        }
    }
}

async fn retry_index_records(state: Arc<AppState>, ms: Arc<ChannelState>) {
    loop {
        ms.index_retry.notified().await;
        run_persistent_retry(|attempt| {
            let state = state.clone();
            let ms = ms.clone();
            async move {
                if !channels_enabled(&state).await {
                    return true;
                }
                match index_and_prune(&state, &ms, Scan::Pool).await {
                    Ok(progress) => !progress.deferred_sent_copy,
                    Err(error) => {
                        state
                            .log(
                                "ERROR",
                                &format!(
                                "channel retained index retry {attempt} failed; retrying: {error}"
                            ),
                            )
                            .await;
                        false
                    }
                }
            }
        })
        .await;
        if !channels_enabled(&state).await {
            return;
        }
    }
}

/// Minimum interval between background rescans, including new sessions.
#[cfg(not(test))]
const RESCAN_MIN_GAP: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(test)]
const RESCAN_MIN_GAP: std::time::Duration = std::time::Duration::from_millis(300);

/// The indexer drains any rescan requests separately from this pass.
async fn index_and_prune(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    scan: Scan,
) -> Result<IndexProgress, String> {
    if !channel_active(state, ms).await {
        return Ok(IndexProgress::default());
    }
    let progress = index_scan(state, ms, scan).await?;
    if progress.new_session {
        // A new session may be a leg's fifth.
        if let Err(error) = prune_sessions(ms).await {
            state.log("WARNING", format!("channels: could not remove old sessions: {error}")).await;
        }
    }
    Ok(progress)
}

/// Remove the sessions the deletion rule lets go ([`ChannelDb::prune_sessions`]).
/// Receiving and sending both change session rows, so it runs under the lock
/// they share.
pub(crate) async fn prune_sessions(ms: &Arc<ChannelState>) -> Result<usize, String> {
    let _guard = ms.send_lock.lock().await;
    let ms = ms.clone();
    tokio::task::spawn_blocking(move || {
        let pinned = |xid: &str, peer_ik: &str| -> Option<[u8; 8]> {
            let ik: [u8; 32] = hex::decode(peer_ik).ok()?.try_into().ok()?;
            let pin = ms.identity_db.pin(xid, &ik).ok()??;
            Some(ms.engine.incarnation_tag(&pin.inst))
        };
        ms.db.prune_sessions(now_ms(), &pinned).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("session clean-up task failed: {error}"))?
}

async fn index_records(state: &Arc<AppState>, ms: &Arc<ChannelState>, scan: Scan) -> bool {
    match index_and_prune(state, ms, scan).await {
        Ok(progress) => {
            // A sibling's proof can arrive without a new pool delta.
            if progress.deferred_sent_copy {
                ms.index_retry.notify_one();
            }
            true
        }
        Err(error) => {
            state.log("ERROR", &format!("channel index failed: {error}")).await;
            ms.index_retry.notify_one();
            false
        }
    }
}

/// The node always uses the hybrid X25519 and ML-KEM-1024 handshake
/// followed by the Triple Ratchet.
fn build_engine() -> Arc<dyn Engine> {
    Arc::new(epix_pairwise_engine::PairwiseEngine)
}

/// The private files of the channel layer: `private/channels/<channel>.db`
/// for the channel's threads, messages, sessions and outbox, and
/// `private/channels/identity.db` for what belongs to an identity. The file
/// of released nodes, `private/channels.db`, is not opened here: the cutover
/// reads it.
async fn open_db(
    state: &Arc<AppState>,
    channel: &str,
) -> Result<(Arc<ChannelDb>, Arc<IdentityDb>), String> {
    // Opt-in at-rest encryption: seal message content, ratchet blobs and
    // prekeys under a key derived from the node master seed (the same key for
    // every file, so a file keeps it when it is moved).
    let key = cutover::at_rest_key(state).await;
    let Some(root) = state.data_root_path() else {
        // No data dir (tests): nothing is kept.
        let (db, identity_db) = match key {
            Some(k) => (ChannelDb::memory_encrypted(k), IdentityDb::memory_encrypted(k)),
            None => (ChannelDb::memory(), IdentityDb::memory()),
        };
        return Ok((
            Arc::new(db.map_err(|e| e.to_string())?),
            Arc::new(identity_db.map_err(|e| e.to_string())?),
        ));
    };
    // A memory fallback would make the ratchet, the prekeys and the durable
    // outbox disappear on restart while channels looked healthy. Refuse
    // instead.
    let dir = root.join("private").join("channels");
    let channel_path = dir.join(format!("{channel}.db"));
    let identity_path = dir.join("identity.db");
    let identity_db = match key {
        Some(k) => IdentityDb::open_encrypted(&identity_path, k),
        None => IdentityDb::open(&identity_path),
    }
    .map_err(|e| format!("could not open {}: {e}", identity_path.display()))?;
    // On a fresh node only identity.db is persistent. The empty legacy
    // operator view cannot receive, queue or publish anything. If Mail is
    // added later the registry opens its durable file before activating it.
    // Tracked files, even missing ones, must go through recovery at boot.
    let db = if channel == mail_xite()
        && !channel_path.try_exists().map_err(|e| e.to_string())?
        && !identity_db.channel_files().map_err(|e| e.to_string())?.iter().any(|c| c == channel)
        && state.private_channel_address(channel).await.is_none()
    {
        Arc::new(ChannelDb::memory().map_err(|e| e.to_string())?)
    } else {
        open_channel_file(state, &channel_path, key, &identity_db, channel).await?
    };
    Ok((db, Arc::new(identity_db)))
}

async fn open_channel_file(
    state: &Arc<AppState>,
    channel_path: &std::path::Path,
    key: Option<[u8; 32]>,
    identity_db: &IdentityDb,
    channel: &str,
) -> Result<Arc<ChannelDb>, String> {
    if channel_path.is_symlink() {
        return Err(format!("refusing symlink at {}", channel_path.display()));
    }
    let (db, lost) = ChannelDb::open_tracked(channel_path, key, identity_db, channel, now_ms())
        .map_err(|e| format!("could not open {}: {e}", channel_path.display()))?;
    if lost {
        state
            .log(
                "WARNING",
                format!(
                    "channels: the private file of {channel} is gone, with its conversations. \
                     This computer publishes new keys, and mail sent to it before they arrive is lost"
                ),
            )
            .await;
    }
    // Revocations belong to the identities. An existing file hands over what
    // it learned and a new file starts with a copy, so both hold every
    // revocation on record.
    db.revoked_devices()
        .and_then(|learned| identity_db.remember_revoked_devices(&learned, now_ms()))
        .and_then(|()| identity_db.revoked_devices())
        .and_then(|on_record| db.remember_revoked_devices(&on_record, now_ms()))
        .map_err(|e| format!("could not copy the revoked devices of {channel}: {e}"))?;
    Ok(Arc::new(db))
}

/// A dashboard feed + badge source backed by the PRIVATE channel index. Nothing it
/// returns is ever shared — it is computed and rendered only on this node.
struct ChannelFeedSource {
    db: Arc<ChannelDb>,
    /// The client Xite whose private file produced these rows.
    client_xite: String,
    snippets: bool,
    /// Badge each account (xID) separately when the node holds more than one.
    /// Off collapses them into one "Messages" badge so the dashboard does not
    /// show which personas this node holds.
    per_identity: bool,
}

impl ChannelFeedSource {
    fn enabled_identities(&self) -> Vec<epix_channel::IdentityRow> {
        self.db
            .identities()
            .map(|rows| rows.into_iter().filter(|r| r.enabled).collect())
            .unwrap_or_default()
    }

    fn title_for(&self, label: &str, several: bool) -> String {
        if several && self.per_identity {
            format!("Messages ({label})")
        } else {
            "Messages".to_string()
        }
    }

    /// The enabled identities grouped by xID, in first-seen order. One xID
    /// linked from several keys is several identities, each holding its own
    /// copy of every conversation, but it is one account to the user.
    fn accounts(&self) -> Vec<(String, Vec<i64>)> {
        let mut accounts: Vec<(String, Vec<i64>)> = Vec::new();
        for id in self.enabled_identities() {
            match accounts.iter_mut().find(|(xid, _)| *xid == id.xid) {
                Some((_, ids)) => ids.push(id.identity_id),
                None => accounts.push((id.xid, vec![id.identity_id])),
            }
        }
        accounts
    }
}

#[async_trait]
impl epix_ui::local_feed::LocalFeedSource for ChannelFeedSource {
    async fn feed_rows(&self, limit: i64) -> Vec<Value> {
        let mut rows = Vec::new();
        let accounts = self.accounts();
        let several = accounts.len() > 1;
        for (xid, ids) in &accounts {
            // Each key of the account holds its own copy of a conversation;
            // list it once, from the copy with the latest incoming mail.
            let mut threads: Vec<Value> = ids
                .iter()
                .filter_map(|id| self.db.received_mail_feed(*id, limit, self.snippets).ok())
                .flatten()
                .collect();
            threads.sort_by_key(|t| std::cmp::Reverse(t["sent_ms"].as_i64().unwrap_or(0)));
            let mut seen = std::collections::HashSet::new();
            threads.retain(|t| seen.insert(t.get("conv_id").and_then(Value::as_str).unwrap_or("").to_string()));
            threads.truncate(limit.max(0) as usize);
            let title = self.title_for(xid, several);
            for t in threads {
                let peer = t["sender_xid"].as_str().unwrap_or("someone");
                let last_ms = t["sent_ms"].as_i64().unwrap_or(0);
                // The row's headline opens the conversation: Mail routes
                // `?Thread/<conv_id>`. Without a url the dashboard links to
                // `<xite>/undefined`.
                let conv_id = t.get("conv_id").and_then(|v| v.as_str()).unwrap_or("");
                let url = if conv_id.is_empty() || self.client_xite != mail_xite() {
                    String::new()
                } else {
                    format!("?Thread/{conv_id}")
                };
                let body = if self.snippets {
                    let subject = t["subject"].as_str().unwrap_or("");
                    format!("{peer}: {subject}")
                } else {
                    format!("New message from {peer}")
                };
                rows.push(json!({
                    "type": "channel",
                    "title": title,
                    "body": body,
                    "date_added": last_ms as f64 / 1000.0,
                    "site": self.client_xite,
                    "channel": self.client_xite,
                    "url": url,
                    "feed_name": "channel",
                    "app": DEFAULT_APP,
                }));
            }
        }
        rows
    }

    async fn notification_entry(&self) -> Option<Value> {
        if self.client_xite.is_empty() {
            return None;
        }
        let mut total = 0i64;
        for (_, ids) in self.accounts() {
            total += self.db.unread_conversations(&ids, None, &[]).unwrap_or(0);
        }
        Some(json!({
            "site": self.client_xite,
            "title": "Messages",
            "name": "channel",
            "count": total,
            "last_seen": 0,
        }))
    }

    /// The mail badge: one per xID when the node holds several and
    /// `channel_feed_per_identity` is on, else one for all of them.
    async fn notification_entries(&self) -> Vec<Value> {
        let accounts = self.accounts();
        let mut out: Vec<Value> = Vec::new();
        if !self.client_xite.is_empty() {
            if !self.per_identity || accounts.len() < 2 {
                out.extend(self.notification_entry().await);
            } else {
                for (xid, ids) in &accounts {
                    out.push(json!({
                        "site": self.client_xite,
                        "title": format!("Messages ({xid})"),
                        "name": format!("channel:{xid}"),
                        "count": self.db.unread_conversations(ids, None, &[]).unwrap_or(0),
                        "last_seen": 0,
                    }));
                }
            }
        }
        out
    }
}

// ===========================================================================
// The plugin
// ===========================================================================

pub struct ChannelPlugin;

impl Plugin for ChannelPlugin {
    fn name(&self) -> &str {
        "Channel"
    }

    fn ws_commands(&self) -> Vec<Arc<dyn WsCommand>> {
        vec![
            Arc::new(ChannelSessionInfo),
            Arc::new(ChannelKeyBundlePublish),
            Arc::new(ChannelKeyLookup),
            Arc::new(ChannelContacts),
            Arc::new(ChannelSend),
            Arc::new(waiting::ChannelSendAgain),
            Arc::new(waiting::ChannelWaitingCancel),
            Arc::new(ChannelSetRetention),
            Arc::new(unclaimed::ChannelUnclaimed),
            Arc::new(unclaimed::ChannelUnclaimedDelete),
            Arc::new(ChannelThreads),
            Arc::new(ChannelSent),
            Arc::new(ChannelOutbox),
            Arc::new(ChannelConversation),
            Arc::new(ChannelSearch),
            Arc::new(ChannelMarkRead),
            Arc::new(ChannelSetConvState),
            Arc::new(ChannelDeleteLocal),
            Arc::new(ChannelRlnStatus),
            Arc::new(IdentityRlnCommitment),
            Arc::new(crate::channel_setup::ChannelIdentitySetup),
            Arc::new(crate::channel_setup::ChannelIdentitySetEnabled),
            Arc::new(crate::channel_setup::ChannelIdentityUseThisComputer),
            Arc::new(crate::channel_setup::ChannelIdentityRetire),
            Arc::new(crate::channel_setup::ChannelIdentityStatus),
        ]
    }

    fn start(&self, state: &Arc<AppState>) {
        tokio::spawn(run_channel_plugin(state.clone()));
    }
}

async fn install_channel_rln(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    xite: &str,
) {
    let ledger = state
        .data_root_path()
        .map(|root| root.join("private").join("rln_usage.json"));
    let rln = crate::rln::RlnAdmission::new(ledger);
    if let Err(error) = reconcile_rln_usage(ms, &rln) {
        state
            .log(
                "ERROR",
                &format!("could not reconcile RLN outbox reservations: {error}"),
            )
            .await;
    } else {
        ms.rln_usage_ready
            .store(true, std::sync::atomic::Ordering::Release);
    }
    state.set_pool_admission(rln.clone()).await;
    // A cold clone may not even have a storage entry yet. Keep admission
    // closed until the first scan sees a root, without treating a placeholder
    // as a signed decision to disable RLN and discard its root history.
    if state.content(xite).await.is_some() {
        rln.refresh(state, xite).await;
    }
    state.install_capability(crate::rln::RLN_CAP, rln.clone());
    tokio::spawn(monitor_rln_usage_reconciliation(
        state.clone(),
        ms.clone(),
        rln,
    ));
}

async fn run_channel_outbox_worker(state: Arc<AppState>, ms: Arc<ChannelState>) {
    loop {
        waiting::settle(&state, &ms).await;
        if let Err(error) = deliver_due_outbox(&state, &ms).await {
            state
                .log(
                    "WARNING",
                    &format!("channel outbox delivery failed: {error}"),
                )
                .await;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// Weeks of pool history a boot should fetch: the configured depth, or
/// everything since the last sweep peers answered, whichever reaches further
/// back. A node away for a year must not stop at the configured few weeks
/// and leave eleven months of mail unread on the network. `0` (all) stays
/// all; with no recorded sync (first boot) the configured depth applies.
/// The last-sync week itself and the one before are refetched too: a record
/// sent in those weeks may have reached peers after this node went away.
pub(crate) fn backfill_weeks(configured: u64, last_sync_ms: Option<i64>, now_ms: i64) -> u64 {
    if configured == 0 {
        return 0;
    }
    let Some(last) = last_sync_ms else { return configured };
    let cur_week = epix_content::pool::week_of(epix_content::pool::epoch_now(now_ms));
    let last_week = epix_content::pool::week_of(epix_content::pool::epoch_now(last));
    let since = (cur_week - last_week).max(0) as u64 + 2;
    configured.max(since)
}

async fn run_channel_backfill(state: Arc<AppState>, ms: Option<Arc<ChannelState>>, xite: String, configured: u64) {
    let last = ms.as_ref().and_then(|ms| ms.db.pool_last_sync_ms(&xite).ok().flatten());
    let weeks = backfill_weeks(configured, last, now_ms());
    if weeks != configured {
        state
            .log(
                "INFO",
                format!(
                    "channels: {xite}: peers last answered a pool sync {} day(s) ago; backfilling {weeks} week(s) of history (configured: {configured})",
                    last.map(|l| (now_ms() - l).max(0) / 86_400_000).unwrap_or(0)
                ),
            )
            .await;
    }
    // A boot's peer table is often empty for the first minute (Tor still
    // bootstrapping, discovery cold), and one silent attempt would leave
    // the history unfetched until the next restart. Retry with backoff
    // until some peer serves a shard; give up after a bounded number of
    // passes so an empty pool on a quiet network does not poll forever.
    for attempt in 0..BACKFILL_ATTEMPTS {
        if state.backfill_pool_shards(&xite, weeks).await {
            if let Some(ms) = &ms {
                let _ = ms.db.set_pool_last_sync_ms(&xite, now_ms());
            }
            return;
        }
        tokio::time::sleep(backfill_retry_delay(attempt)).await;
    }
    state
        .log(
            "INFO",
            format!(
                "channels: {xite}: no peer served any pool shard in {BACKFILL_ATTEMPTS} backfill passes; the periodic sweep continues"
            ),
        )
        .await;
}

/// Boot backfill passes before giving up: 15 s doubling to the 5 minute cap,
/// about an hour in total (465 s of ramp plus eleven capped waits).
const BACKFILL_ATTEMPTS: u32 = 16;

/// Delay before backfill pass `attempt + 1`: 15 s doubling to a 5 minute cap.
fn backfill_retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs((15u64 << attempt.min(5)).min(300))
}

async fn run_channel_sweep(state: Arc<AppState>, ms: Option<Arc<ChannelState>>, xite: String) {
    loop {
        tokio::time::sleep(SWEEP_INTERVAL).await;
        if !channels_enabled(&state).await {
            continue;
        }
        // Only a pass some peer answered counts as a sync: a mute pass
        // (nothing served) must not advance the mark, or the next boot
        // would skip the weeks this node was effectively offline.
        if state.resync_pool_shards_for(&xite).await {
            if let Some(ms) = &ms {
                let _ = ms.db.set_pool_last_sync_ms(&xite, now_ms());
            }
        }
    }
}

// A mobile wake must wait for commits to the private index, including
// retained shards on cold boot. A request is acknowledged only after the
// indexer has drained all deltas already published by the sync pass.
type MailBarrier = tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<()>>;
const MAIL_BARRIER: &str = "channel.index-barrier";

pub async fn flush_mobile_mail(state: &AppState) -> bool {
    if let Some(queue) = state.capability::<MailBarrier>(MAIL_BARRIER) {
        return wait_for_index(&queue).await;
    }
    registry::flush(state, mail_xite(), false).await
}

/// No private work is due for a public-only Xite.
pub async fn flush_mobile_channel(state: &AppState, channel: &str) -> bool {
    registry::flush(state, channel, true).await
}

async fn wait_for_index(queue: &MailBarrier) -> bool {
    let (tx, rx) = tokio::sync::oneshot::channel();
    queue.send(tx).await.is_ok() && rx.await.is_ok()
}

pub async fn mobile_mail_batch(state: &AppState) -> Option<(u64, bool)> {
    let ms = state.capability::<ChannelState>(CHANNEL_CAP)?;
    if !channel_active(state, &ms).await {
        return None;
    }
    tokio::task::spawn_blocking(move || ms.db.mobile_mail_batch()).await.ok()?.ok()
}

pub async fn acknowledge_mobile_mail(state: &AppState, through: u64) {
    let Some(ms) = state.capability::<ChannelState>(CHANNEL_CAP) else { return };
    let ack = tokio::task::spawn_blocking(move || ms.db.acknowledge_mobile_mail(through)).await;
    if !matches!(ack, Ok(Ok(()))) {
        state.log("WARN", "Could not persist the mobile alert acknowledgement").await;
    }
}

/// File notifications are hints. The next pass reads and verifies the actual
/// directory files and checks the devices against the chain as usual.
fn bundle_arrived(event: &epix_ui::state::UiEvent, directory: &str) -> bool {
    if event.target.as_deref() != Some(directory) {
        return false;
    }
    let Ok(message) = serde_json::from_str::<Value>(&event.payload) else {
        return false;
    };
    let change = &message["params"]["event"];
    message["cmd"] == "setSiteInfo"
        && change[0] == "file_done"
        && change[1].as_str().and_then(bundle_path_parts).is_some()
}

async fn run_channel_indexer(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    mut rx: tokio::sync::broadcast::Receiver<epix_ui::pool::PoolDelta>,
    mut barriers: tokio::sync::mpsc::Receiver<tokio::sync::oneshot::Sender<()>>,
) {
    // Recheck at boot and after a batch of bundle arrivals. The periodic
    // tick also covers missed notifications and changes in chain finality.
    let mut changes = state.subscribe_events();
    let mut bundles_changed = false;
    let mut earliest_bundle_retry = tokio::time::Instant::now();
    let mut retry = tokio::time::interval(std::time::Duration::from_secs(60));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let event = tokio::select! {
            biased;
            _ = retry.tick() => {
                let prompted = std::mem::take(&mut bundles_changed);
                if prompted {
                    // The outbox worker checks this timestamp before retrying
                    // messages that waited for a recipient's keys.
                    ms.waiting_retry_ms.store(0, std::sync::atomic::Ordering::Release);
                }
                index_records(state, ms, Scan::Batch(IndexBatch::PendingOpeners)).await;
                if prompted {
                    // Checking a sender can require a full directory refresh.
                    // Bound that work even during continuous unrelated sync.
                    earliest_bundle_retry = tokio::time::Instant::now()
                        + std::time::Duration::from_secs(15);
                }
                continue;
            }
            _ = ms.rescans.due() => {
                let scan = ms.rescans.take(state, ms).await;
                index_records(state, ms, scan).await;
                continue;
            }
            event = rx.recv() => event,
            Some(reply) = barriers.recv() => {
                if finish_mobile_index(state, ms).await {
                    let _ = reply.send(());
                }
                continue;
            }
            Ok(change) = changes.recv() => {
                if !bundles_changed && bundle_arrived(&change, &ms.directory) {
                    bundles_changed = true;
                    let batch = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                    retry.reset_at(batch.max(earliest_bundle_retry));
                }
                continue;
            }
        };
        match event {
            Ok(delta) if delta.address == ms.xite => {
                let batch = IndexBatch::Records(delta.records.as_ref().clone());
                index_records(state, ms, Scan::Batch(batch)).await;
            }
            Ok(_) => {}
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                index_records(state, ms, Scan::Pool).await;
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Settings of the single-hub model. Nothing reads them any more; a stored
/// value is removed at boot so the Config page shows what the node uses.
const REMOVED_CONFIG_KEYS: [&str; 3] =
    ["channel_xite", "channel_legacy_xites", "channel_legacy_mail_xite"];

async fn strip_removed_config(state: &Arc<AppState>) {
    for key in REMOVED_CONFIG_KEYS {
        if state.config_get(key).await.is_some_and(|value| !value.is_null()) {
            state.config_set(key, Value::Null).await;
        }
    }
}

/// How long to wait before attempt `attempt` of a boot wait.
fn boot_wait(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs((1u64 << attempt.min(7)).min(120))
}

/// Whether the directory can be used: on the node, with the signed rules for
/// its user folders.
async fn directory_present(state: &Arc<AppState>, directory: &str) -> bool {
    state.has_xite(directory).await
        && state
            .read_xite_file(directory, "data/users/content.json")
            .await
            .is_some()
}

/// Wait until the directory is on the node, adding it on demand when the node
/// may (a fresh node has never visited the xID xite). An operator's
/// NoNewSites lock or an offline node just keeps waiting. This gates bundle
/// publishing and key lookups only: the pool, the outbox and the indexer do
/// not wait for it.
///
/// A node with no linked identity has no bundle to publish and nothing to
/// send, so it does not add the directory until an identity is linked. A
/// fresh install does not download the xID xite on its own.
async fn ensure_directory(state: Arc<AppState>, ms: Arc<ChannelState>) {
    let directory = ms.directory.clone();
    wait_for_identity(&state, &directory).await;
    let mut attempt = 0u32;
    while !directory_present(&state, &directory).await {
        wait_for_channel_change(&state, false).await;
        if state.has_on_demand().await {
            let added = state.ensure_xite(&directory).await;
            if !added && attempt % 10 == 0 {
                state
                    .log(
                        "INFO",
                        format!("channels: the directory xite {directory} is not available yet (attempt {attempt})"),
                    )
                    .await;
            }
        } else if attempt == 0 {
            state
                .log("INFO", format!("channels: waiting for the directory xite {directory}"))
                .await;
        }
        attempt += 1;
        tokio::time::sleep(boot_wait(attempt)).await;
    }
    ms.directory_ready.store(true, std::sync::atomic::Ordering::Release);
    // A stored permit: the setup worker picks it up even if it was mid-pass.
    ms.directory_ready_notify.notify_one();
}

/// Return once the directory is already on the node or an identity is
/// linked. Wakes on identity events, with a periodic check in case one is
/// missed.
async fn wait_for_identity(state: &Arc<AppState>, directory: &str) {
    let mut events = state.subscribe_identity_events();
    while !directory_needed(state, directory).await {
        tokio::select! {
            event = events.recv() => {
                if matches!(event, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
        }
    }
}

/// Whether the node should add the directory now: it is already there, or
/// the node holds an identity that needs it.
async fn directory_needed(state: &Arc<AppState>, directory: &str) -> bool {
    state.has_xite(directory).await || !state.identities().await.is_empty()
}

/// Say which xites play the two roles when a lab variable moved one, and why
/// a value was refused.
async fn log_lab_xites(state: &Arc<AppState>) {
    for (var, setting, real, role) in [
        (MAIL_XITE_ENV, mail_xite_setting(), EPIX_MAIL_XITE, "Epix Mail"),
        (DIRECTORY_XITE_ENV, directory_xite_setting(), DIRECTORY_XITE, "the directory"),
    ] {
        if let Some(reason) = &setting.refused {
            state
                .log("ERROR", format!("channels: {reason}; using the real xite for {role}"))
                .await;
        } else if setting.address != real {
            state
                .log(
                    "WARN",
                    format!(
                        "channels: {var} is set: treating {} as {role} (for test networks only)",
                        setting.address
                    ),
                )
                .await;
        }
    }
}

pub(crate) async fn channels_enabled(state: &AppState) -> bool {
    state.private_channels_enabled().await
}

/// Both the plugin and the feature can be toggled while the node is running.
pub(crate) async fn wait_for_channel_change(state: &AppState, was_enabled: bool) {
    let mut changes = state.subscribe_private_channel_changes();
    while channels_enabled(state).await == was_enabled {
        if changes.changed().await.is_err() {
            break;
        }
    }
}

async fn run_channel_plugin(state: Arc<AppState>) {
    wait_for_channel_change(&state, false).await;
    log_lab_xites(&state).await;
    strip_removed_config(&state).await;
    let directory = directory_xite().to_string();
    let xite = mail_xite().to_string();
    let engine = build_engine();
    // A node of an earlier release is moved over here, once, with no prompt.
    // If that fails the old mail is untouched and channels stay off, so that
    // nothing is written beside a half-moved index.
    if let Err(error) = cutover::migrate_files(&state, &xite).await {
        state
            .log(
                "ERROR",
                format!("channels are off: the private index could not be moved to its new place: {error}"),
            )
            .await;
        return;
    }
    let (db, identity_db) = match open_db(&state, &xite).await {
        Ok(opened) => opened,
        Err(error) => {
            state
                .log("ERROR", format!("could not open the channel index: {error}"))
                .await;
            return;
        }
    };

    // Zero identities is a valid boot: browsing needs none. Rows are created
    // lazily per linked identity by the setup worker and by the first command
    // that acts as one.
    let ms = Arc::new(ChannelState::new(
        db,
        identity_db,
        engine,
        directory,
        xite.clone(),
    ));
    if let Err(error) = cutover::finish(&state, &ms).await {
        state
            .log("ERROR", format!("channels are off: the cutover could not finish: {error}"))
            .await;
        return;
    }
    // Recover every channel's identity references and queued reservations
    // before allowing new identities, publishing or starting the indexers.
    let registry = match registry::Registry::restore(&state, ms.clone()).await {
        Ok(registry) => registry,
        Err(error) => {
            state.log("ERROR", format!("channels could not restore private files: {error}")).await;
            return;
        }
    };
    install_channel_rln(&state, &ms, &xite).await;
    registry.install(&state).await;
    state.install_capability(CHANNEL_CAP, ms.clone());
    state.register_identity_status_provider(
        "channels",
        Arc::new(crate::channel_setup::ChannelIdentityStatusProvider {
            ms: ms.clone(),
            state: Arc::downgrade(&state),
        }),
    );
    // Per-identity setup: derive keys and publish each identity's bundle into
    // the directory. Runs from boot so a user who never opens Mail still gets
    // set up. It waits for the directory, and for nothing else.
    tokio::spawn(ensure_directory(state.clone(), ms.clone()));
    tokio::spawn(crate::channel_setup::run_setup_worker(state.clone(), ms.clone()));
    tokio::spawn(prekeys::run_prekey_worker(state.clone(), ms.clone()));

    registry.run(state).await;
}

/// Boot and mobile refresh share a single pass over retained shards.
async fn ensure_initial_scan(state: &Arc<AppState>, ms: &Arc<ChannelState>) -> bool {
    // Network discovery may take arbitrarily long. A wake can retry later.
    if !ms.channel_ready.load(std::sync::atomic::Ordering::Acquire) {
        return false;
    }
    ms.initial_scan.get_or_try_init(|| async {
        // A fresh clone had no root when we installed admission at startup.
        if let Some(rln) = state.capability::<crate::rln::RlnAdmission>(crate::rln::RLN_CAP) {
            rln.refresh(state, &ms.xite).await;
        }
        cutover::remove_weeks_before_the_pool(state, ms).await;
        // A crash after a shard commit but before indexing generates no
        // delta at the next boot. Join this scan before confirming a wake.
        index_records(state, ms, Scan::Pool).await.then_some(()).ok_or(())
    }).await.is_ok()
}

async fn finish_mobile_index(state: &Arc<AppState>, ms: &Arc<ChannelState>) -> bool {
    if !ensure_initial_scan(state, ms).await
        || !index_records(state, ms, Scan::Batch(IndexBatch::PendingOpeners)).await
    {
        return false;
    }
    // A wake may end before a coalesced pass would fire. Bypass its timer
    // and drain to a fixed point. Leave a longer cascade queued and the
    // wake due instead of looping indefinitely or reporting success.
    for _ in 0..8 {
        if !ms.rescans.pending() {
            return true;
        }
        let scan = ms.rescans.take(state, ms).await;
        if !index_records(state, ms, scan).await {
            return false;
        }
    }
    !ms.rescans.pending()
}

// ===========================================================================
// WS commands
// ===========================================================================

/// OUR device's key bundle as the directory has it committed: present in
/// `data/users/<dir>/` (primary `data.json` or this device's slot),
/// cryptographically valid, carrying our auth, AND hash-declared by the
/// directory's signed `content.json`. The last clause is what separates
/// "published" from "an unsigned local draft" - a failed half-publish must
/// keep the onboarding publish step visible. When both slots carry one, the
/// bundle with the higher `pk_idx` is the one senders follow.
pub(crate) async fn own_committed_bundle(
    state: &Arc<AppState>,
    xite: &str,
    engine: &dyn Engine,
    auth: &str,
    dir: &str,
) -> Option<Value> {
    let content_path = format!("data/users/{dir}/content.json");
    let bytes = state.read_xite_file(xite, &content_path).await?;
    let content = serde_json::from_slice::<Value>(&bytes).ok()?;
    let files = content.get("files").and_then(Value::as_object)?;
    let mut best: Option<(u32, Value)> = None;
    for (name, entry) in files {
        if name != "data.json" && *name != device_bundle_file(auth) {
            continue;
        }
        let Some(declared) = entry.get("sha512").and_then(Value::as_str) else {
            continue;
        };
        let Some(file_bytes) = state.read_xite_file(xite, &format!("data/users/{dir}/{name}")).await
        else {
            continue;
        };
        use sha2::Digest as _;
        let digest = hex::encode(sha2::Sha512::digest(&file_bytes));
        if declared.len() != 64 || !digest.starts_with(declared) {
            continue; // on-disk draft differs from the signed declaration
        }
        let Ok(bundle) = serde_json::from_slice::<Value>(&file_bytes) else {
            continue;
        };
        if bundle.get("auth").and_then(Value::as_str) != Some(auth)
            || !bundle_xid_matches_directory(&bundle, dir)
            || !engine.verify_bundle(&bundle)
        {
            continue;
        }
        let Some(pk_idx) = engine.bundle_info(&bundle).map(|info| info.pk_idx) else {
            continue;
        };
        if best.as_ref().is_none_or(|(held, _)| pk_idx > *held) {
            best = Some((pk_idx, bundle));
        }
    }
    best.map(|(_, bundle)| bundle)
}

/// Whether OUR device's key bundle is committed in the directory
/// ([`own_committed_bundle`]).
pub(crate) async fn own_bundle_committed(
    state: &Arc<AppState>,
    xite: &str,
    engine: &dyn Engine,
    auth: &str,
    dir: &str,
) -> bool {
    own_committed_bundle(state, xite, engine, auth, dir).await.is_some()
}

/// The name of the retention choice in effect for the pool of `xite`. A
/// stored value that is no choice (a settings file edited by hand) is
/// reported as its number of weeks.
async fn retention_choice(state: &Arc<AppState>, xite: &str) -> Value {
    let weeks = state.pool_retention_weeks(xite).await;
    match epix_content::pool::retention_choice_name(weeks) {
        Some(name) => json!(name),
        None => json!(weeks),
    }
}

/// `channelSetRetention([choice])` - how long this node keeps the channel's
/// pool of sealed records: `forever`, `10y`, `5y`, `1y`, `6m`, `3m` or `1m`.
/// Older weeks are removed at once and are no longer asked for, accepted or
/// served. It covers the pool only: the private inbox is not touched. The
/// choice is this node's own and is stored with the xite's settings.
struct ChannelSetRetention;
#[async_trait]
impl WsCommand for ChannelSetRetention {
    fn name(&self) -> &'static str {
        "channelSetRetention"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        // Retention may immediately delete local pool history. A message
        // grant alone does not authorize changing this node setting.
        channel_client_ok(s).await?;
        let ms = channel_state(s, p).await?;
        let choice = p
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.get("retention").or(Some(v)))
            .and_then(Value::as_str)
            .ok_or("channelSetRetention: a retention choice is required")?;
        let weeks = epix_content::pool::retention_choice_weeks(choice).ok_or_else(|| {
            let known: Vec<&str> = epix_content::pool::RETENTION_CHOICES
                .iter()
                .map(|(name, _)| *name)
                .collect();
            format!("channelSetRetention: unknown choice {choice:?}; one of {}", known.join(", "))
        })?;
        s.state.set_pool_retention(&ms.xite, weeks).await?;
        Ok(json!({ "ok": true, "retention": choice, "weeks": weeks }))
    }
}

struct ChannelSessionInfo;
#[async_trait]
impl WsCommand for ChannelSessionInfo {
    fn name(&self) -> &'static str {
        "channelSessionInfo"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let identity = resolve_identity(s, &ms, p).await?;
        // Only the first-party switcher and operators can enumerate accounts.
        let all = registry::can_choose_identity(s).await;
        let identities: Vec<Value> = ms
            .identity_db
            .identities()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|row| all || identity.as_ref().is_some_and(|i| i.identity_id == row.identity_id))
            .map(|row| {
                json!({
                    "auth": row.auth_address,
                    "xid": row.xid,
                    "enabled": row.enabled,
                    "state": crate::channel_setup::effective_state(
                        &row,
                        crate::channel_setup::hold_of(&ms, row.identity_id).as_deref(),
                    ),
                    "unread": ms.db.unread_count(row.identity_id).unwrap_or(0),
                })
            })
            .collect();
        let (channel_state, reason) = channel_readiness(&s.state, &ms).await;
        let mut info = json!({
            "enabled": true,
            "channel": ms.xite,
            "channel_state": channel_state,
            "reason": reason,
            "directory_ready": ms.directory_ready.load(std::sync::atomic::Ordering::Acquire),
            // How long this node keeps the channel's pool: one of the
            // retention choices (see `channelSetRetention`).
            "retention": retention_choice(&s.state, &ms.xite).await,
            "identity": Value::Null,
            "identities": identities,
            // Flat legacy fields the current Mail client reads.
            "key_bundle_published": false,
            "unread": 0,
            "outbox_pending": 0,
            "outbox_error": Value::Null,
        });
        let Some(ctx) = identity else { return Ok(info) };
        let row = ms.identity_db.identity_by_id(ctx.identity_id).map_err(|e| e.to_string())?;
        // "Published" means this device's bundle is COMMITTED in the directory:
        // written, valid, and hash-declared in the identity's SIGNED
        // content.json - not merely that the node derived keys, and not merely
        // that an unsigned draft sits on disk.
        let key_bundle_published =
            own_bundle_committed(&s.state, &ms.directory, ms.engine.as_ref(), &ctx.auth, &norm_xid(&ctx.xid))
                .await;
        let unread = ms.db.unread_count(ctx.identity_id).unwrap_or(0);
        let outbox = ms.db.outbox_summary(ctx.identity_id).map_err(|e| e.to_string())?;
        let (outbox_pending, outbox_error) = (outbox.queued, outbox.error.clone());
        info["identity"] = json!({
            "auth": ctx.auth,
            "xid": ctx.xid,
            "enabled": row.as_ref().map(|r| r.enabled).unwrap_or(true),
            "setup": row.as_ref().map(|r| crate::channel_setup::setup_json_for(&ms, r)).unwrap_or(Value::Null),
            "key_bundle_published": key_bundle_published,
            "unread": unread,
            "outbox_pending": outbox_pending,
            "outbox_error": outbox_error,
            // Keep transport counts for existing clients. Only pending_messages
            // is a count of distinct rows in the user's Outbox.
            "outbox": {
                "queued": outbox.queued,
                "pending_messages": outbox.pending_messages,
                "device_sync": outbox.device_sync,
                "parked": if channel_active(&s.state, &ms).await { 0 } else { outbox.queued },
                "failed": outbox.failed,
                "waiting_bundle": outbox.waiting_bundle,
                "error": outbox.error,
                "next_attempt_ms": outbox.next_attempt_ms,
            },
        });
        info["key_bundle_published"] = json!(key_bundle_published);
        info["unread"] = json!(unread);
        info["outbox_pending"] = json!(outbox_pending);
        info["outbox_error"] = json!(outbox_error);
        Ok(info)
    }
}

/// `identityRlnCommitment {auth_address}` - the RLN membership commitment of
/// an identity address this node holds, linked or minted for a link not made
/// yet (64 hex, the encoding the chain's xID RLN roster stores). The xID xite
/// passes it to `linkIdentity` when it links the identity,
/// so the identity can post to pools whose roster is the xID roster. Only the
/// pages that may see every identity (the xID xite, Mail, ADMIN) and
/// trusted sessions may ask: the commitment ties an identity address to
/// its anonymous posting key.
struct IdentityRlnCommitment;
#[async_trait]
impl WsCommand for IdentityRlnCommitment {
    fn name(&self) -> &'static str {
        "identityRlnCommitment"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let allowed = s.trusted
            || s.admin
            || match s.xite.as_deref() {
                Some(xite) => s.state.xite_sees_all_identities(xite).await,
                None => false,
            };
        if !allowed {
            return Err("identityRlnCommitment: not allowed for this xite".into());
        }
        let key = first_param_object(p)
            .and_then(|o| o.get("auth_address"))
            .and_then(Value::as_str)
            .or_else(|| p.as_array().and_then(|a| a.first()).and_then(Value::as_str))
            .or_else(|| p.as_str())
            .map(|k| k.trim().to_lowercase())
            .filter(|k| !k.is_empty())
            .ok_or("identityRlnCommitment: auth_address required")?;
        // A minted address not linked yet counts: the xID xite asks before
        // the link so the commitment rides on the link transaction.
        if !s.state.holds_identity_address(&key).await {
            return Err(format!("identityRlnCommitment: this node does not hold {key}"));
        }
        let seed = s.state.derive_consumer_seed("rln", &key).await;
        let commitment = epix_rln::commitment_to_hex(&epix_rln::RlnIdentity::from_seed(&seed).commitment());
        Ok(json!({ "auth_address": key, "commitment": commitment }))
    }
}

/// The footprint status the site renders as a progress bar + reset countdown:
/// how much of this epoch's anonymous rate allowance the node has spent, when it
/// resets, whether the node is an enrolled member, and how long the pool retains
/// records. For a PoW-only pool it just reports retention.
struct ChannelRlnStatus;
#[async_trait]
impl WsCommand for ChannelRlnStatus {
    fn name(&self) -> &'static str {
        "channelRlnStatus"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let identity = resolve_identity(s, &ms, p).await?;
        let Some(rule) = s.state.pool_rules_for(&ms.xite).await.into_iter().find(|r| r.is_class_2() && r.channel == ms.xite) else {
            return Ok(json!({ "rln_required": false, "retention_weeks": 0 }));
        };
        let retention_weeks = rule.retention_weeks;
        if !rule.rln_required {
            return Ok(json!({ "rln_required": false, "retention_weeks": retention_weeks }));
        }

        // Current epoch (days) and seconds until the next one, when the allowance
        // resets — the "resets at X" the UI shows on a hit limit.
        let now = now_ms();
        let day_ms = 86_400_000i64;
        let epoch = now.div_euclid(day_ms);
        let resets_in_secs = (((epoch + 1) * day_ms - now).max(0) / 1000) as u64;

        let admission = s.state.capability::<crate::rln::RlnAdmission>(crate::rln::RLN_CAP);
        let (used, limit, member) = match &admission {
            Some(a) => {
                // The allowance is per NODE (one ledger shared by every identity
                // it holds); membership is per identity.
                let (used, limit) = a.usage(&ms.xite, epoch.max(0) as u64).unwrap_or((0, 0));
                let member = match &identity {
                    Some(ctx) => {
                        let seed = s.state.derive_consumer_seed("rln", &ctx.auth).await;
                        a.is_member(&ms.xite, &epix_rln::RlnIdentity::from_seed(&seed))
                    }
                    None => false,
                };
                (used, limit, member)
            }
            None => (0, 0, false),
        };

        Ok(json!({
            "rln_required": true,
            "member": member,
            "unit_limit": limit,
            "units_used": used,
            "units_remaining": limit.saturating_sub(used),
            "epoch": epoch,
            "resets_in_secs": resets_in_secs,
            "retention_weeks": retention_weeks,
        }))
    }
}

/// `channelKeyBundlePublish` - ask the node to publish this identity's key
/// bundle now. The node builds, signs and publishes it itself (the setup
/// worker); the page gets the state of that job.
struct ChannelKeyBundlePublish;
#[async_trait]
impl WsCommand for ChannelKeyBundlePublish {
    fn name(&self) -> &'static str {
        "channelKeyBundlePublish"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = identity_channel_state(s).await?;
        let ctx = require_identity(s, &ms, p).await?;
        crate::channel_setup::request_setup(&ms, ctx.identity_id)?;
        let row = ms
            .identity_db
            .identity_by_id(ctx.identity_id)
            .map_err(|e| e.to_string())?
            .ok_or("unknown channel identity")?;
        Ok(json!({
            "ok": true,
            "xid": ctx.xid,
            "auth": ctx.auth,
            "setup": crate::channel_setup::setup_json_for(&ms, &row),
        }))
    }
}

struct ChannelKeyLookup;
#[async_trait]
impl WsCommand for ChannelKeyLookup {
    fn name(&self) -> &'static str {
        "channelKeyLookup"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let xids = p
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_array())
            .ok_or("channelKeyLookup: [xids] required")?;
        // One resolve covers every looked-up name: grouped, active-filtered,
        // deduped device bundles (the same view the send fan-out uses). Sends
        // go to the hub, so only hub bundles count as reachable.
        let published =
            load_published_bundles(&s.state, &ms).await?;
        let mut out = serde_json::Map::new();
        for x in xids {
            let Some(xid) = x.as_str() else { continue };
            let dir = norm_xid(xid);
            // A revoked identity has no usable bundle, even if a stale data.json
            // is still on disk. Offline, only a known signing key is usable.
            let revoked = published.revoked_names.contains(&dir);
            let devices = published
                .active
                .get(&dir)
                .map_or(0, Vec::len);
            let mut info = json!({
                "has_bundle": !revoked && devices > 0, "revoked": revoked, "devices": devices
            });
            if s.trusted {
                let mut pins = serde_json::Map::new();
                for bundle in published.active.get(&dir).into_iter().flatten() {
                    if let (Some(auth), Some(keys)) = (bundle["auth"].as_str(), ms.engine.bundle_info(bundle)) {
                        pins.insert(auth.to_string(), Value::String(hex::encode(keys.signing_key_hash)));
                    }
                }
                info["signing_fingerprints"] = Value::Object(pins);
                info["unconfirmed_device"] = Value::Bool(published.untrusted.contains(&dir));
            }
            out.insert(dir, info);
        }
        Ok(Value::Object(out))
    }
}

struct ChannelContacts;
#[async_trait]
impl WsCommand for ChannelContacts {
    fn name(&self) -> &'static str {
        "channelContacts"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let Some(ctx) = resolve_identity(s, &ms, p).await? else {
            return Ok(json!([]));
        };
        let threads = ms
            .db
            .threads(ctx.identity_id, "all", 0, 500)
            .map_err(|e| e.to_string())?;
        let mut seen = std::collections::BTreeSet::new();
        for t in threads {
            if let Some(p) = t.get("peer_xid").and_then(|v| v.as_str()) {
                seen.insert(p.to_string());
            }
        }
        Ok(json!(seen.into_iter().map(|x| json!({ "xid": x })).collect::<Vec<_>>()))
    }
}

// A user who explicitly addresses their own name requested ordinary delivery.
// The saved sent row remains eligible for a separate verified history copy.
fn extend_send_to_siblings(request: &ChannelSendRequest, sender: &LocalChannelSender) -> bool {
    !request.recipients.contains(&norm_xid(&sender.xid))
}

/// Resolve every recipient name to its active, verified device bundles, flattened
/// into one destination list (one slot per device). Errors if a recipient is
/// revoked on chain, or has published no usable channel keys. Touches no ratchet
/// state, so the caller runs it BEFORE taking the send lock.
async fn resolve_destinations(
    ms: &ChannelState,
    request: &ChannelSendRequest,
    sender: &LocalChannelSender,
    published: &PublishedBundles,
) -> Result<Vec<Value>, String> {
    let mut groups: Vec<(String, Vec<Value>)> = Vec::new();
    let siblings = if extend_send_to_siblings(request, sender) {
        published.verified_siblings(sender)
    } else {
        Vec::new()
    };
    for recip in &request.recipients {
        if published.revoked_names.contains(recip) {
            return Err(format!("{recip}'s identity has been revoked"));
        }
        let devices: Vec<Value> = published
            .active
            .get(recip)
            .into_iter()
            .flatten()
            .filter(|b| ms.engine.verify_bundle(b))
            .cloned()
            .collect();
        if devices.is_empty() {
            if published.untrusted.contains(recip) {
                return Err(format!("Cannot confirm the device keys for {recip}. Check the xID link and signing key, and make sure the recipient has upgraded EpixNet and republished."));
            }
            return Err(format!("{recip} has not published channel keys"));
        }
        groups.push((recip.clone(), devices));
    }
    let mut destinations = unique_destination_devices(ms.engine.as_ref(), groups)?;
    // Use spare slots in the last record. Extra siblings are served by history
    // delivery, so adding a device cannot exhaust the recipients' RLN budget.
    let spare = destinations.len().next_multiple_of(epix_envelope::SLOTS) - destinations.len();
    let existing: std::collections::HashSet<_> = destinations.iter().filter_map(|b| ms.engine.bundle_info(b).map(|info| info.ik)).collect();
    destinations.extend(siblings.into_iter()
        .filter(|bundle| ms.engine.bundle_info(bundle).map(|info| info.ik).is_some_and(|ik| !existing.contains(&ik)))
        .take(spare));
    Ok(destinations)
}

/// Apply the sender rules to the devices a send was resolved to.
///
/// For each device the node pins the bundle with the highest `pk_idx` it has
/// seen. A device is written to when it has a session that may send (one made
/// with the pinned incarnation), or when a thread may be opened with its
/// published bundle: the bundle is the pinned one, the pin is not in
/// conflict, and the bundle's `exp` allows the current week. Any other device
/// is skipped. A recipient name left with no device at all is waited for: the
/// message is sealed for it when a bundle that may start a thread appears.
fn writable_destinations(
    ms: &ChannelState,
    sender: &LocalChannelSender,
    conv: [u8; 16],
    bundles: &[Value],
    with_sent_copies: bool,
    week: i64,
) -> Result<Writable, String> {
    let conv_hex = hex::encode(conv);
    let mut wanted = std::collections::BTreeSet::new();
    let mut reached = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(bundles.len());
    for bundle in bundles {
        let Some(info) = ms.engine.bundle_info(bundle) else {
            continue;
        };
        let Some(xid) = bundle.get("xid").and_then(Value::as_str).map(norm_xid) else {
            continue;
        };
        // A device of the sender's own name gets a sent copy and is no
        // recipient, unless the send carries no sent copies: then the user
        // addressed the name, and it is delivered to and waited for like any
        // other.
        let sibling = with_sent_copies && xid == norm_xid(&sender.xid);
        if !sibling {
            wanted.insert(xid.clone());
        }
        let pin = ms
            .identity_db
            .observe_bundle(&xid, &info.ik, info.pk_idx, &info.inst, &info.hash)
            .map_err(|e| e.to_string())?;
        let incarnation = ms.engine.incarnation_tag(&pin.inst);
        let may_open = !pin.conflict
            && pin.bundle_hash == info.hash
            && epix_pairwise_engine::bundle::may_open_in_week(info.exp, week);
        let leg_conv = if sibling {
            format!("{}{conv_hex}", epix_envelope::SENT_COPY_OUT)
        } else {
            conv_hex.clone()
        };
        let has_session = ms
            .db
            .sending_session(sender.identity_id, &leg_conv, &hex::encode(info.ik), &incarnation)
            .map_err(|e| e.to_string())?
            .is_some();
        if !has_session && !may_open {
            continue;
        }
        if !sibling {
            reached.insert(xid);
        }
        out.push(epix_envelope::Dest {
            bundle: bundle.clone(),
            incarnation,
            may_open,
        });
    }
    let waiting: Vec<String> = wanted.difference(&reached).cloned().collect();
    if out.is_empty() && waiting.is_empty() {
        return Err("no recipient device can be written to".into());
    }
    Ok(Writable {
        dests: out,
        reached: reached.into_iter().collect(),
        waiting,
    })
}

/// What [`writable_destinations`] found for one send.
struct Writable {
    /// The devices the record gets a slot for.
    dests: Vec<epix_envelope::Dest>,
    /// The recipient names with at least one such device.
    reached: Vec<String>,
    /// The recipient names with none: every device of the name has an
    /// expired bundle or one in conflict with its pin.
    waiting: Vec<String>,
}

/// What a send does about the sender's own copy of the message.
#[derive(Clone, Copy)]
pub(crate) enum OwnCopy {
    /// A new message: store its own copy.
    Write,
    /// A copy for one of the sender's other devices: there is none to store.
    None,
    /// A message stored earlier that is sealed for more of its names.
    Stored(i64),
}

/// The outcome of [`prepare_outbound_records`].
pub(crate) struct StagedSend {
    /// The records queued, none when every name is waited for.
    pub records: Vec<PendingOutbound>,
    /// The sender's own copy of the message.
    pub msg_id: Option<i64>,
    /// The recipient names the message waits for.
    pub waiting: Vec<String>,
}

/// Flatten recipient bundles while enforcing global identity-key ownership.
/// Per-name dedup is insufficient because two cert-owned directories can carry
/// the same public device bundle. Sealing twice from one ratchet state would
/// reuse its nonce, including when the duplicate crosses a SLOTS chunk boundary.
fn unique_destination_devices(
    engine: &dyn Engine,
    groups: Vec<(String, Vec<Value>)>,
) -> Result<Vec<Value>, String> {
    let mut owners: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut out = Vec::new();
    for (xid, bundles) in groups {
        for bundle in bundles {
            let Some(ik) = engine.bundle_info(&bundle).map(|info| info.ik).map(hex::encode) else {
                continue;
            };
            if let Some(owner) = owners.get(&ik) {
                if owner != &xid {
                    return Err(format!(
                        "channel device key is published under both {owner} and {xid}"
                    ));
                }
                continue;
            }
            owners.insert(ik, xid.clone());
            out.push(bundle);
        }
    }
    Ok(out)
}

/// Uniform-ish `0..n` from the crypt RNG (8 bytes big-endian mod n); `n == 0` → 0.
/// Jitter is a privacy timing knob, not a cryptographic primitive, so a modulo
/// draw is fine.
fn rand_u64_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let bytes = hex::decode(epix_crypt::new_seed()).unwrap_or_default();
    let r = bytes.iter().take(8).fold(0u64, |acc, &b| (acc << 8) | b as u64);
    r % n
}

/// A random inter-record burst gap in `1..=max_secs`; `max_secs == 0` → 0 (the
/// caller disables jitter).
fn jitter_gap_secs(max_secs: u64) -> u64 {
    if max_secs == 0 {
        return 0;
    }
    1 + rand_u64_below(max_secs)
}

/// The max per-record burst-jitter gap (seconds); default 60, `0` disables. Only
/// spaces the SECOND-and-later records of a >SLOTS multi-record send.
async fn burst_jitter_max_secs(state: &Arc<AppState>) -> u64 {
    state
        .config_get("channel_burst_jitter_max_secs")
        .await
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
        .unwrap_or(60)
}

/// The max whole-send origin-jitter delay (seconds); default `0` (off — Tor-Always
/// is the primary send-origin mitigation). When set, the ENTIRE pool injection is
/// delayed by a random `0..=max` and fully detached from the send handler, so a
/// directly-connected clearnet peer can't bind "user pressed send" to "node
/// injected a record". Recommended on non-Tor deployments.
async fn send_jitter_max_secs(state: &Arc<AppState>) -> u64 {
    state
        .config_get("channel_send_jitter_max_secs")
        .await
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
        .unwrap_or(0)
}

async fn validate_legacy_outbound(
    state: &Arc<AppState>,
    ms: &ChannelState,
    pending: &PendingOutbound,
    record: &Value,
    rule: &epix_content::pool::PoolRule,
) -> Result<(), String> {
    let shard_path = state.pool_shard_for_record(&ms.xite, record).await?;
    let epoch = record
        .get("epoch")
        .and_then(Value::as_i64)
        .ok_or("queued channel record has no epoch")?;
    epix_content::pool::verify_pool_record(
        record,
        rule,
        epix_content::pool::week_of(epoch),
        now_ms(),
    )
    .map_err(|error| {
        format!(
            "legacy queued record needs unavailable recovery material under the current pool: {error:?}"
        )
    })?;
    if shard_path != pending.shard_path {
        return Err(
            "legacy queued record needs unavailable recovery material after a route change".into(),
        );
    }
    Ok(())
}

fn recovered_record_material(
    record: &Value,
    recovery: &epix_envelope::OutboundRecovery,
) -> Result<(i64, Vec<u8>), String> {
    let author = record
        .get("author")
        .and_then(Value::as_str)
        .ok_or("queued channel record has no author")?;
    let recovered_author = epix_crypt::privatekey_to_address(&recovery.author_private_key)
        .map_err(|error| format!("queued channel recovery key is invalid: {error}"))?;
    if recovered_author != author {
        return Err("queued channel recovery key does not match its anonymous author".into());
    }
    let epoch = record
        .get("epoch")
        .and_then(Value::as_i64)
        .ok_or("queued channel record has no epoch")?;
    let ct_b64 = record
        .get("ct")
        .and_then(Value::as_str)
        .ok_or("queued channel record has no ciphertext")?;
    let ct = base64::engine::general_purpose::STANDARD
        .decode(ct_b64)
        .map_err(|_| "queued channel record has invalid ciphertext".to_string())?;
    Ok((epoch, ct))
}

/// The linked address a queued record's RLN proof belongs to: the row's
/// identity, or - for a pre-v7 row that recorded none - the node's default.
async fn outbound_identity_auth(
    state: &Arc<AppState>,
    ms: &ChannelState,
    identity_id: i64,
) -> Result<String, String> {
    if identity_id > 0 {
        if let Some(row) = ms.identity_db.identity_by_id(identity_id).map_err(|e| e.to_string())? {
            return Ok(row.auth_address);
        }
    }
    state
        .identity_for("")
        .await
        .map(|identity| identity.auth_address)
        .ok_or_else(|| "queued channel record belongs to no held identity".to_string())
}

#[allow(clippy::too_many_arguments)]
async fn refresh_recovered_rln(
    state: &Arc<AppState>,
    ms: &ChannelState,
    rule: &epix_content::pool::PoolRule,
    identity_id: i64,
    record: &mut Value,
    recovery: &mut epix_envelope::OutboundRecovery,
    epoch: i64,
    ct: &[u8],
) -> Result<bool, String> {
    if !rule.rln_required {
        return Ok(record
            .as_object_mut()
            .and_then(|object| object.remove("rln"))
            .is_some());
    }
    let admission = state
        .capability::<crate::rln::RlnAdmission>(crate::rln::RLN_CAP)
        .ok_or("this pool requires RLN but no admission gate is loaded")?;
    let auth = outbound_identity_auth(state, ms, identity_id).await?;
    let seed = state.derive_consumer_seed("rln", &auth).await;
    let identity = epix_rln::RlnIdentity::from_seed(&seed);
    let _transaction = admission.send_transaction(&ms.xite).await;
    let current_root = admission.current_root(&ms.xite)?;
    if let Some(reservation) = recovery.rln.as_mut() {
        let proof_is_current = reservation.root == Some(current_root) && record.get("rln").is_some();
        if proof_is_current {
            return Ok(false);
        }
        let proof = admission.reprove_reserved(&ms.xite, &identity, epoch, ct, reservation)?;
        record["rln"] = json!(base64::engine::general_purpose::STANDARD.encode(proof));
        reservation.root = Some(current_root);
        return Ok(true);
    }
    let reserved = admission.reserve_proof(&ms.xite, &identity, epoch, ct)?;
    record["rln"] = json!(base64::engine::general_purpose::STANDARD.encode(reserved.proof));
    recovery.rln = Some(reserved.reservation);
    Ok(true)
}

async fn solve_recovered_record(
    mut record: Value,
    rule: epix_content::pool::PoolRule,
    target_work: u32,
    signing_key: String,
) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || -> Result<Value, String> {
        // A queued record already carries the work it was sealed with, and
        // re-solving from nonce 0 would only rediscover that same nonce.
        if epix_content::pool::record_work_bits(&record, &rule) < target_work {
            epix_content::pool::solve_pow(&mut record, &rule, target_work);
        }
        record["sign"] = json!(epix_crypt::sign(
            &epix_content::pool::signed_data(&record, &rule),
            &signing_key,
        )?);
        Ok(record)
    })
    .await
    .map_err(|error| format!("queued channel PoW task failed: {error}"))?
}

fn persist_recovered_representation(
    ms: &ChannelState,
    pending: &PendingOutbound,
    record: &Value,
    shard_path: &str,
    recovery: &epix_envelope::OutboundRecovery,
    representation_changed: bool,
) -> Result<(), String> {
    if representation_changed
        || record != &pending.record
        || shard_path != pending.shard_path
        || pending.last_error.is_some()
    {
        ms.db
            .replace_outbound_record(pending.outbox_id, record, shard_path, recovery)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Rebuild the transport representation of one immutable queued ciphertext for
/// the current pool rule. This may move the route, increase PoW after a capacity
/// rejection, or replace an expired RLN proof while reusing the exact durable
/// unit allocation. It never reseals the pairwise payload or advances a ratchet.
async fn recover_outbound_representation(
    state: &Arc<AppState>,
    ms: &ChannelState,
    pending: &PendingOutbound,
) -> Result<Option<PendingOutbound>, String> {
    let rule = state
        .pool_rules_for(&ms.xite)
        .await
        .into_iter()
        .find(|r| r.is_class_2() && r.is_bound() && r.channel == ms.xite)
        .ok_or("this xite has no pool configured")?;
    let mut record = pending.record.clone();
    let original_work = epix_content::pool::record_work_bits(&record, &rule);
    let mut recovery = pending.recovery.clone();
    if recovery.author_private_key.is_empty() {
        validate_legacy_outbound(state, ms, pending, &record, &rule).await?;
        return Ok(Some(pending.clone()));
    }
    let (epoch, ct) = recovered_record_material(&record, &recovery)?;
    // Automatic replies never consume an RLN allowance, even after a
    // pool rule change. A control that lost a capacity race must not bid
    // higher or hold later mail hostage. Retain the committed ratchet step
    // exactly as for a dropped packet. The next send repeats its component.
    let capacity_retry = pending
        .last_error
        .as_deref()
        .is_some_and(|error| error.contains("capacity") || error.contains("evicted"));
    let age_ms = now_ms().saturating_sub(pending.created_ms);
    if !ratchet_control::may_retry(&rule, ct.len(), age_ms, capacity_retry)
        && ms.db.is_outbound_control(pending.outbox_id).map_err(|e| e.to_string())?
    {
        ms.db.retire_outbound_control(pending.outbox_id).map_err(|e| e.to_string())?;
        return Ok(None);
    }
    let representation_changed = refresh_recovered_rln(
        state,
        ms,
        &rule,
        pending.identity_id,
        &mut record,
        &mut recovery,
        epoch,
        &ct,
    )
    .await?;

    let strengthen = capacity_retry || representation_changed;
    let target_work = rule
        .pow_bits
        .max(original_work.saturating_add(u32::from(strengthen)));
    record = solve_recovered_record(
        record,
        rule.clone(),
        target_work,
        recovery.author_private_key.clone(),
    )
    .await?;

    epix_content::pool::verify_pool_record(
        &record,
        &rule,
        epix_content::pool::week_of(epoch),
        now_ms(),
    )
    .map_err(|error| {
        format!("queued channel record is incompatible with the current pool: {error:?}")
    })?;
    let shard_path = state.pool_shard_for_record(&ms.xite, &record).await?;
    persist_recovered_representation(
        ms,
        pending,
        &record,
        &shard_path,
        &recovery,
        representation_changed,
    )?;

    let mut recovered = pending.clone();
    recovered.record = record;
    recovered.shard_path = shard_path;
    recovered.recovery = recovery;
    recovered.last_error = None;
    Ok(Some(recovered))
}

/// Append one durable-outbox record and acknowledge it only after its current
/// recoverable representation survives the local merge and a peer confirms it.
/// If acknowledgement itself fails, the row remains and a later retry safely
/// merges the same logical ciphertext again.
fn confirmation_retry_error(
    pending: &PendingOutbound,
    confirmation: &epix_ui::pool::PoolAppendConfirmation,
) -> Option<String> {
    if pending.recovery.author_private_key.is_empty() {
        return None;
    }
    match confirmation {
        epix_ui::pool::PoolAppendConfirmation::Stable { .. } => None,
        epix_ui::pool::PoolAppendConfirmation::RouteChangedAfterPeerConfirmation { .. } => Some(
            "pool route changed after peer confirmation; recoverable row will migrate on retry"
                .into(),
        ),
        epix_ui::pool::PoolAppendConfirmation::LocalPostconditionFailedAfterPeerConfirmation {
            reason,
            ..
        } => Some(reason.clone()),
    }
}

async fn append_outbound(
    state: &Arc<AppState>,
    ms: &ChannelState,
    pending: &PendingOutbound,
) -> Result<(), String> {
    if !ms
        .rln_usage_ready
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err("RLN usage reconciliation is incomplete; channel outbox remains queued".into());
    }
    let Some(pending) = recover_outbound_representation(state, ms, pending).await? else {
        return Ok(());
    };
    let cleanup_shards = ms
        .db
        .outbound_route_cleanup(pending.outbox_id)
        .map_err(|error| error.to_string())?;
    if !channel_active(state, ms).await {
        return Err("channel is inactive".into());
    }
    let confirmation = state
        .clone()
        .append_pool_record_confirmed_migrating_status(
            &ms.xite,
            &pending.shard_path,
            pending.record.clone(),
            &cleanup_shards,
        )
        .await?;
    if let Some(error) = confirmation_retry_error(&pending, &confirmation) {
        return Err(error);
    }
    ms.db
        .ack_outbound(pending.outbox_id)
        .map_err(|e| e.to_string())
}

/// Deliver every dependency-ready row. A failure retains and backs off that
/// exact row. Later rows sharing any conversation/device leg remain blocked by
/// the database query, while unrelated conversations continue.
async fn deliver_due_outbox(state: &Arc<AppState>, ms: &ChannelState) -> Result<(), String> {
    let _guard = ms.delivery_lock.lock().await;
    let due = {
        // Snapshot eligible rows while staging is excluded, then release this
        // lock before any disk merge or peer dial. A just-committed row cannot
        // become visible between its SQLite commit and RLN usage finalization.
        let _staging_guard = ms.outbox_lock.lock().await;
        if !ms
            .rln_usage_ready
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(
                "RLN usage reconciliation is incomplete; channel outbox remains queued".into(),
            );
        }
        ms.db
            .due_outbound_prefix(now_ms(), 128)
            .map_err(|e| e.to_string())?
    };
    let mut first_error = None;
    for pending in due {
        if !channel_active(state, ms).await {
            break;
        }
        if pending.identity_id > 0 && !identity_enabled(ms, pending.identity_id)? {
            continue;
        }
        if let Err(e) = append_outbound(state, ms, &pending).await {
            let retry_at = now_ms() + OUTBOX_RETRY_INTERVAL.as_millis() as i64;
            ms.db
                .reschedule_outbound_error(pending.outbox_id, retry_at, Some(&e))
                .map_err(|db| format!("{e}; could not reschedule outbox row: {db}"))?;
            if first_error.is_none() {
                first_error = Some(e);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

async fn pending_outbound_through_ready(
    ms: &ChannelState,
    outbox_id: i64,
) -> Result<Vec<PendingOutbound>, String> {
    let _staging_guard = ms.outbox_lock.lock().await;
    if !ms
        .rln_usage_ready
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err("RLN usage reconciliation is incomplete; channel outbox remains queued".into());
    }
    ms.db
        .pending_outbound_through(outbox_id)
        .map_err(|error| error.to_string())
}

async fn deliver_outbound_rows(
    state: &Arc<AppState>,
    ms: &ChannelState,
    rows: Vec<PendingOutbound>,
    first_error: &mut Option<String>,
) -> Result<(), String> {
    for row in rows {
        if let Err(error) = append_outbound(state, ms, &row).await {
            let retry_at = now_ms() + OUTBOX_RETRY_INTERVAL.as_millis() as i64;
            ms.db
                .reschedule_outbound_error(row.outbox_id, retry_at, Some(&error))
                .map_err(|db| format!("{error}; could not reschedule outbox row: {db}"))?;
            if first_error.is_none() {
                *first_error = Some(error);
            }
        }
    }
    Ok(())
}

fn first_delivery_result(
    ms: &ChannelState,
    pending: &PendingOutbound,
    first_error: Option<String>,
) -> Result<(), String> {
    if ms
        .db
        .outbound_pending(pending.outbox_id)
        .map_err(|error| error.to_string())?
    {
        return Err(first_error.unwrap_or_else(|| {
            format!(
                "channel send is queued behind an older dependency or future deadline for outbox row {}",
                pending.outbox_id
            )
        }));
    }
    Ok(())
}

/// Preserve the historical no-origin-jitter behavior by surfacing the first
/// append error to the command caller. The row remains durable on failure.
async fn deliver_first_now(
    state: &Arc<AppState>,
    ms: &ChannelState,
    pending: &PendingOutbound,
) -> Result<(), String> {
    let _guard = ms.delivery_lock.try_lock().map_err(|_| {
        "channel delivery worker is busy; the durably staged row remains queued".to_string()
    })?;
    let mut first_error = None;
    loop {
        let rows = pending_outbound_through_ready(ms, pending.outbox_id).await?;
        if rows.is_empty() {
            break;
        }
        deliver_outbound_rows(state, ms, rows, &mut first_error).await?;
    }
    first_delivery_result(ms, pending, first_error)
}

/// A send is already accepted once its batch committed to SQLite. Transport
/// failure after that point is reported as queued success so a client does not
/// retry the logical message and advance the ratchet twice.
async fn accepted_delivery_status(
    state: &Arc<AppState>,
    ms: &ChannelState,
    first: &PendingOutbound,
) -> &'static str {
    match deliver_first_now(state, ms, first).await {
        Ok(()) => "published",
        Err(e) => {
            state
                .log(
                    "WARN",
                    &format!("channel send accepted into durable queue: {e}"),
                )
                .await;
            "queued"
        }
    }
}

struct ChannelSendRequest {
    recipients: Vec<String>,
    subject: String,
    body: String,
    conv_hint: Option<[u8; 16]>,
}

#[derive(Clone)]
struct LocalChannelSender {
    identity_id: i64,
    secret: IdentitySecret,
    xid: String,
    auth: String,
}

#[derive(Clone)]
struct ChannelRlnSendContext {
    admission: Arc<crate::rln::RlnAdmission>,
    seed: Vec<u8>,
    address: String,
}

#[derive(Clone)]
struct ChannelSealContext {
    mail_origin: Option<epix_envelope::MailOrigin>,
    db: Arc<ChannelDb>,
    engine: Arc<dyn Engine>,
    identity_id: i64,
    secret: IdentitySecret,
    sender_xid: String,
    members: Vec<String>,
    conv: [u8; 16],
    subject: String,
    body: String,
    /// The `inst` of this device's own published bundle.
    inst: [u8; 16],
    rule: epix_content::pool::PoolRule,
    chunk_count: usize,
    rln: Option<ChannelRlnSendContext>,
    rln_batch: Option<crate::rln::RlnReservationBatch>,
    rln_preflight_done: Arc<std::sync::atomic::AtomicBool>,
}

struct ChannelChunkSeal {
    context: ChannelSealContext,
    destinations: Vec<epix_envelope::Dest>,
    record_own: bool,
    now_ms: i64,
    scheduled_ms: i64,
}

/// `channelSend([recipients, subject, body, conv_id? | {conv_id?}])`. The
/// option after the body is a hex `conv_id` string (a reply) or an object
/// naming the reply conversation. An `app` in that object is ignored: the
/// Mail page of the last release still sends one.
fn parse_channel_send_request(p: &Value) -> Result<ChannelSendRequest, String> {
    let values = p
        .as_array()
        .ok_or("channelSend: [recipients, subject, body, conv_id?]")?;
    let recipients = values
        .first()
        .and_then(Value::as_array)
        .map(|items| normalized_recipients(items))
        .unwrap_or_default();
    if recipients.is_empty() {
        return Err("channelSend: at least one recipient required".into());
    }
    let opts = values.iter().skip(3).find(|v| v.is_object());
    let conv_hint = values
        .get(3)
        .and_then(Value::as_str)
        .or_else(|| opts.and_then(|o| o.get("conv_id")).and_then(Value::as_str))
        .and_then(|value| hex::decode(value).ok())
        .and_then(|bytes| bytes.try_into().ok());
    Ok(ChannelSendRequest {
        recipients,
        subject: values.get(1).and_then(Value::as_str).unwrap_or("").to_string(),
        body: values.get(2).and_then(Value::as_str).unwrap_or("").to_string(),
        conv_hint,
    })
}

async fn local_sender_snapshot(
    state: &Arc<AppState>,
    xid: &str,
) -> Option<epix_chain::XidIdentitySnapshot> {
    match state.xid_identity_snapshot(xid).await {
        Ok(Some(snapshot)) if norm_xid(&snapshot.canonical_name) == norm_xid(xid) => Some(snapshot),
        Ok(Some(_)) | Ok(None) => None,
        Err(error) => {
            state
                .log(
                    "WARN",
                    &format!("local xID identity snapshot unavailable: {error}"),
                )
                .await;
            None
        }
    }
}

fn identity_enabled(ms: &ChannelState, identity_id: i64) -> Result<bool, String> {
    ms.identity_db.identity_by_id(identity_id)
        .map(|row| row.is_some_and(|r| r.enabled))
        .map_err(|e| e.to_string())
}

async fn validated_local_sender(
    state: &Arc<AppState>,
    ms: &ChannelState,
    ctx: IdentityCtx,
) -> Result<LocalChannelSender, String> {
    let IdentityCtx { identity_id, auth, xid, secret } = ctx;
    if !identity_enabled(ms, identity_id)? {
        return Err("private channels are disabled for this identity".into());
    }
    let snapshot = local_sender_snapshot(state, &xid).await;
    let active_addrs: Vec<String> = snapshot
        .as_ref()
        .map(|value| {
            value
                .identities
                .iter()
                .filter(|identity| identity.status == epix_chain::XidIdentityStatus::Active)
                .map(|identity| identity.auth_address.clone())
                .collect()
        })
        .unwrap_or_default();
    let name_active = snapshot.as_ref().map(|_| !active_addrs.is_empty());
    if snapshot.as_ref().is_some_and(|value| {
        value.status_for(&auth) == Some(epix_chain::XidIdentityStatus::Revoked)
    }) {
        ms.db
            .remember_revoked_device(&norm_xid(&xid), Some(&auth), "", now_ms())
            .map_err(|error| error.to_string())?;
        registry::share_revocations(state, &[RevokedDevice {
            xid: norm_xid(&xid), auth_address: auth.clone(), peer_ik: String::new(),
        }])?;
    }
    let tombstoned = ms
        .db
        .is_device_revoked(&norm_xid(&xid), Some(&auth), "")
        .map_err(|error| error.to_string())?;
    ensure_local_sender_active(&xid, &auth, tombstoned, name_active, &active_addrs)?;
    Ok(LocalChannelSender {
        identity_id,
        secret,
        xid,
        auth,
    })
}

fn channel_conversation_members(recipients: &[String], sender_xid: &str) -> Vec<String> {
    let mut members = recipients.to_vec();
    members.push(norm_xid(sender_xid));
    members.sort();
    members.dedup();
    members
}

async fn channel_rln_send_context(
    state: &Arc<AppState>,
    ms: &ChannelState,
    rule: &epix_content::pool::PoolRule,
    auth: &str,
) -> Result<Option<ChannelRlnSendContext>, String> {
    if !rule.rln_required {
        return Ok(None);
    }
    let Some(admission) = state.capability::<crate::rln::RlnAdmission>(crate::rln::RLN_CAP) else {
        return Err("this pool requires RLN but no membership is available".into());
    };
    let seed = state.derive_consumer_seed("rln", auth).await.to_vec();
    Ok(Some(ChannelRlnSendContext {
        admission,
        seed,
        address: ms.xite.clone(),
    }))
}

fn prepare_channel_seal(
    input: &ChannelChunkSeal,
    prover: Option<&epix_envelope::RlnProver<'_>>,
) -> Result<epix_envelope::PreparedSend, String> {
    let context = &input.context;
    epix_envelope::prepare_send(
        context.db.as_ref(),
        context.engine.as_ref(),
        &epix_envelope::SendRequest {
            identity_id: context.identity_id,
            id_secret: &context.secret,
            my_xid: &context.sender_xid,
            my_inst: &context.inst,
            members: &context.members,
            dests: &input.destinations,
            conv_id: context.conv,
            subject: &context.subject,
            body: &context.body,
            now_ms: input.now_ms,
            next_attempt_ms: input.scheduled_ms,
            rule: &context.rule,
            record_own: input.record_own,
            mail_origin: context.mail_origin.as_ref(),
            rln_prover: prover,
        },
    )
    .map_err(|error| error.to_string())
}

fn seal_channel_chunk_with_rln(
    input: &ChannelChunkSeal,
    rln: &ChannelRlnSendContext,
    batch: &crate::rln::RlnReservationBatch,
) -> Result<epix_envelope::PreparedSend, String> {
    let context = &input.context;
    let identity = epix_rln::RlnIdentity::from_seed(&rln.seed);
    let prover = |ct: &[u8], epoch: i64| {
        if !context
            .rln_preflight_done
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            let smallest = context.rule.pad_buckets.first().copied().unwrap_or(1);
            let weight = epix_rln::bucket_weight(ct.len(), smallest);
            let total = weight.saturating_mul(context.chunk_count as u32);
            let (used, limit) = rln
                .admission
                .usage(&rln.address, epoch.max(0) as u64)
                .ok_or("no RLN roster loaded for this pool")?;
            if used.saturating_add(total) > limit {
                return Err(format!(
                    "epoch allowance exhausted: send needs {total} units, {used}/{limit} already spent"
                ));
            }
        }
        rln.admission
            .reserve_proof_batched(batch, &rln.address, &identity, epoch, ct)
            .map(|reserved| epix_envelope::RlnProofMaterial {
                proof: reserved.proof,
                reservation: Some(reserved.reservation),
            })
    };
    prepare_channel_seal(input, Some(&prover))
}

fn seal_channel_chunk_blocking(
    input: ChannelChunkSeal,
) -> Result<epix_envelope::PreparedSend, String> {
    if let Some(rln) = &input.context.rln {
        let batch = input
            .context
            .rln_batch
            .as_ref()
            .ok_or("missing RLN reservation batch")?;
        seal_channel_chunk_with_rln(&input, rln, batch)
    } else {
        prepare_channel_seal(&input, None)
    }
}

async fn prepare_channel_chunk(
    context: ChannelSealContext,
    chunk: &[epix_envelope::Dest],
    record_own: bool,
    scheduled_ms: i64,
) -> Result<epix_envelope::PreparedSend, String> {
    let destinations = chunk.to_vec();
    let input = ChannelChunkSeal {
        context,
        destinations,
        record_own,
        now_ms: now_ms(),
        scheduled_ms,
    };
    tokio::task::spawn_blocking(move || seal_channel_chunk_blocking(input))
        .await
        .map_err(|error| format!("channelSend seal task failed: {error}"))?
}

fn validate_prepared_record_sizes(
    prepared: &[epix_envelope::PreparedSend],
    rule: &epix_content::pool::PoolRule,
) -> Result<(), String> {
    let max_shard_bytes = rule.max_shard_bytes;
    for prepared_record in prepared {
        let singleton = epix_content::pool::make_pool_container(
            rule,
            vec![prepared_record.commit.record.clone()],
        );
        let encoded = serde_json::to_vec(&singleton)
            .map_err(|error| format!("could not size channel pool record: {error}"))?;
        if encoded.len() > max_shard_bytes {
            return Err(format!(
                "channel record cannot fit the pool shard limit ({} > {})",
                encoded.len(),
                max_shard_bytes
            ));
        }
    }
    Ok(())
}

async fn finalize_rln_send_batch(
    state: &Arc<AppState>,
    ms: &ChannelState,
    batch: Option<&crate::rln::RlnReservationBatch>,
) {
    let Some(batch) = batch else { return };
    if let Err(error) = batch.commit() {
        ms.rln_usage_ready
            .store(false, std::sync::atomic::Ordering::Release);
        state
            .log(
                "ERROR",
                &format!("could not finalize RLN usage reservation: {error}"),
            )
            .await;
    }
}

async fn stage_prepared_outbound(
    state: &Arc<AppState>,
    ms: &ChannelState,
    rule: &epix_content::pool::PoolRule,
    prepared: Vec<epix_envelope::PreparedSend>,
    rln_batch: Option<&crate::rln::RlnReservationBatch>,
    marks: epix_channel::SendMarks<'_>,
) -> Result<Vec<PendingOutbound>, String> {
    // A proof can take seconds. Check consent again before committing a
    // new record or advancing any sessions in the durable index.
    if !channel_active(state, ms).await {
        return Err("channel is inactive".into());
    }
    validate_prepared_record_sizes(&prepared, rule)?;
    let commits: Vec<_> = prepared.iter().map(|value| value.commit.clone()).collect();
    let staged = ms
        .db
        .commit_outbound_batch_marked(&commits, marks)
        .map_err(|error| error.to_string())?;
    finalize_rln_send_batch(state, ms, rln_batch).await;
    Ok(prepared
        .into_iter()
        .zip(staged)
        .map(|(prepared, (outbox_id, _msg_id))| PendingOutbound {
            outbox_id,
            identity_id: prepared
                .commit
                .sent
                .as_ref()
                .map(|sent| sent.identity_id)
                .or_else(|| prepared.commit.sessions.first().map(|session| session.identity_id))
                .unwrap_or(0),
            record: prepared.commit.record,
            shard_path: prepared.commit.shard_path,
            created_ms: prepared.commit.created_ms,
            next_attempt_ms: prepared.commit.next_attempt_ms,
            recovery: prepared.commit.recovery,
            last_error: None,
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
async fn prepare_outbound_records(
    state: &Arc<AppState>,
    ms: &ChannelState,
    sender: LocalChannelSender,
    request: &ChannelSendRequest,
    members: Vec<String>,
    destinations: &[Value],
    conv: [u8; 16],
    rule: epix_content::pool::PoolRule,
    rln: Option<ChannelRlnSendContext>,
    burst_jitter: u64,
    mut next_attempt_ms: i64,
    mail_origin: Option<epix_envelope::MailOrigin>,
    own: OwnCopy,
) -> Result<StagedSend, String> {
    let _send_guard = ms.send_lock.lock().await;
    let inst = local_keys(ms, sender.identity_id)?
        .ok_or("this identity has not published its channel keys yet")?
        .inst;
    // A stored message is sealed only for the names it still waits for. The
    // caller read them before it held the staging lock, and another pass
    // (the worker's retry, or "send again") may have sealed the message for
    // some of them since: sealing again would deliver it twice.
    let still_waited: Vec<Value>;
    let destinations = match own {
        OwnCopy::Stored(msg_id) => {
            let names = ms.db.waiting_for(msg_id).map_err(|error| error.to_string())?;
            still_waited = destinations
                .iter()
                .filter(|bundle| {
                    bundle
                        .get("xid")
                        .and_then(Value::as_str)
                        .is_some_and(|xid| names.contains(&norm_xid(xid)))
                })
                .cloned()
                .collect();
            if still_waited.is_empty() {
                return Ok(StagedSend { records: Vec::new(), msg_id: Some(msg_id), waiting: names });
            }
            still_waited.as_slice()
        }
        OwnCopy::Write | OwnCopy::None => destinations,
    };
    // The sender rules decide which devices are written to: under the send
    // lock, so the sessions they look at are the ones the seal will use.
    let Writable { dests, reached, waiting } = writable_destinations(
        ms,
        &sender,
        conv,
        destinations,
        mail_origin.is_some(),
        week_of_ms(now_ms()),
    )?;
    let db_err = |error: epix_core::Error| error.to_string();
    if dests.is_empty() {
        if !channel_active(state, ms).await {
            return Err("channel is inactive".into());
        }
        // Every name waits: nothing is sealed, the message is kept. A new
        // message is stored with the names it waits for in one write.
        let msg_id = match own {
            OwnCopy::Write => Some(
                ms.db
                    .store_waiting_message(
                        &epix_envelope::OutboundMessage {
                            source_id: mail_origin.as_ref().map(|origin| origin.source_id.clone()),
                            identity_id: sender.identity_id,
                            conv_id: hex::encode(conv),
                            peer_xid: None,
                            members,
                            sender_xid: sender.xid.clone(),
                            subject: request.subject.clone(),
                            body: request.body.clone(),
                            sent_ms: mail_origin
                                .as_ref()
                                .map_or_else(now_ms, |origin| origin.sent_ms),
                        },
                        &waiting,
                        now_ms(),
                    )
                    .map_err(db_err)?,
            ),
            OwnCopy::Stored(msg_id) => {
                ms.db.hold_for_bundle(msg_id, &waiting, now_ms()).map_err(db_err)?;
                Some(msg_id)
            }
            OwnCopy::None => None,
        };
        return Ok(StagedSend { records: Vec::new(), msg_id, waiting });
    }
    let destinations = dests.as_slice();
    let rln_batch = match &rln {
        Some(context) => Some(context.admission.reservation_batch(&ms.xite).await),
        None => None,
    };
    let context = ChannelSealContext {
        mail_origin,
        db: ms.db.clone(),
        engine: ms.engine.clone(),
        identity_id: sender.identity_id,
        secret: sender.secret,
        sender_xid: sender.xid,
        members,
        conv,
        subject: request.subject.clone(),
        body: request.body.clone(),
        inst,
        rule: rule.clone(),
        chunk_count: destinations.len().div_ceil(epix_envelope::SLOTS),
        rln,
        rln_batch: rln_batch.clone(),
        rln_preflight_done: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    let mut prepared = Vec::new();
    for (chunk_index, chunk) in destinations.chunks(epix_envelope::SLOTS).enumerate() {
        if chunk_index > 0 {
            next_attempt_ms += jitter_gap_secs(burst_jitter).saturating_mul(1000) as i64;
        }
        prepared.push(
            prepare_channel_chunk(
                context.clone(),
                chunk,
                matches!(own, OwnCopy::Write) && chunk_index == 0,
                next_attempt_ms,
            )
            .await?,
        );
    }
    // The records are staged with what the send changes about the names the
    // message waits for, in one write: they name the message they carry, the
    // names they have a slot for are waited for no longer, and the names
    // with no device are waited for. A send with no own message has no
    // names to wait for.
    let marks = epix_channel::SendMarks {
        stored: match own {
            OwnCopy::Stored(msg_id) => Some(msg_id),
            OwnCopy::Write | OwnCopy::None => None,
        },
        reached: &reached,
        waiting: &waiting,
        now_ms: now_ms(),
    };
    let records =
        stage_prepared_outbound(state, ms, &rule, prepared, rln_batch.as_ref(), marks).await?;
    let msg_id = match own {
        OwnCopy::Write => match records.first() {
            Some(first) => ms.db.outbound_message(first.outbox_id).map_err(db_err)?,
            None => None,
        },
        OwnCopy::Stored(msg_id) => Some(msg_id),
        OwnCopy::None => None,
    };
    Ok(StagedSend { records, msg_id, waiting })
}

async fn immediate_channel_delivery(
    state: &Arc<AppState>,
    ms: &ChannelState,
    records: &[PendingOutbound],
    send_jitter: u64,
) -> &'static str {
    if send_jitter != 0 {
        return "queued";
    }
    match records.last() {
        Some(last) => accepted_delivery_status(state, ms, last).await,
        None => "queued",
    }
}

async fn execute_channel_send(s: &WsSession, p: &Value) -> Result<Value, String> {
    let ms = channel_state(s, p).await?;
    let request = parse_channel_send_request(p)?;
    let ctx = require_identity(s, &ms, p).await?;
    let sender = validated_local_sender(&s.state, &ms, ctx).await?;
    let conv = request.conv_hint.unwrap_or_else(epix_envelope::new_conv_id);
    let members = channel_conversation_members(&request.recipients, &sender.xid);
    // The directory holds device bundles. Only the selected pool receives the record.
    let published =
        load_published_bundles(&s.state, &ms).await?;
    let destinations = resolve_destinations(&ms, &request, &sender, &published).await?;

    let _staging_outbox_guard = channel_staging_guard(&ms).await?;
    let _rule_transaction = s.state.pool_rule_transaction(&ms.xite).await;
    if !channel_active(&s.state, &ms).await {
        return Err("channel is inactive".into());
    }
    let rule = s
        .state
        .pool_rules_for(&ms.xite)
        .await
        .into_iter()
        .find(|r| r.is_class_2() && r.is_bound() && r.channel == ms.xite)
        .ok_or("this xite has no pool configured")?;
    let rln = channel_rln_send_context(&s.state, &ms, &rule, &sender.auth).await?;
    let send_jitter = send_jitter_max_secs(&s.state).await;
    let burst_jitter = burst_jitter_max_secs(&s.state).await;
    let origin_delay = if send_jitter == 0 {
        0
    } else {
        rand_u64_below(send_jitter + 1)
    };
    let next_attempt_ms = now_ms() + origin_delay.saturating_mul(1000) as i64;
    let mail_origin = extend_send_to_siblings(&request, &sender)
        .then(|| epix_envelope::MailOrigin {
            source_id: epix_crypt::new_seed(),
            sent_ms: now_ms(),
        });
    let StagedSend { records, msg_id, waiting } = prepare_outbound_records(
        &s.state,
        &ms,
        sender,
        &request,
        members,
        &destinations,
        conv,
        rule,
        rln,
        burst_jitter,
        next_attempt_ms,
        mail_origin,
        OwnCopy::Write,
    )
    .await?;
    drop(_rule_transaction);
    drop(_staging_outbox_guard);

    // A message no record carries yet is neither queued nor published: it
    // waits for a recipient's keys.
    let delivery = if records.is_empty() {
        "waiting"
    } else {
        immediate_channel_delivery(&s.state, &ms, &records, send_jitter).await
    };
    Ok(json!({
        "ok": true,
        "conv_id": hex::encode(conv),
        "msg_id": msg_id,
        "recipients": request.recipients.len(),
        "envelopes": records.len(),
        "delivery": delivery,
        "waiting": waiting,
    }))
}

struct ChannelSend;
#[async_trait]
impl WsCommand for ChannelSend {
    fn name(&self) -> &'static str {
        "channelSend"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        execute_channel_send(s, p).await
    }
}

struct ChannelThreads;
#[async_trait]
impl WsCommand for ChannelThreads {
    fn name(&self) -> &'static str {
        "channelThreads"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let Some(ctx) = resolve_identity(s, &ms, p).await? else {
            return Ok(json!({ "threads": [] }));
        };
        let o = p.as_array().and_then(|a| a.first());
        let folder = o.and_then(|v| v.get("folder")).and_then(|v| v.as_str()).unwrap_or("all");
        let offset = o.and_then(|v| v.get("offset")).and_then(|v| v.as_i64()).unwrap_or(0);
        let limit = o.and_then(|v| v.get("limit")).and_then(|v| v.as_i64()).unwrap_or(50);
        let rows = ms
            .db
            .threads(ctx.identity_id, folder, offset, limit)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "threads": rows }))
    }
}

/// `channelSent([{offset?, limit?}])` - the acting identity's own sent
/// messages, newest first, as flat per-message rows (`msg_id`, `conv_id`,
/// `subject`, `body`, `sent_ms`, `members`, `peer_xid`, `app`).
struct ChannelSent;
#[async_trait]
impl WsCommand for ChannelSent {
    fn name(&self) -> &'static str {
        "channelSent"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let Some(ctx) = resolve_identity(s, &ms, p).await? else {
            return Ok(json!({ "messages": [] }));
        };
        let o = p.as_array().and_then(|a| a.first());
        let offset = o.and_then(|v| v.get("offset")).and_then(|v| v.as_i64()).unwrap_or(0);
        let limit = o.and_then(|v| v.get("limit")).and_then(|v| v.as_i64()).unwrap_or(50);
        let rows = ms
            .db
            .sent_messages_in_app(ctx.identity_id, None, offset, limit)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "messages": rows }))
    }
}

/// One row per pending outgoing message. The folder is filtered before
/// pagination so a long Sent history cannot hide an older queued message.
struct ChannelOutbox;
#[async_trait]
impl WsCommand for ChannelOutbox {
    fn name(&self) -> &'static str {
        "channelOutbox"
    }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let Some(ctx) = resolve_identity(s, &ms, p).await? else {
            return Ok(json!({ "messages": [] }));
        };
        let page = first_param_object(p);
        let number = |key: &str| page.and_then(|o| o.get(key)).and_then(Value::as_i64);
        let offset = number("offset").unwrap_or(0).max(0);
        let limit = number("limit").unwrap_or(50).clamp(1, 100);
        let messages = ms
            .db
            .outbox_messages(ctx.identity_id, offset, limit)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "messages": messages }))
    }
}

struct ChannelConversation;
#[async_trait]
impl WsCommand for ChannelConversation {
    fn name(&self) -> &'static str {
        "channelConversation"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let conv = p
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.get("conv_id").or(Some(v)))
            .and_then(|v| v.as_str())
            .ok_or("channelConversation: conv_id required")?;
        let Some(ctx) = resolve_identity(s, &ms, p).await? else {
            return Ok(json!({ "messages": [] }));
        };
        let rows = ms.db.messages(ctx.identity_id, conv).map_err(|e| e.to_string())?;
        Ok(json!({ "messages": rows }))
    }
}

struct ChannelSearch;
#[async_trait]
impl WsCommand for ChannelSearch {
    fn name(&self) -> &'static str {
        "channelSearch"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let a = p.as_array();
        let query = a.and_then(|a| a.first()).and_then(|v| v.as_str()).ok_or("channelSearch: query required")?;
        let limit = a.and_then(|a| a.get(1)).and_then(|v| v.as_i64()).unwrap_or(100);
        let Some(ctx) = resolve_identity(s, &ms, p).await? else {
            return Ok(json!({ "results": [] }));
        };
        let rows = ms
            .db
            .search(ctx.identity_id, query, limit)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "results": rows }))
    }
}

struct ChannelMarkRead;
#[async_trait]
impl WsCommand for ChannelMarkRead {
    fn name(&self) -> &'static str {
        "channelMarkRead"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let a = p.as_array();
        let conv = a.and_then(|a| a.first()).and_then(|v| v.as_str()).ok_or("channelMarkRead: conv_id required")?;
        let read = a.and_then(|a| a.get(1)).and_then(|v| v.as_bool()).unwrap_or(true);
        let ctx = require_identity(s, &ms, p).await?;
        ms.db.mark_read(ctx.identity_id, conv, read).map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true }))
    }
}

struct ChannelSetConvState;
#[async_trait]
impl WsCommand for ChannelSetConvState {
    fn name(&self) -> &'static str {
        "channelSetConvState"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let a = p.as_array().ok_or("channelSetConvState: [conv_id, {starred?, archived?}]")?;
        let conv = a.first().and_then(|v| v.as_str()).ok_or("channelSetConvState: conv_id required")?;
        let opts = a.get(1);
        let starred = opts.and_then(|v| v.get("starred")).and_then(|v| v.as_bool());
        let archived = opts.and_then(|v| v.get("archived")).and_then(|v| v.as_bool());
        let ctx = require_identity(s, &ms, p).await?;
        ms.db.set_conv_state(ctx.identity_id, conv, starred, archived).map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true }))
    }
}

struct ChannelDeleteLocal;
#[async_trait]
impl WsCommand for ChannelDeleteLocal {
    fn name(&self) -> &'static str {
        "channelDeleteLocal"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = channel_state(s, p).await?;
        let conv = p.as_array().and_then(|a| a.first()).and_then(|v| v.as_str()).ok_or("channelDeleteLocal: conv_id required")?;
        let ctx = require_identity(s, &ms, p).await?;
        ms.db.delete_conversation(ctx.identity_id, conv).map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true }))
    }
}

#[cfg(test)]
mod multi_device_tests {
    use super::{
        bundle_filename_matches_auth, bundle_path_parts, bundle_xid_matches_directory,
        device_bundle_file, ensure_local_sender_active, normalized_recipients,
        refine_device_bundles, unique_destination_devices,
    };
    use epix_envelope::{Engine, SLOTS};
    use serde_json::{json, Value};

    #[test]
    fn device_filename_is_regex_safe() {
        // bech32 stays as-is; any stray char is stripped so it matches the
        // site's `data-[0-9a-z]+\.json` permission rule.
        // A real lowercase bech32 address passes through unchanged.
        assert_eq!(device_bundle_file("epix1abc0"), "data-epix1abc0.json");
        // Any path-traversal / non-[0-9a-z] char is stripped (defense in depth).
        assert_eq!(device_bundle_file("epix1abc/../x"), "data-epix1abcx.json");
    }

    #[tokio::test]
    async fn retained_index_retry_does_not_stop_after_five_failures() {
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let observed = attempts.clone();
        super::run_persistent_retry(move |_| {
            let observed = observed.clone();
            async move { observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 6 }
        })
        .await;
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 7);
    }

    #[tokio::test]
    async fn transient_rln_reconciliation_retries_until_staging_is_ready() {
        let ready = std::sync::atomic::AtomicBool::new(false);
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let observed = attempts.clone();
        super::run_rln_reconcile_retry(&ready, move || {
            let observed = observed.clone();
            async move {
                if observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                    Err("transient ledger read failure".to_string())
                } else {
                    Ok(())
                }
            }
        })
        .await;
        assert!(ready.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn duplicate_recipient_names_are_sealed_once() {
        let recipients = vec![json!("bob"), json!("bob.epix"), json!("alice")];
        assert_eq!(
            normalized_recipients(&recipients),
            vec!["alice.epix".to_string(), "bob.epix".to_string()]
        );
    }

    #[test]
    fn conflicting_device_key_is_rejected_across_slot_boundary() {
        let engine = epix_pairwise_engine::PairwiseEngine;
        let mut alice = Vec::new();
        for i in 0..SLOTS {
            alice.push(super::test_support::signed_bundle([(i + 1) as u8; 32], "alice.epix"));
        }
        let mut copied = alice[0].clone();
        copied["xid"] = json!("mallory.epix");
        let err = unique_destination_devices(
            &engine,
            vec![
                ("alice.epix".into(), alice),
                ("mallory.epix".into(), vec![copied]),
            ],
        )
        .unwrap_err();
        assert!(err.contains("both alice.epix and mallory.epix"));
    }

    #[test]
    fn bundle_path_parts_matches_data_and_per_device() {
        assert_eq!(bundle_path_parts("data/users/mud.epix/data.json"), Some(("mud.epix", "data.json")));
        assert_eq!(
            bundle_path_parts("data/users/mud.epix/data-epix1x.json"),
            Some(("mud.epix", "data-epix1x.json"))
        );
        // Not a bundle file / not directly under a user dir.
        assert_eq!(bundle_path_parts("data/users/mud.epix/content.json"), None);
        assert_eq!(bundle_path_parts("data/users/mud.epix/sub/data.json"), None);
        assert_eq!(bundle_path_parts("content.json"), None);
    }

    #[test]
    fn signed_bundle_auth_is_bound_to_the_device_filename() {
        let valid = dev("epix1active", "IK-ACTIVE", 1);
        assert!(bundle_filename_matches_auth("data.json", &valid));
        assert!(bundle_filename_matches_auth(
            "data-epix1active.json",
            &valid
        ));
        assert!(!bundle_filename_matches_auth(
            "data-epix1someoneelse.json",
            &valid
        ));
    }

    #[test]
    fn valid_signature_does_not_make_a_noncanonical_bundle_name_acceptable() {
        let bundle = super::test_support::signed_bundle([3u8; 32], "alice");
        assert!(epix_pairwise_engine::PairwiseEngine.verify_bundle(&bundle));
        assert!(!bundle_xid_matches_directory(&bundle, "alice.epix"));
    }

    fn dev(auth: &str, ik: &str, pk_idx: u64) -> serde_json::Value {
        json!({ "v": 5, "xid": "mud.epix", "auth": auth, "ik": ik, "spk": "s", "pk_idx": pk_idx })
    }

    #[test]
    fn keeps_all_devices_when_active_set_indeterminate() {
        // Empty `active` = chain down / unregistered → fail open, keep both devices.
        let devs = vec![dev("epix1a", "IKA", 1), dev("epix1b", "IKB", 1)];
        let out = refine_device_bundles(devs, &[]);
        assert_eq!(out.len(), 2, "both devices kept when the active set is unknown");
    }

    #[test]
    fn drops_only_the_revoked_device() {
        // Device B's key was revoked; A stays. Per-device revocation.
        let devs = vec![dev("epix1a", "IKA", 1), dev("epix1b", "IKB", 1)];
        let out = refine_device_bundles(devs, &["epix1a".to_string()]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["ik"], "IKA", "only the still-active device survives");
    }

    #[test]
    fn structural_device_filter_is_not_the_v3_authentication_gate() {
        // This helper only filters a set that load_published_bundles has already
        // authenticated through PairwiseEngine. It deliberately does not repeat
        // v3 auth checks. An unsigned legacy value survives this narrow helper
        // but is rejected before reaching it in production.
        let legacy = json!({ "v": 2, "xid": "mud.epix", "ik": "IKL", "spk": "s", "pk_idx": 3 });
        let out = refine_device_bundles(vec![legacy], &["epix1a".to_string()]);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn two_bundles_of_one_identity_key_leave_the_newer_generation() {
        // One device left a bundle in `data.json` (generation 1) and one in
        // `data-<auth>.json` (generation 5). Senders follow the newer one,
        // whichever file is read first.
        for devs in [
            vec![dev("epix1a", "IKA", 1), dev("epix1a", "IKA", 5)],
            vec![dev("epix1a", "IKA", 5), dev("epix1a", "IKA", 1)],
        ] {
            let out = refine_device_bundles(devs, &[]);
            assert_eq!(out.len(), 1, "duplicate IK collapsed");
            assert_eq!(out[0]["pk_idx"], 5, "the newer generation wins");
        }
    }

    #[test]
    fn sent_copies_require_finalized_active_devices_and_the_pairwise_engine() {
        use epix_chain::{
            XidFinalityBinding, XidIdentityAuth, XidIdentitySnapshot, XidIdentityStatus,
        };
        use XidIdentityStatus::{Active, Revoked};
        let db = epix_channel::ChannelDb::memory().unwrap();
        let engine = epix_pairwise_engine::PairwiseEngine;
        let auth = |a: &str, status| XidIdentityAuth {
            auth_address: a.into(),
            status,
            revoked_at: 0,
            revoked_at_time: 0,
        };
        let name = "alice.epix";
        let sender = super::LocalChannelSender {
            identity_id: 1,
            xid: name.into(),
            auth: "laptop".into(),
            secret: epix_envelope::IdentitySecret::new([5; 32]),
        };
        use epix_envelope::Engine;
        let key = epix_crypt::new_seed();
        let phone_auth = epix_crypt::privatekey_to_address(&key).unwrap();
        let phone = super::test_support::signed_bundle_with_key([6; 32], name, &key, 1).0;
        assert!(engine.verify_bundle(&phone));
        let devices = vec![phone.clone(), json!({"v": 5, "auth": phone_auth})];
        let mut request = super::ChannelSendRequest {
            recipients: vec!["bob.epix".into()], subject: String::new(), body: String::new(),
            conv_hint: None,
        };
        assert!(super::extend_send_to_siblings(&request, &sender));
        request.recipients.push(name.into());
        assert!(!super::extend_send_to_siblings(&request, &sender));
        let mut snapshot = XidIdentitySnapshot {
            canonical_name: name.into(),
            identities: vec![auth("laptop", Active), auth(&phone_auth, Active)],
            finality: None,
        };
        let siblings = |engine: &dyn epix_envelope::Engine, snapshot: &XidIdentitySnapshot| {
            let mut bundles = super::PublishedBundles::default();
            bundles.active.insert(name.into(), devices.clone());
            bundles
                .confirm_mail_devices(&db, engine, name, snapshot, &devices)
                .unwrap();
            bundles.verified_siblings(&sender)
        };
        assert!(siblings(&engine, &snapshot).is_empty());
        snapshot.finality = Some(XidFinalityBinding {
            height: 4,
            digest: [7; 32],
        });
        assert_eq!(siblings(&engine, &snapshot), vec![phone]);
        snapshot.identities.push(auth(&phone_auth, Revoked));
        assert!(siblings(&engine, &snapshot).is_empty());
        snapshot.identities.pop();
        db.remember_revoked_device(name, Some("laptop"), "", 12)
            .unwrap();
        assert!(siblings(&engine, &snapshot).is_empty());
    }

    #[test]
    fn a_removed_session_device_is_remembered_like_a_revoked_one() {
        use epix_chain::{XidFinalityBinding, XidIdentityAuth, XidIdentitySnapshot, XidIdentityStatus};
        let db = epix_channel::ChannelDb::memory().unwrap();
        let name = "alice.epix";
        let peer = epix_channel::SessionPeer {
            xid: name.into(),
            peer_ik: "IKPHONE".into(),
            peer_auth: Some("epix1phone".into()),
        };
        let laptop = XidIdentityAuth {
            auth_address: "epix1laptop".into(),
            status: XidIdentityStatus::Active,
            revoked_at: 0,
            revoked_at_time: 0,
        };
        let classify = |snapshot: &XidIdentitySnapshot| {
            let mut out = super::PublishedBundles::default();
            let mut newly = Vec::new();
            super::classify_session_peer(&db, name, Some(snapshot), &peer, &mut out, &mut newly).unwrap();
            (out.revoked_devices.contains(&(name.to_string(), "IKPHONE".to_string())), newly)
        };
        // The phone was removed from the chain: it is not in the snapshot at all.
        let mut snapshot = XidIdentitySnapshot {
            canonical_name: name.into(),
            identities: vec![laptop.clone()],
            finality: None,
        };
        let (blocked, newly) = classify(&snapshot);
        assert!(blocked, "a device missing from the snapshot is blocked for now");
        assert!(newly.is_empty(), "an unfinalized snapshot is not enough to remember it");
        snapshot.finality = Some(XidFinalityBinding { height: 9, digest: [3; 32] });
        let (blocked, newly) = classify(&snapshot);
        assert!(blocked);
        assert_eq!(newly.len(), 1, "a finalized snapshot without the device remembers it");
        assert_eq!(newly[0].auth_address, "epix1phone");
        assert_eq!(newly[0].peer_ik, "IKPHONE");
        // A device that is still active is left alone.
        snapshot.identities.push(XidIdentityAuth { auth_address: "epix1phone".into(), ..laptop });
        let (blocked, newly) = classify(&snapshot);
        assert!(!blocked);
        assert!(newly.is_empty());
    }

    #[test]
    fn local_sender_revocation_is_definite_only() {
        let active = vec!["epix1mine".to_string()];
        assert!(
            ensure_local_sender_active("mud.epix", "epix1mine", false, Some(true), &active).is_ok()
        );
        assert!(
            ensure_local_sender_active("mud.epix", "epix1mine", false, None, &[]).is_ok(),
            "chain outage remains fail open"
        );
        assert!(
            ensure_local_sender_active("mud.epix", "epix1mine", false, Some(false), &[]).is_err()
        );
        assert!(
            ensure_local_sender_active("mud.epix", "epix1mine", true, None, &[]).is_err(),
            "a durable tombstone remains enforced during an outage"
        );
        assert!(
            ensure_local_sender_active(
                "mud.epix",
                "epix1revoked-device",
                false,
                Some(true),
                &active,
            )
            .is_err(),
            "a revoked local device cannot use a sibling's active name"
        );
    }

    #[tokio::test]
    async fn failed_or_zero_peer_publish_keeps_the_exact_outbox_row() {
        use base64::Engine as _;
        use epix_content::pool;
        use epix_ui::state::{AppState, XiteEntry};
        use epix_xite::XiteStorage;
        use std::sync::Arc;

        const XITE: &str = "epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa";
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("xite");
        std::fs::create_dir_all(&root).unwrap();
        let state = AppState::with_data_dir("channel-outbox-test", home.path());
        // A cheap pool, below what a node carries.
        state.set_pool_floors(None).await;
        state
            .add_xite(
                XITE,
                XiteEntry {
                    storage: XiteStorage::new(&root),
                    content: Some(json!({
                        "address": XITE,
                        "pool": { "another": {
                            "dir": "other", "class": "epix-pool-1", "since_week": 0,
                            "fanout": 2, "pow_bits": 0, "pad_buckets": [64],
                            "max_record_bytes": 4096, "max_shard_bytes": 1_000_000
                        }, "channels": {
                            "dir": "pool", "class": "epix-pool-2", "since_week": 0,
                            "fanout": 2, "pow_bits": 0, "pad_buckets": [64],
                            "max_record_bytes": 4096, "max_shard_bytes": 1_000_000
                        }}
                    })),
                },
            )
            .await;
        let rules = state.pool_rules_for(XITE).await;
        assert_eq!(rules.len(), 2);
        assert!(!rules[0].is_class_2());
        let rule = rules.into_iter().find(|rule| rule.is_class_2()).unwrap();
        let epoch = pool::epoch_now(super::now_ms());
        let tag = [7u8; 32];
        let key = epix_crypt::new_seed();
        let mut record = json!({
            "v": 1,
            "epoch": epoch,
            "tag": base64::engine::general_purpose::STANDARD.encode(tag),
            "ct": base64::engine::general_purpose::STANDARD.encode([8u8; 64]),
            "pow": 0,
            "author": epix_crypt::privatekey_to_address(&key).unwrap(),
        });
        record["sign"] = json!(epix_crypt::sign(&pool::signed_data(&record, &rule), &key).unwrap());
        let shard = pool::shard_path(&rule, epoch, &tag);

        let db_path = home.path().join("private").join("channels.db");
        let db = Arc::new(epix_channel::ChannelDb::open(&db_path).unwrap());
        let (outbox_id, _) = db
            .commit_outbound(&epix_envelope::OutboundCommit {
                sessions: Vec::new(),
                record: record.clone(),
                shard_path: shard.clone(),
                created_ms: super::now_ms(),
                next_attempt_ms: super::now_ms(),
                recovery: epix_envelope::OutboundRecovery {
                    author_private_key: key,
                    rln: None,
                },
                sent: None,
            })
            .unwrap();
        let pending = db.pending_outbound(1).unwrap().remove(0);
        let channel = super::ChannelState::for_test(db.clone(), Arc::new(epix_pairwise_engine::PairwiseEngine), XITE.into());

        let paused_delivery = channel.delivery_lock.lock().await;
        let staging = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            super::channel_staging_guard(&channel),
        )
        .await
        .expect("a paused peer push must not block staging")
        .unwrap();
        let (probe_id, _) = db
            .commit_outbound(&epix_envelope::OutboundCommit {
                sessions: Vec::new(),
                record: record.clone(),
                shard_path: shard.clone(),
                created_ms: super::now_ms(),
                next_attempt_ms: super::now_ms(),
                recovery: epix_envelope::OutboundRecovery {
                    author_private_key: epix_crypt::new_seed(),
                    rln: None,
                },
                sent: None,
            })
            .unwrap();
        assert!(db.outbound_pending(probe_id).unwrap());
        let probe = db
            .pending_outbound(usize::MAX)
            .unwrap()
            .into_iter()
            .find(|row| row.outbox_id == probe_id)
            .unwrap();
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                super::accepted_delivery_status(&state, &channel, &probe),
            )
            .await
            .expect("a second ChannelSend response must not wait for the paused peer push"),
            "queued"
        );
        assert!(
            db.outbound_pending(probe_id).unwrap(),
            "queued success keeps the exact staged row for the delivery worker"
        );
        db.ack_outbound(probe_id).unwrap();
        drop(staging);
        drop(paused_delivery);

        let original_work = pool::record_work_bits(&pending.record, &rule);
        channel
            .rln_usage_ready
            .store(false, std::sync::atomic::Ordering::Release);
        let staged_before = db.pending_outbound(usize::MAX).unwrap().len();
        assert!(super::channel_staging_guard(&channel).await.is_err());
        assert_eq!(
            db.pending_outbound(usize::MAX).unwrap().len(),
            staged_before
        );
        assert!(super::append_outbound(&state, &channel, &pending)
            .await
            .unwrap_err()
            .contains("reconciliation is incomplete"));
        assert!(
            !root.join(&shard).exists(),
            "startup cannot publish before provisional usage reconciliation"
        );
        channel
            .rln_usage_ready
            .store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(
            super::accepted_delivery_status(&state, &channel, &pending).await,
            "queued"
        );
        assert!(root.join(&shard).is_file());
        let postconfirmation_eviction =
            epix_ui::pool::PoolAppendConfirmation::LocalPostconditionFailedAfterPeerConfirmation {
                staged_shard: shard.clone(),
                reason: "exact outbound record was evicted during publication".into(),
            };
        let eviction_error = super::confirmation_retry_error(&pending, &postconfirmation_eviction)
            .expect("a modern row keeps retryable recovery state");
        assert!(eviction_error.contains("evicted"));
        db.reschedule_outbound_error(outbox_id, super::now_ms(), Some(&eviction_error))
            .unwrap();
        state
            .add_xite(
                XITE,
                XiteEntry {
                    storage: XiteStorage::new(&root),
                    content: Some(json!({
                        "address": XITE,
                        "pool": { "another": {
                            "dir": "other", "class": "epix-pool-1", "since_week": 0,
                            "fanout": 2, "pow_bits": 0, "pad_buckets": [64],
                            "max_record_bytes": 4096, "max_shard_bytes": 1_000_000
                        }, "channels": {
                            "dir": "pool", "class": "epix-pool-2", "since_week": 0,
                            "fanout": 4, "pow_bits": 0, "pad_buckets": [64],
                            "max_record_bytes": 4096, "max_shard_bytes": 1_000_000
                        }}
                    })),
                },
            )
            .await;
        state.refresh_pool_rules(XITE).await;
        let pending = db.pending_outbound(1).unwrap().remove(0);
        let recovered = super::recover_outbound_representation(&state, &channel, &pending)
            .await
            .unwrap()
            .expect("mail is retained");
        assert_ne!(recovered.shard_path, shard);
        assert!(
            pool::record_work_bits(&recovered.record, &rule) > original_work,
            "a deterministic capacity loser is re-PoWed before retry"
        );

        assert_eq!(
            super::accepted_delivery_status(&state, &channel, &recovered).await,
            "queued",
            "post-commit publication failure is accepted, never a retryable command error"
        );
        assert_eq!(db.pending_outbound(10).unwrap()[0].outbox_id, outbox_id);
        assert!(
            root.join(recovered.shard_path).is_file(),
            "the rerouted local shard is durable before retry"
        );
        let old: Value =
            serde_json::from_slice(&std::fs::read(root.join(&shard)).unwrap()).unwrap();
        assert!(
            pool::pool_records_of(&old).is_empty(),
            "the old fanout route is durably stripped after the new route lands"
        );
        assert_eq!(
            db.outbound_route_cleanup(outbox_id).unwrap(),
            vec![shard.clone()]
        );

        let reopened = Arc::new(epix_channel::ChannelDb::open(&db_path).unwrap());
        assert_eq!(
            reopened.outbound_route_cleanup(outbox_id).unwrap(),
            vec![shard.clone()],
            "unfinished cleanup state survives restart until peer confirmation"
        );
        reopened
            .reschedule_outbound(outbox_id, super::now_ms())
            .unwrap();
        let retried = reopened.pending_outbound(1).unwrap().remove(0);
        let restarted_channel = super::ChannelState::for_test(reopened, Arc::new(epix_pairwise_engine::PairwiseEngine), XITE.into());
        let retry_error = super::append_outbound(&state, &restarted_channel, &retried)
            .await
            .unwrap_err();
        assert!(
            retry_error.contains("reached no peers")
                || retry_error.contains("publishing requires EDX")
        );
        let old: Value = serde_json::from_slice(&std::fs::read(root.join(shard)).unwrap()).unwrap();
        assert!(pool::pool_records_of(&old).is_empty());

        let (legacy_id, _) = restarted_channel
            .db
            .commit_outbound(&epix_envelope::OutboundCommit {
                sessions: Vec::new(),
                record: retried.record.clone(),
                shard_path: retried.shard_path.clone(),
                created_ms: super::now_ms(),
                next_attempt_ms: super::now_ms(),
                recovery: epix_envelope::OutboundRecovery {
                    author_private_key: String::new(),
                    rln: None,
                },
                sent: None,
            })
            .unwrap();
        let legacy = restarted_channel
            .db
            .pending_outbound(10)
            .unwrap()
            .into_iter()
            .find(|row| row.outbox_id == legacy_id)
            .unwrap();
        let unchanged = super::recover_outbound_representation(&state, &restarted_channel, &legacy)
            .await
            .unwrap()
            .expect("mail is retained");
        assert_eq!(unchanged.record, legacy.record);
        assert_eq!(unchanged.shard_path, legacy.shard_path);
        let concurrent_refresh =
            epix_ui::pool::PoolAppendConfirmation::RouteChangedAfterPeerConfirmation {
                staged_shard: legacy.shard_path.clone(),
            };
        assert!(
            super::confirmation_retry_error(&retried, &concurrent_refresh)
                .unwrap()
                .contains("route changed")
        );
        assert!(
            super::confirmation_retry_error(&legacy, &concurrent_refresh).is_none(),
            "a peer-confirmed pre-v5 exact row can clear the finite legacy barrier"
        );
        assert!(
            super::confirmation_retry_error(&legacy, &postconfirmation_eviction).is_none(),
            "a peer-confirmed keyless legacy row must not become a permanent barrier"
        );
        restarted_channel.db.ack_outbound(legacy_id).unwrap();
        assert!(!restarted_channel.db.outbound_pending(legacy_id).unwrap());
    }
}

#[cfg(test)]
mod directory_wait_tests {
    use epix_ui::state::AppState;
    use std::time::Duration;

    #[tokio::test]
    async fn a_fresh_node_adds_the_directory_only_after_an_identity_is_linked() {
        let state = AppState::new("test");
        let directory = super::DIRECTORY_XITE;
        assert!(!super::directory_needed(&state, directory).await);

        let waiting = tokio::spawn({
            let state = state.clone();
            async move { super::wait_for_identity(&state, directory).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "no identity: the directory is not added");

        state.test_support_link_identity("alice").await;
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("linking an identity wakes the wait")
            .unwrap();
        assert!(super::directory_needed(&state, directory).await);
    }
}

#[cfg(test)]
mod readiness_tests {
    use super::{channel_readiness, ChannelState};
    use epix_channel::ChannelDb;
    use epix_ui::state::{AppState, XiteEntry};
    use epix_xite::XiteStorage;
    use serde_json::json;
    use std::sync::Arc;

    #[tokio::test]
    async fn cold_mail_admission_waits_for_the_first_root_and_recovers_without_restart() {
        use crate::rln::{RlnAdmission, RLN_CAP};
        use epix_rln::{commitment_to_hex, RlnIdentity};

        let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        let state = AppState::new("test");
        let ms = Arc::new(ChannelState::new(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(epix_channel::IdentityDb::memory().unwrap()),
            Arc::new(epix_pairwise_engine::PairwiseEngine),
            super::DIRECTORY_XITE.into(),
            address.clone(),
        ));
        super::install_channel_rln(&state, &ms, &address).await;
        let admission = state.capability::<RlnAdmission>(RLN_CAP).unwrap();
        assert!(ms.rln_usage_ready.load(std::sync::atomic::Ordering::Acquire));
        assert!(!admission.has_gate(&address));
        assert!(state.server_errors().await.is_empty());
        assert_eq!(channel_readiness(&state, &ms).await.0, "absent");

        let dir = tempfile::tempdir().unwrap();
        state
            .add_xite(
                &address,
                XiteEntry {
                    storage: XiteStorage::new(dir.path()),
                    content: None,
                },
            )
            .await;
        assert_eq!(channel_readiness(&state, &ms).await.0, "downloading");
        assert!(!super::ensure_initial_scan(&state, &ms).await);
        let member = RlnIdentity::from_seed(b"mail startup");
        let mut root = json!({
            "address": address, "files": {},
            "pool": { "channels": {
                "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16,
                "pow_bits": 20, "pad_buckets": [20480, 40960, 131072],
                "max_record_bytes": 200000, "max_shard_bytes": 6000000,
                "rln_required": true, "rln_limit": 2,
                "rln_roster": [commitment_to_hex(&member.commitment())]
            }}
        });
        state.update_content(&address, Some(root.clone())).await;
        assert_eq!(channel_readiness(&state, &ms).await.0, "ready");
        ms.channel_ready.store(true, std::sync::atomic::Ordering::Release);
        assert!(super::ensure_initial_scan(&state, &ms).await);
        assert!(admission.is_member(&address, &member));
        assert!(state.server_errors().await.is_empty());

        // A real refresh failure still revokes the previously working gate.
        root["pool"]["channels"]["rln_roster_source"] = json!("invalid");
        state.update_content(&address, Some(root)).await;
        state.refresh_pool_rules(&address).await;
        assert!(!admission.has_gate(&address));
        assert!(state.server_errors().await.iter().any(|line| {
            line[2].as_str().is_some_and(|s| s.contains("unknown RLN roster source"))
        }));
    }

    /// A channel pool that asks for less than the node's floors is not
    /// carried, and the page is told so with the reason, not left with "no
    /// channel declared".
    #[tokio::test]
    async fn a_channel_pool_below_the_node_floors_is_reported_with_its_reason() {
        let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let root = |pow_bits: u32| {
            json!({
                "address": address, "files": {},
                "pool": { "channels": {
                    "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16,
                    "pow_bits": pow_bits, "pad_buckets": [20480, 40960, 131072],
                    "max_record_bytes": 200000, "max_shard_bytes": 6000000
                }}
            })
        };
        state
            .add_xite(&address, XiteEntry { storage: XiteStorage::new(dir.path()), content: Some(root(8)) })
            .await;
        let db = Arc::new(ChannelDb::memory().unwrap());
        let ms = ChannelState::for_test(db, Arc::new(epix_pairwise_engine::PairwiseEngine), address.clone());

        let (state_name, reason) = channel_readiness(&state, &ms).await;
        assert_eq!(state_name, "below_floor", "{reason:?}");
        assert!(reason.unwrap().contains("pow_bits 8"));

        state.update_content(&address, Some(root(20))).await;
        state.refresh_pool_rules(&address).await;
        assert_eq!(channel_readiness(&state, &ms).await, ("ready", None));
    }
}

#[cfg(test)]
mod feed_row_tests {
    use super::{ChannelFeedSource, EPIX_MAIL_XITE};
    use epix_channel::ChannelDb;
    use epix_ui::local_feed::LocalFeedSource as _;
    use std::sync::Arc;

    /// A feed row's headline must open the conversation in Mail
    /// (`?Thread/<conv_id>`); a row without a url sent the dashboard to
    /// `<xite>/undefined`.
    #[tokio::test]
    async fn feed_rows_deep_link_into_the_mail_thread() {
        let db = Arc::new(ChannelDb::memory().unwrap());
        let idn = db.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        db.import_legacy(idn, "cv1", "b.epix", false, &[], "hi", "body", 10, &[1; 16]).unwrap();
        let source = ChannelFeedSource {
            db: db.clone(),
            client_xite: EPIX_MAIL_XITE.to_string(),
            snippets: false,
            per_identity: true,
        };
        let rows = source.feed_rows(10).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["site"], EPIX_MAIL_XITE);
        assert_eq!(rows[0]["url"], "?Thread/cv1");
        assert_eq!(rows[0]["body"], "New message from b.epix");
    }

    /// Neither a local send nor a copy from another device creates a feed
    /// entry. Only a received message can create or advance one.
    #[tokio::test]
    async fn feed_rows_only_change_on_incoming_mail() {
        let db = Arc::new(ChannelDb::memory().unwrap());
        let idn = db.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let members = ["a.epix".to_string(), "b.epix".to_string(), "c.epix".to_string()];
        db.insert_sent(idn, "cv1", None, &members, "a.epix", "hi", "body", 10).unwrap();
        let source = |snippets| ChannelFeedSource {
            db: db.clone(),
            client_xite: EPIX_MAIL_XITE.to_string(),
            snippets,
            per_identity: true,
        };
        db.import_legacy(idn, "copy", "a.epix", true, &members, "synced", "body", 15, &[6; 16]).unwrap();
        for snippets in [false, true] {
            assert!(source(snippets).feed_rows(10).await.is_empty());
        }

        db.import_legacy(idn, "cv1", "b.epix", false, &members, "re: hi", "reply", 20, &[7u8; 16]).unwrap();
        let plain = source(false).feed_rows(10).await;
        let detailed = source(true).feed_rows(10).await;
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0]["body"], "New message from b.epix");
        assert_eq!(plain[0]["date_added"], 0.020);
        assert_eq!(detailed[0]["body"], "b.epix: re: hi");

        db.insert_sent(idn, "cv1", None, &members, "a.epix", "my reply", "body", 30).unwrap();
        db.insert_sent(idn, "cv2", None, &members, "a.epix", "my new thread", "body", 40).unwrap();
        assert_eq!(source(false).feed_rows(1).await, plain);
        assert_eq!(source(true).feed_rows(1).await, detailed);

        db.import_legacy(idn, "cv1", "c.epix", false, &members, "update", "reply", 50, &[8; 16]).unwrap();
        let updated = source(true).feed_rows(10).await;
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0]["body"], "c.epix: update");
        assert_eq!(updated[0]["date_added"], 0.050);
        db.set_conv_state(idn, "cv1", None, Some(true)).unwrap();
        assert!(source(false).feed_rows(10).await.is_empty());
    }

    /// One xID linked from two computers is two identities on this node, and
    /// a message to the xID lands in both inboxes. The dashboard treats them
    /// as the one account the user sees: one badge and one feed row per
    /// conversation, labelled by the xID alone, and a conversation read
    /// under either key is read.
    #[tokio::test]
    async fn identities_sharing_an_xid_badge_and_list_as_one_account() {
        let db = Arc::new(ChannelDb::memory().unwrap());
        let first = db.upsert_identity("a.epix", "epix1first", 0, None).unwrap();
        let second = db.upsert_identity("a.epix", "epix1second", 1, None).unwrap();
        let other = db.upsert_identity("b.epix", "epix1other", 2, None).unwrap();
        let unread = |idn: i64, conv: &str, ms: i64| {
            db.import_legacy(idn, conv, "c.epix", false, &[], "hi", "body", ms, &ms.to_le_bytes()).unwrap();
            db.mark_read(idn, conv, false).unwrap();
        };
        // cv1 reached both of a.epix's keys and was read under the first.
        unread(first, "cv1", 10);
        unread(second, "cv1", 10);
        db.mark_read(first, "cv1", true).unwrap();
        // cv2 reached both keys and is unread under both.
        unread(first, "cv2", 20);
        unread(second, "cv2", 20);
        unread(other, "cv3", 30);
        let source = ChannelFeedSource {
            db: db.clone(),
            client_xite: EPIX_MAIL_XITE.to_string(),
            snippets: false,
            per_identity: true,
        };

        let mut badges: Vec<(String, String, i64)> = source
            .notification_entries()
            .await
            .iter()
            .filter(|b| b["site"] == EPIX_MAIL_XITE)
            .map(|b| {
                (b["title"].as_str().unwrap().into(), b["name"].as_str().unwrap().into(), b["count"].as_i64().unwrap())
            })
            .collect();
        badges.sort();
        assert_eq!(
            badges,
            [
                ("Messages (a.epix)".to_string(), "channel:a.epix".to_string(), 1),
                ("Messages (b.epix)".to_string(), "channel:b.epix".to_string(), 1),
            ]
        );
        assert_eq!(source.notification_entry().await.unwrap()["count"], 2, "the single badge counts the same way");

        let mut rows: Vec<(String, String)> = source
            .feed_rows(10)
            .await
            .iter()
            .map(|r| (r["title"].as_str().unwrap().into(), r["url"].as_str().unwrap().into()))
            .collect();
        rows.sort();
        assert_eq!(
            rows,
            [
                ("Messages (a.epix)".to_string(), "?Thread/cv1".to_string()),
                ("Messages (a.epix)".to_string(), "?Thread/cv2".to_string()),
                ("Messages (b.epix)".to_string(), "?Thread/cv3".to_string()),
            ]
        );
    }
}

#[cfg(test)]
mod mail_seam_tests {
    use super::{
        lab_xite_resolve, mail_xite_from, mail_xite_resolve, DIRECTORY_XITE, DIRECTORY_XITE_ENV,
        EPIX_MAIL_XITE, MAIL_XITE_ENV,
    };
    use std::env::VarError;

    /// The directory has the same seam with the same rule: the real xID xite
    /// unless a well-formed address is named, and a refused value names its
    /// own variable.
    #[test]
    fn the_directory_variable_follows_the_same_rule() {
        let resolve = |value| lab_xite_resolve(DIRECTORY_XITE_ENV, DIRECTORY_XITE, value);
        let unset = resolve(Err(VarError::NotPresent));
        assert_eq!((unset.address.as_str(), &unset.refused), (DIRECTORY_XITE, &None));
        let named = resolve(Ok(EPIX_MAIL_XITE.to_ascii_uppercase()));
        assert_eq!((named.address.as_str(), &named.refused), (EPIX_MAIL_XITE, &None));
        let malformed = resolve(Ok("nope".to_string()));
        assert_eq!(malformed.address, DIRECTORY_XITE);
        assert!(malformed.refused.unwrap().contains(DIRECTORY_XITE_ENV));
    }

    const OTHER: &str = "epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c";

    /// With no setting the node knows exactly one Epix Mail: the real one.
    #[test]
    fn unset_or_blank_means_the_real_mail_xite() {
        assert_eq!(mail_xite_from(None), Ok(EPIX_MAIL_XITE.to_string()));
        assert_eq!(mail_xite_from(Some("")), Ok(EPIX_MAIL_XITE.to_string()));
        assert_eq!(mail_xite_from(Some("  \n")), Ok(EPIX_MAIL_XITE.to_string()));
    }

    /// A test network names its own copy of Mail, in the form the node
    /// compares xite addresses in (lowercase, no surrounding space).
    #[test]
    fn a_valid_address_replaces_it() {
        assert_eq!(mail_xite_from(Some(OTHER)), Ok(OTHER.to_string()));
        assert_eq!(mail_xite_from(Some(&format!(" {OTHER}\n"))), Ok(OTHER.to_string()));
        assert_eq!(mail_xite_from(Some(&OTHER.to_ascii_uppercase())), Ok(OTHER.to_string()));
    }

    /// Anything that is not a xite address is refused with a reason that
    /// names the variable, so the caller can fall back to the real address.
    #[test]
    fn a_malformed_value_is_refused() {
        for bad in ["not-an-address", "epix1", "epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8d", "*"] {
            let refused = mail_xite_from(Some(bad)).expect_err(bad);
            assert!(refused.contains(MAIL_XITE_ENV), "{refused}");
        }
    }

    /// Whatever the process environment holds, a value the node cannot use
    /// leaves the privilege with the real Epix Mail and keeps the reason.
    #[test]
    fn an_unusable_variable_fails_closed_to_the_real_mail_xite() {
        let unset = mail_xite_resolve(Err(VarError::NotPresent));
        assert_eq!((unset.address.as_str(), &unset.refused), (EPIX_MAIL_XITE, &None));

        let named = mail_xite_resolve(Ok(OTHER.to_string()));
        assert_eq!((named.address.as_str(), &named.refused), (OTHER, &None));

        let malformed = mail_xite_resolve(Ok("not-an-address".to_string()));
        assert_eq!(malformed.address, EPIX_MAIL_XITE);
        assert!(malformed.refused.unwrap().contains("not a xite address"));

        let not_text = mail_xite_resolve(Err(VarError::NotUnicode("\u{fffd}".into())));
        assert_eq!(not_text.address, EPIX_MAIL_XITE);
        assert!(not_text.refused.unwrap().contains("UTF-8"));
    }
}

#[cfg(test)]
mod client_xite_tests {
    #[tokio::test]
    async fn only_completed_directory_bundles_wake_waiting_mail() {
        let dir = tempfile::tempdir().unwrap();
        let state = epix_ui::state::AppState::new("test");
        for site in ["directory", "other"] {
            let entry = epix_ui::state::XiteEntry {
                storage: epix_xite::XiteStorage::new(dir.path().join(site)),
                content: None,
            };
            state.add_xite(site, entry).await;
        }
        let mut events = state.subscribe_events();
        for (site, path, expected) in [
            ("directory", "data/users/bob.epix/data.json", true),
            ("directory", "data/users/bob.epix/data-epix1second.json", true),
            ("directory", "data/users/bob.epix/content.json", false),
            ("other", "data/users/bob.epix/data.json", false),
        ] {
            state.push_xite_info_file_done(site, path, None).await;
            let event = events.try_recv().unwrap();
            assert_eq!(super::bundle_arrived(&event, "directory"), expected);
        }
    }

    /// A channel event goes to Epix Mail's pages and to no other xite, with
    /// the app name the Mail page checks for.
    #[tokio::test]
    async fn a_channel_event_goes_to_mails_pages_only() {
        use super::{deliver_channel_event, EPIX_MAIL_XITE};
        use serde_json::json;

        let state = epix_ui::state::AppState::new("test");
        let mut events = state.subscribe_events();
        let ev = json!({ "type": "new_message", "app": "mail", "conv_id": "cv1" });
        deliver_channel_event(&state, super::mail_xite(), ev).await;
        let targets: Vec<Option<String>> = std::iter::from_fn(|| events.try_recv().ok())
            .filter(|ev| ev.payload.contains("\"channelEvent\""))
            .map(|ev| ev.target)
            .collect();
        assert_eq!(targets, [Some(EPIX_MAIL_XITE.to_string())]);
    }

    /// On a public gateway the node's channel events never reach a page.
    #[tokio::test]
    async fn a_gateway_pushes_no_channel_events_to_pages() {
        use super::deliver_channel_event;
        use serde_json::json;

        let state = epix_ui::state::AppState::new("test");
        let mut events = state.subscribe_events();
        let channel_events = |events: &mut tokio::sync::broadcast::Receiver<epix_ui::state::UiEvent>| {
            std::iter::from_fn(|| events.try_recv().ok())
                .filter(|ev| ev.payload.contains("\"channelEvent\""))
                .count()
        };
        let ev = json!({ "type": "setup", "xid": "a.epix", "state": "published" });

        deliver_channel_event(&state, super::mail_xite(), ev.clone()).await;
        assert_eq!(channel_events(&mut events), 1, "Mail gets it on a normal node");

        state.config_set("ui_restrict", json!(true)).await;
        deliver_channel_event(&state, super::mail_xite(), ev).await;
        assert_eq!(channel_events(&mut events), 0, "no page gets it on a gateway");
    }
}

#[cfg(test)]
mod backfill_weeks_tests {
    use super::backfill_weeks;

    const WEEK_MS: i64 = 7 * 86_400_000;

    /// A boot fetches the configured depth, or everything since peers last
    /// answered a sync when that is further back; "all" stays all.
    #[test]
    fn a_long_absence_widens_the_backfill_past_the_configured_weeks() {
        let now = 1_800_000_000_000i64;
        assert_eq!(backfill_weeks(4, None, now), 4, "first boot: configured depth");
        assert_eq!(backfill_weeks(0, Some(now - 52 * WEEK_MS), now), 0, "all stays all");
        assert_eq!(backfill_weeks(4, Some(now), now), 4, "synced this week: configured wins");
        assert_eq!(backfill_weeks(4, Some(now - WEEK_MS), now), 4, "last week: still within 4");
        assert_eq!(backfill_weeks(4, Some(now - 10 * WEEK_MS), now), 12, "ten weeks away: 10 + 2 margin");
        assert_eq!(backfill_weeks(4, Some(now - 52 * WEEK_MS), now), 54, "a year away");
        assert_eq!(backfill_weeks(4, Some(now + WEEK_MS), now), 4, "a future stamp (clock skew) is ignored");
    }

    /// The boot backfill retries while no peer answers: 15 s doubling to a
    /// 5 minute cap, a bounded number of times.
    #[test]
    fn backfill_retry_backs_off_to_a_cap() {
        let secs: Vec<u64> = (0..super::BACKFILL_ATTEMPTS).map(|a| super::backfill_retry_delay(a).as_secs()).collect();
        assert_eq!(&secs[..6], &[15, 30, 60, 120, 240, 300]);
        assert!(secs.iter().all(|&s| s <= 300));
        assert!(secs.iter().sum::<u64>() >= 3_600, "gives the peer table about an hour");
    }
}

#[cfg(test)]
mod removed_config_tests {
    use super::{strip_removed_config, REMOVED_CONFIG_KEYS};
    use epix_ui::state::AppState;
    use serde_json::json;

    /// A node that set the single-hub keys keeps none of them, and nothing
    /// else is touched.
    #[tokio::test]
    async fn the_single_hub_settings_are_removed_at_boot() {
        let state = AppState::new("test");
        for key in REMOVED_CONFIG_KEYS {
            state.config_set(key, json!("epix1old")).await;
        }
        state.config_set("channel_backfill_weeks", json!("9")).await;
        strip_removed_config(&state).await;
        for key in REMOVED_CONFIG_KEYS {
            assert!(
                state.config_get(key).await.is_none_or(|value| value.is_null()),
                "{key} is still set"
            );
        }
        assert_eq!(state.config_get("channel_backfill_weeks").await, Some(json!("9")));
    }
}

#[cfg(test)]
mod default_config_tests {
    /// The Config page's Channels defaults must equal the plugin's code
    /// defaults, or the UI advertises a state the node does not actually use.
    #[test]
    fn config_page_channel_defaults_match_plugin_defaults() {
        let row = |key: &str| {
            epix_ui::state::CONFIG_SCHEMA
                .iter()
                .find(|(_, k, _, _, _)| *k == key)
                .unwrap_or_else(|| panic!("{key} missing from CONFIG_SCHEMA"))
        };
        let (_, _, _, enabled_default, _) = row("channel_enabled");
        assert_eq!(*enabled_default, "true", "channels are ON by default");
        assert_eq!(super::DIRECTORY_XITE, epix_ui::state::XID_XITE_ADDRESS, "the directory is the xID xite");
        // The two roles are constants, not settings.
        for key in super::REMOVED_CONFIG_KEYS {
            assert!(
                !epix_ui::state::CONFIG_SCHEMA.iter().any(|(_, k, _, _, _)| *k == key),
                "{key} is still offered on the Config page"
            );
        }
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::{
        channel_client_ok, process_batch_blocking, run_channel_indexer, ChannelState,
        PublishedBundles, RESCAN_MIN_GAP,
    };

    /// Second trigger: every new
    /// session used to force a full pool rescan, so a registered sender paying
    /// one PoW per record forced one full rescan each. A burst of new
    /// sessions now costs one rescan at once plus one coalesced rescan.
    #[tokio::test]
    async fn new_sessions_coalesce_full_rescans() {
        use std::sync::atomic::Ordering;
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let state = epix_ui::state::AppState::with_data_dir("hardening", dir.path());
        let db = Arc::new(ChannelDb::memory().unwrap());
        let ms = Arc::new(ChannelState::for_test(db, Arc::new(PairwiseEngine), "epix1hub".into()));
        let (_barrier, requests) = tokio::sync::mpsc::channel(1);
        let indexer = {
            let (state, ms) = (state.clone(), ms.clone());
            tokio::spawn(async move {
                let records = state.subscribe_pool_deltas();
                run_channel_indexer(&state, &ms, records, requests).await;
            })
        };
        ms.rescans.all();
        tokio::time::timeout(RESCAN_MIN_GAP * 4, async {
            while ms.full_rescans.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        for _ in 1..50 {
            ms.rescans.all();
        }
        tokio::time::sleep(RESCAN_MIN_GAP * 2).await;
        indexer.abort();
        let rescans = ms.full_rescans.load(Ordering::Relaxed);
        eprintln!("50 new sessions in a burst -> {rescans} full pool rescans");
        assert_eq!(rescans, 2, "one rescan at once, one coalesced");
    }
    use epix_channel::{ChannelDb, IdentityDb};
    use epix_envelope::{
        prepare_send, Dest, Engine, IdentitySecret, LocalIdentity, MailOrigin, SendRequest,
    };
    use epix_pairwise_engine::PairwiseEngine;
    use serde_json::Value;

    /// What opening a channel's file settles: a claim that a crash left on
    /// an opener, and a file that was lost.
    #[tokio::test]
    async fn opening_a_channel_file_settles_claims_and_notices_a_lost_file() {
        use epix_envelope::OpenerClaim;
        let dir = tempfile::tempdir().unwrap();
        let state = epix_ui::state::AppState::with_data_dir("lost-file", dir.path());
        let channel = "epix1lostfile";
        let (never_stored, stored) = ([1u8; 32], [2u8; 32]);

        // The channel's first file.
        let id = {
            let (_db, identity_db) = super::open_db(&state, channel).await.unwrap();
            let id = identity_db
                .upsert_identity("alice.epix", "epix1alice", 0, None)
                .unwrap();
            identity_db.set_inst(id, &[1u8; 16]).unwrap();
            id
        };
        // A crash after two openers were claimed: the session of the second
        // was stored, with the processed mark of its record.
        {
            let (db, identity_db) = super::open_db(&state, channel).await.unwrap();
            assert_eq!(identity_db.inst(id).unwrap(), Some([1u8; 16]));
            identity_db
                .claim_opener(&never_stored, id, 1, channel, &[1u8; 16])
                .unwrap();
            identity_db
                .claim_opener(&stored, id, 1, channel, &[2u8; 16])
                .unwrap();
            db.mark_processed(&[2u8; 16], id).unwrap();
        }
        // The next start: the first opener can be accepted again, the second
        // is done, and the device is the same incarnation.
        {
            let (_db, identity_db) = super::open_db(&state, channel).await.unwrap();
            assert_eq!(
                identity_db
                    .claim_opener(&never_stored, id, 1, channel, &[1u8; 16])
                    .unwrap(),
                OpenerClaim::Claimed,
                "a claim with no stored session is released"
            );
            assert_eq!(
                identity_db
                    .claim_opener(&stored, id, 1, channel, &[2u8; 16])
                    .unwrap(),
                OpenerClaim::Done
            );
            assert_eq!(identity_db.inst(id).unwrap(), Some([1u8; 16]));
        }

        // The file is lost, with every session in it.
        let folder = dir.path().join("private").join("channels");
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(folder.join(format!("{channel}.db{suffix}")));
        }
        assert!(!folder.join(format!("{channel}.db")).exists());
        let (_db, identity_db) = super::open_db(&state, channel).await.unwrap();
        let inst = identity_db.inst(id).unwrap().unwrap();
        assert_ne!(inst, [1u8; 16], "a lost file starts a new incarnation");
        assert_eq!(
            identity_db.identity_by_id(id).unwrap().unwrap().setup.state,
            "keys",
            "which is published"
        );
        // The lost file may have held the session of the claimed opener.
        assert_eq!(
            identity_db
                .claim_opener(&never_stored, id, 1, channel, &[1u8; 16])
                .unwrap(),
            OpenerClaim::Done
        );
        drop((_db, identity_db));
        // The replacement is an ordinary file from then on.
        let (_db, identity_db) = super::open_db(&state, channel).await.unwrap();
        assert_eq!(identity_db.inst(id).unwrap(), Some(inst));
    }

    /// Revocations belong to the identities, so `identity.db` keeps them and
    /// a channel file that replaces a lost one starts with a copy.
    #[tokio::test]
    async fn a_new_channel_file_starts_with_the_revocations_on_record() {
        let dir = tempfile::tempdir().unwrap();
        let state = epix_ui::state::AppState::with_data_dir("revoked", dir.path());
        let channel = "epix1revoked";
        {
            let (db, _identity_db) = super::open_db(&state, channel).await.unwrap();
            db.remember_revoked_device("bob.epix", Some("epix1old"), "old-ik", 5)
                .unwrap();
        }
        {
            let (_db, identity_db) = super::open_db(&state, channel).await.unwrap();
            let on_record = identity_db.revoked_devices().unwrap();
            assert_eq!(on_record.len(), 1, "{on_record:?}");
            assert_eq!(on_record[0].auth_address, "epix1old");
        }
        let folder = dir.path().join("private").join("channels");
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(folder.join(format!("{channel}.db{suffix}")));
        }
        let (db, _identity_db) = super::open_db(&state, channel).await.unwrap();
        assert!(db
            .is_device_revoked("bob.epix", Some("epix1old"), "")
            .unwrap());
    }

    /// A scan does several X25519 exchanges for every slot of every record.
    /// The node is built with the engine's kept keys on AWS-LC where AWS-LC
    /// has an assembly X25519, which is less than half the time of the
    /// engine's own.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn the_nodes_scan_runs_its_key_exchanges_on_the_fast_x25519() {
        assert_eq!(epix_pairwise_engine::curve::DhSecret::backend(), "aws-lc");
    }

    fn random_identity() -> IdentitySecret {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&hex::decode(epix_crypt::new_seed()).unwrap()[..32]);
        IdentitySecret::new(seed)
    }

    /// An anonymous attacker who knows only the victim's public
    /// bundle seals a first-contact "sent copy" (marker 0x01 in the keyslot)
    /// that claims to come from the victim's own xID. Its identity key is the
    /// attacker's throwaway key, which no published bundle of the victim
    /// carries. It must not leave the batch flagged `deferred_sent_copy`,
    /// because that flag keeps `retry_index_records` rescanning the whole
    /// pool (every 64 s at most) until the record is accepted, i.e. forever.
    #[test]
    fn forged_sent_copy_does_not_arm_the_retry_loop() {
        let engine = PairwiseEngine;
        let now = super::now_ms();
        let channel = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        let rule = epix_content::pool::PoolRule::parse(&serde_json::json!({
            "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16, "pow_bits": 4,
            "pad_buckets": [20480, 40960, 131072], "max_record_bytes": 200000,
            "max_shard_bytes": 6000000
        }))
        .unwrap()
        .bound_to(&channel)
        .unwrap();

        // The victim: one local identity whose own device key is confirmed.
        let victim = random_identity();
        let (victim_bundle, victim_prekey, victim_exp) = super::test_support::signed_bundle_with_key(
            victim.seed,
            "victim.epix",
            &epix_crypt::new_seed(),
            1,
        );
        let victim_ik = hex::encode(engine.bundle_info(&victim_bundle).unwrap().ik);
        let victim_db = ChannelDb::memory().unwrap();
        let victim_identity_db = IdentityDb::memory().unwrap();
        let victim_id = victim_db.upsert_identity("victim.epix", "epix1victim", 0, None).unwrap();

        // The attacker: a throwaway seed and its own scratch store. It names
        // the victim's xID as "my_xid", so the victim's slot becomes a
        // sent-copy slot.
        let attacker = random_identity();
        let attacker_bundle = super::test_support::signed_bundle(attacker.seed, "victim.epix");
        let attacker_db = ChannelDb::memory().unwrap();
        let attacker_id = attacker_db.upsert_identity("victim.epix", "epix1attacker", 0, None).unwrap();
        let origin = MailOrigin { source_id: hex::encode([0x42u8; 32]), sent_ms: now };
        let members = vec!["victim.epix".to_string(), "bob.epix".to_string()];
        let dests = [Dest::open(&engine, &victim_bundle).unwrap()];
        let record: Value = prepare_send(
            &attacker_db,
            &engine,
            &SendRequest {
                identity_id: attacker_id,
                id_secret: &attacker,
                my_xid: "victim.epix",
                my_inst: &[7u8; 16],
                members: &members,
                dests: &dests,
                conv_id: [9u8; 16],
                subject: "forged",
                body: "forged sent copy",
                now_ms: now,
                next_attempt_ms: now,
                rule: &rule,
                record_own: false,
                mail_origin: Some(&origin),
                rln_prover: None,
            },
        )
        .unwrap()
        .commit
        .record;

        // The victim's view of the network: its own published, confirmed
        // bundle, and nothing for the attacker's key.
        let mut bundles = PublishedBundles::default();
        bundles.active.insert("victim.epix".into(), vec![victim_bundle.clone()]);
        bundles.confirmed_keys.insert(("victim.epix".into(), victim_ik));
        let identities = vec![LocalIdentity::new(
            &engine,
            victim_id,
            IdentitySecret::new(victim.seed),
            "victim.epix",
            &[(victim_prekey, victim_exp)],
        )];
        let run = |bundles: &PublishedBundles, batch: &super::IndexBatch| {
            process_batch_blocking(
                &victim_db,
                &victim_identity_db,
                &engine,
                &identities,
                &channel,
                batch,
                now + 1000,
                bundles,
                &Default::default(),
                &tokio::sync::Mutex::new(()),
                &Default::default(),
            )
            .unwrap()
        };
        let records = super::IndexBatch::Records(vec![record]);
        for pass in 0..3 {
            let (events, progress) = run(&bundles, &records);
            assert!(events.is_empty(), "pass {pass}: the forgery was indexed");
            assert!(
                !progress.deferred_sent_copy,
                "pass {pass}: a forged sent copy keeps the full-pool retry loop armed"
            );
        }

        // The control: the same record does reach the sent-copy rule. Once
        // the attacker's key is published under the victim's name (a sibling
        // whose chain status is still unknown), the record waits for it.
        assert!(victim_db.has_pending_openers().unwrap());
        let sibling_ik = hex::encode(engine.bundle_info(&attacker_bundle).unwrap().ik);
        bundles.active.insert("victim.epix".into(), vec![victim_bundle, attacker_bundle]);
        let pending = super::IndexBatch::PendingOpeners;
        let (events, progress) = run(&bundles, &pending);
        assert!(events.is_empty());
        assert!(!progress.deferred_sent_copy);
        assert!(victim_db.has_pending_openers().unwrap());

        // Once both devices are confirmed, the staged copy reaches the page
        // exactly once, even if the original pool week has disappeared.
        bundles.confirmed_keys.insert(("victim.epix".into(), sibling_ik));
        let (events, progress) = run(&bundles, &pending);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["type"], "sent_copy");
        assert!(progress.new_session);
        assert!(!victim_db.has_pending_openers().unwrap());
        assert!(run(&bundles, &pending).0.is_empty());
        assert!(run(&bundles, &records).0.is_empty());
    }

    /// Legacy grants never confer identity administration rights.
    #[tokio::test]
    async fn a_channel_grant_from_an_older_node_opens_nothing() {
        use epix_ui::state::{AppState, XiteEntry};
        use epix_xite::XiteStorage;
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let addr = "1ChatWidget";
        state
            .add_xite(addr, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
            .await;
        for grant in ["Channels:mail", "Channels:talk", "CHANNELS"] {
            state.add_permission(addr, grant).await;
            let session = epix_ui::WsSession::new(state.clone(), Some(addr.into()));
            assert!(
                channel_client_ok(&session).await.is_err(),
                "{grant} opened the channel commands"
            );
        }

        state.add_permission(addr, "ADMIN").await;
        let session = epix_ui::WsSession::new(state.clone(), Some(addr.into()));
        assert!(channel_client_ok(&session).await.is_ok(), "ADMIN is refused");

        let mail = epix_ui::WsSession::new(state.clone(), Some(super::mail_xite().to_string()));
        assert!(channel_client_ok(&mail).await.is_ok(), "Epix Mail is refused");
    }
}
