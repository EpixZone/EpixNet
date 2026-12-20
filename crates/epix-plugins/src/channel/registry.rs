//! Per-Xite client selection, private files and background workers.
//! The identity directory and admission ledger belong to the node. A client
//! owns only the records, sessions and outbox in its own channel.
use super::{
    channel_client_ok, channels_enabled, cutover, ensure_identity_row, ensure_initial_scan,
    index_records, mail_xite, now_ms, open_channel_file, ratchet_control, retry_index_records,
    run_channel_backfill, run_channel_indexer, run_channel_outbox_worker, run_channel_sweep,
    sent_history, wait_for_index, ChannelFeedSource, ChannelState, MailBarrier, Scan, CHANNEL_CAP,
    SWEEP_INTERVAL,
};
use async_trait::async_trait;
use epix_channel::{ChannelDb, RevokedDevice};
use epix_ui::{
    local_feed::LocalFeedSource,
    state::{AppState, PRIVATE_CHANNELS},
    WsSession,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{atomic::Ordering, Arc, RwLock, Weak},
};
use tokio::{sync::Mutex, task::JoinSet};

const REGISTRY: &str = "channel.registry";
const DENIED: &str = "channels: this xite has no channel permission";

pub(crate) async fn channel_granted(state: &AppState, address: &str) -> bool {
    address == mail_xite()
        || state
            .xite_permissions(address)
            .await
            .iter()
            .any(|p| p == PRIVATE_CHANNELS || p == "ADMIN")
}

async fn authorized(state: &AppState, address: &str) -> bool {
    channels_enabled(state).await
        && state.private_channel_address(address).await.as_deref() == Some(address)
        && channel_granted(state, address).await
}

pub(crate) async fn channel_active(state: &AppState, ms: &ChannelState) -> bool {
    // Standalone contexts have no client lifecycle. Managed contexts must
    // recheck current consent even before the supervisor wakes up.
    if ms.registry.get().is_none() {
        return channels_enabled(state).await;
    }
    authorized(state, &ms.xite).await
}

pub(super) async fn event_allowed(state: &AppState, address: &str) -> bool {
    if state.capability::<Registry>(REGISTRY).is_none() {
        return address == mail_xite();
    }
    authorized(state, address).await
}

pub(super) async fn can_choose_identity(s: &WsSession) -> bool {
    channel_client_ok(s).await.is_ok()
}

fn default_context(state: &AppState) -> Result<Arc<ChannelState>, String> {
    state
        .capability::<ChannelState>(CHANNEL_CAP)
        .ok_or_else(|| "channels are not enabled".into())
}

pub(crate) async fn identity_channel_state(s: &WsSession) -> Result<Arc<ChannelState>, String> {
    channel_client_ok(s).await?;
    if !channels_enabled(&s.state).await {
        return Err("channels are not enabled".into());
    }
    default_context(&s.state)
}

// Positional commands may carry an options object after their arguments.
fn options(p: &Value) -> impl Iterator<Item = &Value> {
    p.as_array()
        .map(Vec::as_slice)
        .unwrap_or(std::slice::from_ref(p))
        .iter()
        .filter(|v| v.is_object())
}

pub(super) fn identity_selector(p: &Value) -> Result<Option<&str>, String> {
    let mut selected = None;
    for item in options(p) {
        for name in ["auth_address", "auth", "xid"] {
            let Some(key) = item
                .get(name)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if selected.replace(key).is_some() {
                return Err("channels: multiple identity selectors".into());
            }
        }
    }
    Ok(selected)
}

// Never fall back to Mail on an invalid selector.
fn selector(p: &Value) -> Result<Option<String>, String> {
    let mut selected = None;
    for item in options(p) {
        let Some(value) = item.get("channel") else {
            continue;
        };
        let address = value
            .as_str()
            .filter(|a| epix_crypt::is_valid_address(a))
            .ok_or("channels: invalid channel address")?
            .to_ascii_lowercase();
        if selected.replace(address).is_some() {
            return Err("channels: multiple channel selectors".into());
        }
    }
    Ok(selected)
}

pub(crate) async fn channel_state(s: &WsSession, p: &Value) -> Result<Arc<ChannelState>, String> {
    let state = &s.state;
    if !s.trusted && state.ui_restrict().await {
        return Err("Channels are unavailable on public gateways".into());
    }
    if !channels_enabled(state).await {
        return Err("channels are not enabled".into());
    }
    let root = default_context(state)?;
    let requested = selector(p)?;
    let operator = s.trusted || state.xite_has_admin(s.address()?).await;
    let address = if operator {
        // Keep unqualified operator calls compatible with existing clients.
        let address = requested.unwrap_or_else(|| root.xite.clone());
        if address == root.xite
            && (root.registry.get().is_none() || !authorized(state, &address).await)
        {
            return Ok(root);
        }
        address
    } else {
        let caller = s.address()?;
        let owner = state.private_channel_address(caller).await.ok_or(DENIED)?;
        if requested.as_ref().is_some_and(|address| *address != owner) {
            return Err("channels: another xite's channel is unavailable".into());
        }
        owner
    };
    let registry = state.capability::<Registry>(REGISTRY).ok_or(DENIED)?;
    registry.activate(state, &address).await
}

pub(super) struct Registry {
    root: Arc<ChannelState>,
    // Keep parked indexes in global identity deletion and ledger recovery.
    files: RwLock<BTreeMap<String, Arc<ChannelState>>>,
    // Serializes first use by a command with startup and grant changes.
    workers: Mutex<BTreeMap<String, Worker>>,
}

struct Worker {
    barrier: MailBarrier,
    // Dropping the entry cancels all of the Xite's private jobs.
    jobs: JoinSet<()>,
}

impl ChannelState {
    pub(super) fn is_setup_context(&self) -> bool {
        self.registry
            .get()
            .and_then(Weak::upgrade)
            .is_some_and(|registry| std::ptr::eq(Arc::as_ptr(&registry.root), self))
    }

    pub(super) fn databases(&self) -> Vec<(String, Arc<ChannelDb>)> {
        let Some(registry) = self.registry.get().and_then(Weak::upgrade) else {
            return vec![(self.xite.clone(), self.db.clone())];
        };
        registry
            .contexts()
            .into_iter()
            .map(|ms| (ms.xite.clone(), ms.db.clone()))
            .collect()
    }

    fn child(&self, db: Arc<ChannelDb>, address: String) -> Self {
        let mut channel = Self::new(
            db,
            self.identity_db.clone(),
            self.engine.clone(),
            self.directory.clone(),
            address,
        );
        channel.registry = self.registry.clone();
        channel.directory_ready = self.directory_ready.clone();
        channel.directory_ready_notify = self.directory_ready_notify.clone();
        channel.setup_wake = self.setup_wake.clone();
        channel.sibling_nudges = self.sibling_nudges.clone();
        channel.outbox_lock = self.outbox_lock.clone();
        channel.rln_usage_ready = self.rln_usage_ready.clone();
        channel
    }
}

pub(super) fn share_revocations(state: &AppState, devices: &[RevokedDevice]) -> Result<(), String> {
    if let Some(registry) = state.capability::<Registry>(REGISTRY) {
        registry.remember_revocations(devices)?;
    }
    Ok(())
}

fn saved_channels(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut addresses = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let filename = entry?.file_name();
        let Some(name) = filename.to_str().and_then(|n| n.strip_suffix(".db")) else {
            continue;
        };
        if epix_crypt::is_valid_address(name) {
            addresses.push(name.to_owned());
        }
    }
    Ok(addresses)
}

impl Registry {
    fn contexts(&self) -> Vec<Arc<ChannelState>> {
        self.files
            .read()
            .expect("channel files lock")
            .values()
            .cloned()
            .collect()
    }

    fn remember_revocations(&self, devices: &[RevokedDevice]) -> Result<(), String> {
        let now = now_ms();
        self.root
            .identity_db
            .remember_revoked_devices(devices, now)
            .map_err(|e| e.to_string())?;
        for ms in self.contexts() {
            ms.db
                .remember_revoked_devices(devices, now)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub(super) async fn restore(
        state: &Arc<AppState>,
        root: Arc<ChannelState>,
    ) -> Result<Arc<Self>, String> {
        let registry = Arc::new(Self {
            files: RwLock::default(),
            workers: Mutex::default(),
            root: root.clone(),
        });
        root.registry
            .set(Arc::downgrade(&registry))
            .map_err(|_| "channel registry already initialized")?;
        // A missing channel file is recorded by open_tracked. If identity.db
        // itself was lost, discover surviving files before allocating any IDs.
        let mut addresses: BTreeSet<_> = root
            .identity_db
            .channel_files()
            .map_err(|e| e.to_string())?
            .into_iter()
            .collect();
        if state.data_root_path().is_none() || addresses.contains(&root.xite) {
            registry
                .files
                .write()
                .expect("channel files lock")
                .insert(root.xite.clone(), root.clone());
        }
        if let Some(path) = state.data_root_path() {
            let dir = path.join("private/channels");
            let saved = tokio::task::spawn_blocking(move || saved_channels(&dir))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            addresses.extend(saved);
        }
        for address in addresses {
            registry.open(state, &address).await?;
        }
        let revoked = root
            .identity_db
            .revoked_devices()
            .map_err(|e| e.to_string())?;
        registry.remember_revocations(&revoked)?;
        Ok(registry)
    }

    // Called before installation or while holding the lifecycle lock.
    async fn open(
        &self,
        state: &Arc<AppState>,
        address: &str,
    ) -> Result<Arc<ChannelState>, String> {
        if !epix_crypt::is_valid_address(address) || address != address.to_ascii_lowercase() {
            return Err("invalid private channel address".into());
        }
        if let Some(ms) = self.files.read().expect("channel files lock").get(address) {
            return Ok(ms.clone());
        }
        let key = cutover::at_rest_key(state).await;
        let db = if let Some(path) = state.data_root_path() {
            let path = path.join("private/channels").join(format!("{address}.db"));
            open_channel_file(state, &path, key, &self.root.identity_db, address).await?
        } else {
            let db = match key {
                Some(k) => ChannelDb::memory_encrypted(k),
                None => ChannelDb::memory(),
            };
            Arc::new(db.map_err(|e| e.to_string())?)
        };
        let ms = Arc::new(self.root.child(db, address.to_owned()));
        self.files
            .write()
            .expect("channel files lock")
            .insert(address.to_owned(), ms.clone());
        Ok(ms)
    }

    pub(super) async fn install(self: &Arc<Self>, state: &Arc<AppState>) {
        state.install_capability(REGISTRY, self.clone());
        state
            .register_local_source(Arc::new(Feeds(Arc::downgrade(state))))
            .await;
    }

    async fn activate(
        &self,
        state: &Arc<AppState>,
        address: &str,
    ) -> Result<Arc<ChannelState>, String> {
        let mut workers = self.workers.lock().await;
        if !authorized(state, address).await {
            return Err(DENIED.into());
        }
        let ms = self.open(state, address).await?;
        if !workers.contains_key(address) {
            for identity in state.identities().await {
                ensure_identity_row(&ms, &identity)?;
            }
            if !authorized(state, address).await {
                return Err(DENIED.into());
            }
            if address == mail_xite() {
                state.install_capability(CHANNEL_CAP, ms.clone());
                if state.mobile_notifications_enabled(address).await {
                    let index = ms.db.clone();
                    if !matches!(
                        tokio::task::spawn_blocking(move || index.init_mobile_mail()).await,
                        Ok(Ok(()))
                    ) {
                        state
                            .log("WARN", "Could not initialize mobile mail notifications")
                            .await;
                    }
                }
            }
            let jobs = Worker::start(state.clone(), ms.clone());
            workers.insert(address.to_owned(), jobs);
        }
        Ok(ms)
    }

    pub(super) async fn run(&self, state: Arc<AppState>) {
        let mut changes = state.subscribe_private_channel_changes();
        let mut pools = BTreeMap::new();
        loop {
            let held = if channels_enabled(&state).await {
                state.private_channel_addresses().await
            } else {
                Vec::new()
            };
            let mut permitted = BTreeSet::new();
            for address in &held {
                if channel_granted(&state, address).await {
                    permitted.insert(address.clone());
                }
            }
            self.workers
                .lock()
                .await
                .retain(|address, _| permitted.contains(address));
            pools.retain(|address, _| held.contains(address));
            for address in &held {
                if permitted.contains(address) {
                    if let Err(error) = self.activate(&state, address).await {
                        state
                            .log(
                                "WARN",
                                format!("channels: could not activate {address}: {error}"),
                            )
                            .await;
                    }
                }
                // Public pool replication does not confer access to identities
                // or require a private file. Keep it independent of consent.
                pools
                    .entry(address.clone())
                    .or_insert_with(|| self.replicate(&state, address));
            }
            tokio::select! {
                result = changes.changed() => if result.is_err() { break; },
                _ = tokio::time::sleep(SWEEP_INTERVAL) => (),
            }
        }
    }

    fn replicate(&self, state: &Arc<AppState>, address: &str) -> JoinSet<()> {
        let mut jobs = JoinSet::new();
        if let Some(rln) = state.capability::<crate::rln::RlnAdmission>(crate::rln::RLN_CAP) {
            jobs.spawn(crate::rln::monitor_xid_roster(
                state.clone(),
                rln,
                address.to_owned(),
            ));
        }
        let state = state.clone();
        let address = address.to_owned();
        let ms = self
            .files
            .read()
            .expect("channel files lock")
            .get(&address)
            .cloned();
        jobs.spawn(async move {
            let weeks = state
                .config_get("channel_backfill_weeks")
                .await
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                })
                .unwrap_or(4);
            tokio::join!(
                run_channel_backfill(state.clone(), ms.clone(), address.clone(), weeks),
                run_channel_sweep(state, ms, address)
            );
        });
        jobs
    }
}

impl Worker {
    fn start(state: Arc<AppState>, ms: Arc<ChannelState>) -> Self {
        ms.channel_ready.store(true, Ordering::Release);
        // Subscribe before the retained scan. On reactivation that scan also
        // includes records replicated while the private index was parked.
        let rx = state.subscribe_pool_deltas();
        let (barrier, requests) = tokio::sync::mpsc::channel(1);
        let mut jobs = JoinSet::new();
        jobs.spawn(retry_index_records(state.clone(), ms.clone()));
        jobs.spawn(run_channel_outbox_worker(state.clone(), ms.clone()));
        jobs.spawn(sent_history::run(state.clone(), ms.clone()));
        jobs.spawn(control_loop(state.clone(), ms.clone()));
        jobs.spawn(async move {
            if ms.initial_scan.initialized() {
                index_records(&state, &ms, Scan::Pool).await;
            } else {
                ensure_initial_scan(&state, &ms).await;
            }
            run_channel_indexer(&state, &ms, rx, requests).await;
        });
        Self { barrier, jobs }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.jobs.abort_all();
    }
}

async fn control_loop(state: Arc<AppState>, ms: Arc<ChannelState>) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        if let Err(error) = ratchet_control::send_due(&state, &ms).await {
            state
                .log(
                    "WARNING",
                    format!("channel ratchet control failed: {error}"),
                )
                .await;
        }
    }
}

pub(crate) async fn active_channels(state: &Arc<AppState>) -> Vec<Arc<ChannelState>> {
    let Some(registry) = state.capability::<Registry>(REGISTRY) else {
        return state
            .capability::<ChannelState>(CHANNEL_CAP)
            .into_iter()
            .collect();
    };
    let mut result = Vec::new();
    for ms in registry.contexts() {
        if channel_active(state, &ms).await {
            result.push(ms);
        }
    }
    result
}

pub(super) async fn flush(state: &AppState, address: &str, optional: bool) -> bool {
    if !authorized(state, address).await {
        return optional;
    }
    let Some(registry) = state.capability::<Registry>(REGISTRY) else {
        return false;
    };
    let queue = registry
        .workers
        .lock()
        .await
        .get(address)
        .map(|w| w.barrier.clone());
    let Some(queue) = queue else {
        return false;
    };
    wait_for_index(&queue).await && authorized(state, address).await
}

struct Feeds(Weak<AppState>);

impl Feeds {
    async fn sources(&self) -> Vec<ChannelFeedSource> {
        let Some(state) = self.0.upgrade() else {
            return Vec::new();
        };
        // Gateway visitors may query the public dashboard and badges.
        if state.ui_restrict().await {
            return Vec::new();
        }
        let snippets = state.config_bool("channel_feed_snippets", false).await;
        let per_identity = state.config_bool("channel_feed_per_identity", true).await;
        active_channels(&state)
            .await
            .into_iter()
            .map(|ms| ChannelFeedSource {
                db: ms.db.clone(),
                client_xite: ms.xite.clone(),
                snippets,
                per_identity,
            })
            .collect()
    }
}

#[async_trait]
impl LocalFeedSource for Feeds {
    async fn feed_rows(&self, limit: i64) -> Vec<Value> {
        let mut rows = Vec::new();
        for source in self.sources().await {
            rows.extend(source.feed_rows(limit).await);
        }
        rows
    }

    async fn notification_entry(&self) -> Option<Value> {
        self.notification_entries().await.into_iter().next()
    }

    async fn notification_entries(&self) -> Vec<Value> {
        let mut entries = Vec::new();
        for source in self.sources().await {
            entries.extend(source.notification_entries().await);
        }
        entries
    }
}
