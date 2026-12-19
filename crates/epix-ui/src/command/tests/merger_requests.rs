//! What answers one request reaches the connection that made it, and a merger
//! can take back an add it started for an address nobody serves.
//!
//! A page's commands ride its own tab's wrapper socket, so a command's session
//! id is that tab's connection. The toasts and dialogs a request raises
//! (mergerSiteAdd's "Added N new xite" and "Adding X failed", the NoNewSites
//! and read-only gateway refusals, a confirm) go there and only there, and a
//! command run through `as` keeps its caller's connection.

use super::{AppState, CommandRegistry, WsSession};
use crate::state::{OnDemandResolver, ResolvedHost, UiEvent, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

const MERGED_TYPE: &str = "EpixPost";

fn new_address() -> String {
    epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap()
}

/// What a download brings for one address.
#[derive(Clone)]
enum Arrives {
    /// A content.json with this root.
    Content(Value),
    /// Nothing: the xite registers empty right away (as the node's clone
    /// does) and no peer ever serves its content.json.
    Nothing,
    /// Nothing, and the download keeps running until a delete cancels it.
    NothingUntilCancelled,
    /// Refused before anything is registered (a mistyped address).
    Refused,
    /// [`Arrives::Nothing`] on a resume's way through the node's cloner: an
    /// address being deleted is turned away on entry and again when the
    /// clone is claimed, and between the two the attempt waits for the test
    /// to open this gate.
    Gated(Arc<tokio::sync::Semaphore>),
}

/// The node's on-demand cloner, scripted per address (unscripted addresses
/// are [`Arrives::Nothing`]).
struct Cloner {
    state: Weak<AppState>,
    root: PathBuf,
    plan: Mutex<HashMap<String, Arrives>>,
    cancelled: Mutex<Vec<String>>,
    cancel: tokio::sync::Notify,
    /// Told when a gated attempt reaches its gate.
    gated: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl OnDemandResolver for Cloner {
    async fn ensure(&self, host: &str) -> Result<(), String> {
        let state = self.state.upgrade().unwrap();
        let arrives = self
            .plan
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .unwrap_or(Arrives::Nothing);
        if matches!(arrives, Arrives::Refused) {
            return Err(format!("{host} looks like a mistyped epix1 address"));
        }
        if let Arrives::Gated(gate) = &arrives {
            if state.xite_update_phase(host) == Some("deleting") {
                return Err("xite is being deleted".into());
            }
            self.gated.notify_one();
            gate.acquire().await.unwrap().forget();
            if state.xite_update_phase(host) == Some("deleting") {
                return Err("xite is being deleted".into());
            }
        }
        if !state.has_xite(host).await {
            let dir = self.root.join("data").join(host);
            std::fs::create_dir_all(&dir).unwrap();
            let content = match &arrives {
                Arrives::Content(content) => Some(content.clone()),
                _ => None,
            };
            state
                .add_xite(
                    host,
                    XiteEntry {
                        storage: XiteStorage::new(dir),
                        content,
                    },
                )
                .await;
        }
        match arrives {
            Arrives::Content(_) => Ok(()),
            Arrives::NothingUntilCancelled => {
                self.cancel.notified().await;
                Err("cancelled".into())
            }
            _ => Err("no peers found".into()),
        }
    }

    async fn resolve(&self, _: &str) -> Option<ResolvedHost> {
        None
    }

    async fn cancel(&self, address: &str) {
        self.cancelled.lock().unwrap().push(address.to_string());
        self.cancel.notify_one();
    }
}

struct Node {
    _dir: tempfile::TempDir,
    root: PathBuf,
    state: Arc<AppState>,
    cloner: Arc<Cloner>,
    commands: CommandRegistry,
}

impl Node {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        Self::on(dir, root).await
    }

    /// A node over `root`, restoring whatever its registry holds.
    async fn on(dir: tempfile::TempDir, root: PathBuf) -> Self {
        let state = AppState::with_data_dir("merger-requests-test", &root);
        state.restore_xites().await;
        let cloner = Arc::new(Cloner {
            state: Arc::downgrade(&state),
            root: root.clone(),
            plan: Mutex::new(HashMap::new()),
            cancelled: Mutex::new(Vec::new()),
            cancel: tokio::sync::Notify::new(),
            gated: tokio::sync::Notify::new(),
        });
        state.set_on_demand(cloner.clone()).await;
        Self {
            _dir: dir,
            root,
            state,
            cloner,
            commands: CommandRegistry::with_defaults(),
        }
    }

    /// Restart the node over the same data directory.
    async fn restart(self) -> Self {
        let Node { _dir, root, .. } = self;
        Self::on(_dir, root).await
    }

    fn plan(&self, address: &str, arrives: Arrives) {
        self.cloner
            .plan
            .lock()
            .unwrap()
            .insert(address.to_string(), arrives);
    }

    /// A signed xite on disk (a restart restores it) holding `permission`.
    async fn xite(&self, permission: Option<&str>) -> String {
        self.signed_xite(permission, json!({})).await
    }

    /// [`Self::xite`] with `extra` fields in its signed root.
    async fn signed_xite(&self, permission: Option<&str>, extra: Value) -> String {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let storage = XiteStorage::new(self.root.join("data").join(&address));
        let mut content = json!({ "address": address, "title": "Merger", "files": {} });
        for (field, value) in extra.as_object().unwrap() {
            content[field] = value.clone();
        }
        epix_content::sign(&mut content, &key).unwrap();
        storage
            .write("content.json", &serde_json::to_vec(&content).unwrap())
            .unwrap();
        self.state
            .add_xite(
                &address,
                XiteEntry {
                    storage,
                    content: Some(content),
                },
            )
            .await;
        if let Some(permission) = permission {
            self.state.add_permission(&address, permission).await;
        }
        address
    }

    async fn merger(&self) -> String {
        self.xite(Some(&format!("Merger:{MERGED_TYPE}"))).await
    }

    /// The wrapper socket of a tab open on `address`, registered as a live
    /// UI connection the way the socket handler registers it.
    fn tab(&self, address: &str) -> WsSession {
        let tab = WsSession::new_wrapper(self.state.clone(), Some(address.to_string()));
        self.state.register_bound_conn(address, tab.id);
        tab
    }

    async fn run(&self, tab: &WsSession, cmd: &str, params: Value) -> Result<Value, String> {
        self.commands.dispatch(tab, cmd, &params, 1).await
    }

    /// `mergerSiteAdd` from `tab`, waiting until the add is over for every
    /// target (its `site_done`). Returns every event pushed meanwhile.
    async fn add(&self, tab: &WsSession, targets: &[&str]) -> Vec<(UiEvent, Value)> {
        let mut events = self.state.subscribe_events();
        assert_eq!(
            self.run(tab, "mergerSiteAdd", json!([targets]))
                .await
                .unwrap(),
            "ok"
        );
        let mut pending: Vec<&str> = targets.to_vec();
        collect(&mut events, |payload| {
            if payload["cmd"] == "setSiteInfo" && payload["params"]["event"][0] == "site_done" {
                pending.retain(|t| payload["params"]["event"][1] != *t);
            }
            pending.is_empty()
        })
        .await
    }

    fn registry(&self) -> Value {
        let bytes = std::fs::read(self.root.join("private").join("xites.json")).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

/// Events (with their parsed payloads) until `done` accepts one; fails after
/// five seconds without it.
async fn collect(
    events: &mut tokio::sync::broadcast::Receiver<UiEvent>,
    mut done: impl FnMut(&Value) -> bool,
) -> Vec<(UiEvent, Value)> {
    let mut seen = Vec::new();
    let finished = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = events.recv().await.unwrap();
            let payload: Value = serde_json::from_str(&event.payload).unwrap();
            let last = done(&payload);
            seen.push((event, payload));
            if last {
                return;
            }
        }
    })
    .await;
    assert!(
        finished.is_ok(),
        "the awaited event never came: {:?}",
        payloads(&seen)
    );
    seen
}

fn payloads(events: &[(UiEvent, Value)]) -> Vec<&Value> {
    events.iter().map(|(_, payload)| payload).collect()
}

/// The `notification` toasts among `events` whose message contains `text`.
fn toasts<'a>(events: &'a [(UiEvent, Value)], text: &str) -> Vec<&'a UiEvent> {
    events
        .iter()
        .filter(|(_, payload)| {
            payload["cmd"] == "notification"
                && payload["params"][1]
                    .as_str()
                    .is_some_and(|m| m.contains(text))
        })
        .map(|(event, _)| event)
        .collect()
}

/// Wait for the next pushed `cmd` (a dialog), returning it and its payload.
async fn next_pushed(
    events: &mut tokio::sync::broadcast::Receiver<UiEvent>,
    cmd: &str,
) -> (UiEvent, Value) {
    collect(events, |payload| payload["cmd"] == cmd)
        .await
        .pop()
        .unwrap()
}

/// An empty xite folder, as a download that never got its content.json
/// leaves it.
fn folder(root: &Path, address: &str) -> PathBuf {
    root.join("data").join(address)
}

// ---- N4: mergerSiteDelete takes back an add nobody served ------------------

#[tokio::test]
async fn a_merger_can_take_back_an_add_that_never_received_content() {
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let target = new_address();
    node.add(&tab, &[&target]).await;
    assert!(node.state.has_xite(&target).await);
    assert!(folder(&node.root, &target).exists());
    // The node keeps retrying a download like this one (the retry loop reads
    // this status), and the registry keeps it across restarts.
    node.state
        .set_clone_status(&target, "waiting", Some("no_peers"), Some(i64::MAX));
    assert!(node.registry().get(&target).is_some());

    // The page gives up on it: the merger's own add, and no content.json
    // ever arrived.
    assert_eq!(
        node.run(&tab, "mergerSiteDelete", json!([target]))
            .await
            .unwrap(),
        "ok"
    );
    assert!(
        !node.state.has_xite(&target).await,
        "the empty xite is gone"
    );
    assert!(
        !folder(&node.root, &target).exists(),
        "its folder is removed"
    );
    assert_eq!(
        *node.cloner.cancelled.lock().unwrap(),
        vec![target.clone()],
        "its download stopped"
    );
    assert!(
        node.state.clone_status(&target).is_null(),
        "no retry is left for it"
    );
    assert!(node.state.clone_retry_deadline(&target).is_none());
    assert!(
        node.registry().get(&target).is_none(),
        "the registry forgot it"
    );
}

#[tokio::test]
async fn a_merger_cannot_take_back_what_it_did_not_bring_in() {
    let node = Node::new().await;
    let merger = node.merger().await;
    let rival = node.merger().await;
    let tab = node.tab(&merger);
    let rival_tab = node.tab(&rival);

    // An empty address the user had before the merger asked for it.
    let had_before = new_address();
    std::fs::create_dir_all(folder(&node.root, &had_before)).unwrap();
    node.state
        .add_xite(
            &had_before,
            XiteEntry {
                storage: XiteStorage::new(folder(&node.root, &had_before)),
                content: None,
            },
        )
        .await;
    node.add(&tab, &[&had_before]).await;
    // Another merger's add.
    let rivals = new_address();
    node.add(&rival_tab, &[&rivals]).await;
    // Adds whose content.json did arrive: another merged type, and a plain
    // xite with none.
    let other_type = new_address();
    node.plan(
        &other_type,
        Arrives::Content(json!({ "address": other_type, "merged_type": "OtherApp", "files": {} })),
    );
    let plain = new_address();
    node.plan(
        &plain,
        Arrives::Content(json!({ "address": plain, "title": "Plain", "files": {} })),
    );
    // An add whose content.json is on disk but not loaded yet.
    let landing = new_address();
    for target in [&other_type, &plain, &landing] {
        node.add(&tab, &[target]).await;
    }
    std::fs::write(
        folder(&node.root, &landing).join("content.json"),
        b"{\"title\":\"Landing\"}",
    )
    .unwrap();

    for target in [&had_before, &rivals, &other_type, &plain, &landing] {
        let denied = node.run(&tab, "mergerSiteDelete", json!([target])).await;
        assert!(
            denied.unwrap_err().contains("not in"),
            "{target} was deletable"
        );
        assert!(node.state.has_xite(target).await, "{target} survived");
    }
    // A batch with one refused address removes nothing.
    let mine = new_address();
    node.add(&tab, &[&mine]).await;
    assert!(node
        .run(&tab, "mergerSiteDelete", json!([[mine, plain]]))
        .await
        .is_err());
    assert!(
        node.state.has_xite(&mine).await,
        "batch refused before any removal"
    );
    // Each merger takes back only its own.
    assert_eq!(
        node.run(&rival_tab, "mergerSiteDelete", json!([rivals]))
            .await
            .unwrap(),
        "ok"
    );
    assert_eq!(
        node.run(&tab, "mergerSiteDelete", json!([mine]))
            .await
            .unwrap(),
        "ok"
    );
    assert!(!node.state.has_xite(&mine).await && !node.state.has_xite(&rivals).await);
}

#[tokio::test]
async fn an_add_taken_back_while_it_runs_is_not_reported_as_failed() {
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let target = new_address();
    node.plan(&target, Arrives::NothingUntilCancelled);
    let mut events = node.state.subscribe_events();
    assert_eq!(
        node.run(&tab, "mergerSiteAdd", json!([target]))
            .await
            .unwrap(),
        "ok"
    );
    while !node.state.has_xite(&target).await {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Still downloading when the page gives up on it.
    assert_eq!(
        node.run(&tab, "mergerSiteDelete", json!([target]))
            .await
            .unwrap(),
        "ok"
    );
    let seen = collect(&mut events, |payload| {
        payload["cmd"] == "setSiteInfo"
            && payload["params"]["event"] == json!(["site_done", target])
    })
    .await;
    assert!(
        toasts(&seen, "failed").is_empty(),
        "a withdrawn add is no failure: {:?}",
        payloads(&seen)
    );
    assert!(
        toasts(&seen, "new xite").is_empty(),
        "nor an addition: {:?}",
        payloads(&seen)
    );
    assert!(!node.state.has_xite(&target).await);
}

#[tokio::test]
async fn a_take_back_wins_over_a_retry_already_on_its_way() {
    // The page gave up on an address nobody serves and took its add back
    // while a retry of the download was already on its way through the
    // resolver. Before, the take-back finished first, and the retry, finding
    // the address unregistered, cloned it again: back on the node with its
    // endless download.
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let target = new_address();
    node.add(&tab, &[&target]).await;
    assert!(node.state.has_xite(&target).await);

    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    node.plan(&target, Arrives::Gated(gate.clone()));
    node.state.request_clone_retry(&target).await.unwrap();
    node.cloner.gated.notified().await;

    let (node, tab) = (Arc::new(node), Arc::new(tab));
    let (taker, asking, taken) = (node.clone(), tab.clone(), target.clone());
    let take_back =
        tokio::spawn(async move { taker.run(&asking, "mergerSiteDelete", json!([taken])).await });
    // The take-back runs as far as it goes, then the retry goes on.
    while node.state.has_xite(&target).await {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    gate.add_permits(1);
    assert_eq!(take_back.await.unwrap().unwrap(), "ok");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!node.state.has_xite(&target).await, "the address came back");
    assert!(
        !folder(&node.root, &target).exists(),
        "its folder came back"
    );
    assert!(node.registry().get(&target).is_none());

    // Added again later, on purpose: a fresh add, and it registers.
    node.plan(&target, Arrives::Nothing);
    node.add(&tab, &[&target]).await;
    assert!(
        node.state.has_xite(&target).await,
        "a later add still works"
    );
}

#[tokio::test]
async fn content_that_lands_while_a_take_back_waits_is_kept() {
    // The page gave up on a repository while its download was committing
    // the content.json that had just arrived. The take-back passed its check
    // (nothing yet), waited for the removal locks the commit held, then
    // deleted the repository that had arrived, and the other tab showed
    // "Branch or tag not found".
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let target = new_address();
    node.add(&tab, &[&target]).await;
    assert!(node.state.has_xite(&target).await);

    let committing = node.state.test_activation_read().await;
    let (node, tab) = (Arc::new(node), Arc::new(tab));
    let (taker, asking, taken) = (node.clone(), tab.clone(), target.clone());
    let take_back =
        tokio::spawn(async move { taker.run(&asking, "mergerSiteDelete", json!([taken])).await });
    while node.state.xite_update_phase(&target) != Some("deleting") {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !take_back.is_finished(),
        "the take-back waits for the commit"
    );
    let root =
        json!({ "address": target, "title": "Arrived", "merged_type": MERGED_TYPE, "files": {} });
    std::fs::write(
        folder(&node.root, &target).join("content.json"),
        serde_json::to_vec(&root).unwrap(),
    )
    .unwrap();
    drop(committing);

    let error = take_back.await.unwrap().unwrap_err();
    assert!(
        error.contains(crate::state::TAKE_BACK_KEPT),
        "a kept take-back is refused: {error}"
    );
    assert!(
        node.state.has_xite(&target).await,
        "the repository that arrived is kept"
    );
    assert!(folder(&node.root, &target).join("content.json").exists());
    assert!(node.registry().get(&target).is_some());
    assert_eq!(
        node.state.xite_update_phase(&target),
        None,
        "no longer deleting"
    );
    let log = node.state.console_log_read("").await.to_string();
    assert!(log.contains(&format!("Kept {target}")), "{log}");
    assert!(!log.contains(&format!("Took back {target}")), "{log}");
}

/// A tracker that answers every announce with one peer, counting them.
#[derive(Default)]
struct CountingTracker {
    announces: std::sync::atomic::AtomicUsize,
}

impl CountingTracker {
    fn announces(&self) -> usize {
        self.announces.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl crate::state::EdxFetcher for CountingTracker {
    async fn fetch_file(&self, _: &str, _: &str) -> Result<bool, String> {
        Ok(false)
    }
    async fn fetch_signed(
        &self,
        _: epix_core::PeerAddr,
        _: &str,
        _: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
    async fn fetch_signed_many(
        &self,
        _: &str,
        _: Vec<String>,
        _: Vec<epix_core::PeerAddr>,
        _: Option<crate::state::EdxSignedProgress>,
    ) -> HashMap<String, Vec<u8>> {
        HashMap::new()
    }
    async fn fetch_range(
        &self,
        _: &str,
        _: &str,
        _: u64,
        _: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
    async fn push_update(
        &self,
        _: epix_core::PeerAddr,
        _: &str,
        _: &str,
        _: Arc<Vec<u8>>,
        _: f64,
        _: Arc<crate::state::UpdatePayload>,
        _: Arc<Vec<String>>,
        _: Arc<crate::state::EdxPushProgress>,
    ) -> Result<bool, crate::state::EdxPushError> {
        Ok(false)
    }
    async fn fetch_files(
        &self,
        _: &str,
        want: Vec<crate::state::EdxWant>,
        _: Vec<epix_core::PeerAddr>,
        _: Option<Value>,
        _: Option<crate::state::EdxBatchProgress>,
    ) -> crate::state::EdxBatch {
        crate::state::EdxBatch {
            done: vec![],
            missed: want.into_iter().map(|w| w.inner_path).collect(),
            bytes: 0,
        }
    }
    async fn list_signed(
        &self,
        _: epix_core::PeerAddr,
        _: &str,
        _: u64,
    ) -> Result<Option<Vec<(String, u64, u64)>>, String> {
        Ok(None)
    }
    async fn pex(
        &self,
        _: epix_core::PeerAddr,
        _: &str,
        _: u32,
        _: Vec<epix_core::PeerAddr>,
    ) -> Result<Vec<epix_core::PeerAddr>, String> {
        Ok(vec![])
    }
    async fn get_trackers(&self, _: epix_core::PeerAddr) -> Result<Vec<String>, String> {
        Ok(vec![])
    }
    async fn kad(&self, _: epix_core::PeerAddr, _: Vec<u8>) -> Result<Vec<u8>, String> {
        Err("unused".into())
    }
    async fn announce(&self, _: epix_core::PeerAddr, _: Vec<u8>) -> Result<Vec<u8>, String> {
        self.announces
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Postcard AnnounceResp: one hash, one six-byte IPv4 peer, then
        // empty IPv6/onion/I2P buckets, challenge and error strings.
        let peer = epix_core::PeerAddr::Ip("203.0.113.41:15441".parse().unwrap());
        let mut reply = vec![1, 1, 6];
        reply.extend(peer.pack().unwrap());
        reply.extend([0, 0, 0, 0, 0]);
        Ok(reply)
    }
    async fn updates_since(
        &self,
        _: epix_core::PeerAddr,
        _: u64,
    ) -> Result<(Vec<(String, i64)>, u64), String> {
        Ok((vec![], 0))
    }
}

#[tokio::test]
async fn a_taken_back_xite_is_not_announced_again() {
    // Work already on its way when a xite is removed (the periodic announce
    // pass took its list before; a queued optional pass) used to announce it
    // anyway: "Announced epix1...: 3 peers" for a xite the node had dropped.
    let node = Node::new().await;
    let tracker = Arc::new(CountingTracker::default());
    node.state.set_edx_fetcher(tracker.clone()).await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let target = new_address();
    node.add(&tab, &[&target]).await;
    let trackers = [epix_xite::Tracker::Epix(epix_core::PeerAddr::Ip(
        "198.51.100.7:15441".parse().unwrap(),
    ))];
    node.state.announce_to_trackers(&target, &trackers).await;
    let announced = tracker.announces();
    assert!(announced > 0, "a registered xite is announced");

    assert_eq!(
        node.run(&tab, "mergerSiteDelete", json!([target]))
            .await
            .unwrap(),
        "ok"
    );
    node.state.announce_to_trackers(&target, &trackers).await;
    assert_eq!(
        tracker.announces(),
        announced,
        "the removed xite was announced"
    );

    // Discovery for an address the node never had still asks the trackers,
    // and so does a new add of the removed one.
    node.state
        .announce_to_trackers(&new_address(), &trackers)
        .await;
    assert_eq!(tracker.announces(), announced + 1);
    node.add(&tab, &[&target]).await;
    node.state.announce_to_trackers(&target, &trackers).await;
    assert_eq!(tracker.announces(), announced + 2, "a new add is announced");
}

#[tokio::test]
async fn the_right_to_take_an_add_back_survives_a_restart() {
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let target = new_address();
    node.add(&tab, &[&target]).await;
    // The user's own empty download, which the merger never added.
    let users = new_address();
    std::fs::create_dir_all(folder(&node.root, &users)).unwrap();
    node.state
        .add_xite(
            &users,
            XiteEntry {
                storage: XiteStorage::new(folder(&node.root, &users)),
                content: None,
            },
        )
        .await;
    let registry = node.registry();
    assert_eq!(
        registry[&target]["merger_added"], merger,
        "kept with the empty registration"
    );
    assert!(registry[&merger].get("merger_added").is_none());
    assert!(registry[&users].get("merger_added").is_none());

    let node = node.restart().await;
    assert!(
        node.state.has_xite(&target).await,
        "the empty registration came back"
    );
    let tab = node.tab(&merger);
    let denied = node.run(&tab, "mergerSiteDelete", json!([users])).await;
    assert!(denied.unwrap_err().contains("not in"));
    assert_eq!(
        node.run(&tab, "mergerSiteDelete", json!([target]))
            .await
            .unwrap(),
        "ok"
    );
    assert!(!node.state.has_xite(&target).await && !folder(&node.root, &target).exists());
}

#[tokio::test]
async fn the_last_tab_that_gives_up_takes_the_add_back() {
    // Two tabs of Git Epix open the same repository the node does not have,
    // and both ask for it. The page hands the take-back to the last tab that
    // gives up: Stop in the first sends nothing (that tab stays open, saying
    // it stopped waiting), Stop in the second takes the add back. The node
    // cannot tell a tab that still waits from one that gave up, so whichever
    // of the merger's tabs are still open, the take-back goes through.
    let node = Node::new().await;
    let merger = node.merger().await;
    let first = node.tab(&merger);
    let second = node.tab(&merger);
    let target = new_address();
    node.add(&first, &[&target]).await;
    node.add(&second, &[&target]).await;

    assert_eq!(
        node.run(&second, "mergerSiteDelete", json!([target]))
            .await
            .unwrap(),
        "ok"
    );
    assert!(!node.state.has_xite(&target).await);
    assert!(!folder(&node.root, &target).exists());
    assert!(
        node.registry().get(&target).is_none(),
        "nothing is left to resume after a restart"
    );
}

// ---- N5: the add's toasts and the dispatch refusals reach the asker -------

#[tokio::test]
async fn merger_add_toasts_reach_only_the_asking_connection() {
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let _other_tab = node.tab(&merger);
    let good = new_address();
    node.plan(
        &good,
        Arrives::Content(json!({ "address": good, "merged_type": MERGED_TYPE, "files": {} })),
    );
    let seen = node.add(&tab, &[&good]).await;
    let added = toasts(&seen, "Added <b>1</b> new xite");
    assert_eq!(added.len(), 1, "{:?}", payloads(&seen));
    assert_eq!(
        (added[0].only, added[0].target.as_deref()),
        (Some(tab.id), None)
    );

    let mistyped = new_address();
    node.plan(&mistyped, Arrives::Refused);
    let seen = node.add(&tab, &[&mistyped]).await;
    let failed = toasts(&seen, &format!("Adding <b>{mistyped}</b> failed"));
    assert_eq!(failed.len(), 1, "{:?}", payloads(&seen));
    assert_eq!(
        (failed[0].only, failed[0].target.as_deref()),
        (Some(tab.id), None)
    );
}

#[tokio::test]
async fn refusals_reach_only_the_asking_connection() {
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let mut events = node.state.subscribe_events();
    node.state.set_plugin_enabled("NoNewSites", true).await;
    for (cmd, params, text) in [
        (
            "mergerSiteAdd",
            json!([new_address()]),
            "Adding new xites is disabled",
        ),
        (
            "siteClone",
            json!({ "address": merger }),
            "Adding new xites is disabled",
        ),
        (
            "mergerSiteDelete",
            json!([new_address()]),
            "Deleting xites is disabled",
        ),
    ] {
        assert!(
            node.run(&tab, cmd, params)
                .await
                .unwrap_err()
                .contains("disabled"),
            "{cmd}"
        );
        let seen = collect(&mut events, |payload| payload["cmd"] == "notification").await;
        let refused = toasts(&seen, text);
        assert_eq!(refused.len(), 1, "{cmd}: {:?}", payloads(&seen));
        assert_eq!(
            (refused[0].only, refused[0].target.as_deref()),
            (Some(tab.id), None),
            "{cmd}"
        );
    }
    node.state.set_plugin_enabled("NoNewSites", false).await;

    // A visitor writing on a read-only gateway is told so; nobody else is.
    node.state.config_set("ui_restrict", json!(true)).await;
    let write = json!(["data/x.json", "e30="]);
    assert!(node
        .run(&tab, "fileWrite", write)
        .await
        .unwrap_err()
        .contains("read-only gateway"));
    let seen = collect(&mut events, |payload| payload["cmd"] == "notification").await;
    let refused = toasts(&seen, "read-only gateway");
    assert_eq!(refused.len(), 1, "{:?}", payloads(&seen));
    assert_eq!(
        (refused[0].only, refused[0].target.as_deref()),
        (Some(tab.id), None)
    );
}

// ---- N6: `as` keeps the caller's connection --------------------------------

#[tokio::test]
async fn a_command_run_through_as_answers_the_callers_connection() {
    let node = Node::new().await;
    let dashboard = node.xite(Some("ADMIN")).await;
    let caller = node.tab(&dashboard);
    let target = node.xite(None).await;
    let mut events = node.state.subscribe_events();

    // A toast answering the inner command.
    node.state.set_plugin_enabled("NoNewSites", true).await;
    let refused = node
        .run(
            &caller,
            "as",
            json!([target, "siteClone", { "address": target }]),
        )
        .await;
    assert!(refused.unwrap_err().contains("disabled"));
    let seen = collect(&mut events, |payload| payload["cmd"] == "notification").await;
    let toast = toasts(&seen, "Adding new xites is disabled");
    assert_eq!(toast.len(), 1);
    assert_eq!(
        toast[0].only,
        Some(caller.id),
        "the toast went to a socket nobody has"
    );
    node.state.set_plugin_enabled("NoNewSites", false).await;

    // Deletion progress for a delete run through `as`.
    let doomed = node.xite(None).await;
    let deleted = node
        .run(
            &caller,
            "as",
            json!([doomed, "siteDelete", { "address": doomed }]),
        )
        .await;
    assert_eq!(deleted.unwrap(), "ok");
    let seen = collect(&mut events, |payload| {
        payload["cmd"] == "progress" && payload["params"][2] == 100
    })
    .await;
    let progress: Vec<_> = seen
        .iter()
        .filter(|(_, p)| p["cmd"] == "progress")
        .collect();
    assert!(!progress.is_empty());
    for (event, payload) in progress {
        assert_eq!(
            event.only,
            Some(caller.id),
            "progress went elsewhere: {payload}"
        );
    }
}

#[tokio::test]
async fn a_write_run_through_as_is_not_echoed_to_the_caller_alone() {
    let node = Node::new().await;
    let dashboard = node.xite(Some("ADMIN")).await;
    let caller = node.tab(&dashboard);
    let dir = node.root.join("data").join("1AsTarget");
    let storage = XiteStorage::new(&dir);
    storage.write("data/post.json", b"{}").unwrap();
    let content = json!({
        "address": "1AsTarget",
        "files": { "data/post.json": { "size": 2, "sha512": "aa" } },
    });
    node.state
        .add_xite(
            "1AsTarget",
            XiteEntry {
                storage,
                content: Some(content),
            },
        )
        .await;
    let mut events = node.state.subscribe_events();
    let deleted = node
        .run(
            &caller,
            "as",
            json!(["1AsTarget", "fileDelete", ["data/post.json"]]),
        )
        .await;
    assert_eq!(deleted.unwrap(), "ok");
    let seen = collect(&mut events, |payload| {
        payload["params"]["event"][0] == "file_deleted"
    })
    .await;
    let (echo, _) = seen.last().unwrap();
    // Exactly like a direct write: every connection of the target hears of
    // it except the one whose command caused it.
    assert_eq!(echo.target.as_deref(), Some("1AsTarget"));
    assert_eq!((echo.exclude, echo.only), (Some(caller.id), None));
}

// ---- N7: a command's dialog is asked on the asking tab ---------------------

#[tokio::test]
async fn a_merger_add_confirm_is_asked_on_the_asking_tab_only() {
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let _other_tab = node.tab(&merger);
    let (a, b) = (new_address(), new_address());
    for address in [&a, &b] {
        node.plan(
            address,
            Arrives::Content(
                json!({ "address": address, "merged_type": MERGED_TYPE, "files": {} }),
            ),
        );
    }
    let mut events = node.state.subscribe_events();
    assert_eq!(
        node.run(&tab, "mergerSiteAdd", json!([[a, b]]))
            .await
            .unwrap(),
        "ok"
    );
    let (confirm, payload) = next_pushed(&mut events, "confirm").await;
    assert_eq!(payload["params"][0], "Add <b>2</b> new xite?");
    assert_eq!(
        (confirm.only, confirm.target.as_deref()),
        (Some(tab.id), None)
    );
    assert!(node
        .state
        .resolve_callback(payload["id"].as_i64().unwrap(), json!(true)));
    let seen = collect(&mut events, |payload| {
        payload["params"][1]
            .as_str()
            .is_some_and(|m| m.contains("new xite"))
    })
    .await;
    let added = toasts(&seen, "Added <b>2</b> new xite");
    assert_eq!(added[0].only, Some(tab.id));
}

#[tokio::test]
async fn the_operator_socket_keeps_xite_wide_dialogs() {
    // The admin socket has no screen: its dialog is still shown on the
    // xite's open tabs, the only place it can be answered.
    let node = Node::new().await;
    let merger = node.merger().await;
    let _tab = node.tab(&merger);
    let operator = WsSession::new_trusted(node.state.clone(), Some(merger.clone()));
    let mut events = node.state.subscribe_events();
    let targets = json!([[new_address(), new_address()]]);
    let added = node
        .commands
        .dispatch(&operator, "mergerSiteAdd", &targets, i64::MAX)
        .await;
    assert_eq!(added.unwrap(), "ok");
    let (confirm, payload) = next_pushed(&mut events, "confirm").await;
    assert_eq!(
        (confirm.only, confirm.target.as_deref()),
        (None, Some(merger.as_str()))
    );
    assert!(node
        .state
        .resolve_callback(payload["id"].as_i64().unwrap(), json!(false)));
}

#[tokio::test]
async fn cors_and_mute_confirms_are_asked_on_the_asking_tab_only() {
    let node = Arc::new(Node::new().await);
    let page = node.xite(None).await;
    let tab = Arc::new(node.tab(&page));
    let _other_tab = node.tab(&page);
    for (cmd, params) in [
        ("corsPermission", json!(new_address())),
        (
            "muteAdd",
            json!([new_address(), "mallory@xid.epix", "spam"]),
        ),
    ] {
        let mut events = node.state.subscribe_events();
        let (asking, n) = (tab.clone(), node.clone());
        let answer = tokio::spawn(async move { n.run(&asking, cmd, params).await });
        let (confirm, payload) = next_pushed(&mut events, "confirm").await;
        assert_eq!(
            (confirm.only, confirm.target.as_deref()),
            (Some(tab.id), None),
            "{cmd}"
        );
        assert!(node
            .state
            .resolve_callback(payload["id"].as_i64().unwrap(), json!(false)));
        assert!(
            answer.await.unwrap().is_err(),
            "{cmd}: declined changes nothing"
        );
    }
}

#[tokio::test]
async fn the_xid_link_offer_is_asked_on_the_asking_tab_only() {
    let node = Arc::new(Node::new().await);
    let page = node.xite(None).await;
    let tab = Arc::new(node.tab(&page));
    let _other_tab = node.tab(&page);
    // The chain lists the name, but not this address among its identities.
    let unlinked = node.state.test_mint_identity_address().await;
    crate::state::xid_test::link("routing-offer", &new_address());
    let mut events = node.state.subscribe_events();
    let (asking, n) = (tab.clone(), node.clone());
    let params = json!({ "auth_address": unlinked, "name": "routing-offer" });
    let link = tokio::spawn(async move { n.run(&asking, "identityLinkComplete", params).await });
    let (consent, payload) = next_pushed(&mut events, "confirm").await;
    assert_eq!(consent.only, Some(tab.id));
    assert!(payload["params"][0].as_str().unwrap().contains(&unlinked));
    assert!(node.state.resolve_callback(payload["id"].as_i64().unwrap(), json!(true)));
    let (confirm, payload) = next_pushed(&mut events, "confirm").await;
    assert!(payload["params"][0]
        .as_str()
        .unwrap()
        .contains("Open the xID site"));
    assert_eq!(
        (confirm.only, confirm.target.as_deref()),
        (Some(tab.id), None)
    );
    assert!(node
        .state
        .resolve_callback(payload["id"].as_i64().unwrap(), json!(true)));
    let (redirect, payload) = next_pushed(&mut events, "redirect").await;
    assert!(payload["params"]
        .as_str()
        .unwrap()
        .contains(&format!("linkIdentity={unlinked}")));
    assert_eq!(
        (redirect.only, redirect.target.as_deref()),
        (Some(tab.id), None)
    );
    assert_eq!(link.await.unwrap().unwrap()["error"], "identity_not_linked");
}

#[tokio::test]
async fn an_optional_file_confirm_is_asked_on_the_asking_tab_only() {
    // A merger page asks for an optional file of one of its merged xites
    // while downloads are off there. The consent confirm went to the merged
    // xite's tabs, and through merger routing to every tab of every merger of
    // it (with no tab on the merged xite it waited, unseen, for one).
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let _other_tab = node.tab(&merger);
    let payload = b"an optional file nobody downloaded yet";
    let record = json!({
        "size": payload.len(),
        "sha512": XiteStorage::hash_bytes(payload),
        "b3": epix_blob::ObjId::of(payload).to_string(),
    });
    let extra = json!({ "merged_type": MERGED_TYPE, "files_optional": { "big.bin": record } });
    let repo = node.signed_xite(None, extra).await;
    node.state.set_download_optional(&repo, false, false).await;
    // A tab open on the merged xite itself.
    let _repo_tab = node.tab(&repo);
    let mut events = node.state.subscribe_events();
    let path = format!("merged-{MERGED_TYPE}/{repo}/big.bin");
    let needed = node.run(&tab, "fileNeed", json!([path])).await;
    let refused = needed.unwrap_err();
    assert!(refused.contains("disabled"), "{refused}");
    let (confirm, payload) = next_pushed(&mut events, "confirm").await;
    assert!(payload["params"][0].as_str().unwrap().contains("big.bin"));
    assert_eq!(
        (confirm.only, confirm.target.as_deref()),
        (Some(tab.id), None)
    );
    assert!(node
        .state
        .resolve_callback(payload["id"].as_i64().unwrap(), json!(false)));
}

/// `fileNeed` of an optional file while downloads are off, from `asking`:
/// the consent confirm's text (declined, so nothing downloads).
async fn ask_optional(node: &Node, asking: &WsSession, path: String) -> String {
    let mut events = node.state.subscribe_events();
    let refused = node.run(asking, "fileNeed", json!([path])).await;
    assert!(refused.unwrap_err().contains("disabled"));
    let (confirm, payload) = next_pushed(&mut events, "confirm").await;
    assert_eq!(confirm.only, Some(asking.id));
    node.state
        .resolve_callback(payload["id"].as_i64().unwrap(), json!(false));
    payload["params"][0].as_str().unwrap().to_string()
}

#[tokio::test]
async fn an_optional_file_confirm_from_a_merger_names_the_merged_xite() {
    // Asked in a merger's tab, "This xite wants to download an optional file
    // ... for this xite?" read as the merger (Git Epix) while it turns on the
    // downloads of the merged xite (a repository): the text names that one.
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let payload = b"an optional file nobody downloaded yet";
    let record = json!({
        "size": payload.len(),
        "sha512": XiteStorage::hash_bytes(payload),
        "b3": epix_blob::ObjId::of(payload).to_string(),
    });
    let merged = |title: &str| {
        json!({
            "title": title,
            "merged_type": MERGED_TYPE,
            "files_optional": { "big.bin": record.clone() },
        })
    };
    let titled = node.signed_xite(None, merged("Repo <one> & \"two\"")).await;
    let untitled = node.signed_xite(None, merged("")).await;
    let own = node.signed_xite(None, merged("Own")).await;
    let own_tab = node.tab(&own);
    for repo in [&titled, &untitled, &own] {
        node.state.set_download_optional(repo, false, false).await;
    }
    let text = ask_optional(
        &node,
        &tab,
        format!("merged-{MERGED_TYPE}/{titled}/big.bin"),
    )
    .await;
    assert!(
        text.contains("optional file of <b>Repo &lt;one&gt; &amp; &quot;two&quot;</b>"),
        "{text}"
    );
    assert!(
        text.contains("for <b>Repo &lt;one&gt; &amp; &quot;two&quot;</b>?"),
        "{text}"
    );
    assert!(!text.contains("this xite"), "{text}");
    let text = ask_optional(
        &node,
        &tab,
        format!("merged-{MERGED_TYPE}/{untitled}/big.bin"),
    )
    .await;
    assert!(text.contains(&format!("of <b>{untitled}</b>")), "{text}");
    // Asked on the xite's own tab, "this xite" is that xite.
    let text = ask_optional(&node, &own_tab, "big.bin".to_string()).await;
    assert!(text.starts_with("This xite wants to download"), "{text}");
    assert!(text.contains("for this xite?"), "{text}");
}

#[tokio::test]
async fn the_xid_linked_toast_reaches_the_tab_that_linked_it() {
    let node = Node::new().await;
    let page = node.xite(None).await;
    let tab = node.tab(&page);
    let _other_tab = node.tab(&page);
    // The chain lists this address as an active identity of the name.
    let address = node.state.test_mint_identity_address().await;
    crate::state::xid_test::link("routing-linked", &address);
    let mut events = node.state.subscribe_events();
    let params = json!({ "auth_address": address, "name": "routing-linked" });
    let approval = approve_next_confirm(&node.state);
    let linked = node
        .run(&tab, "identityLinkComplete", params)
        .await
        .unwrap();
    approval.await.unwrap();
    assert_eq!(linked["xid"], "routing-linked.epix");
    let seen = collect(&mut events, |payload| {
        payload["cmd"] == "notification"
            && payload["params"][1]
                .as_str()
                .is_some_and(|m| m.starts_with("xID linked"))
    })
    .await;
    let toast = toasts(&seen, "xID linked: routing-linked@")[0];
    assert_eq!((toast.only, toast.target.as_deref()), (Some(tab.id), None));

    // Completed in the background (no request asked), every page hears it.
    let address = node.state.test_mint_identity_address().await;
    crate::state::xid_test::link("routing-background", &address);
    let mut events = node.state.subscribe_events();
    node.state
        .identity_link_complete(&address, Some("routing-background"), None, None)
        .await
        .unwrap();
    let seen = collect(&mut events, |payload| payload["cmd"] == "notification").await;
    let toast = toasts(&seen, "xID linked: routing-background@")[0];
    assert_eq!((toast.only, toast.target.as_deref()), (None, None));
}

/// Say yes to the next confirm the node pushes: a page's optionalHelp asks
/// the user first.
fn approve_next_confirm(state: &Arc<AppState>) -> tokio::task::JoinHandle<()> {
    let mut events = state.subscribe_events();
    let state = state.clone();
    tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            let payload: Value = serde_json::from_str(&event.payload).unwrap();
            if payload["cmd"] == "confirm" {
                state.resolve_callback(payload["id"].as_i64().unwrap(), json!(true));
                return;
            }
        }
    })
}

#[tokio::test]
async fn the_optional_help_toast_reaches_the_tab_that_asked() {
    let node = Node::new().await;
    let page = node.xite(None).await;
    let tab = node.tab(&page);
    let _other_tab = node.tab(&page);
    let mut events = node.state.subscribe_events();
    let _approve = approve_next_confirm(&node.state);
    let helped = node
        .run(&tab, "optionalHelp", json!(["media", "My <i>media</i>"]))
        .await
        .unwrap();
    assert!(helped.get("num").is_some(), "{helped}");
    let seen = collect(&mut events, |payload| payload["cmd"] == "notification").await;
    let toast = toasts(&seen, "You started to help distribute")[0];
    assert_eq!((toast.only, toast.target.as_deref()), (Some(tab.id), None));

    // The operator socket has no screen: its toast stays node-wide.
    let operator = WsSession::new_trusted(node.state.clone(), Some(page.clone()));
    let mut events = node.state.subscribe_events();
    node.commands
        .dispatch(&operator, "optionalHelp", &json!(["more", "More"]), 1)
        .await
        .unwrap();
    let seen = collect(&mut events, |payload| payload["cmd"] == "notification").await;
    let toast = toasts(&seen, "You started to help distribute More")[0];
    assert_eq!((toast.only, toast.target.as_deref()), (None, None));
}

// ---- node-J2: what a page or a peer chose shows as text in node toasts -----

/// Markup a page might put in a value it hands the node.
const MARKUP: &str = "<img src=x onerror=alert(1)>";
const MARKUP_ESCAPED: &str = "&lt;img src=x onerror=alert(1)&gt;";

/// The text of the last toast among `events`.
fn last_toast(events: &[(UiEvent, Value)]) -> String {
    events
        .iter()
        .rev()
        .find(|(_, payload)| payload["cmd"] == "notification")
        .and_then(|(_, payload)| payload["params"][1].as_str())
        .unwrap_or_default()
        .to_string()
}

#[tokio::test]
async fn toasts_show_what_a_page_supplied_as_text() {
    // The wrapper renders a node toast's body as markup: it is the node's
    // own chrome. optionalHelp put the page's title and directory into its
    // toast as they came, and mergerSiteAdd its target, so any xite could
    // put markup (an image that fetches any URL) into trusted chrome.
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let mut events = node.state.subscribe_events();
    let _approve = approve_next_confirm(&node.state);
    node.run(
        &tab,
        "optionalHelp",
        json!([MARKUP, "<b>Mine</b> & \"yours\""]),
    )
    .await
    .unwrap();
    let seen = collect(&mut events, |payload| payload["cmd"] == "notification").await;
    assert_eq!(
        last_toast(&seen),
        format!(
            "You started to help distribute &lt;b&gt;Mine&lt;/b&gt; &amp; &quot;yours&quot;. \
             Directory: {MARKUP_ESCAPED}"
        )
    );

    // The node's own markup stays: the target is bold, as text.
    node.plan(MARKUP, Arrives::Refused);
    let seen = node.add(&tab, &[MARKUP]).await;
    let failed = toasts(&seen, "failed");
    assert_eq!(failed.len(), 1, "{:?}", payloads(&seen));
    let shown: Value = serde_json::from_str(&failed[0].payload).unwrap();
    assert_eq!(
        shown["params"][1],
        format!("Adding <b>{MARKUP_ESCAPED}</b> failed")
    );
}

#[tokio::test]
async fn a_mute_confirm_shows_the_name_a_page_gave_as_text() {
    let node = Arc::new(Node::new().await);
    let page = node.xite(None).await;
    let tab = Arc::new(node.tab(&page));
    let mut events = node.state.subscribe_events();
    let (asking, n) = (tab.clone(), node.clone());
    let params = json!([new_address(), MARKUP, "spam"]);
    let answer = tokio::spawn(async move { n.run(&asking, "muteAdd", params).await });
    let (_, payload) = next_pushed(&mut events, "confirm").await;
    assert_eq!(
        payload["params"][0],
        format!("Remove all content from <b>{MARKUP_ESCAPED}</b>?")
    );
    node.state
        .resolve_callback(payload["id"].as_i64().unwrap(), json!(false));
    assert!(answer.await.unwrap().is_err());
}

#[tokio::test]
async fn an_optional_file_confirm_shows_a_peer_supplied_name_as_text() {
    // File names come from the xite's signed content.json: its publisher
    // chose them. The node refuses paths with `<`, `>` or `"`, but `&` and
    // entity-like text pass and must not turn into other characters.
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let payload = b"an optional file nobody downloaded yet";
    let record = json!({
        "size": payload.len(),
        "sha512": XiteStorage::hash_bytes(payload),
        "b3": epix_blob::ObjId::of(payload).to_string(),
    });
    let name = "a&lt;b&gt; & c'd.bin".to_string();
    let extra = json!({
        "title": "<i>Repo</i>",
        "merged_type": MERGED_TYPE,
        "files_optional": { name.clone(): record },
    });
    let repo = node.signed_xite(None, extra).await;
    node.state.set_download_optional(&repo, false, false).await;
    let text = ask_optional(&node, &tab, format!("merged-{MERGED_TYPE}/{repo}/{name}")).await;
    assert!(
        text.contains("<b>a&amp;lt;b&amp;gt; &amp; c'd.bin</b>"),
        "{text}"
    );
    assert!(text.contains("<b>&lt;i&gt;Repo&lt;/i&gt;</b>"), "{text}");
    assert!(!text.contains("<i>"), "{text}");
}

#[tokio::test]
async fn a_data_directory_toast_shows_the_path_as_text() {
    // The node's own message names the folder the operator typed.
    let node = Node::new().await;
    let dashboard = node.xite(Some("ADMIN")).await;
    let tab = node.tab(&dashboard);
    let conf_dir = tempfile::tempdir().unwrap();
    let conf = conf_dir.path().join("epixnet.conf");
    crate::paths::write_conf_data_dir(&conf, Some(node.root.as_path())).unwrap();
    node.state.set_data_dir_conf(&conf);
    let new = tempfile::tempdir().unwrap();
    let target = new.path().join(MARKUP);
    let mut events = node.state.subscribe_events();
    node.run(
        &tab,
        "configSet",
        json!(["data_dir", target.to_str().unwrap()]),
    )
    .await
    .unwrap();
    let seen = collect(&mut events, |payload| payload["cmd"] == "notification").await;
    let text = last_toast(&seen);
    assert!(text.starts_with("Data directory change to "), "{text}");
    assert!(text.contains(MARKUP_ESCAPED), "{text}");
    assert!(!text.contains('<'), "{text}");
}

// ---- node-J4: a merger's take-back of an add nobody served is quiet --------

/// Every event pushed so far, parsed.
fn drain_events(events: &mut tokio::sync::broadcast::Receiver<UiEvent>) -> Vec<(UiEvent, Value)> {
    std::iter::from_fn(|| events.try_recv().ok())
        .map(|event| {
            let payload = serde_json::from_str(&event.payload).unwrap();
            (event, payload)
        })
        .collect()
}

#[tokio::test]
async fn taking_back_an_add_nobody_served_shows_no_deletion_progress() {
    // The person opened a link nobody serves and the page stopped looking.
    // The take-back ran the full removal with its progress toasts, so
    // "Deleting site epix1...: All files deleted successfully" appeared
    // over the page's own "Stopped looking" message, about a xite the
    // person never knowingly added or deleted.
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let target = new_address();
    node.add(&tab, &[&target]).await;
    let mut events = node.state.subscribe_events();
    assert_eq!(
        node.run(&tab, "mergerSiteDelete", json!([target]))
            .await
            .unwrap(),
        "ok"
    );
    assert!(!node.state.has_xite(&target).await, "still taken back");
    assert!(!folder(&node.root, &target).exists());
    let pushed = drain_events(&mut events);
    let shown: Vec<_> = pushed
        .iter()
        .filter(|(_, p)| p["cmd"] == "progress" || p["cmd"] == "notification")
        .map(|(_, p)| p)
        .collect();
    assert!(shown.is_empty(), "the take-back showed {shown:?}");
    // The node log still says what happened.
    let log = node.state.console_log_read("").await.to_string();
    assert!(
        log.contains(&format!("Took back {target}")),
        "nothing logged: {log}"
    );

    // Removing a merged xite the person had is no take-back: its progress
    // still reaches the asking tab.
    let repo = node
        .signed_xite(None, json!({ "merged_type": MERGED_TYPE }))
        .await;
    let mut events = node.state.subscribe_events();
    assert_eq!(
        node.run(&tab, "mergerSiteDelete", json!([repo]))
            .await
            .unwrap(),
        "ok"
    );
    let pushed = drain_events(&mut events);
    let progress: Vec<_> = pushed
        .iter()
        .filter(|(_, p)| p["cmd"] == "progress")
        .collect();
    assert!(!progress.is_empty(), "{:?}", payloads(&pushed));
    assert!(progress.iter().all(|(event, _)| event.only == Some(tab.id)));
}

// ---- fileNeed's refusal names the xite whose downloads are off -------------

/// `fileNeed` of an optional file while downloads are off, from `asking`:
/// the error the page gets back (the consent confirm it raises is declined).
async fn refused_optional(node: &Node, asking: &WsSession, path: String) -> String {
    let mut events = node.state.subscribe_events();
    let refused = node
        .run(asking, "fileNeed", json!([path]))
        .await
        .unwrap_err();
    let (_, payload) = next_pushed(&mut events, "confirm").await;
    node.state
        .resolve_callback(payload["id"].as_i64().unwrap(), json!(false));
    refused
}

#[tokio::test]
async fn the_optional_file_refusal_from_a_merger_names_the_merged_xite() {
    // A merger page (Git Epix) asking for a file of a repository it merges
    // was told downloads "are disabled for this xite": the page's own, it
    // reads, while it is the repository's.
    let node = Node::new().await;
    let merger = node.merger().await;
    let tab = node.tab(&merger);
    let payload = b"an optional file nobody downloaded yet";
    let record = json!({
        "size": payload.len(),
        "sha512": XiteStorage::hash_bytes(payload),
        "b3": epix_blob::ObjId::of(payload).to_string(),
    });
    let merged = |title: &str| {
        json!({
            "title": title,
            "merged_type": MERGED_TYPE,
            "files_optional": { "big.bin": record.clone() },
        })
    };
    let titled = node.signed_xite(None, merged("Repo <one> & \"two\"")).await;
    let untitled = node.signed_xite(None, merged("")).await;
    let own = node.signed_xite(None, merged("Own")).await;
    let own_tab = node.tab(&own);
    for repo in [&titled, &untitled, &own] {
        node.state.set_download_optional(repo, false, false).await;
    }
    let path = |repo: &str| format!("merged-{MERGED_TYPE}/{repo}/big.bin");
    assert_eq!(
        refused_optional(&node, &tab, path(&titled)).await,
        "Optional file downloads are disabled for Repo &lt;one&gt; &amp; &quot;two&quot;"
    );
    assert_eq!(
        refused_optional(&node, &tab, path(&untitled)).await,
        format!("Optional file downloads are disabled for {untitled}")
    );
    // Asked on the xite's own tab, "this xite" is that xite.
    assert_eq!(
        refused_optional(&node, &own_tab, "big.bin".to_string()).await,
        "Optional file downloads are disabled for this xite"
    );
}
