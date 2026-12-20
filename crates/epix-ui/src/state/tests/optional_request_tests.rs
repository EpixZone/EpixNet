//! A browser can leave an optional download pending after the HTTP request
//! has failed. The next retry must fetch just the files the user selected.

use super::{
    AppState, EdxBatch, EdxBatchProgress, EdxFetcher, EdxPushError, EdxPushProgress,
    EdxSignedProgress, EdxWant, UpdatePayload, XiteEntry,
};
use crate::UiServer;
use epix_core::PeerAddr;
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FIRST: &str = "tools/one.bin";
const SECOND: &str = "tools/two.bin";
const CANCELLED: &str = "tools/skip.bin";
const PASSIVE: &str = "tools/preview.png";
const UNOPENED: &str = "tools/other.bin";

/// Each file's body is its path so we can verify the bytes and their destination.
struct OptionalSource {
    storage: XiteStorage,
    online: AtomicBool,
    stall_first: AtomicBool,
    attempts: Mutex<Vec<String>>,
}

async fn install_xite(state: &Arc<AppState>) -> (String, Arc<OptionalSource>) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(state.xite_dir(&address).unwrap());
    let mut root = json!({
        "address": address, "modified": 1, "files": {},
        "optional": "tools/.*", "files_optional": {},
        "autodownloadoptional_default": false,
    });
    for path in [FIRST, SECOND, CANCELLED, PASSIVE, UNOPENED] {
        let body = path.as_bytes();
        root["files_optional"][path] = json!({
            "size": body.len(),
            "sha512": XiteStorage::hash_bytes(body),
            "b3": epix_blob::ObjId::of(body).to_string(),
        });
    }
    epix_content::sign(&mut root, &key).unwrap();
    storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root),
            },
        )
        .await;
    assert!(state.set_download_optional(&address, true, false).await);
    let source = Arc::new(OptionalSource {
        storage,
        online: AtomicBool::new(false),
        stall_first: AtomicBool::new(false),
        attempts: Mutex::default(),
    });
    state.set_edx_fetcher(source.clone()).await;
    (address, source)
}

async fn request_while_offline(client: &reqwest::Client, base: &str, path: &str) {
    let request = client
        .get(format!("{base}/{path}"))
        .header("referer", format!("{base}/index.html"))
        .header("sec-fetch-site", "same-origin");
    let request = if path == PASSIVE {
        request
            .header("sec-fetch-dest", "image")
            .header("sec-fetch-mode", "no-cors")
    } else {
        request
            .header("sec-fetch-dest", "document")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-user", "?1")
    };
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
    if path != PASSIVE {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    assert_eq!(
        response.text().await.unwrap().contains("Download pending"),
        path != PASSIVE
    );
}

#[tokio::test]
async fn selected_files_retry_after_the_browser_leaves_without_downloading_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    state.config_set("full_retention", json!(false)).await;
    let (address, source) = install_xite(&state).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let host = format!("epix-{address}.localhost");
    let base = format!("http://{host}:{}", local.port());
    let server = tokio::spawn(UiServer::new(state.clone()).serve_on(listener));
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve(&host, local)
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let requested = [FIRST, SECOND, CANCELLED, PASSIVE];
    futures_util::future::join_all(
        requested
            .iter()
            .map(|path| request_while_offline(&client, &base, path)),
    )
    .await;
    server.abort();
    let mut attempted = std::mem::take(&mut *source.attempts.lock().unwrap());
    attempted.sort_unstable();
    attempted.dedup();
    assert_eq!(attempted, [FIRST, PASSIVE, CANCELLED, SECOND]);

    let mut pending = state.pending_optional_downloads(&address).await;
    pending.sort_unstable();
    assert_eq!(pending, [FIRST, CANCELLED, SECOND]);
    assert!(state
        .cancel_optional_download(&address, CANCELLED)
        .await
        .unwrap());
    assert!(!state.retention_fetch_allowed(&address).await);

    // No second page load or manual download command. Drive the same tick
    // the node runs when a network comes back.
    source.online.store(true, Ordering::SeqCst);
    state.network_changed().await;
    state.optional_retry_tick(&mut HashMap::new()).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state.pending_optional_downloads(&address).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both selections should finish and leave the queue");
    let mut retried = source.attempts.lock().unwrap().clone();
    retried.sort_unstable();
    assert_eq!(retried, [FIRST, SECOND]);
    for path in [FIRST, SECOND] {
        assert_eq!(source.storage.read(path).unwrap(), path.as_bytes());
    }
    for path in [CANCELLED, PASSIVE, UNOPENED] {
        assert!(
            !source.storage.exists(path),
            "unexpected download of {path}"
        );
    }
}

#[async_trait::async_trait]
impl EdxFetcher for OptionalSource {
    async fn fetch_file(&self, _: &str, path: &str) -> Result<bool, String> {
        self.attempts.lock().unwrap().push(path.to_owned());
        if path == FIRST && self.stall_first.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if !self.online.load(Ordering::SeqCst) {
            return Err("no seeders".into());
        }
        self.storage.write(path, path.as_bytes()).unwrap();
        Ok(true)
    }

    async fn fetch_files(
        &self,
        _: &str,
        _: Vec<EdxWant>,
        _: Vec<PeerAddr>,
        _: Option<Value>,
        _: Option<EdxBatchProgress>,
    ) -> EdxBatch {
        unreachable!("individual selections should not trigger a bulk download")
    }

    async fn fetch_signed(&self, _: PeerAddr, _: &str, _: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }

    async fn fetch_signed_many(
        &self,
        _: &str,
        _: Vec<String>,
        _: Vec<PeerAddr>,
        _: Option<EdxSignedProgress>,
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
        unreachable!("whole-file requests")
    }

    async fn list_signed(
        &self,
        _: PeerAddr,
        _: &str,
        _: u64,
    ) -> Result<Option<Vec<(String, u64, u64)>>, String> {
        Ok(None)
    }

    async fn updates_since(
        &self,
        _: PeerAddr,
        _: u64,
    ) -> Result<(Vec<(String, i64)>, u64), String> {
        Ok((Vec::new(), 0))
    }

    async fn pex(
        &self,
        _: PeerAddr,
        _: &str,
        _: u32,
        _: Vec<PeerAddr>,
    ) -> Result<Vec<PeerAddr>, String> {
        Ok(Vec::new())
    }

    async fn get_trackers(&self, _: PeerAddr) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    async fn push_update(
        &self,
        _: PeerAddr,
        _: &str,
        _: &str,
        _: Arc<Vec<u8>>,
        _: f64,
        _: Arc<UpdatePayload>,
        _: Arc<Vec<String>>,
        _: Arc<EdxPushProgress>,
    ) -> Result<bool, EdxPushError> {
        unreachable!("the reader never publishes")
    }

    async fn kad(&self, _: PeerAddr, _: Vec<u8>) -> Result<Vec<u8>, String> {
        unreachable!()
    }

    async fn announce(&self, _: PeerAddr, _: Vec<u8>) -> Result<Vec<u8>, String> {
        unreachable!()
    }
}

/// Wait for a foreground transfer to reach EDX, then close the HTTP
/// equivalent by dropping its future before any bytes have arrived.
async fn disconnect(state: &AppState, address: &str, source: &OptionalSource, path: &str) {
    source.attempts.lock().unwrap().clear();
    tokio::select! {
        result = state.request_optional_file(address, path) => panic!("expected a pending download, got {result:?}"),
        _ = wait_for_attempt(source) => {}
    }
}

async fn wait_for_attempt(source: &OptionalSource) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while source.attempts.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("selected file must reach EDX");
}

#[tokio::test]
async fn selections_survive_restart_and_pause_but_cancellations_do_not_return() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (address, source) = install_xite(&state).await;
    for path in [FIRST, FIRST, CANCELLED] {
        disconnect(&state, &address, &source, path).await;
    }
    assert_eq!(
        state.pending_optional_downloads(&address).await,
        [FIRST, CANCELLED]
    );
    assert!(state
        .cancel_optional_download(&address, CANCELLED)
        .await
        .unwrap());
    assert!(!state
        .cancel_optional_download(&address, CANCELLED)
        .await
        .unwrap());
    assert!(state.xite_info(&address).await["settings"]
        .get("requested_optional")
        .is_none());
    state.set_serving_checked(&address, false).await.unwrap();
    drop(state);

    source.attempts.lock().unwrap().clear();
    source.online.store(true, Ordering::SeqCst);
    let restored = AppState::with_data_dir("test", dir.path());
    assert_eq!(restored.restore_xites().await, 1);
    restored.set_edx_fetcher(source.clone()).await;
    let mut schedule = HashMap::new();
    restored.optional_retry_tick(&mut schedule).await;
    assert_eq!(restored.pending_optional_downloads(&address).await, [FIRST]);
    assert!(source.attempts.lock().unwrap().is_empty());
    restored.set_serving_checked(&address, true).await.unwrap();
    restored.optional_retry_tick(&mut schedule).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !restored
            .pending_optional_downloads(&address)
            .await
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("selected file completes after unpausing");
    assert_eq!(source.attempts.lock().unwrap().as_slice(), [FIRST]);
    assert_eq!(source.storage.read(FIRST).unwrap(), FIRST.as_bytes());
    drop(restored);
    let restarted = AppState::with_data_dir("test", dir.path());
    assert_eq!(restarted.restore_xites().await, 1);
    assert!(restarted
        .pending_optional_downloads(&address)
        .await
        .is_empty());
}

#[tokio::test]
async fn cancel_and_disabling_optional_downloads_interrupt_an_active_request() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (address, source) = install_xite(&state).await;
    for disable in [false, true] {
        source.attempts.lock().unwrap().clear();
        let download = state.request_optional_file(&address, FIRST);
        tokio::pin!(download);
        tokio::select! {
            result = &mut download => panic!("expected a pending download, got {result:?}"),
            _ = wait_for_attempt(&source) => {}
        }
        if disable {
            assert!(state.set_download_optional(&address, false, false).await);
        } else {
            assert!(state
                .cancel_optional_download(&address, FIRST)
                .await
                .unwrap());
        }
        let result = tokio::time::timeout(Duration::from_millis(500), download)
            .await
            .unwrap();
        assert!(result.unwrap_err().contains("cancelled"));
        assert!(state.pending_optional_downloads(&address).await.is_empty());
        assert!(state.file_need_locks.lock().unwrap().is_empty());
    }
    assert!(!source.storage.exists(FIRST));
}

#[tokio::test]
async fn public_gateway_and_replaced_objects_cannot_start_personal_downloads() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (address, source) = install_xite(&state).await;
    state.config_set("ui_restrict", json!(true)).await;
    disconnect(&state, &address, &source, FIRST).await;
    assert!(state.pending_optional_downloads(&address).await.is_empty());
    state.config_set("ui_restrict", json!(false)).await;
    // The owner replaced a previously selected object at the same path.
    state
        .change_xite_settings_if(&address, |x| {
            x.requested_optional
                .insert(FIRST.into(), epix_blob::ObjId::of(b"old").to_string());
            true
        })
        .await
        .unwrap();
    source.attempts.lock().unwrap().clear();
    source.online.store(true, Ordering::SeqCst);
    state.optional_retry_tick(&mut HashMap::new()).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !state.pending_optional_downloads(&address).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("obsolete selection should be cleared");
    assert!(source.attempts.lock().unwrap().is_empty());
}

#[test]
fn queue_only_whole_file_user_navigations() {
    use axum::http::{HeaderMap, Method};
    let mut headers = HeaderMap::new();
    headers.insert("sec-fetch-mode", "navigate".parse().unwrap());
    headers.insert("sec-fetch-dest", "iframe".parse().unwrap());
    assert!(!crate::selected_file_navigation(&Method::GET, &headers));
    headers.insert("sec-fetch-user", "?1".parse().unwrap());
    assert!(crate::selected_file_navigation(&Method::GET, &headers));
    assert!(!crate::selected_file_navigation(&Method::HEAD, &headers));
    headers.insert("range", "bytes=0-99".parse().unwrap());
    assert!(!crate::selected_file_navigation(&Method::GET, &headers));
}

#[tokio::test]
async fn a_slow_transfer_does_not_hold_up_a_later_selection() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (address, source) = install_xite(&state).await;
    disconnect(&state, &address, &source, FIRST).await;
    source.attempts.lock().unwrap().clear();
    source.stall_first.store(true, Ordering::SeqCst);
    let mut schedule = HashMap::new();
    state.optional_retry_tick(&mut schedule).await;
    wait_for_attempt(&source).await;
    disconnect(&state, &address, &source, SECOND).await;
    source.attempts.lock().unwrap().clear();
    source.online.store(true, Ordering::SeqCst);
    state.optional_retry_tick(&mut schedule).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.pending_optional_downloads(&address).await != [FIRST] {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("second file must finish while the first is stalled");
    assert_eq!(source.attempts.lock().unwrap().as_slice(), [SECOND]);
    assert_eq!(source.storage.read(SECOND).unwrap(), SECOND.as_bytes());
    assert!(state
        .cancel_optional_download(&address, FIRST)
        .await
        .unwrap());
    tokio::time::timeout(Duration::from_secs(1), async {
        while !state.file_need_locks.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancellation must stop the background transfer");
}
