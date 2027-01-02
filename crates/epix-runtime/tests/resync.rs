//! The node runtime picks up a published update over EDX: a seeder serves a
//! newer content.json (GetSigned) plus a `b3` file, and the re-sync loop
//! verifies and fetches it over the verified-streaming path.

use std::sync::Arc;
use std::time::Duration;

use epix_blob::store::Store;
use epix_blob::ObjId;
use epix_core::PeerAddr;
use epix_protocol::PeerServer;
use epix_runtime::edx::edx_hook;
use epix_runtime::{NodeRuntime, RuntimeConfig};
use epix_transport::TcpTransport;
use epix_ui::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

/// A signed content.json for `address` at `modified`, listing `files`.
fn signed_content(priv_hex: &str, address: &str, modified: f64, files: Value) -> Vec<u8> {
    let mut content = json!({ "address": address, "modified": modified, "files": files });
    epix_content::sign(&mut content, priv_hex).unwrap();
    serde_json::to_vec(&content).unwrap()
}

/// Stand up an EDX seeder serving `content.json` (+ the files it declares) for
/// `address`, from `src` storage. Returns its listening address.
async fn spawn_edx_seeder(address: &str, src: XiteStorage) -> (std::net::SocketAddr, tempfile::TempDir) {
    let state = AppState::new("source");
    let store_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(store_dir.path()).unwrap());
    state.set_edx_store(store.clone()).await.unwrap();
    state.add_xite(address, XiteEntry { storage: src, content: None }).await;
    assert!(state.load_content_from_disk(address).await, "load registers files into the EDX store");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = PeerServer::new(edx_hook(
        state,
        store,
        epix_crypt::new_seed(),
        None,
        epix_runtime::edx::ControlHandles::detached(),
        false,
        None,
    ));
    tokio::spawn(server.serve(listener));
    (addr, store_dir)
}

/// Only transport routing is simulated. Each endpoint has a separate
/// loopback server, authenticated identity and signed Xite manifest.
#[tokio::test]
async fn a_full_tor_pool_can_still_verify_eight_i2p_hosts() {
    use epix_transport::{PeerStream, Transport};
    use std::collections::HashMap;

    #[derive(Default)]
    struct TestRouter(HashMap<PeerAddr, std::net::SocketAddr>);

    #[async_trait::async_trait]
    impl Transport for TestRouter {
        fn scheme(&self) -> &'static str { "loopback" }
        async fn dial(&self, peer: &PeerAddr) -> epix_core::Result<PeerStream> {
            TcpTransport.dial(&PeerAddr::Ip(self.0[peer])).await
        }
    }

    async fn expect_hosts(client: &AppState, address: &str, tor: usize, i2p: usize) {
        // The production monitor publishes asynchronously after verifying
        // the served roots against the local signed manifest.
        let mut events = client.subscribe_events();
        timeout(Duration::from_secs(10), async {
            loop {
                let hosts = &client.sidebar_details(address).await["connected_by_network"];
                if hosts["onion"] == tor && hosts["i2p"] == i2p {
                    assert_eq!(client.xite_info(address).await["connected_peers"], tor + i2p);
                    return;
                }
                events.recv().await.unwrap();
            }
        }).await.unwrap_or_else(|_| panic!("expected {tor} onion hosts and {i2p} I2P hosts"));
    }

    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let manifest = signed_content(&key, &address, 100.0, json!({}));
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path().join("data").join(&address));
    storage.write("content.json", &manifest).unwrap();
    let client = AppState::with_data_dir("reader", dir.path());
    client.add_xite(&address, XiteEntry {
        storage: storage.clone(),
        content: None,
    }).await;
    epix_runtime::edx::enable_serving(&client, dir.path(), epix_crypt::new_seed(), None)
        .await.unwrap();
    assert!(client.load_content_from_disk(&address).await);
    let stop = Arc::new(tokio::sync::Notify::new());
    let monitor = tokio::spawn(client.clone().monitor_live_peers(stop.clone()));

    let mut stores = Vec::new();
    let mut tor = TestRouter::default();
    let mut i2p = TestRouter::default();
    for id in 0..8 {
        let (addr, store) = spawn_edx_seeder(&address, storage.clone()).await;
        stores.push(store);
        tor.0.insert(PeerAddr::Onion { host: format!("test{id}"), port: 26552 }, addr);
        let (addr, store) = spawn_edx_seeder(&address, storage.clone()).await;
        stores.push(store);
        i2p.0.insert(PeerAddr::I2p { dest: format!("test{id}.b32"), port: 0 }, addr);
    }
    client.add_peers(&address, tor.0.keys().chain(i2p.0.keys()).cloned()).await;
    client.set_transport(Arc::new(tor)).await;
    client.set_tor_status(true, "OK").await;
    assert!(!client.resync_xite(&address).await.unwrap());
    expect_hosts(&client, &address, 8, 0).await;

    client.set_i2p_transport(Arc::new(i2p)).await;
    client.set_i2p_status(json!({"phase": "Ready"})).await;
    assert!(!client.resync_xite(&address).await.unwrap());
    expect_hosts(&client, &address, 8, 8).await;

    client.config_set("peer_limit", json!("2")).await;
    expect_hosts(&client, &address, 2, 2).await;
    stop.notify_one();
    monitor.await.unwrap();
}

#[tokio::test]
async fn runtime_resyncs_a_published_update() {
    let priv_hex = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
    let address = epix_crypt::privatekey_to_address(priv_hex).unwrap();

    // --- Source: newer content.json (modified 200) + a new `b3` file.
    let post = b"a freshly published post";
    let src_dir = tempfile::tempdir().unwrap();
    let src = XiteStorage::new(src_dir.path());
    src.write("post.txt", post).unwrap();
    let new_content = signed_content(
        priv_hex,
        &address,
        200.0,
        json!({ "post.txt": {
            "size": post.len(),
            "sha512": XiteStorage::hash_bytes(post),
            "b3": ObjId::of(post).to_string(),
        } }),
    );
    src.write("content.json", &new_content).unwrap();
    let (peer_addr, _seeder_store) = spawn_edx_seeder(&address, src).await;
    std::mem::forget(src_dir);

    // --- Client: older content.json (modified 100), file not present. A real
    // data dir so the runtime stands up the full EDX stack (store + fetcher).
    let cli_dir = tempfile::tempdir().unwrap();
    let cli_data = tempfile::tempdir().unwrap();
    let old: Value =
        serde_json::from_slice(&signed_content(priv_hex, &address, 100.0, json!({}))).unwrap();
    let state = AppState::with_data_dir("test", cli_data.path());
    state
        .add_xite(&address, XiteEntry { storage: XiteStorage::new(cli_dir.path()), content: Some(old) })
        .await;
    state.set_transport(Arc::new(TcpTransport)).await;
    state.add_peers(&address, [PeerAddr::Ip(peer_addr)]).await;

    // Runtime with a fast re-sync tick, no trackers.
    let mut runtime = NodeRuntime::with_config(
        state.clone(),
        vec![],
        RuntimeConfig {
            announce_interval: Duration::from_secs(3600),
            resync_interval: Duration::from_millis(100),
            chart_interval: Duration::from_secs(3600),
            connection_interval: Duration::from_secs(3600),
            // An ephemeral fileserver port so the runtime stands up the EDX
            // stack (store + fetcher); resync then fetches over it.
            fileserver_port: Some(0),
            #[cfg(feature = "tor")]
            tor_mode: epix_runtime::TorMode::Disable,
            offline: false,
            ..Default::default()
        },
    );
    // Collect the dashboard's event stream for the whole pass, so we can assert
    // the row pill's phases below. Drained in a task: the broadcast buffer is
    // small and the loop ticks every 100ms.
    let seen = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let mut events = state.subscribe_events();
    tokio::spawn({
        let seen = seen.clone();
        async move {
            while let Ok(ev) = events.recv().await {
                if let Ok(v) = serde_json::from_str::<Value>(&ev.payload) {
                    if v["cmd"] == "setSiteInfo" {
                        seen.lock().unwrap().push(v["params"].clone());
                    }
                }
            }
        }
    });

    runtime.start().await.unwrap();

    // The loop should fetch the newer content.json over EDX, verify it, and
    // download the file. Wait for both the applied content and the file.
    let post_path = cli_dir.path().join("post.txt");
    timeout(Duration::from_secs(15), async {
        loop {
            let applied =
                state.xite_info(&address).await["content_updated"].as_f64() == Some(200.0);
            if applied && std::fs::read(&post_path).ok().as_deref() == Some(post.as_slice()) {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("runtime applied the update + fetched the file over EDX in time");

    assert_eq!(std::fs::read(&post_path).unwrap(), post);

    // Let the loop tick again with nothing left to fetch, so the assertions
    // below can compare an applying pass against a no-change one.
    let no_change = {
        let seen = seen.clone();
        timeout(Duration::from_secs(15), async move {
            loop {
                let found = seen
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|p| p["event"][0] == "updated" && p["update_applied"] == json!(false));
                if found {
                    return;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
    };
    no_change.expect("a later tick closed a pass that found nothing newer");

    runtime.shutdown().await;

    // The dashboard row's pill, as this pass drove it. A pass opens on the
    // quiet "checking" phase (we don't know anything is stale yet), escalates
    // to "updating" only once a peer actually answered with a newer
    // content.json, and closes by declaring whether anything landed. Every
    // step also carries `update_phase`, which is what lets a dashboard that
    // loads mid-pass render the same pill instead of a blank row.
    let seen = seen.lock().unwrap();
    let step = |event: &str| -> Option<Value> {
        seen.iter().find(|p| p["event"][0] == event).cloned()
    };

    let checking = step("checking").expect("pass announced the checking phase");
    assert_eq!(checking["update_phase"], "checking");

    let updating = step("updating").expect("a newer content.json escalated the pass to updating");
    assert_eq!(updating["update_phase"], "updating");

    // The closing event for the pass that actually applied the update.
    let applied = seen
        .iter()
        .find(|p| p["event"][0] == "updated" && p["update_applied"] == json!(true))
        .expect("the pass that landed the update reported it as applied");
    assert_eq!(applied["update_phase"], Value::Null, "phase clears before the outcome");
    assert_ne!(applied["content_updated"], json!(false), "not an error");

    // Later ticks re-check and find nothing: they must close as no-change, or
    // the row would flash a green "Updated!" every cycle forever.
    assert!(
        seen.iter().any(|p| p["event"][0] == "updated" && p["update_applied"] == json!(false)),
        "a pass with nothing newer closes without claiming an update"
    );
}

// Issue #565: a complete local snapshot must be checked promptly on startup,
// even without a recent propagation hint or a short periodic interval.
#[tokio::test]
async fn startup_resyncs_before_the_periodic_tick_without_a_publish_hint() {
    prompt_resync("startup").await;
}

#[tokio::test]
async fn new_peer_resyncs_after_startup_without_waiting_for_the_periodic_tick() {
    prompt_resync("new-peer").await;
}

/// A reader, eight authenticated old replicas and one independent source.
/// Only the outsider has the signed update. No manual sync or periodic tick.
#[tokio::test]
async fn eight_live_hosts_do_not_lock_out_a_new_source() {
    prompt_resync("full").await;
}

#[tokio::test]
async fn foreground_resyncs_a_completed_xite_on_the_same_network() {
    prompt_resync("foreground").await;
}

async fn prompt_resync(trigger: &str) {
    let private_key = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
    let address = epix_crypt::privatekey_to_address(private_key).unwrap();
    let source_data = tempfile::tempdir().unwrap();
    let source_store = tempfile::tempdir().unwrap();
    let source_storage = XiteStorage::new(source_data.path());
    let post = b"already published before the client starts";
    source_storage.write("post.txt", post).unwrap();
    let new_bytes = signed_content(
        private_key, &address, 200.0,
        json!({"post.txt": {
            "size": post.len(),
            "sha512": XiteStorage::hash_bytes(post),
            "b3": ObjId::of(post).to_string(),
        }}),
    );
    let old_bytes = signed_content(private_key, &address, 100.0, json!({}));
    source_storage.write("content.json", if trigger == "foreground" { &old_bytes } else { &new_bytes }).unwrap();
    let source = AppState::new("source");
    let store = Arc::new(Store::open(source_store.path()).unwrap());
    source.set_edx_store(store.clone()).await.unwrap();
    source.add_xite(&address, XiteEntry {
        storage: source_storage.clone(),
        content: None,
    }).await;
    assert!(source.load_content_from_disk(&address).await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = PeerAddr::Ip(listener.local_addr().unwrap());
    let server = PeerServer::new(edx_hook(
        source.clone(), store, epix_crypt::new_seed(), None,
        epix_runtime::edx::ControlHandles::detached(), false, None,
    ));
    let server_task = tokio::spawn(server.serve(listener));

    let destination_data = tempfile::tempdir().unwrap();
    let destination_storage = XiteStorage::new(destination_data.path().join("data").join(&address));
    destination_storage.write("content.json", &old_bytes).unwrap();
    let destination = AppState::with_data_dir("destination", destination_data.path());
    destination.add_xite(&address, XiteEntry {
        storage: destination_storage.clone(),
        content: Some(serde_json::from_slice(&old_bytes).unwrap()),
    }).await;
    destination.set_transport(Arc::new(TcpTransport)).await;
    let mut incumbents = Vec::new();
    if trigger == "full" {
        for _ in 0..8 {
            let dir = tempfile::tempdir().unwrap();
            let storage = XiteStorage::new(dir.path());
            storage.write("content.json", &old_bytes).unwrap();
            let (addr, store) = spawn_edx_seeder(&address, storage).await;
            incumbents.push((PeerAddr::Ip(addr), dir, store));
        }
        destination.add_peers(&address, incumbents.iter().map(|s| s.0.clone())).await;
    } else if trigger != "new-peer" {
        destination.add_peers(&address, [peer.clone()]).await;
    }
    let mut events = destination.subscribe_events();
    let mut runtime = NodeRuntime::with_config(destination.clone(), vec![], RuntimeConfig {
        announce_interval: Duration::from_secs(3600),
        resync_interval: Duration::from_secs(3600),
        propagation_interval: Duration::from_secs(3600),
        chart_interval: Duration::from_secs(3600),
        connection_interval: Duration::from_secs(3600),
        fileserver_port: None,
        offline: false,
        #[cfg(feature = "tor")]
        tor_mode: epix_runtime::TorMode::Disable,
        ..Default::default()
    });
    runtime.start().await.unwrap();
    if trigger == "foreground" {
        let first_pass = timeout(Duration::from_secs(10), async {
            while let Ok(event) = events.recv().await {
                let message: Value = serde_json::from_str(&event.payload).unwrap();
                if message["params"]["event"][0] == "updated"
                    && message["params"]["update_applied"] == json!(false) { return true; }
            }
            false
        }).await;
        if !matches!(first_pass, Ok(true)) {
            runtime.shutdown().await;
            server_task.abort();
            let _ = server_task.await;
            panic!("foreground fixture must complete its initial no-change pass");
        }
        source_storage.write("content.json", &new_bytes).unwrap();
        source.add_xite(&address, XiteEntry {
            storage: source_storage.clone(),
            content: Some(serde_json::from_slice(&new_bytes).unwrap()),
        }).await;
        source.edx_register_xite(&address).await.unwrap();
        destination.network_changed().await;
    } else if trigger == "full" {
        timeout(Duration::from_secs(20), async {
            loop {
                let info = destination.xite_info(&address).await;
                if info["connected_peers"] == 8 && info["sync_status"] == "checked" {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        }).await.expect("all eight old replicas must first verify and fill the budget");
        assert_eq!(destination_storage.read("content.json").unwrap(), old_bytes);
        // Same delivery path as an independent tracker or DHT reply.
        destination.add_peers(&address, [peer]).await;
    } else if trigger == "new-peer" {
        // Startup has no peers and must leave the signed local copy alone.
        sleep(Duration::from_millis(200)).await;
        assert_eq!(destination_storage.read("content.json").unwrap(), old_bytes);
        destination.add_peers(&address, [peer]).await;
    }
    let updated = timeout(Duration::from_secs(10), async {
        loop {
            if trigger == "full" {
                let info = destination.xite_info(&address).await;
                assert!(info["connected_peers"].as_u64().unwrap() <= 8);
            }
            if destination.xite_info(&address).await["content_updated"] == json!(200.0)
                && destination_storage.read("post.txt").ok().as_deref() == Some(post.as_slice())
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    }).await;
    runtime.shutdown().await;
    server_task.abort();
    let _ = server_task.await;
    assert!(updated.is_ok(), "{trigger} must apply the verified root and file before the hourly tick");
}

/// No tracker, periodic update loop or publisher route on the reader. The
/// only way it can learn the new root is a push from the middle node.
#[tokio::test]
async fn a_restarted_seeder_serves_offline_then_relays_a_pulled_removal() {
    const FILE: &str = "sample.bin";
    const DATA: &[u8] = b"optional data held by the middle peer";
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let mut original = json!({
        "address": address, "modified": 100, "files": {},
        "files_optional": { (FILE): {
            "size": DATA.len(), "sha512": XiteStorage::hash_bytes(DATA),
            "b3": ObjId::of(DATA).to_string(),
        } }
    });
    epix_content::sign(&mut original, &key).unwrap();
    let old = serde_json::to_vec(&original).unwrap();
    let new = signed_content(&key, &address, 200.0, json!({}));

    let mut servers = tokio::task::JoinSet::new();
    let mut nodes = Vec::new();
    for name in ["relay", "reader"] {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path().join("data").join(&address));
        storage.write("content.json", &old).unwrap();
        if name == "relay" {
            storage.write(FILE, DATA).unwrap();
        }
        let state = AppState::with_data_dir(name, dir.path());
        state
            .add_xite(
                &address,
                XiteEntry {
                    storage: storage.clone(),
                    content: Some(original.clone()),
                },
            )
            .await;
        state.set_transport(Arc::new(TcpTransport)).await;
        let identity = epix_crypt::new_seed();
        let store = epix_runtime::edx::enable_serving(&state, dir.path(), identity.clone(), None)
            .await
            .unwrap();
        state.hold_cached_files_until_sync().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = PeerAddr::Ip(listener.local_addr().unwrap());
        let server = PeerServer::new(edx_hook(
            state.clone(),
            store,
            identity,
            None,
            epix_runtime::edx::ControlHandles::detached(),
            false,
            None,
        ));
        servers.spawn(server.serve(listener));
        nodes.push((state, peer, storage, dir));
    }
    let (relay, relay_addr, relay_files, _relay_dir) = nodes.remove(0);
    let (reader, reader_addr, reader_files, _reader_dir) = nodes.remove(0);
    assert!(relay.resync_xite(&address).await.is_err());
    reader.add_peers(&address, [relay_addr]).await;
    assert!(!reader.resync_xite(&address).await.unwrap());
    let fetched = reader
        .edx_fetch_range(&address, FILE, 0, DATA.len() as u64)
        .await;
    assert_eq!(fetched, Some(Ok(Some(DATA.to_vec()))));

    // Bring the owner online only now. One pull must be enough to advance
    // both replicas without any further request from the reader.
    let owner_dir = tempfile::tempdir().unwrap();
    let owner = XiteStorage::new(owner_dir.path());
    owner.write("content.json", &new).unwrap();
    let (owner_addr, _store) = spawn_edx_seeder(&address, owner).await;
    relay
        .add_peers(&address, [reader_addr, PeerAddr::Ip(owner_addr)])
        .await;
    assert!(relay.resync_xite(&address).await.unwrap());
    timeout(Duration::from_secs(10), async {
        while reader_files.read("content.json").unwrap() != new || relay_files.exists(FILE) {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("reader did not receive the committed update or the relay kept the old file");
    assert!(reader.edx_resolve(&address, FILE).await.is_none());
    assert!(relay.edx_resolve(&address, FILE).await.is_none());
    servers.shutdown().await;
}
