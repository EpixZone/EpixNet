//! Sidebar commands against real EDX peers, signed manifests and temporary
//! storage. No command responses or download results are substituted.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use epix_blob::ObjId;
use epix_core::PeerAddr;
use epix_protocol::PeerServer;
use epix_runtime::edx::{edx_hook, enable_serving, ControlHandles};
use epix_transport::TcpTransport;
use epix_ui::{AppState, CommandRegistry, WsSession, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use tokio::{
    net::TcpListener,
    task::JoinHandle,
    time::{sleep, timeout},
};

const KEY: &str = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";

struct Node {
    state: Arc<AppState>,
    storage: XiteStorage,
    address: String,
    endpoint: SocketAddr,
    server: JoinHandle<std::io::Result<()>>,
    _data: tempfile::TempDir,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Node {
    async fn start(content: &Value, files: &[(&str, &[u8])]) -> Self {
        let address = content["address"].as_str().unwrap().to_owned();
        let data = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(data.path().join("data").join(&address));
        storage
            .write("content.json", &serde_json::to_vec(content).unwrap())
            .unwrap();
        for (path, bytes) in files {
            storage.write(path, bytes).unwrap();
        }
        let state = AppState::with_data_dir("sidebar-network-test", data.path());
        state
            .add_xite(
                &address,
                XiteEntry {
                    storage: storage.clone(),
                    content: Some(content.clone()),
                },
            )
            .await;
        assert!(state.load_content_from_disk(&address).await);
        assert!(state.xite_info(&address).await["settings"]["downloaded"].is_number());
        Self::serve(state, data, address, storage).await
    }

    async fn serve(
        state: Arc<AppState>,
        data: tempfile::TempDir,
        address: String,
        storage: XiteStorage,
    ) -> Self {
        state.set_transport(Arc::new(TcpTransport)).await;
        let identity = epix_crypt::new_seed();
        let store = enable_serving(&state, data.path(), identity.clone(), None)
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let peer = PeerServer::new(edx_hook(
            state.clone(),
            store,
            identity,
            None,
            ControlHandles::detached(),
            false,
            None,
        ));
        let server = tokio::spawn(peer.serve(listener));
        Self {
            state,
            storage,
            address,
            endpoint,
            server,
            _data: data,
        }
    }

    async fn command(&self, name: &str, params: Value) -> Value {
        timeout(
            Duration::from_secs(30),
            CommandRegistry::with_defaults().dispatch(
                &WsSession::new_wrapper(self.state.clone(), Some(self.address.clone())),
                name,
                &params,
                1_000_001,
            ),
        )
        .await
        .expect("command completed")
        .unwrap_or_else(|error| panic!("{name}: {error}"))
    }

    async fn connect_to(&self, other: &Node) {
        self.state
            .add_peers(&self.address, [PeerAddr::Ip(other.endpoint)])
            .await;
    }
}

fn manifest(modified: u64, title: &str, optional: Value) -> Value {
    let mut value = json!({"address": epix_crypt::privatekey_to_address(KEY).unwrap(),
        "modified": modified, "title": title, "files": {}, "files_optional": optional});
    epix_content::sign(&mut value, KEY).unwrap();
    value
}

fn file_info(bytes: &[u8]) -> Value {
    json!({"size": bytes.len(), "sha512": XiteStorage::hash_bytes(bytes), "b3": ObjId::of(bytes).to_string()})
}

async fn wait_for_file(node: &Node, path: &str, expected: &[u8]) {
    timeout(Duration::from_secs(30), async {
        loop {
            if node.storage.read(path).ok().as_deref() == Some(expected) {
                return;
            }
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{path} did not arrive from the real peer"));
}

async fn wait_for_title(node: &Node, title: &str) -> Value {
    timeout(Duration::from_secs(15), async {
        loop {
            let content: Value =
                serde_json::from_slice(&node.storage.read("content.json").unwrap()).unwrap();
            if content["title"] == title {
                return content;
            }
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("published title {title:?} was not committed by the receiver"))
}

#[tokio::test]
async fn sidebar_publish_only_and_sign_publish_reach_a_real_peer() {
    let old = manifest(100, "Before", json!({}));
    let new = manifest(200, "Published", json!({}));
    let receiver = Node::start(&old, &[]).await;
    let sender = Node::start(&new, &[]).await;
    sender.connect_to(&receiver).await;

    assert_eq!(
        sender
            .command(
                "sitePublish",
                json!({"inner_path":"content.json","sign":false})
            )
            .await,
        "ok"
    );
    // The caller must not see success while the peer is still staging.
    let received: Value = serde_json::from_slice(&receiver.storage.read("content.json").unwrap()).unwrap();
    assert_eq!(received["title"], "Published");
    assert!(epix_content::verify_signer(&received, &sender.address));

    let mut edited = new;
    edited["title"] = json!("Signed and delivered");
    sender
        .storage
        .write("content.json", &serde_json::to_vec(&edited).unwrap())
        .unwrap();
    assert!(!epix_content::verify_signer(&edited, &sender.address));
    assert_eq!(
        sender
            .command(
                "sitePublish",
                json!({"inner_path":"content.json", "sign":true,
        "privatekey":KEY, "update_changed_files":true})
            )
            .await,
        "ok"
    );
    let received = wait_for_title(&receiver, "Signed and delivered").await;
    assert_eq!(received["title"], "Signed and delivered");
    assert!(epix_content::verify_signer(&received, &sender.address));
}

#[tokio::test]
async fn directory_developer_delivers_signed_html_to_the_owner_over_edx() {
    const ROOT: &str = "content.json";
    const CHILD: &str = "web/content.json";
    const FILE: &str = "web/pages/demo.html";
    const HTML: &[u8] = b"<p>Published over EDX by a directory developer</p>";

    let data = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("directory-owner", data.path());
    let address = state.create_xite().await.unwrap().0;
    let storage = XiteStorage::new(state.xite_dir(&address).unwrap());
    let owner = Node::serve(state, data, address, storage).await;

    // Bootstrap only the original public Xite. The grant and both child
    // editions must cross the loopback connection between separate profiles.
    let initial = serde_json::from_slice(&owner.storage.read(ROOT).unwrap()).unwrap();
    let index = owner.storage.read("index.html").unwrap();
    let developer = Node::start(&initial, &[("index.html", &index)]).await;
    owner.connect_to(&developer).await;
    developer.connect_to(&owner).await;
    let profile = developer.command("siteDirectoryList", json!({})).await;
    assert_eq!(profile["can_manage"], false);
    let active = owner.command("siteDirectoryList", json!({})).await;
    let granted = owner
        .command(
            "siteDirectoryChange",
            json!({
                "action":"grant", "directory":"web",
                "public_key":profile["public_key"], "revision":active["revision"]
            }),
        )
        .await;
    assert_eq!(granted["initial_path"], CHILD);
    for path in [ROOT, CHILD] {
        assert_eq!(
            owner
                .command("sitePublish", json!({"inner_path":path, "sign":false}))
                .await,
            "ok"
        );
        wait_for_file(&developer, path, &owner.storage.read(path).unwrap()).await;
    }

    let access = developer.command("siteDirectoryList", json!({})).await;
    assert_eq!(access["revision"], granted["revision"]);
    assert_eq!(access["directories"][0]["can_sign"], true);
    assert!(developer
        .state
        .xite_privatekey(&owner.address)
        .await
        .is_none());
    let granted_root = owner.storage.read(ROOT).unwrap();
    assert!(!owner.storage.exists(FILE));
    developer.storage.write(FILE, HTML).unwrap();
    assert_eq!(
        developer
            .command(
                "siteDirectorySign",
                json!({
                    "directory":"web", "revision":access["revision"]
                })
            )
            .await,
        "ok"
    );
    let signed = developer.storage.read(CHILD).unwrap();
    let child: Value = serde_json::from_slice(&signed).unwrap();
    let fingerprint = profile["fingerprint"].as_str().unwrap();
    assert!(child["signs"][fingerprint]
        .as_str()
        .unwrap()
        .starts_with("ml-dsa-65-v1:"));
    assert_eq!(
        developer
            .command("sitePublish", json!({"inner_path":CHILD, "sign":false}))
            .await,
        "ok"
    );
    // An acknowledgement alone is insufficient. Check both the committed
    // signature and the verified file pulled from the publisher's store.
    wait_for_file(&owner, CHILD, &signed).await;
    wait_for_file(&owner, FILE, HTML).await;
    assert_eq!(owner.storage.read(ROOT).unwrap(), granted_root);
    assert_eq!(developer.storage.read(ROOT).unwrap(), granted_root);

    // A peer still holding the old child must accept and enforce a newer
    // owner root even though that root invalidates the cached signature.
    let revoked = owner
        .command(
            "siteDirectoryChange",
            json!({
                "action":"revoke", "directory":"web",
                "fingerprint":fingerprint, "revision":granted["revision"]
            }),
        )
        .await;
    owner
        .command("sitePublish", json!({"inner_path":ROOT, "sign":false}))
        .await;
    wait_for_file(&developer, ROOT, &owner.storage.read(ROOT).unwrap()).await;
    let after = developer.command("siteDirectoryList", json!({})).await;
    assert_eq!(after["revision"], revoked["revision"]);
    assert_eq!(after["directories"][0]["can_sign"], false);
    assert!(developer
        .state
        .publish(&owner.address, CHILD, None, false)
        .await
        .is_err());
}

#[tokio::test]
async fn queued_sidebar_publish_reaches_a_late_peer_without_a_second_command() {
    let receiver = Node::start(&manifest(100, "Before", json!({})), &[]).await;
    let sender = Node::start(&manifest(200, "Queued", json!({})), &[]).await;
    let signed = sender.storage.read("content.json").unwrap();
    let queued = sender
        .command("sitePublish", json!({"sign":false, "publish_status":true}))
        .await;
    assert_eq!(queued["queued"], true);
    assert_eq!(queued["published"], false);
    assert_eq!(queued["sha512"], XiteStorage::hash_bytes(&signed));
    assert_eq!(sender.state.xite_info(&sender.address).await["publish_pending"], true);

    let worker = tokio::spawn(sender.state.clone().publish_retry_loop());
    sender.connect_to(&receiver).await;
    timeout(Duration::from_secs(12), async {
        while sender.state.xite_info(&sender.address).await["publish_pending"] == true {
            sleep(Duration::from_millis(40)).await;
        }
    }).await.expect("peer discovery did not wake publication");
    worker.abort();
    assert_eq!(receiver.storage.read("content.json").unwrap(), signed);
    assert_eq!(sender.storage.read("content.json").unwrap(), signed);
}

#[tokio::test]
async fn sidebar_zero_peer_publish_reports_failure_without_success() {
    let node = Node::start(&manifest(100, "No peers", json!({})), &[]).await;
    let mut events = node.state.subscribe_events();
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new_wrapper(node.state.clone(), Some(node.address.clone()));
    let error = registry.dispatch(&session, "sitePublish", &json!({"sign":false}), 1_000_001)
        .await.unwrap_err();
    assert!(error.contains("No peer confirmed"), "{error}");
    let receipt = node.command("sitePublish", json!({"sign":false, "publish_receipt":true})).await;
    assert_eq!(receipt["published"], false);
    assert_eq!(receipt["peers"], 0);
    let mut failed = false;
    while let Ok(event) = events.try_recv() {
        let value: Value = serde_json::from_str(&event.payload).unwrap();
        if value["cmd"] == "notification" {
            assert_ne!(value["params"][0], "done");
            failed |= value["params"][1]
                .as_str()
                .is_some_and(|text| text.contains("No peer confirmed"));
        }
    }
    assert!(
        failed,
        "zero acceptors produce the actual publish failure notification"
    );
}

#[tokio::test]
async fn sidebar_update_reports_completion_after_receiving_a_real_peer_manifest() {
    let old = manifest(100, "Before update", json!({}));
    let new = manifest(200, "Updated from a peer", json!({}));
    let seeder = Node::start(&new, &[]).await;
    let reader = Node::start(&old, &[]).await;
    reader.connect_to(&seeder).await;
    let mut events = reader.state.subscribe_events();
    assert_eq!(
        reader
            .command(
                "siteUpdate",
                json!({"update_request_id":"sidebar-network-update"})
            )
            .await,
        "Updated"
    );
    let outcome = timeout(Duration::from_secs(30), async {
        loop {
            let event = events.recv().await.unwrap();
            let value: Value = serde_json::from_str(&event.payload).unwrap();
            if value["cmd"] == "setSiteInfo"
                && value["params"]["event"][0] == "updated"
                && value["params"]["update_request_id"] == "sidebar-network-update"
            {
                return value["params"].clone();
            }
        }
    })
    .await
    .expect("actual update completion event");
    assert_ne!(outcome["content_updated"], false);
    assert_eq!(outcome["update_applied"], true);
    let received: Value =
        serde_json::from_slice(&reader.storage.read("content.json").unwrap()).unwrap();
    assert_eq!(received["title"], "Updated from a peer");
    assert!(epix_content::verify_signer(&received, &reader.address));
}

#[tokio::test]
async fn sidebar_optional_commands_fetch_real_bytes_and_enforce_the_per_xite_limit() {
    let small = b"optional file downloaded by the sidebar";
    let large = vec![b'L'; 2 * 1024 * 1024];
    let content = manifest(
        200,
        "Optional downloads",
        json!({
            "small.txt": file_info(small), "large.bin": file_info(&large)
        }),
    );
    let seeder = Node::start(&content, &[("small.txt", small), ("large.bin", &large)]).await;
    let reader = Node::start(&content, &[]).await;
    reader.connect_to(&seeder).await;
    assert_eq!(
        reader
            .command("siteSetDownloadoptional", json!([false]))
            .await,
        "ok"
    );
    assert_eq!(
        reader
            .command("siteSetAutodownloadBigfileLimit", json!({"limit":1}))
            .await,
        "ok"
    );
    let mut events = reader.state.subscribe_events();
    let started = reader
        .command("siteDownloadOptionalPrevious", json!({}))
        .await;
    assert_eq!(started["status"], "started");
    assert_eq!(
        started["files"], 1,
        "large file is excluded from the one-shot plan"
    );
    wait_for_file(&reader, "small.txt", small).await;
    timeout(Duration::from_secs(5), async {
        loop {
            let event = events.recv().await.unwrap();
            let value: Value = serde_json::from_str(&event.payload).unwrap();
            if value["cmd"] == "notification"
                && value["params"][1]
                    .as_str()
                    .is_some_and(|text| text.contains("Optional download finished"))
            {
                break;
            }
        }
    })
    .await
    .expect("real completion notification, not an enqueue acknowledgement");
    assert!(reader.storage.read("large.bin").is_err());
    let settings = reader.state.xite_info(&reader.address).await["settings"].clone();
    assert_eq!(
        settings["download_optional"], false,
        "one-shot does not enable on-demand"
    );
    assert_eq!(
        settings["autodownloadoptional"], false,
        "one-shot does not enable bulk policy"
    );
    assert_eq!(
        reader
            .command("siteDownloadOptionalPrevious", json!({}))
            .await["status"],
        "complete"
    );

    assert_eq!(
        reader
            .command("siteSetAutodownloadBigfileLimit", json!({"limit":0}))
            .await,
        "ok"
    );
    assert_eq!(
        reader
            .command("siteSetAutodownloadoptional", json!([true]))
            .await,
        "ok"
    );
    wait_for_file(&reader, "large.bin", &large).await;
    let settings = reader.state.xite_info(&reader.address).await["settings"].clone();
    assert_eq!(settings["download_optional"], true);
    assert_eq!(settings["autodownloadoptional"], true);
    assert_eq!(
        reader
            .command("siteSetDownloadoptional", json!([false]))
            .await,
        "ok"
    );
    let settings = reader.state.xite_info(&reader.address).await["settings"].clone();
    assert_eq!(settings["download_optional"], false);
    assert_eq!(settings["autodownloadoptional"], false);
}
