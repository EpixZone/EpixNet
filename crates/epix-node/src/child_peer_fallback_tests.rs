use crate::sync_included_content;
use epix_blob::{Ns, ObjId};
use epix_core::{Address, PeerAddr};
use epix_runtime::edx::{ensure_edx_serve, new_serve_cell, ControlHandles};
use epix_ui::{AppState, XiteEntry};
use epix_xite::{Xite, XiteStorage};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const COMPLETE_SIBLING: &str = "sibling/content.json";
const MANIFEST: &str = "section/content.json";
const FILE: &str = "section/data.json";
const PAYLOAD: &[u8] = br#"{"listings":["Test listing"]}"#;

struct Node {
    profile: tempfile::TempDir,
    state: Arc<AppState>,
    peer: PeerAddr,
    listener: JoinHandle<()>,
}

impl Node {
    async fn new() -> Self {
        let profile = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("child-peer-test", profile.path());
        state
            .set_transport(Arc::new(epix_transport::TcpTransport))
            .await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        state.set_fileserver_port(addr.port()).await;
        let cell = new_serve_cell(ControlHandles::detached());
        let serve = ensure_edx_serve(&cell, &state).await.unwrap();
        let accept = serve.clearnet_hook(None);
        let listener = tokio::spawn(async move {
            loop {
                let (stream, remote) = listener.accept().await.unwrap();
                tokio::spawn(accept(PeerAddr::Ip(remote), Box::pin(stream)));
            }
        });
        Self {
            profile,
            state,
            peer: PeerAddr::Ip(addr),
            listener,
        }
    }

    async fn install(&self, address: &str, root: &[u8], children: &[(&str, &[u8])]) -> XiteStorage {
        let storage = XiteStorage::new(self.profile.path().join("data").join(address));
        storage.write("content.json", root).unwrap();
        for (path, bytes) in children {
            storage.write(path, bytes).unwrap();
        }
        self.state
            .add_xite(
                address,
                XiteEntry {
                    storage: storage.clone(),
                    content: None,
                },
            )
            .await;
        assert!(self.state.load_content_from_disk(address).await);
        assert!(self.state.mark_downloaded(address).await);
        self.state.edx_register_xite(address).await.unwrap();
        storage
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn child_payload_uses_second_peer_in_same_sync_pass() {
    let reader = Node::new().await;
    let manifests = Node::new().await;
    let holder = Node::new().await;
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let author = epix_crypt::new_seed();
    let signer = epix_crypt::privatekey_to_address(&author).unwrap();
    let object = ObjId::of(PAYLOAD);

    let mut root = json!({
        "address": address, "inner_path": "content.json", "modified": 100, "files": {},
        "includes": {
            (MANIFEST): { "signers": [signer], "signers_required": 1 },
            (COMPLETE_SIBLING): { "signers": [signer], "signers_required": 1 }
        }
    });
    epix_content::sign(&mut root, &key).unwrap();
    let root = serde_json::to_vec(&root).unwrap();
    let mut child = json!({
        "address": address, "inner_path": MANIFEST, "modified": 101,
        "files": { "data.json": {
            "sha512": XiteStorage::hash_bytes(PAYLOAD), "b3": object.to_string(), "size": PAYLOAD.len()
        }}
    });
    epix_content::sign(&mut child, &author).unwrap();
    let child = serde_json::to_vec(&child).unwrap();
    // One sibling commits immediately. This keeps the normal fast path for a
    // productive manifest peer, even though that peer lacks the other file.
    let mut sibling = json!({
        "address": address, "inner_path": COMPLETE_SIBLING, "modified": 101, "files": {}
    });
    epix_content::sign(&mut sibling, &author).unwrap();
    let sibling = serde_json::to_vec(&sibling).unwrap();
    let destination = reader.install(&address, &root, &[]).await;
    manifests
        .install(
            &address,
            &root,
            &[(MANIFEST, &child), (COMPLETE_SIBLING, &sibling)],
        )
        .await;
    assert!(!manifests
        .state
        .edx_store()
        .await
        .unwrap()
        .is_complete(object)
        .unwrap());
    // A cache peer can serve the content-addressed object but cannot win the
    // listing race: the signed manifest exists only on the other provider.
    let cache = holder.state.edx_store().await.unwrap();
    assert!(cache.insert_bytes(object, Ns::Plain, PAYLOAD, 0).unwrap());
    assert!(holder
        .state
        .edx_verified_signed_list(&address, 0.0, 1 << 20)
        .await
        .is_empty());
    assert!(manifests
        .state
        .edx_verified_signed_list(&address, 0.0, 1 << 20)
        .await
        .iter()
        .any(|(path, _, _)| path == MANIFEST));
    let mut xite = Xite::new(
        Address::parse(address.clone()).unwrap(),
        destination.clone(),
    );
    assert!(xite.load_content().unwrap());
    let start = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(30),
        sync_included_content(
            &mut xite,
            &[manifests.peer.clone(), holder.peer.clone()],
            Some(&reader.state),
            &address,
            start,
        ),
    )
    .await
    .expect("the single user-content sync pass should finish");
    assert_eq!(destination.read(COMPLETE_SIBLING).unwrap(), sibling);
    assert!(
        destination.verify(FILE, &XiteStorage::hash_bytes(PAYLOAD)),
        "the sole holder must supply the signed payload during this pass"
    );
    assert_eq!(destination.read(MANIFEST).unwrap(), child);
    assert_eq!(destination.read(FILE).unwrap(), PAYLOAD);
}
