use super::{edx_hook, enable_serving, AppState, ControlHandles, PeerAddr};
use epix_protocol::PeerServer;
use epix_transport::{PeerStream, TcpTransport, Transport};
use epix_ui::state::XiteEntry;
use epix_xite::XiteStorage;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// Test lookup without adding a local copy of the target. Discovery hints
// can name public peers, never loopback services. The test transport maps
// the sole public-shaped address onto the same real local EDX listener.
struct Lookup(PeerAddr);

#[async_trait::async_trait]
impl epix_ui::PeerFinder for Lookup {
    async fn find(&self, _: &str) -> Vec<PeerAddr> {
        vec![self.0.clone(), PeerAddr::parse("192.0.2.1:3400").unwrap()]
    }
}

#[async_trait::async_trait]
impl Transport for Lookup {
    fn scheme(&self) -> &'static str {
        "tcp"
    }
    async fn dial(&self, addr: &PeerAddr) -> epix_core::Result<PeerStream> {
        assert_eq!(addr, &PeerAddr::parse("192.0.2.1:3400").unwrap());
        TcpTransport.dial(&self.0).await
    }
}

#[tokio::test]
async fn evx_ping_reaches_only_an_active_clones_owner_over_edx() {
    let root = tempfile::tempdir().unwrap();
    let host = AppState::with_data_dir("owner", root.path());
    let (template, _) = host.create_xite().await.unwrap();
    let address = host.clone_xite(&template, "", None).await.unwrap();
    let key = epix_crypt::new_seed();
    let store = enable_serving(&host, root.path(), key.clone(), None)
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = PeerAddr::Ip(listener.local_addr().unwrap());
    let server = PeerServer::new(edx_hook(
        host.clone(),
        store,
        key,
        None,
        ControlHandles::detached(),
        false,
        None,
    ));
    let task = tokio::spawn(async move { server.serve(listener).await });

    let other = tempfile::tempdir().unwrap();
    let client = AppState::with_data_dir("caller", other.path());
    enable_serving(&client, other.path(), epix_crypt::new_seed(), None)
        .await
        .unwrap();
    client.set_transport(Arc::new(TcpTransport)).await;
    for target in [&template, &address] {
        let storage = XiteStorage::new(other.path().join("data").join(target));
        client
            .add_xite(
                target,
                XiteEntry {
                    storage,
                    content: None,
                },
            )
            .await;
        client.add_peers(target, [peer.clone()]).await;
    }

    assert!(client.ping_evx_host(&address).await.is_err());
    let allowed = Arc::new(AtomicBool::new(true));
    let active = allowed.clone();
    let clone = address.clone();
    host.set_evx_ping_responder(move |target| target == clone && active.load(Ordering::SeqCst));
    assert!(client.ping_evx_host(&template).await.is_err());
    let elapsed = client.ping_evx_host(&address).await.unwrap();
    assert!(!elapsed.is_zero());
    client.ping_evx_host(&address).await.unwrap();
    // Once the target's signed root has been accepted, even a valid
    // response by the same classical owner must have its pinned PQ key.
    let pinned_root = |seed: &[u8; 32]| {
        serde_json::json!({
            "address": address, "inner_path": "content.json",
            "epix_publisher": {"v": 1, "ml_dsa_65": epix_crypt::hybrid::public_key(seed)}
        })
    };
    let expected = host
        .derive_consumer_seed("epix/publisher/ml-dsa-65/v1", &address)
        .await;
    client
        .update_content(&address, Some(pinned_root(&[9; 32])))
        .await;
    assert!(client.ping_evx_host(&address).await.is_err());
    client
        .update_content(&address, Some(pinned_root(&expected)))
        .await;
    client.ping_evx_host(&address).await.unwrap();
    let third = tempfile::tempdir().unwrap();
    let stranger = AppState::with_data_dir("discovery", third.path());
    enable_serving(&stranger, third.path(), epix_crypt::new_seed(), None)
        .await
        .unwrap();
    let lookup = Arc::new(Lookup(peer));
    stranger.set_peer_finder(lookup.clone()).await;
    stranger.set_transport(lookup).await;
    stranger.ping_evx_host(&address).await.unwrap();
    assert!(!stranger.has_xite(&address).await);
    // Discovering a peer by address must still enforce an enrolled root
    // registered only under a human-readable alias.
    let alias = "ping-test.epix";
    stranger.add_xite(alias, XiteEntry {
        storage: XiteStorage::new(third.path().join("data").join(alias)),
        content: Some(pinned_root(&[9; 32])),
    }).await;
    assert!(stranger.ping_evx_host(&address).await.is_err());
    stranger.update_content(alias, Some(pinned_root(&expected))).await;
    stranger.ping_evx_host(&address).await.unwrap();
    // A fresh check on the same multiplexed session must see revocation.
    allowed.store(false, Ordering::SeqCst);
    assert!(client.ping_evx_host(&address).await.is_err());
    allowed.store(true, Ordering::SeqCst);
    host.set_plugin_enabled("Evx", false).await;
    assert!(client.ping_evx_host(&address).await.is_err());
    host.set_plugin_enabled("Evx", true).await;
    assert!(host.set_serving(&address, false).await);
    assert!(client.ping_evx_host(&address).await.is_err());
    task.abort();
    let _ = task.await;
}
