use super::{edx_hook, signed_limit, ControlHandles, RuntimeEdxFetcher, MAX_SIGNED_BYTES};
use epix_blob::{store::Store, ObjId};
use epix_core::PeerAddr;
use epix_edx::msg::COMMUNITY_INDEX_PATH;
use epix_transport::TcpTransport;
use epix_ui::{AppState, CommandRegistry, WsSession, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

struct Node {
    state: Arc<AppState>,
    peer: PeerAddr,
    listener: tokio::task::JoinHandle<()>,
    dir: tempfile::TempDir,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

impl Node {
    async fn start(name: &str, index: &str, root: &Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir(name, dir.path());
        state.config_set("log_level", json!("DEBUG")).await;
        let storage = XiteStorage::new(dir.path().join("data").join(index));
        storage
            .write("content.json", &serde_json::to_vec(root).unwrap())
            .unwrap();
        state
            .add_xite(
                index,
                XiteEntry {
                    storage,
                    content: Some(root.clone()),
                },
            )
            .await;
        let store = Arc::new(Store::open(dir.path().join("objects")).unwrap());
        let secret = epix_crypt::new_seed();
        // Match the daemon. A virtual index must work while the file
        // seeding guard is active and no snapshot is in the blob store.
        state.hold_cached_files_until_sync().await;
        state.set_edx_store(store.clone()).await.unwrap();
        state.set_transport(Arc::new(TcpTransport)).await;
        state
            .set_edx_fetcher(Arc::new(RuntimeEdxFetcher::new(
                state.clone(),
                secret.clone(),
                None,
            )))
            .await;
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = PeerAddr::Ip(socket.local_addr().unwrap());
        let service = epix_protocol::PeerServer::new(edx_hook(
            state.clone(),
            store,
            secret,
            None,
            ControlHandles::detached(),
            false,
            None,
        ));
        let listener = tokio::spawn(async move {
            let _ = service.serve(socket).await;
        });
        Self {
            state,
            peer,
            listener,
            dir,
        }
    }

    async fn select(&self, index: &str, name: &str) {
        let signer = self.state.test_support_link_identity(name).await;
        self.state
            .identity_select(index, Some(&signer))
            .await
            .unwrap();
    }

    async fn run(&self, index: &str, cmd: &str, args: Value) -> Value {
        let session = WsSession::new(self.state.clone(), Some(index.to_owned()));
        CommandRegistry::with_defaults()
            .dispatch(&session, cmd, &args, 1)
            .await
            .unwrap()
    }
}

fn fixture(item_listings: bool) -> (Value, String, String) {
    let private = epix_crypt::new_seed();
    let index = epix_crypt::privatekey_to_address(&private).unwrap();
    let target = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    let mut root = json!({"address":index,"modified":1,"files":{},
        "settings":{"communityIndex":{"version":1,"minimum":10,"percent":75,"submissions":"xid"}}});
    if item_listings {
        root["settings"]["communityIndex"]["itemListings"] = json!(true);
    }
    epix_content::sign(&mut root, &private).unwrap();
    (root, index, target)
}

#[tokio::test]
async fn community_listing_and_withdrawal_cross_real_edx_sessions() {
    assert_eq!(signed_limit(true, COMMUNITY_INDEX_PATH), MAX_SIGNED_BYTES);
    let (root, index, target) = fixture(false);
    let writer = Node::start("writer", &index, &root).await;
    let reader = Node::start("reader", &index, &root).await;
    writer.select(&index, "directorysender").await;
    let put = |value: Value| json!({"address":target,"slot":"listing","value":value});
    writer
        .run(
            &index,
            "communityIndexPut",
            put(json!({"name":"Directory example"})),
        )
        .await;

    let snapshot = writer.state.community_export(&index).await.unwrap();
    assert!(!writer.state.object_sharing_allowed(&ObjId::of(&snapshot)));
    assert_eq!(
        writer.state.edx_community_index(&index).await,
        Some(snapshot)
    );

    // The first list after discovery fetches the live snapshot without a
    // manifest change or signing access to the index owner's private key.
    reader.state.add_peers(&index, [writer.peer.clone()]).await;
    let view = reader.run(&index, "communityIndexList", json!({})).await;
    assert_eq!(view["entries"][0]["address"], target);

    // No further list command or periodic sync. The sender can only dial
    // out and the receiver has to pull the new snapshot on that same link.
    writer.listener.abort();
    writer.state.add_peers(&index, [reader.peer.clone()]).await;
    for revision in 1..=4 {
        writer
            .run(
                &index,
                "communityIndexPut",
                put(json!({"revision":revision})),
            )
            .await;
    }
    writer
        .run(&index, "communityIndexPut", put(Value::Null))
        .await;
    let withdrawn = writer.state.community_export(&index).await.unwrap();
    let text = std::str::from_utf8(&withdrawn).unwrap();
    assert!(!text.contains(&target) && !text.contains("Directory example"));
    let result = tokio::time::timeout(Duration::from_secs(15), async {
        while reader.state.community_export(&index).await.unwrap() != withdrawn {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    if result.is_err() {
        panic!(
            "EDX hint did not propagate withdrawal. Writer logs {}. Reader logs {}.",
            writer.state.console_log_read("").await,
            reader.state.console_log_read("").await
        );
    }
    assert!(!reader
        .dir
        .path()
        .join("data")
        .join(&index)
        .join(COMMUNITY_INDEX_PATH)
        .exists());
    reader.state.set_serving(&index, false).await;
    assert!(reader.state.edx_community_index(&index).await.is_none());
}

#[tokio::test]
async fn community_background_sweep_pulls_only_removal_proof_after_discovery() {
    let (root, index, target) = fixture(false);
    let reader = Node::start("reader", &index, &root).await;
    let first = reader.run(&index, "communityIndexList", json!({})).await;
    assert_eq!(first["entries"], json!([]));

    let writer = Node::start("writer", &index, &root).await;
    writer.select(&index, "directoryposter").await;
    let listing = json!({"address":target,"slot":"listing","value":{"name":"Removed listing"}});
    writer
        .run(&index, "communityIndexPut", listing.clone())
        .await;
    for n in 0..10 {
        writer.select(&index, &format!("edxvoter{n}")).await;
        writer
            .run(
                &index,
                "communityIndexVote",
                json!({"address":target,"reason":"abuse"}),
            )
            .await;
    }

    // This is the normal periodic sweep. No tab or index owner is running.
    reader.state.add_peers(&index, [writer.peer.clone()]).await;
    let generation = reader
        .state
        .xite_membership_generation(&index)
        .await
        .unwrap();
    let outcome = reader
        .state
        .resync_merge_files_for_registration(&index, generation)
        .await;
    assert_eq!(outcome, epix_ui::UpdateOutcome::Applied);
    let raw = reader.state.community_export(&index).await.unwrap();
    let text = std::str::from_utf8(&raw).unwrap();
    assert!(!text.contains(&target) && !text.contains("Removed listing"));
    let proof: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(proof["votes"].as_array().unwrap().len(), 10);
    assert_eq!(proof["entries"], json!([]));

    reader.select(&index, "directorylater").await;
    let session = WsSession::new(reader.state.clone(), Some(index));
    let result = CommandRegistry::with_defaults()
        .dispatch(&session, "communityIndexPut", &listing, 1)
        .await;
    assert!(result.is_err(), "a new peer re-added a blocked address");
}

#[tokio::test]
async fn community_item_removal_crosses_edx_without_publishing_item_metadata() {
    let (root, index, source) = fixture(false);
    let writer = Node::start("writer", &index, &root).await;
    let item_id = "4a3ddc10b52a3988c98f381cb05d1bf3";
    writer.select(&index, "edxitemauthor").await;
    writer
        .run(
            &index,
            "communityIndexPut",
            json!({"address":source,"slot":"listing","value":{"name":"Media collection"}}),
        )
        .await;
    writer
        .run(
            &index,
            "communityIndexPut",
            json!({"address":source,"slot":"note","value":{
                "url":format!("epix://{source}/?file={item_id}"), "title":"private example.mp4"
            }}),
        )
        .await;
    for n in 0..10 {
        writer.select(&index, &format!("edxitemvoter{n}")).await;
        writer
            .run(
                &index,
                "communityIndexVote",
                json!({"address":source,"itemId":item_id,"reason":"abuse"}),
            )
            .await;
    }

    // A new peer only needs the index. No copy of the source or its
    // catalog, item names or IDs is required to verify the decision.
    let reader = Node::start("reader", &index, &root).await;
    reader.state.add_peers(&index, [writer.peer.clone()]).await;
    let view = reader.run(&index, "communityIndexList", json!({})).await;
    assert_eq!(view["itemVotes"], true);
    assert_eq!(view["itemListings"], false);
    assert_eq!(view["entries"].as_array().unwrap().len(), 1);
    assert_eq!(view["entries"][0]["address"], source);
    let counts = view["counts"].as_object().unwrap();
    assert_eq!(counts.len(), 1);
    let (key, count) = counts.iter().next().unwrap();
    assert_eq!(key.len(), 64);
    assert_eq!(count["removed"], true);
    assert_eq!(count["remove"], 10);
    let raw = reader.state.community_export(&index).await.unwrap();
    let text = std::str::from_utf8(&raw).unwrap();
    for term in [item_id, "private example.mp4", "itemId", "itemVotes"] {
        assert!(!text.contains(term));
    }
    assert_eq!(raw, writer.state.community_export(&index).await.unwrap());
}

#[tokio::test]
async fn community_item_listings_only_replicate_live_siblings_after_removal() {
    let (root, index, source) = fixture(true);
    let writer = Node::start("writer", &index, &root).await;
    writer.select(&index, "edxlistingauthor").await;
    let removed = "episode-one.mp4";
    let visible = "episode-two.mp4";
    for (id, title) in [(removed, "Removed title"), (visible, "Live title")] {
        writer
            .run(
                &index,
                "communityIndexPut",
                json!({"address":source,"itemId":id,"slot":"listing","value":{"title":title}}),
            )
            .await;
    }
    for n in 0..10 {
        writer.select(&index, &format!("edxlistingvoter{n}")).await;
        writer
            .run(
                &index,
                "communityIndexVote",
                json!({"address":source,"itemId":removed,"reason":"abuse"}),
            )
            .await;
    }

    let reader = Node::start("reader", &index, &root).await;
    reader.state.add_peers(&index, [writer.peer.clone()]).await;
    let view = reader.run(&index, "communityIndexList", json!({})).await;
    assert_eq!(view["itemListings"], true);
    assert_eq!(view["itemVotes"], true);
    assert_eq!(view["entries"].as_array().unwrap().len(), 1);
    let entry = &view["entries"][0];
    assert_eq!(entry["address"], source);
    assert_eq!(entry["itemId"], visible);
    assert_eq!(entry["value"]["title"], "Live title");
    assert_eq!(entry["key"].as_str().unwrap().len(), 64);
    let raw = reader.state.community_export(&index).await.unwrap();
    let text = std::str::from_utf8(&raw).unwrap();
    assert!(text.contains(visible) && text.contains("Live title"));
    assert!(!text.contains(removed) && !text.contains("Removed title"));
    assert_eq!(raw, writer.state.community_export(&index).await.unwrap());
}
