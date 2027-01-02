use crate::{
    child_manifest_listing, merge_child_manifest_listing, sync_included_content,
    user_content_sources, ChildListProbes, CHILD_LIST_PROBES,
};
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

#[tokio::test]
async fn nearby_chat_combines_author_lists_after_a_base_only_reply_without_announcing() {
    let peers = vec![
        PeerAddr::Rns([1; 16]),
        PeerAddr::Rns([2; 16]),
        PeerAddr::Rns([3; 16]),
    ];
    let author_path = || {
        let author = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        format!("data/users/{author}/content.json")
    };
    let first = author_path();
    let second = author_path();
    let (sources, listing) = user_content_sources(
        peers.clone(),
        Vec::new(),
        |candidates| {
            assert_eq!(candidates, peers.as_slice());
            let mut probes = ChildListProbes::new();
            let [base, phone, other] = candidates else {
                unreachable!()
            };
            let base = base.clone();
            probes
                .spawn(async move { (base, Some(vec![("data/users/content.json".into(), 1.0)])) });
            for (peer, entries) in [
                (phone.clone(), vec![(first.clone(), 2.0)]),
                (
                    other.clone(),
                    vec![(first.clone(), 3.0), (second.clone(), 4.0)],
                ),
            ] {
                probes.spawn(async move {
                    tokio::task::yield_now().await;
                    (peer, Some(entries))
                });
            }
            probes
        },
        async { panic!("local chat must not wait on trackers") },
    )
    .await;
    let (single, entries) = listing.unwrap();
    assert_eq!(sources, peers);
    assert!(single.is_none(), "the manifest walk needs both sources");
    let mut paths = std::collections::HashMap::new();
    merge_child_manifest_listing(&mut paths, entries);
    assert_eq!(paths[&first], 3.0);
    assert_eq!(paths[&second], 4.0);
}

#[tokio::test]
async fn unrelated_nearby_peers_leave_room_for_regular_discovery() {
    let nearby = vec![PeerAddr::Rns([1; 16]), PeerAddr::Rns([2; 16])];
    let asked = std::cell::Cell::new(0);
    let (peers, listing) = user_content_sources(
        nearby.clone(),
        Vec::new(),
        |candidates| {
            asked.set(asked.get() + candidates.len());
            let mut probes = ChildListProbes::new();
            for peer in candidates.iter().cloned() {
                probes.spawn(async move {
                    let response = match &peer {
                        PeerAddr::Rns(hash) if hash[0] == 1 => None,
                        PeerAddr::Rns(_) => Some(Vec::new()),
                        _ => Some(vec![(MANIFEST.into(), 7.0)]),
                    };
                    (peer, response)
                });
            }
            probes
        },
        async {
            let mut found = nearby.clone();
            found.extend((1000..1010).map(|port| PeerAddr::Ip(([127, 0, 0, 1], port).into())));
            found
        },
    )
    .await;
    assert_eq!(asked.get(), CHILD_LIST_PROBES);
    assert!(peers.iter().all(|peer| !nearby.contains(peer)));
    assert_eq!(listing.unwrap().1, vec![(MANIFEST.into(), 7.0)]);
}

#[tokio::test]
async fn ordinary_child_discovery_keeps_its_existing_single_race() {
    let registry = vec![PeerAddr::Rns([1; 16])];
    let (sources, listing) = user_content_sources(
        Vec::new(),
        registry.clone(),
        |_| panic!("ordinary sync runs its own listing race"),
        async { panic!("already have a registered peer") },
    )
    .await;
    assert_eq!(sources, registry);
    assert!(listing.is_none());
}

#[tokio::test]
async fn ordinary_listing_collects_disjoint_children_after_a_root_only_answer() {
    let mut probes = ChildListProbes::new();
    probes.spawn(async {
        (
            PeerAddr::Rns([1; 16]),
            Some(vec![("content.json".into(), 1.0)]),
        )
    });
    for (id, entries) in [
        (
            2,
            vec![(MANIFEST.into(), 2.0), ("rules/content.json".into(), 1.0)],
        ),
        (
            3,
            vec![(MANIFEST.into(), 3.0), (COMPLETE_SIBLING.into(), 4.0)],
        ),
    ] {
        probes.spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            (PeerAddr::Rns([id; 16]), Some(entries))
        });
    }
    probes.spawn(std::future::pending());
    let (single, entries) =
        tokio::time::timeout(Duration::from_secs(2), child_manifest_listing(probes))
            .await
            .expect("a stalled peer must not consume the 20s dial budget");
    assert!(
        single.is_none(),
        "neither responder can supply all the children"
    );
    assert_eq!(entries.len(), 3);
    let entries: std::collections::HashMap<_, _> = entries.into_iter().collect();
    assert_eq!(entries[MANIFEST], 3.0);
    assert_eq!(entries[COMPLETE_SIBLING], 4.0);
    assert_eq!(entries["rules/content.json"], 1.0);
}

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

#[tokio::test]
async fn ordinary_sync_fetches_newest_signed_child_from_a_tracker_seed() {
    let reader = Node::new().await;
    let stale = Node::new().await;
    let current = Node::new().await;
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let sign = |mut content| {
        epix_content::sign(&mut content, &key).unwrap();
        serde_json::to_vec(&content).unwrap()
    };
    let root = sign(json!({
        "address": address, "inner_path": "content.json", "modified": 1, "files": {},
        "includes": { (MANIFEST): { "signers": [address], "signers_required": 1 } }
    }));
    let child = |modified| {
        sign(json!({
            "address": address, "inner_path": MANIFEST, "modified": modified, "files": {}
        }))
    };
    let old = child(2);
    let fresh = child(3);
    let storage = reader.install(&address, &root, &[(MANIFEST, &old)]).await;
    stale.install(&address, &root, &[(MANIFEST, &old)]).await;
    current
        .install(&address, &root, &[(MANIFEST, &fresh)])
        .await;
    reader.state.add_peers(&address, [stale.peer.clone()]).await;
    reader
        .state
        .set_extra_trackers(vec![epix_xite::Tracker::Epix(current.peer.clone())])
        .await;
    let peers = reader.state.update_candidate_peers(&address, 20).await;
    assert_eq!(peers, vec![stale.peer.clone(), current.peer.clone()]);
    // Collect real signed listings, returning the stale one first.
    let mut probes = ChildListProbes::new();
    for peer in peers.iter().cloned() {
        let list = crate::fetch_list_modified(&reader.state, &peer, &address).await;
        assert!(list
            .as_ref()
            .unwrap()
            .iter()
            .any(|(path, _)| path == MANIFEST));
        probes.spawn(async move { (peer, list) });
    }
    let listing = child_manifest_listing(probes).await;
    assert_eq!(listing.0.as_ref(), Some(&current.peer));
    let mut xite = Xite::new(Address::parse(address.clone()).unwrap(), storage.clone());
    assert!(xite.load_content().unwrap());
    tokio::time::timeout(
        Duration::from_secs(5),
        sync_included_content(
            &mut xite,
            &peers,
            Some(&reader.state),
            &address,
            Instant::now(),
            Some(listing),
        ),
    )
    .await
    .expect("one sync pass must fetch the signed child");
    assert_eq!(storage.read(MANIFEST).unwrap(), fresh);
}

#[tokio::test]
async fn optional_page_stays_remote_until_requested_then_streams_by_name() {
    use epix_ui::{CommandRegistry, WsSession};
    const MANIFEST: &str = "data/public/Films/content.json";
    const PATH: &str = "data/public/Films/Planet.mp4";
    let reader = Node::new().await;
    let source = Node::new().await;
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let sign = |mut content| {
        epix_content::sign(&mut content, &key).unwrap();
        epix_content::dumps_content(&content).into_bytes()
    };
    let movie = vec![b'a'; 3 * 1024 * 1024];
    let hash = XiteStorage::hash_bytes(&movie);
    let child = sign(json!({
        "address": address, "inner_path": MANIFEST, "modified": 2, "files": {},
        "optional": "^[^/]+$",
        "files_optional": { "Planet.mp4": {
            "size": movie.len(), "sha512": hash, "b3": ObjId::of(&movie).to_string()
        }}
    }));
    let root = sign(json!({
        "address": address, "inner_path": "content.json", "modified": 3, "files": {},
        "autodownloadoptional_default": false,
        "includes": { (MANIFEST): {
            "signers": [address], "signers_required": 1, "optional_page": true,
            "page_sha512": XiteStorage::hash_bytes(&child), "includes_allowed": false,
            "files_allowed": "^$", "files_allowed_optional": "^[^/]+$"
        }}
    }));
    let disk = reader.install(&address, &root, &[]).await;
    source.install(&address, &root, &[(MANIFEST, &child), (PATH, &movie)]).await;
    let peers = vec![source.peer.clone()];
    reader.state.add_peers(&address, peers.clone()).await;
    let mut xite = Xite::new(Address::parse(address.clone()).unwrap(), disk.clone());
    assert!(xite.load_content().unwrap());
    sync_included_content(
        &mut xite, &peers, Some(&reader.state), &address, Instant::now(), None,
    ).await;
    assert!(!disk.exists(MANIFEST));
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new(reader.state.clone(), Some(address.clone()));
    let page = json!({"inner_path": MANIFEST, "max_bytes": 8388608});
    assert!(reader.state.set_download_optional(&address, false, false).await);
    assert!(registry.dispatch(&session, "fileNeed", &page, 1).await.is_err());
    assert!(!disk.exists(MANIFEST));
    assert!(reader.state.set_download_optional(&address, true, false).await);
    registry.dispatch(&session, "fileNeed", &page, 1).await.unwrap();
    assert_eq!(disk.read(MANIFEST).unwrap(), child);
    assert!(!disk.exists(PATH));
    let range = json!({
        "inner_path": PATH, "offset": 2 * 1024 * 1024, "length": 3,
        "sha512": hash, "mirror": true
    });
    let bytes = registry.dispatch(&session, "fileReadRange", &range, 2).await.unwrap();
    assert_eq!(bytes, "YWFh");
    #[cfg(target_os = "linux")]
    {
        let visible = disk.root().join(PATH);
        assert!(epix_blob::partial::marked(&visible));
        let partial = std::fs::read(visible).unwrap();
        assert_eq!(partial.len(), movie.len());
        assert_eq!(partial[0], 0);
        assert_eq!(&partial[2097152..2097155], b"aaa");
        assert!(disk.read(PATH).is_err());
    }
    let target = json!({"inner_path": PATH});
    let info = registry.dispatch(&session, "optionalFileInfo", &target, 3).await.unwrap();
    assert_eq!(info["is_downloaded"], false);
    registry.dispatch(&session, "fileNeed", &target, 4).await.unwrap();
    assert_eq!(disk.read(PATH).unwrap(), movie);
}

#[tokio::test]
async fn deferred_child_promotion_reports_an_update_only_once() {
    const OPTIONAL: &str = "section/media/preview.bin";
    const PREVIEW: &[u8] = b"an optional preview";
    let reader = Node::new().await;
    let source = Node::new().await;
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let sign = |mut content| {
        epix_content::sign(&mut content, &key).unwrap();
        serde_json::to_vec(&content).unwrap()
    };
    let root = sign(json!({
        "address": address, "inner_path": "content.json", "modified": 1, "files": {},
        "autodownloadoptional_default": false,
        "includes": { (MANIFEST): { "signers": [address], "signers_required": 1 } }
    }));
    // The root is already current. The only child needs a separate payload
    // transfer, so its manifest cannot commit during the initial walk.
    let child = sign(json!({
        "address": address, "inner_path": MANIFEST, "modified": 2,
        "files": { "data.json": {
            "size": PAYLOAD.len(), "sha512": XiteStorage::hash_bytes(PAYLOAD),
            "b3": ObjId::of(PAYLOAD).to_string()
        }},
        "files_optional": { "media/preview.bin": {
            "size": PREVIEW.len(), "sha512": XiteStorage::hash_bytes(PREVIEW),
            "b3": ObjId::of(PREVIEW).to_string()
        }}
    }));
    let storage = reader.install(&address, &root, &[]).await;
    source
        .install(&address, &root, &[(MANIFEST, &child), (FILE, PAYLOAD), (OPTIONAL, PREVIEW)])
        .await;
    reader
        .state
        .add_peers(&address, [source.peer.clone()])
        .await;
    reader
        .state
        .set_content_syncer(crate::clone_discovery_tests::resolver(
            &reader.profile,
            &reader.state,
        ))
        .await;
    let generation = reader
        .state
        .xite_membership_generation(&address)
        .await
        .unwrap();
    for outcome in [
        epix_ui::UpdateOutcome::Applied,
        epix_ui::UpdateOutcome::NoChange,
    ] {
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            reader.state.run_update_pass(&address, generation, false),
        )
        .await
        .expect("the signed child update should finish");
        assert_eq!(result, Some(outcome));
        assert_eq!(storage.read(MANIFEST).unwrap(), child);
        assert_eq!(storage.read(FILE).unwrap(), PAYLOAD);
        assert!(!storage.exists(OPTIONAL), "neither initial sync nor a recheck fetches optional data");
    }
    assert!(reader.state.file_need(&address, OPTIONAL).await.unwrap());
    assert_eq!(storage.read(OPTIONAL).unwrap(), PREVIEW);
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
            None,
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

/// Complete startup before changing the peer. Only the mobile sweep should
/// fetch the new version, and an early second wake must leave the xite idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mobile_sync_fetches_signed_peer_update_once_per_interval() {
    use crate::mobile_sync;
    use epix_runtime::{NodeRuntime, RuntimeConfig};

    let source = Node::new().await;
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let mut old = json!({ "address": address, "modified": 100, "files": {} });
    epix_content::sign(&mut old, &key).unwrap();
    let bytes = serde_json::to_vec(&old).unwrap();
    source.install(&address, &bytes, &[]).await;

    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("mobile-sync", root.path());
    let storage = XiteStorage::new(root.path().join("data").join(&address));
    storage.write("content.json", &bytes).unwrap();
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: storage.clone(),
                content: Some(old),
            },
        )
        .await;
    state
        .config_set("mobile_sync_interval_minutes", json!("15"))
        .await;
    state
        .set_transport(Arc::new(epix_transport::TcpTransport))
        .await;
    state.add_peers(&address, [source.peer.clone()]).await;
    let mut events = state.subscribe_events();
    let mut runtime = NodeRuntime::with_config(
        state.clone(),
        vec![],
        RuntimeConfig {
            resync_interval: Duration::from_secs(3600),
            fileserver_port: None,
            #[cfg(feature = "tor")]
            tor_mode: epix_runtime::TorMode::Disable,
            ..Default::default()
        },
    );
    runtime.start().await.unwrap();
    let budget = Duration::from_secs(20);
    tokio::time::timeout(budget, async {
        loop {
            let event = events.recv().await.unwrap();
            let msg: serde_json::Value = serde_json::from_str(&event.payload).unwrap();
            if msg["params"]["event"][0] == "updated" && msg["params"]["update_applied"] == false {
                break;
            }
        }
    })
    .await
    .expect("initial no-change pass");
    assert!(!storage.exists("post.txt"));

    let post = b"new post while the client is in the background";
    let mut new = json!({
        "address": address, "modified": 200, "files": {
            "post.txt": {
                "size": post.len(), "sha512": XiteStorage::hash_bytes(post),
                "b3": ObjId::of(post).to_string()
            }
        }
    });
    epix_content::sign(&mut new, &key).unwrap();
    source
        .install(
            &address,
            &serde_json::to_vec(&new).unwrap(),
            &[("post.txt", post)],
        )
        .await;
    assert_eq!(mobile_sync::next_ms(&state).await, Some(0));
    let (_sender, cancel) = tokio::sync::watch::channel(false);
    let pass = mobile_sync::run(&state, cancel.clone(), budget)
        .await
        .expect("sync completed");
    assert_eq!((pass.attempted, pass.total), (1, 1));
    assert_eq!(storage.read("post.txt").unwrap(), post);
    let current: serde_json::Value =
        serde_json::from_slice(&storage.read("content.json").unwrap()).unwrap();
    assert_eq!(current, new);
    assert!(epix_content::verify_signer(&current, &address));
    assert!(matches!(
        mobile_sync::next_ms(&state).await,
        Some(1..=900_000)
    ));
    let early = mobile_sync::run(&state, cancel, budget).await.unwrap();
    assert_eq!((early.attempted, early.total), (0, 0));
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xid_refresh_accepts_newer_signed_bundle_from_second_peer_only() {
    const TARGET: &str = "data/users/alice.epix/content.json";
    const UNRELATED: &str = "data/users/other.epix/content.json";
    const BUNDLE: &str = "data/users/alice.epix/data.json";
    let reader = Node::new().await;
    let stale = Node::new().await;
    let current = Node::new().await;
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let sign = |mut content| {
        epix_content::sign(&mut content, &key).unwrap();
        serde_json::to_vec(&content).unwrap()
    };
    // Root-signed includes keep this loopback transfer independent of a
    // network xID resolver. The production apply and file checks still run.
    let root = sign(json!({
        "address": address, "inner_path": "content.json", "modified": 1, "files": {},
        "includes": {
            (TARGET): { "signers": [address], "signers_required": 1 },
            (UNRELATED): { "signers": [address], "signers_required": 1 }
        }
    }));
    let old = sign(json!({
        "address": address, "inner_path": TARGET, "modified": 2, "files": {}
    }));
    let unrelated = sign(json!({
        "address": address, "inner_path": UNRELATED, "modified": 3, "files": {}
    }));
    let fresh = sign(json!({
        "address": address, "inner_path": TARGET, "modified": 4,
        "files": { "data.json": {
            "sha512": XiteStorage::hash_bytes(PAYLOAD), "b3": ObjId::of(PAYLOAD).to_string(),
            "size": PAYLOAD.len()
        }}
    }));
    let storage = reader.install(&address, &root, &[(TARGET, &old)]).await;
    stale.install(&address, &root, &[(TARGET, &old)]).await;
    current
        .install(
            &address,
            &root,
            &[(TARGET, &fresh), (BUNDLE, PAYLOAD), (UNRELATED, &unrelated)],
        )
        .await;
    let mut xite = Xite::new(Address::parse(address).unwrap(), storage.clone());
    assert!(xite.load_content().unwrap());
    tokio::time::timeout(
        Duration::from_secs(30),
        crate::user_sync::pull(
            &reader.state,
            &mut xite,
            &["alice.epix".into()],
            &[stale.peer.clone(), current.peer.clone()],
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(storage.read(TARGET).unwrap(), fresh);
    assert_eq!(storage.read(BUNDLE).unwrap(), PAYLOAD);
    assert!(!storage.exists(UNRELATED));
}

/// The ordinary user_contents verifier admits an address-signed application
/// file. Only the mirror has the second author's data until this reader also
/// opts into mirroring. All transfers use the live loopback EDX service.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selective_user_sync_keeps_public_includes_and_fetches_one_author() {
    use epix_content::user_sync::{MANIFEST_BYTES, RULES};

    const NESTED: &str = "section/more/content.json";
    let reader = Node::new().await;
    let source = Node::new().await;
    let owner = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&owner).unwrap();
    let first = epix_crypt::new_seed();
    let second = epix_crypt::new_seed();
    let user = epix_crypt::privatekey_to_address(&first).unwrap();
    let other = epix_crypt::privatekey_to_address(&second).unwrap();
    let target = format!("data/users/{user}/content.json");
    let unrelated = format!("data/users/{other}/content.json");
    let item = format!("data/users/{user}/catalog.json");
    let sign = |key: &str, path: &str, mut content: serde_json::Value| {
        content["address"] = json!(address);
        content["inner_path"] = json!(path);
        content["modified"] = json!(10);
        epix_content::sign(&mut content, key).unwrap();
        serde_json::to_vec(&content).unwrap()
    };
    let root = sign(
        &owner,
        "content.json",
        json!({
            "user_sync": "selective", "files": {},
            "includes": { (RULES): {}, (MANIFEST): {} }
        }),
    );
    let rules = sign(
        &owner,
        RULES,
        json!({
            "files": {},
            "user_contents": {
                "permission_rules": { ".*": { "max_size": 100_000 } },
                "cert_signers": {}, "permissions": {}
            }
        }),
    );
    let public = sign(
        &owner,
        MANIFEST,
        json!({ "files": {}, "includes": { "more/content.json": {} } }),
    );
    let nested = sign(&owner, NESTED, json!({ "files": {} }));
    let catalog = sign(
        &first,
        &target,
        json!({
            "files": { "catalog.json": {
                "size": PAYLOAD.len(), "sha512": XiteStorage::hash_bytes(PAYLOAD),
                "b3": ObjId::of(PAYLOAD).to_string()
            }}
        }),
    );
    let sibling = sign(&second, &unrelated, json!({ "files": {} }));
    source
        .state
        .config_set("user_sync_mirrors", json!(address))
        .await;
    source
        .install(
            &address,
            &root,
            &[
                (RULES, &rules),
                (MANIFEST, &public),
                (NESTED, &nested),
                (&target, &catalog),
                (&item, PAYLOAD),
                (&unrelated, &sibling),
            ],
        )
        .await;
    let storage = reader.install(&address, &root, &[]).await;
    let state = &reader.state;
    state.config_set("xid_directory_replica", json!(true)).await;
    assert!(state.selective_user_sync(&address).await);
    state
        .set_content_syncer(crate::clone_discovery_tests::resolver(
            &reader.profile,
            state,
        ))
        .await;
    state.add_peers(&address, [source.peer.clone()]).await;

    tokio::time::timeout(Duration::from_secs(30), async {
        state.sync_user_content(&address).await;
        assert_eq!(storage.read(RULES).unwrap(), rules);
        assert_eq!(storage.read(NESTED).unwrap(), nested);
        assert!(!storage.exists(&target));
        assert!(!storage.exists(&unrelated));
        state
            .sync_user_directories(&address, &[user])
            .await
            .unwrap();
        assert_eq!(storage.read(&target).unwrap(), catalog);
        assert_eq!(storage.read(&item).unwrap(), PAYLOAD);
        assert!(!storage.exists(&unrelated));
        assert!(state
            .edx_read_verified_signed(&address, &target, MANIFEST_BYTES)
            .await
            .is_none());
        assert!(state
            .edx_user_page(&address, "", MANIFEST_BYTES)
            .await
            .is_none());
        state.config_set("user_sync_mirrors", json!(address)).await;
        state.sync_user_content(&address).await;
        assert_eq!(storage.read(&unrelated).unwrap(), sibling);
        let page = state
            .edx_user_page(&address, "", MANIFEST_BYTES)
            .await
            .unwrap();
        assert_eq!(page.len(), 2);
    })
    .await
    .expect("selective and mirror sync should finish");
}
