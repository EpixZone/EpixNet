mod optional_tree_transport {
    use super::{AppState, HardeningFetcher, XiteEntry};
    use epix_xite::{
        optional_tree::{encode, Descriptor},
        XiteStorage,
    };
    use serde_json::json;
    use std::{collections::HashMap, sync::Arc, time::Duration};
    use tokio::sync::{mpsc, oneshot};

    const TOP: &str = "pages/topics-a.json";
    const BRANCH: &str = "pages/topics-ab.json";
    const LEAF: &str = "pages/topics-abc.json";
    const UNUSED: &str = "pages/topics-abd.json";
    const DATA: &[u8] = br#"{"abc":"hello"}"#;

    type Request = (Vec<String>, oneshot::Sender<HashMap<String, Vec<u8>>>);

    struct Collection {
        state: Arc<AppState>,
        address: String,
        storage: XiteStorage,
        branch: Vec<u8>,
        requests: mpsc::UnboundedReceiver<Request>,
        _dir: tempfile::TempDir,
    }

    impl Collection {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let storage = XiteStorage::new(dir.path().join("collection"));
            let key = epix_crypt::new_seed();
            let address = epix_crypt::privatekey_to_address(&key).unwrap();
            let branch = encode(
                &[
                    (LEAF.to_owned(), Descriptor::of(DATA)),
                    (UNUSED.to_owned(), Descriptor::of(b"{}")),
                ]
                .into(),
            )
            .unwrap();
            let top = encode(&[(BRANCH.to_owned(), Descriptor::of(&branch))].into()).unwrap();
            let mut doc = json!({
                "address":address, "files":{}, "modified":1, "optional_tree":1,
                "files_optional":{(TOP):Descriptor::of(&top)}
            });
            epix_content::sign(&mut doc, &key).unwrap();
            storage
                .write("content.json", &serde_json::to_vec(&doc).unwrap())
                .unwrap();
            storage.write(TOP, &top).unwrap();
            let state = AppState::new("test");
            state
                .add_xite(
                    &address,
                    XiteEntry {
                        storage: storage.clone(),
                        content: Some(doc),
                    },
                )
                .await;
            let (send, requests) = mpsc::unbounded_channel();
            state
                .set_edx_fetcher(Arc::new(HardeningFetcher {
                    page_requests: Some(send),
                    ..Default::default()
                }))
                .await;
            Self {
                state,
                address,
                storage,
                branch,
                requests,
                _dir: dir,
            }
        }

        fn fetch(&self) -> tokio::task::JoinHandle<Result<bool, String>> {
            let state = self.state.clone();
            let address = self.address.clone();
            tokio::spawn(async move { state.file_need(&address, LEAF).await })
        }

        async fn reply(&mut self, name: &str, bytes: &[u8]) {
            let (paths, send) = tokio::time::timeout(Duration::from_secs(5), self.requests.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(paths, [name]);
            send.send([(name.to_owned(), bytes.to_vec())].into())
                .unwrap();
        }

        async fn serve(&self, max: u64) -> Option<Vec<u8>> {
            self.state
                .edx_read_verified_signed(&self.address, LEAF, max)
                .await
        }
    }

    #[tokio::test]
    async fn reads_only_the_requested_route_and_withholds_untrusted_bytes() {
        let mut c = Collection::new().await;
        let fetch = c.fetch();
        c.reply(BRANCH, &c.branch.clone()).await;
        c.reply(LEAF, DATA).await;
        assert!(fetch.await.unwrap().unwrap());
        assert!(!c.storage.exists(UNUSED));
        assert_eq!(c.serve(100).await.as_deref(), Some(DATA));
        assert!(c.serve(2).await.is_none());
        c.storage.write(BRANCH, b"{}").unwrap();
        assert!(c.serve(100).await.is_none());
        c.storage.write(BRANCH, &c.branch).unwrap();
        c.storage.write(LEAF, b"other").unwrap();
        assert!(c.serve(100).await.is_none());
        let fetch = c.fetch();
        c.reply(LEAF, b"wrong").await;
        assert!(fetch.await.unwrap().is_err());
        assert_eq!(c.storage.read(LEAF).unwrap(), b"other");
        let fetch = c.fetch();
        c.reply(LEAF, DATA).await;
        assert!(fetch.await.unwrap().unwrap());
        assert_eq!(c.serve(100).await.as_deref(), Some(DATA));
        c.state
            .xites
            .write()
            .await
            .get_mut(&c.address)
            .unwrap()
            .settings
            .serving = false;
        assert!(c.serve(100).await.is_none());
    }

    #[tokio::test]
    async fn rejects_a_stale_parent_while_an_indirect_page_is_in_flight() {
        let mut c = Collection::new().await;
        c.storage.write(BRANCH, &c.branch).unwrap();
        let fetch = c.fetch();
        let (paths, send) = tokio::time::timeout(Duration::from_secs(5), c.requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(paths, [LEAF]);
        c.storage.write(TOP, b"changed").unwrap();
        send.send([(LEAF.to_owned(), DATA.to_vec())].into())
            .unwrap();
        assert!(fetch.await.unwrap().is_err());
        assert!(!c.storage.exists(LEAF));
    }

    #[tokio::test]
    async fn no_network_for_local_edits_disabled_downloads_or_oversize_leaves() {
        let mut c = Collection::new().await;
        c.storage.write(BRANCH, &c.branch).unwrap();
        let oversized = c
            .state
            .need_optional_tree_page(&c.address, LEAF, Some(1), None)
            .await
            .unwrap();
        assert!(oversized.is_err());
        c.state
            .xites
            .write()
            .await
            .get_mut(&c.address)
            .unwrap()
            .settings
            .download_optional = false;
        assert!(c.state.file_need(&c.address, LEAF).await.is_err());
        c.storage.write(LEAF, DATA).unwrap();
        assert!(c.state.file_need(&c.address, LEAF).await.unwrap());
        c.storage.write(LEAF, b"draft").unwrap();
        {
            let mut sites = c.state.xites.write().await;
            let site = sites.get_mut(&c.address).unwrap();
            site.settings.download_optional = true;
            site.settings.own = true;
        }
        assert!(c.state.file_need(&c.address, LEAF).await.is_err());
        assert_eq!(c.storage.read(LEAF).unwrap(), b"draft");
        assert!(c.requests.try_recv().is_err());
    }

    #[tokio::test]
    async fn local_reads_reverify_the_entire_path_without_fetching() {
        let mut c = Collection::new().await;
        let get = || c.state.read_tree_page(&c.address, LEAF, None);
        c.storage.write(BRANCH, &c.branch).unwrap();
        assert_eq!(get().await.unwrap().unwrap(), None);
        c.storage.write(LEAF, DATA).unwrap();
        assert_eq!(get().await.unwrap().unwrap().as_deref(), Some(DATA));
        c.storage.write(BRANCH, b"{}").unwrap();
        assert_eq!(get().await.unwrap().unwrap(), None);
        assert!(c.requests.try_recv().is_err());
    }

    #[tokio::test]
    async fn crash_rollback_authenticates_indirect_pages_after_restoring_their_indexes() {
        const CHILD: &str = "catalog/content.json";
        let dir = tempfile::tempdir().unwrap();
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let storage = XiteStorage::new(dir.path().join("data").join(&address));
        let mut root = json!({
            "address":address, "inner_path":"content.json", "files":{}, "modified":1,
            "includes":{(CHILD):{"hybrid_owner":true, "includes_allowed":false}}
        });
        let seed = [23; 32];
        epix_content::publisher::approve(&mut root, &key, &seed).unwrap();
        storage
            .write("content.json", &serde_json::to_vec(&root).unwrap())
            .unwrap();
        let revision = |modified: u64, data: &[u8]| {
            let branch = encode(&[(LEAF.to_owned(), Descriptor::of(data))].into()).unwrap();
            let top = encode(&[(BRANCH.to_owned(), Descriptor::of(&branch))].into()).unwrap();
            let mut child = json!({
                "address":address, "inner_path":CHILD, "modified":modified, "files":{},
                "optional_tree":1, "files_optional":{(TOP):Descriptor::of(&top)}
            });
            epix_content::publisher::sign_include(&root, &mut child, &key, &seed).unwrap();
            (serde_json::to_vec(&child).unwrap(), top, branch)
        };
        let (old, top, branch) = revision(2, DATA);
        let (next, new_top, new_branch) = revision(3, b"{}");
        let [a, ab, abc] = [TOP, BRANCH, LEAF].map(|name| format!("catalog/{name}"));
        storage.write(CHILD, &old).unwrap();
        storage.write(&a, &top).unwrap();
        storage.write(&ab, &branch).unwrap();
        storage.write(&abc, DATA).unwrap();
        super::leave_rolling_back_promotion(
            &AppState::new("test"),
            &storage,
            &address,
            CHILD,
            &next,
            &[(&a, &new_top), (&ab, &new_branch), (&abc, b"{}")],
            true,
        )
        .await;
        assert_eq!(storage.read(CHILD).unwrap(), next);

        let restarted = AppState::new("test");
        let recover = || restarted.normalize_xite_promotions(&address, &address, &storage);
        recover().await.unwrap();
        assert_eq!(storage.read(CHILD).unwrap(), old);
        assert_eq!(storage.read(&a).unwrap(), top);
        assert_eq!(storage.read(&ab).unwrap(), branch);
        assert_eq!(storage.read(&abc).unwrap(), DATA);
        // Store activation repeats recovery before journal cleanup.
        storage.write(&abc, b"{}").unwrap();
        assert!(recover().await.is_err());
        storage.write(&abc, DATA).unwrap();
        recover().await.unwrap();
    }

    #[tokio::test]
    async fn withholding_the_root_page_withholds_its_descendants() {
        let c = Collection::new().await;
        c.storage.write(BRANCH, &c.branch).unwrap();
        c.storage.write(LEAF, DATA).unwrap();
        let permission = c
            .state
            .file_sharing(&c.address, &c.address, &[TOP.to_owned()], false)
            .await
            .unwrap();
        let blocked = c.state.set_file_sharing(&permission, false).await.unwrap();
        assert!(c.serve(100).await.is_none());
        assert!(c.state.file_need(&c.address, LEAF).await.unwrap());
        c.state.set_file_sharing(&blocked, true).await.unwrap();
        assert_eq!(c.serve(100).await.as_deref(), Some(DATA));
        c.storage.write("content.json", b"{}").unwrap();
        assert!(c.serve(100).await.is_none());
        assert!(c.state.file_need(&c.address, LEAF).await.is_err());
    }
}

mod file_tree_transport {
    use super::{AppState, HardeningFetcher, XiteEntry};
    use epix_content::{dumps_content, publisher};
    use epix_xite::{
        file_tree::route,
        optional_tree::{encode, Descriptor},
        XiteStorage,
    };
    use serde_json::json;
    use std::{sync::Arc, time::Duration};

    const CHILD: &str = "media/content.json";

    fn branch(
        storage: &XiteStorage,
        child: &mut serde_json::Value,
        name: &str,
    ) -> (String, Vec<u8>) {
        let hash = route(name);
        let top = format!("pages/files-{}.json", &hash[..1]);
        let leaf = format!("pages/files-{}.json", &hash[..2]);
        let payload = Descriptor::of(name.as_bytes());
        let bytes = serde_json::to_vec(&json!({(name):payload})).unwrap();
        let index = encode(&[(leaf.clone(), Descriptor::of(&bytes))].into()).unwrap();
        storage.write(&format!("media/{top}"), &index).unwrap();
        child["files_optional"][top] = json!(Descriptor::of(&index));
        (format!("media/{leaf}"), bytes)
    }

    #[tokio::test]
    async fn signing_does_not_block_keepalives_or_reorder_notifications() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("signing", dir.path());
        let site = "1Page";
        let storage = XiteStorage::new(dir.path().join(site));
        state
            .add_xite(
                site,
                XiteEntry {
                    storage,
                    content: Some(json!({"address": site})),
                },
            )
            .await;
        let (key, _) = state.wrapper_keys(site).await;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let router = crate::UiServer::new(state.clone()).router();
        let task = tokio::spawn(async move { axum::serve(server, router).await.unwrap() });
        let url = format!("ws://{addr}/EpixNet-Internal/Websocket?wrapper_key={key}");
        let (socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let ping = |id| Message::Text(json!({"cmd":"ping","id":id}).to_string().into());
        let (mut out, mut incoming) = socket.split();
        async fn receive<S: futures_util::Stream + Unpin>(stream: &mut S) -> S::Item {
            tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .unwrap()
                .unwrap()
        }
        out.send(ping(1)).await.unwrap();
        let frame = receive(&mut incoming).await.unwrap();
        assert!(frame.to_text().unwrap().contains("Pong!"));
        // Simulate a long root promotion. Routing an unrelated event must
        // wait to check merger permissions without stalling this socket.
        let registry = state.xites.write().await;
        state.push_event("other", json!({}), None, Some("1Other".into()));
        for name in ["first", "second"] {
            state.push_event(name, json!({}), None, Some(site.into()));
        }
        tokio::task::yield_now().await;
        out.send(ping(2)).await.unwrap();
        let response = receive(&mut incoming).await.unwrap();
        assert!(response.to_text().unwrap().contains("Pong!"));
        drop(registry);
        for name in ["first", "second"] {
            let frame = receive(&mut incoming).await.unwrap();
            let event: serde_json::Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
            assert_eq!(event["cmd"], name);
        }
        task.abort();
    }

    #[tokio::test]
    async fn demand_fetches_one_proof_and_sync_all_resumes_remaining_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path().join("site"));
        let key = epix_crypt::new_seed();
        let seed = [17; 32];
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let mut root = json!({
            "address":address, "inner_path":"content.json", "modified":1, "files":{},
            "includes":{(CHILD):{"optional_page":true,"hybrid_owner":true,"includes_allowed":false,
                "files_allowed":"^$","files_allowed_optional":"^[^/]+$"}}
        });
        publisher::approve(&mut root, &key, &seed).unwrap();
        let mut child = json!({
            "address":address,"inner_path":CHILD,"modified":2,"files":{},
            "file_tree":1,"optional_tree":1,"files_optional":{}
        });
        let first = "clip.mp4";
        let second = (0..100)
            .map(|n| format!("song{n}.mp3"))
            .find(|name| route(name)[..1] != route(first)[..1])
            .unwrap();
        let (first_path, first_data) = branch(&storage, &mut child, first);
        let (second_path, second_data) = branch(&storage, &mut child, &second);
        publisher::sign_include(&root, &mut child, &key, &seed).unwrap();
        let bytes = dumps_content(&child);
        storage.write(CHILD, bytes.as_bytes()).unwrap();
        root["includes"][CHILD]["page_sha512"] = json!(XiteStorage::hash_bytes(bytes.as_bytes()));
        publisher::sign(&mut root, &key, &seed).unwrap();
        storage
            .write("content.json", dumps_content(&root).as_bytes())
            .unwrap();
        let state = AppState::new("test");
        state
            .add_xite(
                &address,
                XiteEntry {
                    storage: storage.clone(),
                    content: Some(root),
                },
            )
            .await;
        state
            .add_peers(
                &address,
                [epix_core::PeerAddr::parse("203.0.113.15:26552").unwrap()],
            )
            .await;
        let (tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
        state
            .set_edx_fetcher(Arc::new(HardeningFetcher {
                page_requests: Some(tx),
                ..Default::default()
            }))
            .await;
        {
            let mut sites = state.xites.write().await;
            let settings = &mut sites.get_mut(&address).unwrap().settings;
            settings.serving = true;
            settings.download_optional = true;
            settings.autodownloadoptional = false;
        }
        let first_file = format!("media/{first}");
        let second_file = format!("media/{second}");
        let demand = state.need_file_proof(&address, &first_file);
        let reply = async {
            let (paths, reply) = tokio::time::timeout(Duration::from_secs(5), requests.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(paths, [first_path.clone()]);
            reply.send([(first_path, first_data)].into()).unwrap();
        };
        let (result, ()) = tokio::join!(demand, reply);
        result.unwrap();
        state.need_file_proof(&address, &first_file).await.unwrap();
        assert!(state.file_info_any(&address, &first_file).await.is_some());
        assert!(state.file_info_any(&address, &second_file).await.is_none());
        assert_eq!(state.fetch_optional_pages(&address, None).await, 0);
        assert!(requests.try_recv().is_err());
        state
            .xites
            .write()
            .await
            .get_mut(&address)
            .unwrap()
            .settings
            .autodownloadoptional = true;

        let sync = state.fetch_optional_pages(&address, None);
        let reply = async {
            let (paths, reply) = tokio::time::timeout(Duration::from_secs(5), requests.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(paths, [second_path.clone()]);
            reply.send([(second_path, second_data)].into()).unwrap();
        };
        let (failures, ()) = tokio::join!(sync, reply);
        assert_eq!(failures, 0);
        let missing = state.missing_optional_files(&address, None).await;
        assert_eq!(missing.len(), 2);
        for file in [first_file, second_file] {
            assert!(!storage.exists(&file));
            assert!(missing.iter().any(|(path, _)| *path == file));
            assert!(state.file_info_any(&address, &file).await.is_some());
        }
        assert!(requests.try_recv().is_err());

        // A partially streamed file may have verified ranges in the store
        // without any visible mirror. Withdrawing the root must retire it.
        let store = epix_blob::store::Store::open(dir.path().join("store")).unwrap();
        let live = state.content(&address).await.unwrap();
        let prior = [("content.json".into(), live.clone()), (CHILD.into(), child)].into();
        let now = [("content.json".into(), json!({}))].into();
        let count =
            || crate::state::retirement::root_changes(&storage, Some(&store), &prior, &now).len();
        let before = count();
        let id = epix_blob::ObjId::of(second.as_bytes());
        store
            .ensure_sparse(id, epix_blob::Ns::Plain, second.len() as u64, 1)
            .unwrap();
        assert!(!store.is_complete(id).unwrap());
        assert_eq!(count(), before + 1);

        // After a restart the cached leaves contribute to the declaration
        // total, but only the actual local payload enters the hashfield.
        storage.write("media/clip.mp4", first.as_bytes()).unwrap();
        let (field, downloaded, declared) =
            crate::state::compute_optional_state(&storage, Some(&live), &Default::default());
        let digest = XiteStorage::hash_bytes(first.as_bytes());
        assert!(field.has_hash(&digest));
        assert_eq!(declared - downloaded, second.len() as i64);
        {
            let mut sites = state.xites.write().await;
            let target = sites.get_mut(&address).unwrap();
            let mut affected = epix_xite::Hashfield::new();
            affected.add_hash(&digest);
            target.hashfield.remove_hash(&digest);
            state.restore_matching_hashes(&address, target, &affected);
            assert!(target.hashfield.has_hash(&digest));
        }
        assert_eq!(
            state
                .optional_help_add(&address, "media/clip", "Clip")
                .await,
            Some((1, first.len() as i64)),
        );
    }

    #[tokio::test]
    async fn owner_promotion_stages_payload_indexes_before_the_root_pin() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path().join("site"));
        let state = AppState::new("test");
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let seed = state.publisher_seed(&address, &address).await;
        let mut root = json!({
            "address":address, "inner_path":"content.json", "modified":1,"files":{},
            "includes":{(CHILD):{"optional_page":true,"hybrid_owner":true,"includes_allowed":false,
               "files_allowed":"^$","files_allowed_optional":"^[^/]+$"}}
        });
        let other = "docs/content.json";
        root["includes"][other] = root["includes"][CHILD].clone();
        publisher::sign(&mut root, &key, &seed).unwrap();
        storage
            .write("content.json", dumps_content(&root).as_bytes())
            .unwrap();
        state
            .add_xite(
                &address,
                XiteEntry {
                    storage: storage.clone(),
                    content: Some(root.clone()),
                },
            )
            .await;
        let store = Arc::new(
            epix_blob::store::Store::open_with(
                dir.path().join("store"),
                epix_blob::store::StoreConfig {
                    xite_root: Some(dir.path().to_path_buf()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        state.set_edx_store(store.clone()).await.unwrap();

        let empty = json!({"optional":"^[^/]+$", "files":{}, "files_optional":{}});
        storage
            .write(other, &serde_json::to_vec(&empty).unwrap())
            .unwrap();
        state
            .sign_user_content(&address, other, Some(key.clone()), None)
            .await
            .unwrap();
        assert_eq!(
            state
                .accepted_file_parent(&address, "docs/note.txt")
                .as_deref(),
            Some(other)
        );

        let mut draft = json!({"optional":"^[^/]+$", "files":{}, "files_optional":{}});
        let remote = json!(Descriptor::of(b"remote"));
        for n in 0..4097 {
            draft["files_optional"][format!("remote-{n}.bin")] = remote.clone();
        }
        storage
            .write(CHILD, &serde_json::to_vec(&draft).unwrap())
            .unwrap();
        storage.write("media/local.bin", b"local").unwrap();
        state
            .sign_user_content(&address, CHILD, Some(key.clone()), None)
            .await
            .unwrap();
        let bytes = storage.read(CHILD).unwrap();
        let child: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(child["file_tree"], 1);
        let entries = epix_xite::file_tree::list(&root["includes"][CHILD], &child, |page, desc| {
            storage
                .read_bounded(&format!("media/{page}"), desc.size)
                .map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(entries.len(), 4098);
        assert!(!store.is_complete(epix_blob::ObjId::of(b"local")).unwrap());

        root["includes"][CHILD]["page_sha512"] = json!(XiteStorage::hash_bytes(&bytes));
        storage
            .write("content.json", dumps_content(&root).as_bytes())
            .unwrap();
        state.sign_xite(&address, &key).await.unwrap();
        assert!(store.is_complete(epix_blob::ObjId::of(b"local")).unwrap());
        assert!(state
            .file_info_any(&address, "media/local.bin")
            .await
            .is_some());

        storage.write("media/next.bin", b"second").unwrap();
        state
            .sign_user_content(&address, CHILD, Some(key.clone()), None)
            .await
            .unwrap();
        assert!(store.is_complete(epix_blob::ObjId::of(b"local")).unwrap());
        assert!(!store.is_complete(epix_blob::ObjId::of(b"second")).unwrap());
        assert!(state
            .file_info_any(&address, "media/next.bin")
            .await
            .is_none());
        // Signing a second, flat destination must not discard the first
        // folder's live Store claims or activate either draft prematurely.
        storage.write("docs/note.txt", b"third").unwrap();
        state
            .sign_user_content(&address, other, Some(key.clone()), None)
            .await
            .unwrap();
        assert!(store.is_complete(epix_blob::ObjId::of(b"local")).unwrap());
        assert!(!store.is_complete(epix_blob::ObjId::of(b"third")).unwrap());
        for path in [CHILD, other] {
            let bytes = storage.read(path).unwrap();
            root["includes"][path]["page_sha512"] = json!(XiteStorage::hash_bytes(&bytes));
        }
        state
            .write_file(&address, "content.json", dumps_content(&root).as_bytes())
            .await
            .unwrap();
        assert!(store.is_complete(epix_blob::ObjId::of(b"local")).unwrap());
        state.sign_xite(&address, &key).await.unwrap();
        assert!(store.is_complete(epix_blob::ObjId::of(b"third")).unwrap());
        assert!(store.is_complete(epix_blob::ObjId::of(b"second")).unwrap());
        assert!(state
            .file_info_any(&address, "media/next.bin")
            .await
            .is_some());
    }
}
