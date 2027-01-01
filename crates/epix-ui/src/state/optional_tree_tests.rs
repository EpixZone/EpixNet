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
