mod startup_seeding {
    use super::*;
    use epix_blob::{
        store::{Store, StoreConfig},
        ObjId,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    const OLD: &[u8] = b"cached video";
    const KEEP: &[u8] = b"unchanged audio";

    fn entry(bytes: &[u8]) -> Value {
        json!({
            "size": bytes.len(),
            "sha512": XiteStorage::hash_bytes(bytes),
            "b3": ObjId::of(bytes).to_string(),
        })
    }

    struct Replica {
        state: Arc<AppState>,
        site: String,
        key: String,
        storage: XiteStorage,
        dir: tempfile::TempDir,
    }

    impl Replica {
        async fn new() -> Self {
            let dir = tempdir().unwrap();
            let key = epix_crypt::new_seed();
            let site = epix_crypt::privatekey_to_address(&key).unwrap();
            let storage = XiteStorage::new(dir.path().join("data").join(&site));
            let state = AppState::new("test");
            let replica = Self {
                state,
                site,
                key,
                storage,
                dir,
            };
            let root = replica.signed(2, json!({"old.bin":entry(OLD), "keep.bin":entry(KEEP)}));
            replica.storage.write("old.bin", OLD).unwrap();
            replica.storage.write("keep.bin", KEEP).unwrap();
            replica.storage.write("content.json", &root).unwrap();
            replica
                .state
                .add_xite(
                    &replica.site,
                    XiteEntry {
                        storage: replica.storage.clone(),
                        content: Some(serde_json::from_slice(&root).unwrap()),
                    },
                )
                .await;
            let store = Store::open_with(
                replica.dir.path().join("store"),
                StoreConfig {
                    xite_root: Some(replica.dir.path().join("data")),
                    ..Default::default()
                },
            )
            .unwrap();
            replica.state.set_edx_store(Arc::new(store)).await.unwrap();
            replica.state.hold_cached_files_until_sync().await;
            assert!(!replica.state.object_sharing_allowed(&ObjId::of(OLD)));
            assert!(!replica.state.object_sharing_allowed(&ObjId::of(KEEP)));
            replica
        }

        fn signed(&self, modified: i64, optional: Value) -> Vec<u8> {
            let mut root = json!({
                "address": self.site, "modified": modified, "files": {}, "files_optional": optional
            });
            epix_content::sign(&mut root, &self.key).unwrap();
            epix_content::dumps_content(&root).into_bytes()
        }

        async fn check(
            &self,
            answers: Vec<Result<Option<Vec<u8>>, String>>,
        ) -> Result<bool, String> {
            self.probe(answers, None).await
        }

        async fn probe(
            &self,
            answers: Vec<Result<Option<Vec<u8>>, String>>,
            proof: Option<(Vec<u8>, Arc<AtomicBool>)>,
        ) -> Result<bool, String> {
            let peers = (1..=5).map(|i| PeerAddr::parse(&format!("203.0.113.{i}:26552")).unwrap());
            let (send, mut requests) = tokio::sync::mpsc::unbounded_channel();
            self.state
                .set_edx_fetcher(Arc::new(HardeningFetcher {
                    signed_requests: Some(send),
                    publisher: proof.map(|(bytes, connected)| (bytes, self.key.clone(), connected)),
                    ..Default::default()
                }))
                .await;
            self.state
                .set_transport(Arc::new(epix_transport::TcpTransport))
                .await;
            self.state.set_tor_status(true, "Always").await;
            self.state
                .add_peers(&self.site, peers.take(answers.len()))
                .await;
            let respond = async {
                for (i, answer) in answers.into_iter().enumerate() {
                    let (_, path, reply) = requests.recv().await.unwrap();
                    assert_eq!(path, "content.json");
                    // Wait for the earlier reply to be counted before letting
                    // the next source report a revocation.
                    while self.state.xites.read().await[&self.site].check_peers.0 < i {
                        tokio::task::yield_now().await;
                    }
                    assert!(!self.state.object_sharing_allowed(&ObjId::of(OLD)));
                    reply.send(answer).unwrap();
                }
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(self.state.resync_xite(&self.site), respond)
            })
            .await
            .expect("root check stalled");
            result
        }
    }

    #[tokio::test]
    async fn two_matching_stale_replicas_cannot_release_each_other() {
        let r = Replica::new().await;
        assert!(r.state.resync_xite(&r.site).await.is_err());
        assert!(!r.state.object_sharing_allowed(&ObjId::of(OLD)));
        let current = r.storage.read("content.json").unwrap();
        assert_eq!(
            r.check(vec![Ok(Some(current.clone())), Ok(Some(current.clone()))])
                .await,
            Ok(false)
        );
        assert!(!r.state.object_sharing_allowed(&ObjId::of(OLD)));
        assert!(!r.state.object_sharing_allowed(&ObjId::of(KEEP)));
        assert_eq!(r.storage.read("old.bin").unwrap(), OLD);
    }

    #[tokio::test]
    async fn publisher_confirmation_is_bound_to_the_root_and_the_live_connection() {
        let r = Replica::new().await;
        let current = r.storage.read("content.json").unwrap();
        let connected = Arc::new(AtomicBool::new(true));
        let newer = r.signed(3, json!({"keep.bin":entry(KEEP)}));
        assert_eq!(
            r.probe(
                vec![Ok(Some(current.clone()))],
                Some((newer, connected.clone()))
            )
            .await,
            Ok(false)
        );
        assert!(!r.state.object_sharing_allowed(&ObjId::of(OLD)));
        assert_eq!(
            r.probe(
                vec![Ok(Some(current.clone()))],
                Some((current, connected.clone()))
            )
            .await,
            Ok(false)
        );
        assert!(r.state.object_sharing_allowed(&ObjId::of(OLD)));
        assert!(r.state.object_sharing_allowed(&ObjId::of(KEEP)));
        connected.store(false, Ordering::Relaxed);
        assert!(!r.state.object_sharing_allowed(&ObjId::of(OLD)));
    }

    #[tokio::test]
    async fn unreachable_older_or_invalid_replies_cannot_release_cached_files() {
        let r = Replica::new().await;
        let result = r
            .check(vec![
                Err("offline".into()),
                Ok(Some(r.signed(1, json!({})))),
                Ok(Some(br#"{"modified":2}"#.to_vec())),
                Ok(Some(b"invalid".to_vec())),
            ])
            .await;
        assert!(result.is_err());
        assert!(!r.state.object_sharing_allowed(&ObjId::of(OLD)));
        assert!(r.storage.exists("old.bin"));
    }

    #[tokio::test]
    async fn an_incomplete_newer_root_blocks_a_later_match_for_the_old_version() {
        let r = Replica::new().await;
        let current = r.storage.read("content.json").unwrap();
        let mut pending = json!({
            "address": r.site, "modified": 3, "files": {"missing.bin":entry(b"missing")}
        });
        epix_content::sign(&mut pending, &r.key).unwrap();
        let newer = epix_content::dumps_content(&pending).into_bytes();
        assert!(r.check(vec![Ok(Some(newer))]).await.is_err());
        assert!(r
            .state
            .pending_updates
            .lock()
            .unwrap()
            .contains_key(&r.site));
        let _ = r.check(vec![Ok(Some(current))]).await;
        assert!(!r.state.object_sharing_allowed(&ObjId::of(OLD)));
    }

    #[tokio::test]
    async fn a_matching_first_peer_cannot_release_files_before_a_newer_reply() {
        let r = Replica::new().await;
        let current = r.storage.read("content.json").unwrap();
        let newer = r.signed(3, json!({"keep.bin":entry(KEEP)}));
        assert_eq!(
            r.probe(
                vec![Ok(Some(current)), Ok(Some(newer.clone()))],
                Some((newer, Arc::new(AtomicBool::new(true))))
            )
            .await,
            Ok(true)
        );
        assert!(r.state.object_sharing_allowed(&ObjId::of(KEEP)));
        assert!(r.state.edx_resolve(&r.site, "old.bin").await.is_none());
        tokio::time::timeout(Duration::from_secs(5), async {
            while !r.state.retirements.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("old cached file was not retired");
        assert!(!r.storage.exists("old.bin"));
        assert_eq!(r.storage.read("keep.bin").unwrap(), KEEP);
    }

    #[tokio::test]
    async fn startup_uses_the_latest_valid_reply_even_when_an_earlier_peer_has_an_update() {
        let r = Replica::new().await;
        let stale = r.signed(3, json!({"old.bin":entry(OLD), "keep.bin":entry(KEEP)}));
        let current = r.signed(4, json!({"keep.bin":entry(KEEP)}));
        let forged = br#"{"modified":999,"files":{}}"#.to_vec();
        let result = r
            .probe(
                vec![Ok(Some(stale)), Ok(Some(forged)), Ok(Some(current.clone()))],
                Some((current.clone(), Arc::new(AtomicBool::new(true)))),
            )
            .await;
        assert_eq!(result, Ok(true));
        assert_eq!(r.storage.read("content.json").unwrap(), current);
        assert!(!r.state.object_sharing_allowed(&ObjId::of(OLD)));
        assert!(r.state.object_sharing_allowed(&ObjId::of(KEEP)));
    }

    #[tokio::test]
    async fn restart_withholds_undeclared_partial_ranges_but_allows_standalone_objects() {
        use epix_blob::{bitfield::GROUP_BYTES, verified, Ns};

        let dir = tempdir().unwrap();
        let bytes = vec![7; 200_000];
        let tree = verified::OutboardBytes::from_slice(&bytes);
        let ranges = [GROUP_BYTES..2 * GROUP_BYTES];
        let mut encoded = Vec::new();
        verified::encode_slice(&bytes[..], &tree, &ranges, &mut encoded).unwrap();
        let standalone = ObjId::of(KEEP);
        {
            let store = Store::open(dir.path()).unwrap();
            store
                .ensure_sparse(tree.root, Ns::Plain, tree.size, 1)
                .unwrap();
            store
                .write_slice(tree.root, &ranges, &encoded[..], 1)
                .unwrap();
            store.insert_bytes(standalone, Ns::Plain, KEEP, 1).unwrap();
        }

        // The Xite is gone, but the verified group and its Bao proof survived.
        let state = AppState::new("restart");
        state.hold_cached_files_until_sync().await;
        let store = Arc::new(Store::open(dir.path()).unwrap());
        state.set_edx_store(store.clone()).await.unwrap();
        assert!(state.edx_object_path(&tree.root).is_none());
        assert!(!store.is_complete(tree.root).unwrap());
        let mut local = Vec::new();
        store
            .encode_slice(tree.root, &ranges, &mut local, 2)
            .unwrap();
        assert_eq!(local, encoded);
        assert!(!state.object_sharing_allowed(&tree.root));
        assert!(store.is_complete(standalone).unwrap());
        assert!(state.object_sharing_allowed(&standalone));
    }

    #[tokio::test]
    async fn owner_objects_remain_available_while_a_replica_is_waiting() {
        let r = Replica::new().await;
        let key = epix_crypt::new_seed();
        let owner = epix_crypt::privatekey_to_address(&key).unwrap();
        let storage = XiteStorage::new(r.dir.path().join("data").join(&owner));
        let mut root = json!({
            "address":owner, "modified":2, "files":{},
            "files_optional":{"shared.bin":entry(KEEP), "mine.bin":entry(b"mine")}
        });
        epix_content::sign(&mut root, &key).unwrap();
        storage
            .write(
                "content.json",
                epix_content::dumps_content(&root).as_bytes(),
            )
            .unwrap();
        storage.write("mine.bin", b"mine").unwrap();
        r.state
            .add_xite(
                &owner,
                XiteEntry {
                    storage,
                    content: Some(root),
                },
            )
            .await;
        r.state.set_owned(&owner, true).await;
        r.state.hold_cached_files_until_sync().await;
        assert!(!r.state.object_sharing_unrestricted());
        assert!(r.state.object_sharing_allowed(&ObjId::of(b"mine")));
        assert!(r.state.object_sharing_allowed(&ObjId::of(KEEP)));
        assert!(!r.state.object_sharing_allowed(&ObjId::of(OLD)));
    }
}
