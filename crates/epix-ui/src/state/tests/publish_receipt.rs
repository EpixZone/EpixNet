mod publication_receipts {
    use super::{AppState, HardeningFetcher, PeerAddr, XiteEntry, XiteStorage};
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tempfile::tempdir;
    use crate::command::{CommandRegistry, WsSession};
    use tokio::sync::mpsc;

    const ROOT: &str = "content.json";

    struct Publisher {
        _dir: tempfile::TempDir,
        address: String,
        bytes: Vec<u8>,
        session: WsSession,
        registry: CommandRegistry,
    }

    impl Publisher {
        async fn new() -> Self {
            Self::fixture(false).await
        }

        async fn fixture(persistent: bool) -> Self {
            let dir = tempdir().unwrap();
            let key = epix_crypt::new_seed();
            let address = epix_crypt::privatekey_to_address(&key).unwrap();
            let mut root = json!({"address":address, "modified":100, "files":{}});
            epix_content::sign(&mut root, &key).unwrap();
            let bytes = epix_content::dumps_content(&root).into_bytes();
            let storage = XiteStorage::new(dir.path().join("data").join(&address));
            storage.write(ROOT, &bytes).unwrap();
            let state = if persistent {
                AppState::with_data_dir("test", dir.path())
            } else {
                AppState::new("test")
            };
            state
                .add_xite(
                    &address,
                    XiteEntry {
                        storage,
                        content: Some(root),
                    },
                )
                .await;
            Self {
                session: WsSession::new(state, Some(address.clone())),
                registry: CommandRegistry::with_defaults(),
                address,
                bytes,
                _dir: dir,
            }
        }

        async fn status(&self, session: &WsSession, digest: &str) -> Result<Value, String> {
            self.registry
                .dispatch(
                    session,
                    "sitePublishStatus",
                    &json!({"inner_path": ROOT, "sha512": digest}),
                    2,
                )
                .await
        }

        async fn publish(&self, receipt: bool) -> Result<Value, String> {
            self.registry
                .dispatch(
                    &self.session,
                    "sitePublish",
                    &json!({"sign":false, "publish_receipt":receipt}),
                    1,
                )
                .await
        }

        // The mock acknowledges Update immediately. Its separate signed-file
        // replies model the bytes actually served after that acknowledgement.
        async fn push(&self, receipt: bool, replies: &[&[u8]]) -> Result<Value, String> {
            self.offer(replies, self.publish(receipt)).await
        }

        async fn offer<T>(
            &self,
            replies: &[&[u8]],
            attempt: impl std::future::Future<Output = T>,
        ) -> T {
            let (pushes, mut sent) = mpsc::unbounded_channel();
            let (requests, mut probes) = mpsc::unbounded_channel();
            let state = &self.session.state;
            state
                .set_edx_fetcher(Arc::new(HardeningFetcher {
                    root_pushes: Some(pushes),
                    signed_requests: Some(requests),
                    ..Default::default()
                }))
                .await;
            let peer = PeerAddr::parse("203.0.113.9:26552").unwrap();
            state.add_peers(&self.address, [peer.clone()]).await;
            let respond = async {
                let (target, address, offered) = sent.recv().await.unwrap();
                assert_eq!(target, peer);
                assert_eq!(address, self.address);
                assert_eq!(*offered, self.bytes);
                for bytes in replies {
                    let (source, path, reply) = probes.recv().await.unwrap();
                    assert_eq!(source, target);
                    assert_eq!(path, ROOT);
                    reply.send(Ok(Some(bytes.to_vec()))).unwrap();
                }
            };
            let (outcome, ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                tokio::join!(attempt, respond)
            })
            .await
            .expect("publish or confirmation stalled");
            outcome
        }
    }

    #[tokio::test]
    async fn a_new_peer_wakes_the_queue_and_only_the_initiating_session_collects_its_receipt() {
        let site = Publisher::fixture(true).await;
        let state = &site.session.state;
        let receipt = site.publish(true).await.unwrap();
        assert_eq!(receipt["queued"], true, "{receipt}");
        assert_eq!(
            state.xite_info(&site.address).await["publish_pending"],
            true
        );
        let digest = XiteStorage::hash_bytes(&site.bytes);
        assert_eq!(site.status(&site.session, &digest).await.unwrap(), receipt);
        assert!(site.status(&site.session, "another").await.is_err());
        assert!(site
            .session
            .publication_guard(&site.address, &site.bytes)
            .await
            .is_err());
        let other = WsSession::new(state.clone(), Some(site.address.clone()));
        assert!(site.status(&other, &digest).await.is_err());
        site.offer(&[&site.bytes], state.retry_publications()).await;
        assert!(!state.publish_pending(&site.address));
        assert!(site.status(&other, &digest).await.is_err());
        let final_status = site.status(&site.session, &digest).await.unwrap();
        assert_eq!(final_status["published"], true);
        assert_eq!(final_status["peers"], 1);
        assert_eq!(final_status["sha512"], digest);
        assert!(site
            .session
            .publication_guard(&site.address, &site.bytes)
            .await
            .is_ok());
        assert!(!AppState::with_data_dir("test", site._dir.path()).publish_pending(&site.address));
    }

    #[tokio::test]
    async fn a_persisted_retry_after_restart_needs_no_browser_or_signing_key() {
        let mut site = Publisher::fixture(true).await;
        assert!(site
            .publish(false)
            .await
            .unwrap_err()
            .contains("automatically"));
        let storage = site
            .session
            .state
            .xite_storage(&site.address)
            .await
            .unwrap();
        let state = AppState::with_data_dir("test", site._dir.path());
        assert!(state.publish_pending(&site.address));
        state
            .add_xite(
                &site.address,
                XiteEntry {
                    storage,
                    content: Some(serde_json::from_slice(&site.bytes).unwrap()),
                },
            )
            .await;
        site.session = WsSession::new(state.clone(), Some(site.address.clone()));
        site.offer(&[&site.bytes], state.retry_publications()).await;
        assert!(!state.publish_pending(&site.address));
        assert!(site
            .status(&site.session, &XiteStorage::hash_bytes(&site.bytes))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_paused_or_changed_xite_does_not_publish_another_revision() {
        let site = Publisher::fixture(true).await;
        let state = &site.session.state;
        assert_eq!(site.publish(true).await.unwrap()["queued"], true);
        assert!(state.set_serving(&site.address, false).await);
        state.wake_publish_retry(&site.address);
        state.retry_publications().await;
        assert!(state.publish_pending(&site.address));
        let storage = state.xite_storage(&site.address).await.unwrap();
        storage.write(ROOT, b"unpublished draft").unwrap();
        assert!(state.set_serving(&site.address, true).await);
        let restarted = AppState::with_data_dir("test", site._dir.path());
        restarted
            .add_xite(
                &site.address,
                XiteEntry {
                    storage,
                    content: Some(serde_json::from_slice(&site.bytes).unwrap()),
                },
            )
            .await;
        restarted.retry_publications().await;
        assert!(!restarted.publish_pending(&site.address));
    }

    #[tokio::test]
    async fn offline_is_a_failure_by_default_and_a_negative_receipt_on_request() {
        let site = Publisher::new().await;
        let error = site.publish(false).await.unwrap_err();
        assert!(error.contains("No peer confirmed"), "{error}");
        assert_eq!(
            site.publish(true).await.unwrap(),
            json!({
                "published":false, "peers":0, "sha512":XiteStorage::hash_bytes(&site.bytes)
            })
        );
        assert!(site
            .session
            .publication_guard(&site.address, &site.bytes)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn exact_peer_confirmation_is_bound_to_this_root_target_and_socket() {
        let site = Publisher::new().await;
        let old = br#"{"modified":99}"#;
        let receipt = site.push(true, &[old, &site.bytes]).await.unwrap();
        assert_eq!(
            receipt,
            json!({
                "published":true, "peers":1, "sha512":XiteStorage::hash_bytes(&site.bytes)
            })
        );
        assert!(site
            .session
            .publication_guard(&site.address, &site.bytes)
            .await
            .is_ok());
        assert!(site
            .session
            .publication_guard(&site.address, old)
            .await
            .is_err());
        assert!(site
            .session
            .publication_guard("another", &site.bytes)
            .await
            .is_err());
        let other = WsSession::new(site.session.state.clone(), Some(site.address.clone()));
        assert!(other
            .publication_guard(&site.address, &site.bytes)
            .await
            .is_err());

        // Even a successful Update response with the same timestamp does
        // not prove this revision. A failed retry must clear prior authority.
        let conflicting = br#"{"modified":100}"#;
        let failed = site.push(true, &[conflicting]).await.unwrap();
        assert_eq!(failed["peers"], 0);
        assert_eq!(failed["published"], false);
        assert!(site
            .session
            .publication_guard(&site.address, &site.bytes)
            .await
            .is_err());

        let newer = br#"{"modified":101}"#;
        assert!(site.push(false, &[newer]).await.is_err());
        assert_eq!(site.push(false, &[&site.bytes]).await.unwrap(), "ok");
        assert!(site
            .session
            .publication_guard(&site.address, &site.bytes)
            .await
            .is_err());
    }
}
