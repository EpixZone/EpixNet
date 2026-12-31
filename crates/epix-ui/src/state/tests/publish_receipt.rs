mod publish_receipt {
    use super::*;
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
            let dir = tempdir().unwrap();
            let key = epix_crypt::new_seed();
            let address = epix_crypt::privatekey_to_address(&key).unwrap();
            let mut root = json!({"address":address, "modified":100, "files":{}});
            epix_content::sign(&mut root, &key).unwrap();
            let bytes = epix_content::dumps_content(&root).into_bytes();
            let storage = XiteStorage::new(dir.path());
            storage.write(ROOT, &bytes).unwrap();
            let state = AppState::new("test");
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
                tokio::join!(self.publish(receipt), respond)
            })
            .await
            .expect("publish or confirmation stalled");
            outcome
        }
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
