#[tokio::test]
async fn recovered_records_merge_with_local_posts_and_notify_once() {
    let (_dir, state, xite, storage, child, posts, key) = inline_merge_fixture().await;
    let generation = state.xite_membership_generation(&xite).await.unwrap();
    let manifest = storage.read(&child).unwrap();
    let local = signed_merge_record(&key, "already here");
    let remote = signed_merge_record(&key, "missed while offline");
    let bytes = record_delta(remote.clone());
    storage.write(&posts, &record_delta(local.clone())).unwrap();
    let mut events = state.subscribe_events();

    // The relay may have gone away by the time its response is committed.
    let first = state
        .merge_recovered_records(&xite, generation, &posts, &bytes)
        .await;
    assert!(first.changed);
    assert_eq!(first.served, 1);
    let committed = storage.read(&posts).unwrap();
    let records = epix_content::records_of(&serde_json::from_slice(&committed).unwrap());
    assert_eq!(records.len(), 2);
    assert!(records.contains(&local) && records.contains(&remote));
    let done = json!(["file_done", posts]);
    assert_eq!(
        drain_pushed(&mut events)
            .iter()
            .filter(|(_, event)| event["params"]["event"] == done)
            .count(),
        1
    );

    let duplicate = state
        .merge_recovered_records(&xite, generation, &posts, &bytes)
        .await;
    assert!(!duplicate.changed);
    assert_eq!(duplicate.served, 1);
    assert_eq!(storage.read(&posts).unwrap(), committed);
    assert_eq!(storage.read(&child).unwrap(), manifest);
    assert!(drain_pushed(&mut events)
        .iter()
        .all(|(_, event)| event["params"]["event"] != done));
}

#[tokio::test]
async fn recovered_records_require_valid_signatures_and_current_authority() {
    let (_dir, state, xite, storage, child, posts, key) = inline_merge_fixture().await;
    let generation = state.xite_membership_generation(&xite).await.unwrap();
    let original = storage.read(&posts).unwrap();
    let mut tampered = signed_merge_record(&key, "signed");
    tampered["body"] = json!("altered");
    let stranger = signed_merge_record(&epix_crypt::new_seed(), "wrong author");
    let mut events = state.subscribe_events();
    for bytes in [
        b"{".to_vec(),
        record_delta(tampered),
        record_delta(stranger),
    ] {
        let outcome = state
            .merge_recovered_records(&xite, generation, &posts, &bytes)
            .await;
        assert!(!outcome.changed);
        assert_eq!(outcome.served, 0);
    }

    // The record itself is valid, but its governing manifest changed on disk.
    let bytes = record_delta(signed_merge_record(&key, "formerly allowed"));
    storage.write(&child, b"{}").unwrap();
    let outcome = state
        .merge_recovered_records(&xite, generation, &posts, &bytes)
        .await;
    assert!(!outcome.changed);
    assert_eq!(outcome.served, 0);
    assert_eq!(storage.read(&posts).unwrap(), original);
    assert!(drain_pushed(&mut events)
        .iter()
        .all(|(_, event)| event["params"]["event"][0] != "file_done"));
}

#[tokio::test]
async fn recovered_records_cannot_cross_a_registration_change() {
    let (_dir, state, xite, storage, _, posts, key) = inline_merge_fixture().await;
    let previous = state.xite_membership_generation(&xite).await.unwrap();
    let bytes = record_delta(signed_merge_record(&key, "late response"));
    let original = storage.read(&posts).unwrap();
    // Reuse the address, path and signing authority. Only the registration differs.
    let content = state.content(&xite).await;
    state
        .add_xite(
            &xite,
            XiteEntry {
                storage: storage.clone(),
                content,
            },
        )
        .await;
    let current = state.xite_membership_generation(&xite).await.unwrap();
    assert_ne!(previous, current);

    let stale = state
        .merge_recovered_records(&xite, previous, &posts, &bytes)
        .await;
    assert!(!stale.changed);
    assert_eq!(stale.served, 0);
    assert_eq!(storage.read(&posts).unwrap(), original);
    let fresh = state
        .merge_recovered_records(&xite, current, &posts, &bytes)
        .await;
    assert!(fresh.changed);
}

struct TestRecordSource(PeerAddr, tokio::sync::mpsc::UnboundedSender<SignedRequest>);

#[async_trait::async_trait]
impl LiveRecordSource for TestRecordSource {
    async fn listing(&self, _: &str, _: u64) -> Vec<(String, u64, u64)> {
        panic!("small views should need no list round trip");
    }

    async fn read(&self, _: &str, path: &str, limit: usize) -> Option<Vec<u8>> {
        assert!(limit <= 128 * 1024);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.1.send((self.0.clone(), path.to_owned(), tx)).unwrap();
        rx.await.unwrap().unwrap()
    }
}

#[tokio::test]
async fn recovered_view_reads_once_without_waiting_for_an_old_pass() {
    use futures_util::FutureExt;
    let (_dir, state, xite, storage, _, posts, key) = inline_merge_fixture().await;
    let (peers, mut requests) = merge_requests(&state).await;
    let views = [xite.clone()];
    let wake = LiveCatchup::default();
    state.add_peers(&xite, peers[..2].iter().cloned()).await;
    state.catch_up_live_records(&peers[0], &views, &wake).await;
    assert!(requests.try_recv().is_err(), "page closed");

    state.register_bound_conn(&xite, 1);
    let mut stalled = Box::pin(state.edx_fetch_signed(peers[1].clone(), &xite, "content.json"));
    assert!(stalled.as_mut().now_or_never().is_none());
    let (_, _, old_reply) = requests.try_recv().unwrap();

    let mut recovered = Box::pin(state.catch_up_live_records(&peers[0], &views, &wake));
    // The async file-size check can yield before the request is issued.
    // Drive recovery up to that request while the old read remains stalled.
    let (peer, path, reply) = tokio::select! {
        _ = recovered.as_mut() => panic!("recovery completed without fetching the open view"),
        request = requests.recv() => request.expect("recovery request"),
        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("recovery stalled"),
    };
    assert_eq!((peer, path), (peers[0].clone(), posts.clone()));
    state.catch_up_live_records(&peers[1], &views, &wake).await;
    assert!(requests.try_recv().is_err(), "duplicate recovery");
    let post = signed_merge_record(&key, "arrived first");
    reply.send(Ok(Some(record_delta(post.clone())))).unwrap();
    recovered.await;
    assert!(stalled.as_mut().now_or_never().is_none());
    let committed = serde_json::from_slice(&storage.read(&posts).unwrap()).unwrap();
    assert_eq!(epix_content::records_of(&committed), vec![post]);
    old_reply.send(Ok(None)).unwrap();
    assert_eq!(stalled.await, Some(Ok(None)));

    storage.write(&posts, &vec![0; 128 * 1024 + 1]).unwrap();
    state
        .catch_up_live_records(&peers[0], &views, &LiveCatchup::default())
        .await;
    assert!(
        requests.try_recv().is_err(),
        "large histories use normal sync"
    );
}
