async fn stage_author_update(
    state: &Arc<AppState>,
    address: &str,
    path: &str,
    key: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut updated = json!({
        "address": address, "inner_path": path, "modified": 43.0,
        "files": { "data.json": {
            "size": body.len(), "sha512": XiteStorage::hash_bytes(body),
            "b3": epix_blob::ObjId::of(body).to_string(),
        } },
    });
    epix_content::sign(&mut updated, key).unwrap();
    let bytes = serde_json::to_vec(&updated).unwrap();
    let applied = state
        .apply_inbound_update(
            address,
            path,
            Some(bytes.clone()),
            Some(43.0),
            None,
            None,
            UpdatePayload {
                defer_required_fetch: true,
                ..Default::default()
            },
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(applied, InboundUpdate::Deferred);
    bytes
}

#[tokio::test]
async fn ready_author_commits_while_another_file_is_still_in_flight() {
    let (_dir, state, address, storage, fast, _, key) = inline_merge_fixture().await;
    assert!(!state.has_staged_child(&address, &fast));
    let fast_file = fast.replace("content.json", "data.json");
    let expected = stage_author_update(&state, &address, &fast, &key, b"fast").await;
    assert!(state.has_staged_child(&address, &fast));
    let second = epix_crypt::new_seed();
    let user = epix_crypt::privatekey_to_address(&second).unwrap();
    let slow = format!("data/users/{user}/content.json");
    let slow_file = slow.replace("content.json", "data.json");
    let delayed = stage_author_update(&state, &address, &slow, &second, b"slow").await;
    let batch = state.deferred_child_batch(&address).await;
    assert_eq!(batch.len(), 2);

    let fetch = |wants: Vec<EdxWant>, progress: EdxBatchProgress| {
        assert!(wants.iter().all(|w| w.store_only && w.authority.is_none()));
        storage.write(&fast_file, b"fast").unwrap();
        progress(&fast_file, 4, 1);
        progress(&fast_file, 4, 1); // duplicate
        progress("unknown", 10, 1);
        async {
            // A batch barrier would deadlock here. The other author's
            // manifest must be committed before this request can finish.
            while storage.read(&fast).unwrap() != expected {
                tokio::task::yield_now().await;
            }
            assert!(!storage.exists(&slow));
            storage.write(&slow_file, b"slow").unwrap();
            // Simulate a lost callback. The final sweep still verifies it.
        }
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        state.prefetch_child_batches(batch, fetch),
    )
    .await
    .expect("ready author waited for batch");
    assert!(!storage.exists(&slow));
    state.promote_deferred_children(&address).await;
    assert_eq!(storage.read(&slow).unwrap(), delayed);
    assert!(state.pending_child_relays.lock().unwrap().is_empty());
}

#[tokio::test]
async fn later_page_can_commit_before_a_slow_first_page() {
    let (_dir, state, address, storage, path, _, key) = inline_merge_fixture().await;
    let file = path.replace("content.json", "data.json");
    let expected = stage_author_update(&state, &address, &path, &key, b"ready").await;
    // Fill one page with unresponsive requests ahead of the ready author.
    let mut batch: Vec<_> = (0..child_promotion::PREFETCH_PAGE)
        .map(|i| ("blocked".into(), EdxWant::path(format!("blocked/{i}"))))
        .collect();
    batch.extend(state.deferred_child_batch(&address).await);
    let fetch = |wants: Vec<EdxWant>, progress: EdxBatchProgress| {
        let ready = wants.iter().any(|want| want.inner_path == file);
        if ready {
            storage.write(&file, b"ready").unwrap();
            progress(&file, 5, 1);
        }
        async {
            while storage.read(&path).unwrap() != expected {
                tokio::task::yield_now().await;
            }
        }
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        state.prefetch_child_batches(batch, fetch),
    )
    .await
    .expect("earlier page blocked the next author");
    assert_eq!(storage.read(&path).unwrap(), expected);
}

#[tokio::test]
async fn child_promotion_is_scoped_and_does_not_queue_behind_a_busy_author() {
    let (_dir, state, address, storage, fast, _, key) = inline_merge_fixture().await;
    let expected = stage_author_update(&state, &address, &fast, &key, b"fast").await;
    let second = epix_crypt::new_seed();
    let user = epix_crypt::privatekey_to_address(&second).unwrap();
    let slow = format!("data/users/{user}/content.json");
    stage_author_update(&state, &address, &slow, &second, b"slow").await;
    storage
        .write(&fast.replace("content.json", "data.json"), b"fast")
        .unwrap();
    let earlier = storage.read(&fast).unwrap();
    let busy = state.acquire_manifest_guard(&address, &slow).await.unwrap();
    let outer = state.begin_child_sync(&address).await;
    let inner = state.begin_child_sync(&address).await;
    drop(inner);
    assert!(state.child_sync_active(&[], &address));

    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        state.promote_deferred_children("another-xite").await;
        state.retry_pending_child_relays().await;
    })
    .await
    .expect("unrelated or periodic pass waited on this xite");
    assert_eq!(storage.read(&fast).unwrap(), earlier);
    let keys = vec![
        AppState::pending_child_key(&address, &slow),
        AppState::pending_child_key(&address, &fast),
    ];
    let ((), ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(state.promote_child_keys(keys), async {
            while storage.read(&fast).unwrap() != expected {
                tokio::task::yield_now().await;
            }
            drop(busy);
        })
    })
    .await
    .expect("locked author blocked the whole pass");
    assert!(!storage.exists(&slow));
    drop(outer);
    assert!(!state.child_sync_active(&[], &address));
}
