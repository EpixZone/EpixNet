use super::*;

fn item(address: &str, id: &str, name: &str) -> Value {
    let mut row = listing(address, name);
    row["itemId"] = json!(id);
    row
}

#[test]
fn legacy_records_keep_the_same_signed_bytes() {
    let key = target_key(TARGET).unwrap();
    let mut record = Record {
        key: key.clone(),
        slot: "listing".into(),
        clock: 1,
        address: Some(TARGET.into()),
        item_id: None,
        value: json!({}),
    };
    assert_eq!(
        record.encoded().unwrap(),
        format!(
            r#"{{"key":"{key}","slot":"listing","clock":1,"address":"{TARGET}","value":{{}}}}"#
        )
    );
    record.address = None;
    record.value = Value::Null;
    assert_eq!(
        record.encoded().unwrap(),
        format!(r#"{{"key":"{key}","slot":"listing","clock":1,"address":null,"value":null}}"#)
    );
    record.item_id = Some(ITEM.into());
    assert!(record.encoded().is_err());
}

#[tokio::test]
async fn item_signature_binds_index_source_and_id() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let first = signed_root(None, true);
    let second = signed_root(None, true);
    let index = first["address"].as_str().unwrap();
    let clone = second["address"].as_str().unwrap();
    for manifest in [&first, &second] {
        install(&state, dir.path(), manifest).await;
    }
    select(&state, index, "listingoriginal").await;
    let submit = item(TARGET, SECOND, TITLE);
    for invalid in [
        json!({"address":TARGET,"slot":"listing","item_id":SECOND,"value":{}}),
        json!({"address":TARGET,"slot":"note","itemId":SECOND,"value":{}}),
        json!({"address":TARGET,"slot":"listing","itemId":SECOND,"value":"text"}),
        json!({"address":TARGET,"slot":"listing","itemId":null,"value":{}}),
        json!({"address":TARGET,"slot":"listing","itemId":1,"value":{}}),
        json!({"address":TARGET,"slot":"listing","itemId":"../file","value":{}}),
    ] {
        assert!(run(&state, index, "communityIndexPut", invalid)
            .await
            .is_err());
    }
    run(&state, index, "communityIndexPut", submit.clone())
        .await
        .unwrap();
    let raw = state.community_export(index).await.unwrap();
    assert!(state.community_import(clone, &raw).await.is_err());
    let mut snapshot = Snapshot::decode(index, &raw).unwrap();
    assert_eq!(snapshot.entries.len(), 1);
    let entry = &snapshot.entries[0].record;
    assert_eq!(entry.item_id.as_deref(), Some(SECOND));
    assert_eq!(entry.key, item_key(TARGET, SECOND).unwrap());
    for (address, id) in [(TARGET, ITEM), (OTHER, SECOND)] {
        let mut forged = snapshot.clone();
        let record = &mut forged.entries[0].record;
        record.address = Some(address.into());
        record.item_id = Some(id.into());
        record.key = item_key(address, id).unwrap();
        assert!(state
            .community_import(index, &forged.encode().unwrap())
            .await
            .is_err());
    }
    snapshot.index = clone.into();
    assert!(state
        .community_import(clone, &snapshot.encode().unwrap())
        .await
        .is_err());

    select(&state, clone, "listingclone").await;
    run(&state, clone, "communityIndexPut", submit)
        .await
        .unwrap();
    let original = state.community_export(clone).await.unwrap();
    let mut withdraw = item(TARGET, SECOND, TITLE);
    withdraw["value"] = Value::Null;
    run(&state, index, "communityIndexPut", withdraw)
        .await
        .unwrap();
    assert_eq!(state.community_export(clone).await.unwrap(), original);
}

#[tokio::test]
async fn withdrawn_item_is_an_opaque_tombstone_and_cannot_be_voted_via_a_sibling() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let manifest = signed_root(None, true);
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    select(&state, index, "listingwithdraw").await;
    let mut submit = item(TARGET, ITEM, ITEM_TITLE);
    run(&state, index, "communityIndexPut", submit.clone())
        .await
        .unwrap();
    let old = state.community_export(index).await.unwrap();
    submit["value"] = Value::Null;
    run(&state, index, "communityIndexPut", submit)
        .await
        .unwrap();
    let withdrawn = state.community_export(index).await.unwrap();
    assert_private(&withdrawn);
    assert_no_item_metadata(&withdrawn);
    let proof = Snapshot::decode(index, &withdrawn).unwrap();
    assert_eq!(proof.entries[0].record.key, item_key(TARGET, ITEM).unwrap());
    assert!(!state.community_import(index, &old).await.unwrap());
    drop(state);

    let offline = AppState::with_data_dir("test", dir.path());
    install(&offline, dir.path(), &manifest).await;
    assert_eq!(offline.community_export(index).await.unwrap(), withdrawn);
    select(&offline, index, "listingsibling").await;
    run(
        &offline,
        index,
        "communityIndexPut",
        item(TARGET, SIBLING, TITLE),
    )
    .await
    .unwrap();
    assert!(run(
        &offline,
        index,
        "communityIndexVote",
        item_vote(TARGET, ITEM, "abuse")
    )
    .await
    .is_err());
    let view = run(&offline, index, "communityIndexList", json!({}))
        .await
        .unwrap();
    assert_eq!(view["itemListings"], true);
    assert_eq!(view["entries"].as_array().unwrap().len(), 1);
    let row = &view["entries"][0];
    assert_eq!(row["itemId"], SIBLING);
    assert_eq!(row["key"], item_key(TARGET, SIBLING).unwrap());
}

async fn remove(state: &Arc<AppState>, index: &str, vote: Value, name: &str) {
    for n in 0..10 {
        select(state, index, &format!("{name}{n}")).await;
        run(state, index, "communityIndexVote", vote.clone())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn removal_covers_all_authors_then_source_suppresses_remaining_items() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let manifest = signed_root(None, true);
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    for (xid, title) in [("listingone", ITEM_TITLE), ("listingtwo", TITLE)] {
        select(&state, index, xid).await;
        run(
            &state,
            index,
            "communityIndexPut",
            item(TARGET, ITEM, title),
        )
        .await
        .unwrap();
    }
    let survivor = item(TARGET, SIBLING, "live sibling");
    for args in [survivor.clone(), item(OTHER, SIBLING, "other source")] {
        run(&state, index, "communityIndexPut", args).await.unwrap();
    }
    let old = state.community_export(index).await.unwrap();
    let authority = state.authority_for_index(index).await.unwrap();
    let snapshot = Snapshot::decode(index, &old).unwrap();
    assert_eq!(snapshot.entries.len(), 4);
    let source = target_key(TARGET).unwrap();
    let mut policy = authority.policy.clone();
    policy.blocked.insert(source.clone());
    let filtered = snapshot.view(&policy, None);
    assert_eq!(filtered["entries"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["entries"][0]["address"], OTHER);
    let entry = snapshot
        .entries
        .iter()
        .find(|e| e.record.key == item_key(TARGET, SIBLING).unwrap())
        .unwrap();
    let pending = || command::Change::Put {
        source: source.clone(),
        entry: entry.clone(),
    };
    let blank = Snapshot::empty(index);
    assert!(pending().commit(&blank, &authority.policy).is_ok());
    assert!(pending().commit(&blank, &policy).is_err());

    remove(
        &state,
        index,
        item_vote(TARGET, ITEM, "abuse"),
        "listingitemvoter",
    )
    .await;
    assert!(!state.community_import(index, &old).await.unwrap());
    let after = state.community_export(index).await.unwrap();
    let text = std::str::from_utf8(&after).unwrap();
    for term in [ITEM, ITEM_TITLE, TITLE] {
        assert!(!text.contains(term));
    }
    assert!(text.contains("live sibling") && text.contains("other source"));
    assert!(run(
        &state,
        index,
        "communityIndexPut",
        item(TARGET, ITEM, "again")
    )
    .await
    .is_err());

    remove(
        &state,
        index,
        json!({"address":TARGET,"reason":"scam"}),
        "listingsourcevoter",
    )
    .await;
    assert!(run(&state, index, "communityIndexPut", survivor)
        .await
        .is_err());
    assert!(run(
        &state,
        index,
        "communityIndexPut",
        item(TARGET, SECOND, "new")
    )
    .await
    .is_err());
    assert!(!state.community_import(index, &old).await.unwrap());
    // A literal blocked address must not be rebroadcast as another item's ID.
    assert!(run(
        &state,
        index,
        "communityIndexPut",
        item(OTHER, TARGET, "bypass")
    )
    .await
    .is_err());
    let proof = state.community_export(index).await.unwrap();
    let current = Snapshot::decode(index, &proof).unwrap();
    assert!(pending().commit(&current, &authority.policy).is_err());
    assert_private(&proof);
    let file = dir
        .path()
        .join("private/community-index")
        .join(format!("{index}.json"));
    assert_eq!(std::fs::read(file).unwrap(), proof);
    assert_eq!(current.entries.len(), 1);
    assert_eq!(current.entries[0].record.address.as_deref(), Some(OTHER));
    let peer_dir = tempfile::tempdir().unwrap();
    let peer = AppState::with_data_dir("test", peer_dir.path());
    install(&peer, peer_dir.path(), &manifest).await;
    assert!(peer
        .community_import_batch(index, vec![old, proof.clone()])
        .await
        .unwrap());
    assert!(!peer.community_import(index, &after).await.unwrap());
    assert_eq!(peer.community_export(index).await.unwrap(), proof);
}

#[tokio::test]
async fn legacy_policy_rejects_item_records_on_write_replay_and_restart_but_allows_item_votes() {
    let private = epix_crypt::new_seed();
    let enabled = signed_root_for(&private, None, true);
    let legacy = signed_root_for(&private, None, false);
    let index = legacy["address"].as_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let writer = AppState::with_data_dir("test", dir.path());
    install(&writer, dir.path(), &enabled).await;
    select(&writer, index, "listingpolicy").await;
    let submit = item(TARGET, ITEM, ITEM_TITLE);
    for args in [submit.clone(), listing(TARGET, TITLE)] {
        run(&writer, index, "communityIndexPut", args)
            .await
            .unwrap();
    }
    let old = writer.community_export(index).await.unwrap();
    let snapshot = Snapshot::decode(index, &old).unwrap();
    let entry = snapshot
        .entries
        .iter()
        .find(|e| e.record.item_id.is_some())
        .unwrap();
    let pending = command::Change::Put {
        source: target_key(TARGET).unwrap(),
        entry: entry.clone(),
    };
    assert!(pending
        .commit(&Snapshot::empty(index), &Policy::parse(&legacy).unwrap())
        .is_err());
    drop(writer);

    // A directory can turn off direct item listings after publication.
    // A restart must compact the old snapshot before re-exporting it.
    let offline = AppState::with_data_dir("test", dir.path());
    install(&offline, dir.path(), &legacy).await;
    let view = run(&offline, index, "communityIndexList", json!({}))
        .await
        .unwrap();
    assert_eq!(view["itemListings"], false);
    assert_eq!(view["itemVotes"], true);
    assert_eq!(view["entries"].as_array().unwrap().len(), 1);
    assert_eq!(view["entries"][0]["address"], TARGET);
    assert!(view["entries"][0].get("itemId").is_none());
    let sanitized = offline.community_export(index).await.unwrap();
    assert_no_item_metadata(&sanitized);
    assert!(!offline.community_import(index, &old).await.unwrap());
    let file = dir
        .path()
        .join("private/community-index")
        .join(format!("{index}.json"));
    assert_eq!(std::fs::read(file).unwrap(), sanitized);

    let peer_dir = tempfile::tempdir().unwrap();
    let peer = AppState::with_data_dir("test", peer_dir.path());
    install(&peer, peer_dir.path(), &legacy).await;
    assert!(peer.community_import(index, &old).await.unwrap());
    assert_eq!(peer.community_export(index).await.unwrap(), sanitized);
    select(&peer, index, "listingpolicypeer").await;
    assert!(run(&peer, index, "communityIndexPut", submit)
        .await
        .is_err());
    run(
        &peer,
        index,
        "communityIndexVote",
        item_vote(TARGET, ITEM, "keep"),
    )
    .await
    .unwrap();
    assert_no_item_metadata(&peer.community_export(index).await.unwrap());
}
