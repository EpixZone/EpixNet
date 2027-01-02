use super::*;

const SET: &str = "communityIndexSetModeration";
const LIST: &str = "communityIndexList";
const VOTE: &str = "communityIndexVote";
const PUT: &str = "communityIndexPut";

fn setting(enabled: bool) -> Value {
    json!({"enabled":enabled, "expected":!enabled})
}

async fn owned(state: &Arc<AppState>, dir: &Path, manager: Option<&str>) -> String {
    let key = epix_crypt::new_seed();
    let manifest = signed_root_for(&key, manager, true);
    let index = manifest["address"].as_str().unwrap();
    install(state, dir, &manifest).await;
    state.set_xite_privatekey(index, &key).await.unwrap();
    index.to_owned()
}

#[tokio::test]
async fn settings_need_the_owner_key_and_a_current_signed_policy() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let key = epix_crypt::new_seed();
    let manifest = signed_root_for(&key, None, true);
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    let view = run(&state, index, LIST, json!({})).await.unwrap();
    assert_eq!(view["moderation"], true);
    assert_eq!(view["canSetModeration"], false);
    assert!(run(&state, index, SET, setting(false)).await.is_err());
    state.set_xite_privatekey(index, &key).await.unwrap();
    assert_eq!(
        run(&state, index, LIST, json!({})).await.unwrap()["canSetModeration"],
        true
    );
    for bad in [
        json!({"enabled":false}),
        json!({"enabled":0, "expected":true}),
        json!({"enabled":false,"expected":true,"blocked":[]}),
        json!({"enabled":false,"expected":true,"inner_path":"data/content.json"}),
        setting(true),
    ] {
        assert!(run(&state, index, SET, bad).await.is_err());
    }
    assert_eq!(run(&state, index, SET, setting(false)).await.unwrap(), "ok");
    assert!(run(&state, index, SET, setting(false)).await.is_err());
    let paused = state.content(index).await.unwrap();
    assert_eq!(paused["settings"]["communityIndex"]["moderation"], false);
    assert_eq!(paused["files"], manifest["files"]);
    assert_eq!(
        run(&state, index, LIST, json!({})).await.unwrap()["moderation"],
        false
    );
    let mut draft = paused;
    draft["title"] = json!("Unsigned edit");
    let bytes = serde_json::to_vec(&draft).unwrap();
    state
        .write_file(index, "content.json", &bytes)
        .await
        .unwrap();
    assert!(run(&state, index, SET, setting(true)).await.is_err());
    assert_eq!(
        std::fs::read(dir.path().join("data").join(index).join("content.json")).unwrap(),
        bytes
    );
}

#[tokio::test]
async fn pause_rejects_new_ballots_and_keeps_existing_removals_on_a_fresh_peer() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let address = owned(&state, dir.path(), None).await;
    let index = address.as_str();
    select(&state, index, "moderationeditor").await;
    for row in [listing(TARGET, TITLE), listing(OTHER, "retained")] {
        run(&state, index, PUT, row).await.unwrap();
    }
    let before = state.community_export(index).await.unwrap();
    let other = target_key(OTHER).unwrap();
    let mut late = Snapshot::empty(index);
    for n in 0..10 {
        select(&state, index, &format!("moderationvoter{n}")).await;
        run(
            &state,
            index,
            VOTE,
            json!({"address":TARGET,"reason":"scam"}),
        )
        .await
        .unwrap();
        late.votes.push(
            ballots::sign(&state, index, index, &other, "abuse")
                .await
                .unwrap(),
        );
    }
    let item = item_vote(OTHER, ITEM, "keep");
    run(&state, index, VOTE, item.clone()).await.unwrap();
    run(&state, index, SET, setting(false)).await.unwrap();
    select(&state, index, "pausedvoter").await;
    for args in [item.clone(), json!({"address":OTHER,"reason":"keep"})] {
        assert!(run(&state, index, VOTE, args)
            .await
            .unwrap_err()
            .contains("voting is off"));
    }
    let votes = late.encode().unwrap();
    assert!(!state.community_import(index, &votes).await.unwrap());
    assert!(run(&state, index, PUT, listing(TARGET, "replay"))
        .await
        .is_err());
    run(&state, index, PUT, listing(OTHER, "still editable"))
        .await
        .unwrap();
    let paused = run(&state, index, LIST, json!({})).await.unwrap();
    assert_eq!(paused["counts"][item_key(OTHER, ITEM).unwrap()]["total"], 1);
    assert!(paused["counts"].get(&other).is_none());
    let signed = state.content(index).await.unwrap();
    assert_eq!(
        signed["settings"]["communityIndex"]["blocked"],
        json!([target_key(TARGET).unwrap()])
    );
    assert!(!signed.to_string().contains(TITLE));
    let fresh = tempfile::tempdir().unwrap();
    let peer = AppState::with_data_dir("test", fresh.path());
    install(&peer, fresh.path(), &signed).await;
    peer.test_link_identity("moderationeditor").await;
    peer.community_import(index, &before).await.unwrap();
    let clean = run(&peer, index, LIST, json!({})).await.unwrap();
    assert_eq!(clean["entries"].as_array().unwrap().len(), 1);
    assert_eq!(clean["entries"][0]["address"], OTHER);
    let exported = peer.community_export(index).await.unwrap();
    assert!(!std::str::from_utf8(&exported).unwrap().contains(TITLE));
    run(&state, index, SET, setting(true)).await.unwrap();
    run(&state, index, VOTE, item).await.unwrap();
    assert_eq!(
        run(&state, index, LIST, json!({})).await.unwrap()["counts"]
            [item_key(OTHER, ITEM).unwrap()]["total"],
        2
    );
}

#[tokio::test]
async fn only_the_authorized_manager_with_a_grant_can_change_an_owned_merged_index() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (manager, _) = state.create_xite().await.unwrap();
    let (other, _) = state.create_xite().await.unwrap();
    let index = owned(&state, dir.path(), Some(&manager)).await;
    let mut params = setting(false);
    params["inner_path"] = json!(format!("merged-PublicIndex/{index}/content.json"));
    assert!(run(&state, &manager, SET, params.clone()).await.is_err());
    for caller in [&manager, &other] {
        state.add_permission(caller, "Merger:PublicIndex").await;
    }
    assert!(run(&state, &other, SET, params.clone()).await.is_err());
    run(&state, &manager, SET, params).await.unwrap();
    assert_eq!(
        run(&state, &index, LIST, json!({})).await.unwrap()["moderation"],
        false
    );
    let clone = state.clone_xite(&index, "", None).await.unwrap();
    let view = run(&state, &clone, LIST, json!({})).await.unwrap();
    assert_eq!(view["moderation"], true);
    assert_eq!(view["canSetModeration"], true);
    run(&state, &clone, SET, setting(false)).await.unwrap();
    assert_eq!(
        run(&state, &clone, LIST, json!({})).await.unwrap()["moderation"],
        false
    );
}
