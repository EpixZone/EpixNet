use super::*;
use crate::{command::WsSession, AppState, CommandRegistry, XiteEntry};
use epix_xite::XiteStorage;
use std::{path::Path, sync::Arc};

const TARGET: &str = "epix18c9p9yndy6yrnjweq98t7yv7629xvauesc08vg9uykh7eye4adzssg3m5n";
const OTHER: &str = "epix1x8g58j92atv2qt8g3akakh6vufu95ps2v9vvfs";
const TITLE: &str = "uniquely sensitive listing title";

fn root(manager: Option<&str>) -> Value {
    let private = epix_crypt::new_seed();
    let index = epix_crypt::privatekey_to_address(&private).unwrap();
    let mut root = json!({"address":index,"modified":1,"files":{},"merged_type":"PublicIndex",
        "settings":{"communityIndex":{"version":1,"minimum":10,"percent":75,
        "submissions":"xid","manager":manager}}});
    epix_content::sign(&mut root, &private).unwrap();
    root
}

async fn install(state: &Arc<AppState>, dir: &Path, root: &Value) {
    let index = root["address"].as_str().unwrap();
    let storage = XiteStorage::new(dir.join("data").join(index));
    storage
        .write("content.json", &serde_json::to_vec(root).unwrap())
        .unwrap();
    state
        .add_xite(
            index,
            XiteEntry {
                storage,
                content: Some(root.clone()),
            },
        )
        .await;
}

async fn run(
    state: &Arc<AppState>,
    caller: &str,
    cmd: &str,
    params: Value,
) -> Result<Value, String> {
    let session = WsSession::new(state.clone(), Some(caller.to_string()));
    CommandRegistry::with_defaults()
        .dispatch(&session, cmd, &params, 1)
        .await
}

fn listing(address: &str, name: &str) -> Value {
    json!({"address":address,"slot":"listing","value":{"name":name}})
}

async fn select(state: &Arc<AppState>, index: &str, name: &str) {
    let signer = state.test_link_identity(name).await;
    state.identity_select(index, Some(&signer)).await.unwrap();
}

#[test]
fn compatible_commitments_and_strict_threshold_policy() {
    assert_eq!(
        target_key(TARGET).unwrap(),
        "f1a217cb826011a0f7a7cab32405eb8fd02a6ed9ceb17e7616eba3019f767c3a"
    );
    assert_eq!(
        target_key(OTHER).unwrap(),
        "c8a0a46cce146ea7105b0e42dfb9f5d6429335c8316e9464c36fc159b08daba0"
    );
    assert!(target_key(&TARGET.to_uppercase()).is_err());
    let mut manifest = root(None);
    for (key, value) in [
        ("percent", json!(50)),
        ("percent", json!(101)),
        ("minimum", json!(0)),
        ("version", json!(2)),
    ] {
        let original = manifest["settings"]["communityIndex"][key].clone();
        manifest["settings"]["communityIndex"][key] = value;
        assert!(Policy::parse(&manifest).is_err());
        manifest["settings"]["communityIndex"][key] = original;
    }
}

fn assert_private(raw: &[u8]) {
    let text = std::str::from_utf8(raw).unwrap();
    for term in [TARGET, TITLE, "renamed target", "secret metadata"] {
        assert!(!text.contains(term), "removed metadata was retained");
    }
}

#[tokio::test]
async fn automatic_removal_compacts_all_slots_and_survives_replay_restart_and_new_peers() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let manifest = root(None);
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    assert!(
        run(&state, index, "communityIndexPut", listing(TARGET, TITLE))
            .await
            .is_err()
    );
    select(&state, index, "directoryeditor").await;
    for args in [
        listing(TARGET, TITLE),
        listing(OTHER, "retained"),
        json!({"address":OTHER,"slot":"feedback","value":{"note":format!("epix://{TARGET}/")}}),
        json!({"address":TARGET,"slot":"claim","value":{"title":"secret metadata","url":TARGET}}),
    ] {
        assert_eq!(
            run(&state, index, "communityIndexPut", args).await.unwrap(),
            "ok"
        );
    }
    let old = state.community_export(index).await.unwrap();
    run(
        &state,
        index,
        "communityIndexPut",
        listing(TARGET, "renamed target"),
    )
    .await
    .unwrap();
    let vote = |reason: &str| json!({"address":TARGET,"reason":reason});
    for n in 0..16 {
        select(&state, index, &format!("directoryvoter{n}")).await;
        let reason = if n < 4 { "keep" } else { "abuse" };
        run(&state, index, "communityIndexVote", vote(reason))
            .await
            .unwrap();
        assert!(run(&state, index, "communityIndexVote", vote("scam"))
            .await
            .is_err());
        let view = run(&state, index, "communityIndexList", json!({}))
            .await
            .unwrap();
        let count = &view["counts"][target_key(TARGET).unwrap()];
        assert_eq!(count["total"], n + 1);
        assert_eq!(count["removed"], n == 15);
        assert_eq!(count["own"], reason);
    }
    let proof = state.community_export(index).await.unwrap();
    assert_private(&proof);
    let file = dir
        .path()
        .join("private/community-index")
        .join(format!("{index}.json"));
    assert_eq!(std::fs::read(&file).unwrap(), proof);
    assert_private(
        &std::fs::read(dir.path().join("data").join(index).join("content.json")).unwrap(),
    );
    assert!(!state.community_import(index, &old).await.unwrap());
    assert!(run(
        &state,
        index,
        "communityIndexPut",
        listing(
            OTHER,
            &format!("https://example.org/{}/", TARGET.to_uppercase())
        )
    )
    .await
    .is_err());
    assert!(run(
        &state,
        index,
        "communityIndexPut",
        listing(TARGET, "try again")
    )
    .await
    .is_err());
    let other = tempfile::tempdir().unwrap();
    let peer = AppState::with_data_dir("test", other.path());
    install(&peer, other.path(), &manifest).await;
    let mut fake: Value = serde_json::from_slice(&proof).unwrap();
    fake["votes"][0]["reason"] = json!("spam");
    assert!(peer
        .community_import(index, &serde_json::to_vec(&fake).unwrap())
        .await
        .is_err());
    assert!(peer.community_import(index, &proof).await.unwrap());
    assert!(!peer.community_import(index, &old).await.unwrap());
    let view = run(&peer, index, "communityIndexList", json!({}))
        .await
        .unwrap();
    assert_eq!(view["entries"].as_array().unwrap().len(), 1);
    assert_eq!(view["entries"][0]["address"], OTHER);
    assert_private(&serde_json::to_vec(&view).unwrap());
    drop(state);
    let restarted = AppState::with_data_dir("test", dir.path());
    install(&restarted, dir.path(), &manifest).await;
    assert_eq!(restarted.community_export(index).await.unwrap(), proof);
    assert!(!restarted.community_import(index, &old).await.unwrap());
    assert!(restarted.remove_xite(index).await);
    assert!(!file.exists());
}

#[tokio::test]
async fn merged_commands_need_a_matching_manager_and_grant_and_reject_drafts() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (manager, _) = state.create_xite().await.unwrap();
    let (stranger, _) = state.create_xite().await.unwrap();
    let manifest = root(Some(&manager));
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    let mut args = listing(OTHER, "Public");
    args["inner_path"] = json!(format!("merged-PublicIndex/{index}/content.json"));
    select(&state, &manager, "mergedindexowner").await;
    assert!(run(&state, &manager, "communityIndexPut", args.clone())
        .await
        .is_err());
    for caller in [&stranger, &manager] {
        state.add_permission(caller, "Merger:PublicIndex").await;
    }
    assert!(run(&state, &stranger, "communityIndexPut", args.clone())
        .await
        .is_err());
    assert_eq!(
        run(&state, &manager, "communityIndexPut", args.clone())
            .await
            .unwrap(),
        "ok"
    );
    state
        .remove_permission(&manager, "Merger:PublicIndex")
        .await;
    assert!(run(&state, &manager, "communityIndexPut", args)
        .await
        .is_err());
    let mut draft = manifest.clone();
    draft["settings"]["communityIndex"]["minimum"] = json!(1);
    state
        .write_file(index, "content.json", &serde_json::to_vec(&draft).unwrap())
        .await
        .unwrap();
    assert!(state.community_export(index).await.is_none());
    assert!(run(&state, index, "communityIndexList", json!({}))
        .await
        .is_err());
}

#[tokio::test]
async fn withdrawals_keep_only_a_hash_and_cannot_be_reversed_by_a_stale_peer() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let manifest = root(None);
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    select(&state, index, "directorywithdraw").await;
    run(&state, index, "communityIndexPut", listing(TARGET, TITLE))
        .await
        .unwrap();
    let old = state.community_export(index).await.unwrap();
    run(
        &state,
        index,
        "communityIndexPut",
        json!({"address":TARGET,"slot":"listing","value":null}),
    )
    .await
    .unwrap();
    assert!(!state.community_import(index, &old).await.unwrap());
    assert_private(&state.community_export(index).await.unwrap());
}

#[tokio::test]
async fn one_scan_combines_keep_votes_before_settling_and_ignores_a_fake_removal() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let manifest = root(None);
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    select(&state, index, "batchlisting").await;
    run(&state, index, "communityIndexPut", listing(TARGET, TITLE))
        .await
        .unwrap();
    let key = target_key(TARGET).unwrap();
    let mut yes = Snapshot::empty(index);
    let mut no = Snapshot::empty(index);
    for n in 0..14 {
        select(&state, index, &format!("batchvote{n}")).await;
        let (group, reason) = if n < 10 {
            (&mut yes, "scam")
        } else {
            (&mut no, "keep")
        };
        group.votes.push(
            ballots::sign(&state, index, index, &key, reason)
                .await
                .unwrap(),
        );
    }
    let mut forged = serde_json::to_value(&yes).unwrap();
    forged["removed"] = json!([key]);
    assert!(state
        .community_import(index, &serde_json::to_vec(&forged).unwrap())
        .await
        .is_err());
    assert!(state
        .community_import_batch(index, vec![yes.encode().unwrap(), no.encode().unwrap()])
        .await
        .unwrap());
    let view = run(&state, index, "communityIndexList", json!({}))
        .await
        .unwrap();
    assert_eq!(view["counts"][&key]["total"], 14);
    assert_eq!(view["counts"][&key]["removed"], false);
    assert_eq!(view["entries"][0]["address"], TARGET);
    let mut altered: Value =
        serde_json::from_slice(&state.community_export(index).await.unwrap()).unwrap();
    altered["entries"][0]["record"]["value"]["name"] = json!("tampered title");
    assert!(state
        .community_import(index, &serde_json::to_vec(&altered).unwrap())
        .await
        .is_err());
    assert_eq!(
        run(&state, index, "communityIndexList", json!({}))
            .await
            .unwrap(),
        view
    );
}

#[test]
fn an_inactive_keep_cannot_trigger_removal_or_block_other_subjects() {
    let mut state = Snapshot::empty(OTHER);
    let key = target_key(TARGET).unwrap();
    let other = target_key(OTHER).unwrap();
    let ballot = |key: &str, n: usize, reason: &str| Ballot {
        key: key.into(),
        xid: format!("voter{n}.epix"),
        reason: reason.into(),
        signature: String::new(),
        auth: String::new(),
    };
    for n in 0..10 {
        state.votes.push(ballot(&key, n, "abuse"));
        state.votes.push(ballot(&other, n, "abuse"));
    }
    for n in 10..14 {
        state.votes.push(ballot(&key, n, "keep"));
    }
    state.exclude_inactive(&BTreeSet::from(["voter13.epix".into()]));
    let policy = Policy::parse(&root(None)).unwrap();
    assert_eq!(state.blocked(&policy), BTreeSet::from([other]));
    assert!(state.votes.iter().all(|v| v.key != key));
}
