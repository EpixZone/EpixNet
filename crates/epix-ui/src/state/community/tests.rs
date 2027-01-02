use super::*;
use crate::{command::WsSession, AppState, CommandRegistry, XiteEntry};
use epix_xite::XiteStorage;
use std::{path::Path, sync::Arc};

const TARGET: &str = "epix18c9p9yndy6yrnjweq98t7yv7629xvauesc08vg9uykh7eye4adzssg3m5n";
const OTHER: &str = "epix1x8g58j92atv2qt8g3akakh6vufu95ps2v9vvfs";
const TITLE: &str = "uniquely sensitive listing title";

fn root(manager: Option<&str>) -> Value {
    signed_root(manager, false)
}

fn signed_root(manager: Option<&str>, item_listings: bool) -> Value {
    signed_root_for(&epix_crypt::new_seed(), manager, item_listings)
}

fn signed_root_for(private: &str, manager: Option<&str>, item_listings: bool) -> Value {
    let index = epix_crypt::privatekey_to_address(private).unwrap();
    let mut root = json!({"address":index,"modified":1,"files":{},"merged_type":"PublicIndex",
        "settings":{"communityIndex":{"version":1,"minimum":10,"percent":75,
        "submissions":"xid","manager":manager}}});
    if item_listings {
        root["settings"]["communityIndex"]["itemListings"] = json!(true);
    }
    epix_content::sign(&mut root, private).unwrap();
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
        ("itemListings", json!("true")),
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

const ITEM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND: &str = "Library/Video.mp4:_-@9";
const SIBLING: &str = "Episode-2.webm";
const ITEM_TITLE: &str = "sensitive file name.mp4";

fn item_vote(address: &str, id: &str, reason: &str) -> Value {
    json!({"address":address,"itemId":id,"reason":reason})
}

#[test]
fn item_keys_match_the_registry_and_preserve_case_and_source_scope() {
    // RemovalRegistry.targetKey("epix-xite-removal-v1", "item", {address, itemId})
    for (source, id, expected) in [
        (
            TARGET,
            ITEM,
            "9aca77a7693b9d79f75f78686be99509399c2ddb9823e3d2ff636ec60b315cb2",
        ),
        (
            OTHER,
            ITEM,
            "9369cfe61922caf2aee58a2f0a923318d771ead48b1c49aa47ac906e139a2396",
        ),
        (
            TARGET,
            SECOND,
            "a1809fb59db0387a8e9c9266346cfda5f8b99998bb98fa8419a265e55d3d09a7",
        ),
    ] {
        assert_eq!(item_key(source, id).unwrap(), expected);
    }
    assert!(item_key(TARGET, "a").is_ok());
    assert!(item_key(TARGET, &"a".repeat(256)).is_ok());
    assert!(item_key(TARGET, &"a".repeat(257)).is_err());
    assert_ne!(
        item_key(TARGET, SECOND),
        item_key(TARGET, &SECOND.to_lowercase())
    );
    for id in [
        "", "abc/", ":a", "_name", ".hidden", "-1", "../x", "a/.", "a/../b", "a//b", "w?x", "a b",
        "é", "abc\n", "abc\\xyz",
    ] {
        assert!(item_key(TARGET, id).is_err(), "{id:?}");
    }
}

#[test]
fn item_reference_scrubbing_keeps_unrelated_links() {
    let blocked = BTreeSet::from([
        item_key(TARGET, ITEM).unwrap(),
        item_key(TARGET, SECOND).unwrap(),
    ]);
    let contains = |value| {
        Record {
            key: target_key(OTHER).unwrap(),
            slot: "listing".into(),
            clock: 1,
            address: Some(OTHER.into()),
            item_id: None,
            value,
        }
        .references_block(&blocked)
    };
    for link in [
        format!("epix://{TARGET}/?file={ITEM}"),
        format!("http://127.0.0.1:1234/{TARGET}/?view=full&item={SECOND}#preview"),
        format!(
            "https://{}.EPIX/?file={ITEM}&more=true",
            TARGET.to_uppercase()
        ),
    ] {
        assert!(contains(json!({"nested":[{(link):"comment"}]})));
    }
    for link in [
        format!("epix://{TARGET}/?file={SIBLING}"),
        format!("https://{OTHER}.epix/?file={ITEM}"),
        format!("epix://{TARGET}/?item={}", SECOND.to_lowercase()),
        format!("epix://{TARGET}/?file={ITEM}suffix"),
        format!("epix://{TARGET}/?filename={ITEM}"),
        format!("epix://{TARGET}/?view=x epix://{OTHER}/?view=x&file={ITEM}"),
        format!("epix://{TARGET}/?next=https://{OTHER}.epix/?view=x&file={ITEM}"),
    ] {
        assert!(!contains(json!({"link":link})), "{link}");
    }
}

#[tokio::test]
async fn an_invalid_or_unlisted_item_never_becomes_an_address_vote() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let manifest = root(None);
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    select(&state, index, "itemidchecks").await;
    let request = item_vote(TARGET, ITEM, "abuse");
    assert!(run(&state, index, "communityIndexVote", request.clone())
        .await
        .is_err());
    run(&state, index, "communityIndexPut", listing(TARGET, TITLE))
        .await
        .unwrap();
    for invalid in [
        Value::Null,
        json!(true),
        json!(42),
        json!([ITEM]),
        json!({"id":ITEM}),
        json!(""),
        json!("a/.."),
        json!("a".repeat(257)),
    ] {
        let mut args = request.clone();
        args["itemId"] = invalid;
        assert!(run(&state, index, "communityIndexVote", args)
            .await
            .is_err());
    }
    let wrong = json!({"address":TARGET,"item_id":ITEM,"reason":"scam"});
    assert!(run(&state, index, "communityIndexVote", wrong)
        .await
        .is_err());
    let view = run(&state, index, "communityIndexList", json!({}))
        .await
        .unwrap();
    assert_eq!(view["itemVotes"], true);
    assert_eq!(view["counts"], json!({}));

    // Simulate a withdrawal between signature creation and the write lock.
    let authority = state.authority_for_index(index).await.unwrap();
    let snapshot = state.index_snapshot(&authority).await.unwrap();
    let mut policy = authority.policy.clone();
    policy.blocked.insert(item_key(TARGET, ITEM).unwrap());
    let view = snapshot.view(&policy, None);
    assert_eq!(view["entries"][0]["address"], TARGET);
    assert_eq!(
        view["counts"][item_key(TARGET, ITEM).unwrap()]["removed"],
        true
    );
    let ballot = ballots::sign(
        &state,
        index,
        index,
        &item_key(TARGET, ITEM).unwrap(),
        "abuse",
    )
    .await
    .unwrap();
    let pending = || command::Change::Vote {
        listing: target_key(TARGET).unwrap(),
        ballot: ballot.clone(),
    };
    assert!(pending().commit(&snapshot, &policy).is_err());
    assert!(pending().commit(&snapshot, &authority.policy).is_ok());
    run(
        &state,
        index,
        "communityIndexPut",
        json!({"address":TARGET,"slot":"listing","value":null}),
    )
    .await
    .unwrap();
    assert!(run(&state, index, "communityIndexVote", request)
        .await
        .is_err());
    assert!(state
        .index_transaction(&authority, |current| pending()
            .commit(current, &authority.policy))
        .await
        .is_err());
    assert!(state
        .index_snapshot(&authority)
        .await
        .unwrap()
        .votes
        .is_empty());
}

fn assert_no_item_metadata(raw: &[u8]) {
    let text = std::str::from_utf8(raw).unwrap();
    for secret in [ITEM, ITEM_TITLE, SECOND, SIBLING, "itemId"] {
        assert!(
            !text.contains(secret),
            "item metadata survived in the index"
        );
    }
}

async fn cast_item_votes(state: &Arc<AppState>, index: &str) {
    let first = item_key(TARGET, ITEM).unwrap();
    let second = item_key(TARGET, SECOND).unwrap();
    for n in 0..16 {
        select(state, index, &format!("directoryitemvoter{n}")).await;
        let reason = if n < 4 { "keep" } else { "abuse" };
        run(
            state,
            index,
            "communityIndexVote",
            item_vote(TARGET, ITEM, reason),
        )
        .await
        .unwrap();
        assert!(run(
            state,
            index,
            "communityIndexVote",
            item_vote(TARGET, ITEM, "scam")
        )
        .await
        .is_err());
        if n < 10 {
            run(
                state,
                index,
                "communityIndexVote",
                item_vote(TARGET, SECOND, "scam"),
            )
            .await
            .unwrap();
        }
        if n == 0 {
            run(
                state,
                index,
                "communityIndexVote",
                item_vote(OTHER, ITEM, "keep"),
            )
            .await
            .unwrap();
            run(
                state,
                index,
                "communityIndexVote",
                item_vote(TARGET, SIBLING, "keep"),
            )
            .await
            .unwrap();
        }
        let view = run(state, index, "communityIndexList", json!({}))
            .await
            .unwrap();
        assert_eq!(view["counts"][&first]["total"], n + 1);
        assert_eq!(view["counts"][&first]["own"], reason);
        // 11/15 is insufficient. 12/16 reaches exactly 75%. A separate
        // item with unanimous removal votes still needs ten voters.
        assert_eq!(view["counts"][&first]["removed"], n == 15);
        assert_eq!(view["counts"][&second]["removed"], n >= 9);
    }
}

#[tokio::test]
async fn item_decisions_survive_replay_restart_fresh_peers_and_source_removal() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let manifest = root(None);
    let index = manifest["address"].as_str().unwrap();
    install(&state, dir.path(), &manifest).await;
    select(&state, index, "directoryitemauthor").await;
    let reference = json!({"address":OTHER,"slot":"feedback","value":{
        "name":ITEM_TITLE,"url":format!("epix://{TARGET}/?file={ITEM}")}});
    for args in [
        listing(TARGET, TITLE),
        listing(OTHER, "other source"),
        reference.clone(),
    ] {
        run(&state, index, "communityIndexPut", args).await.unwrap();
    }
    let stale = state.community_export(index).await.unwrap();
    cast_item_votes(&state, index).await;
    let proof = state.community_export(index).await.unwrap();
    assert_no_item_metadata(&proof);
    assert!(!std::str::from_utf8(&proof).unwrap().contains("itemVotes"));
    let file = dir
        .path()
        .join("private/community-index")
        .join(format!("{index}.json"));
    assert_eq!(std::fs::read(file).unwrap(), proof);
    assert!(!state.community_import(index, &stale).await.unwrap());
    assert!(run(&state, index, "communityIndexPut", reference)
        .await
        .is_err());
    drop(state);

    let offline = AppState::with_data_dir("test", dir.path());
    install(&offline, dir.path(), &manifest).await;
    assert_eq!(offline.community_export(index).await.unwrap(), proof);
    let peer_dir = tempfile::tempdir().unwrap();
    let peer = AppState::with_data_dir("test", peer_dir.path());
    install(&peer, peer_dir.path(), &manifest).await;
    assert!(peer.community_import(index, &proof).await.unwrap());
    assert!(!peer.community_import(index, &stale).await.unwrap());
    let view = run(&peer, index, "communityIndexList", json!({}))
        .await
        .unwrap();
    assert_no_item_metadata(&serde_json::to_vec(&view).unwrap());
    assert_eq!(view["version"], 1);
    assert_eq!(view["itemVotes"], true);
    assert_eq!(view["entries"].as_array().unwrap().len(), 2);
    assert!(view["counts"].get(target_key(TARGET).unwrap()).is_none());
    assert_eq!(
        view["counts"][item_key(TARGET, ITEM).unwrap()]["removed"],
        true
    );
    for key in [
        item_key(TARGET, SIBLING).unwrap(),
        item_key(OTHER, ITEM).unwrap(),
    ] {
        assert_eq!(view["counts"][key]["removed"], false);
    }
    for n in 0..10 {
        select(&peer, index, &format!("itemsourcevoter{n}")).await;
        assert!(run(
            &peer,
            index,
            "communityIndexVote",
            item_vote(TARGET, ITEM, "keep")
        )
        .await
        .is_err());
        run(
            &peer,
            index,
            "communityIndexVote",
            json!({"address":TARGET,"reason":"abuse"}),
        )
        .await
        .unwrap();
    }
    assert!(run(
        &peer,
        index,
        "communityIndexVote",
        item_vote(TARGET, SIBLING, "scam")
    )
    .await
    .is_err());
    assert!(!peer.community_import(index, &proof).await.unwrap());
    let final_proof = peer.community_export(index).await.unwrap();
    assert_no_item_metadata(&final_proof);
    assert_private(&final_proof);
    assert!(offline.community_import(index, &final_proof).await.unwrap());
    assert_eq!(offline.community_export(index).await.unwrap(), final_proof);
}

mod listings;
mod moderation_policy;
