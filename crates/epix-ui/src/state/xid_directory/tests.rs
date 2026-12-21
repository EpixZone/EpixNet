use super::{AppState, XiteStorage, ROOT, XID_XITE_ADDRESS as XID};
use crate::state::{ContentSyncer, XiteEntry};
use epix_content::user_sync::RULES;
use epix_content::xid::{DIRECTORY_BYTES, LOOKUP_LIMIT};
use epix_edx::msg::USER_PAGE_LIMIT;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

const NAME: &str = "target.epix";
const TARGET: &str = "data/users/target.epix/content.json";
const DATA: &str = "data/users/target.epix/data.json";

async fn directory(storage: &XiteStorage) -> Arc<AppState> {
    let state = AppState::new("test");
    let root = json!({"address":XID,"modified":1, "includes":{RULES:{}}});
    state
        .add_xite(
            XID,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root.clone()),
            },
        )
        .await;
    let rules = json!({"modified":2,"user_contents":{}});
    for (path, content) in [(ROOT, &root), (RULES, &rules)] {
        storage
            .write(path, &serde_json::to_vec(content).unwrap())
            .unwrap();
    }
    state.replace_verified_manifest_chains(
        XID,
        HashMap::from([
            (ROOT.to_owned(), Vec::new()),
            (RULES.to_owned(), vec![RULES.to_owned()]),
        ]),
    );
    state.verified_manifest_contents.write().unwrap().insert(
        XID.into(),
        HashMap::from([(ROOT.to_owned(), root), (RULES.to_owned(), rules)]),
    );
    state
}

fn install(state: &AppState, storage: &XiteStorage, path: &str, content: Value) {
    storage
        .write(path, &serde_json::to_vec(&content).unwrap())
        .unwrap();
    assert!(state.new_xid_slot(XID, path));
    state.insert_xid_slot(XID, path, vec![RULES.into(), path.into()], &content, &[]);
    assert!(!state.new_xid_slot(XID, path));
}

#[derive(Default)]
struct Recorder(Mutex<Vec<Vec<String>>>);

#[async_trait::async_trait]
impl ContentSyncer for Recorder {
    async fn sync_user_content(&self, _: &str) -> (u64, Vec<String>) {
        panic!("unexpected inventory")
    }
    async fn sync_xid_names(&self, address: &str, names: &[String]) -> Result<(), String> {
        assert_eq!(address, XID);
        tokio::task::yield_now().await;
        let mut calls = self.0.lock().unwrap();
        calls.push(names.to_vec());
        if calls.len() == 1 {
            Err("offline".into())
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn exact_readers_coalesce_retry_and_refuse_untrusted_paths() {
    let temp = tempfile::tempdir().unwrap();
    let state = directory(&XiteStorage::new(temp.path())).await;
    let recorder = Arc::new(Recorder::default());
    state.set_content_syncer(recorder.clone()).await;
    let names = vec![NAME.to_owned(), NAME.to_owned()];
    assert!(state.sync_xid_names(XID, &[]).await.is_ok());
    assert!(state
        .sync_xid_names(XID, &["../x.epix".into()])
        .await
        .is_err());
    assert!(state
        .sync_xid_names(XID, &vec![NAME.into(); LOOKUP_LIMIT + 1])
        .await
        .is_err());
    assert!(state.sync_xid_names("ordinary", &names).await.is_err());
    assert!(state.sync_xid_names(XID, &names).await.is_err());
    let (a, b) = tokio::join!(
        state.sync_xid_names(XID, &names),
        state.sync_xid_names(XID, &names)
    );
    a.unwrap();
    b.unwrap();
    state
        .sync_xid_names(XID, &[NAME.to_owned(), "other.epix".to_owned()])
        .await
        .unwrap();
    assert_eq!(
        recorder.0.lock().unwrap().as_slice(),
        [vec![NAME], vec![NAME], vec!["other.epix"]]
    );
}

#[tokio::test]
async fn privacy_change_applies_to_queued_lookups_and_preserves_explicit_requests() {
    let temp = tempfile::tempdir().unwrap();
    let state = directory(&XiteStorage::new(temp.path())).await;
    let recorder = Arc::new(Recorder::default());
    state.set_content_syncer(recorder.clone()).await;
    let names = [NAME.to_owned()];
    assert!(state.auto_verify_senders().await);
    let guard = state.xid_requests.0.lock().await;
    let pending = state.sync_unknown_senders(XID, &names);
    tokio::pin!(pending);
    tokio::select! {
        biased;
        result = &mut pending => panic!("lookup skipped its queue: {result:?}"),
        _ = tokio::task::yield_now() => {}
    }
    state
        .config_set("channel_auto_verify_senders", json!("false"))
        .await;
    drop(guard);
    pending.await.unwrap();
    state.sync_unknown_senders(XID, &names).await.unwrap();
    assert!(recorder.0.lock().unwrap().is_empty());

    state
        .config_set("channel_auto_verify_senders", json!(true))
        .await;
    assert!(state.sync_unknown_senders(XID, &names).await.is_err());
    state.sync_unknown_senders(XID, &names).await.unwrap();
    assert_eq!(
        recorder.0.lock().unwrap().len(),
        1,
        "do not hammer an offline peer"
    );

    state
        .config_set("channel_auto_verify_senders", json!(false))
        .await;
    state.sync_xid_names(XID, &names).await.unwrap();
    assert_eq!(
        recorder.0.lock().unwrap().as_slice(),
        [vec![NAME], vec![NAME]]
    );
}

#[test]
fn pending_lookups_share_a_bounded_retry_budget_across_channels() {
    let mut recent = super::Recent::default();
    let mut names: Vec<_> = (0..300).map(|i| format!("sender{i}.epix")).collect();
    recent.limit_sender_queries(1, &mut names);
    assert_eq!(names.len(), 256);
    let mut next = vec![NAME.to_owned()];
    recent.limit_sender_queries(1, &mut next);
    assert!(next.is_empty());
    for at in recent.attempts.values_mut() {
        *at -= std::time::Duration::from_secs(61);
    }
    next.push(NAME.to_owned());
    recent.limit_sender_queries(1, &mut next);
    assert_eq!(next, [NAME]);
}

#[tokio::test]
async fn cached_files_must_match_the_accepted_slot_and_remain_unlisted() {
    let temp = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(temp.path());
    let state = directory(&storage).await;
    let bytes = b"hello";
    storage.write(DATA, bytes).unwrap();
    assert!(state.xid_bundle_files(XID, NAME).await.is_empty());
    let info = json!({"size":bytes.len(),"sha512":XiteStorage::hash_bytes(bytes)});
    let extra = "data/users/target.epix/data-epix1b.json";
    storage.write(extra, bytes).unwrap();
    install(
        &state,
        &storage,
        TARGET,
        json!({"modified":3,"files":{"data.json":info,"data-epix1b.json":info}}),
    );
    assert!(state
        .xid_bundle_files(XID, "../target.epix")
        .await
        .is_empty());
    assert_eq!(state.xid_bundle_files(XID, NAME).await.len(), 2);
    storage.write(DATA, b"other").unwrap();
    assert!(state.xid_bundle_files(XID, NAME).await.is_empty());
    storage.write(DATA, bytes).unwrap();
    storage.write(extra, b"hello-more").unwrap();
    assert!(state.xid_bundle_files(XID, NAME).await.is_empty());
    assert!(!state.accepts_user_manifest(XID, TARGET).await);
    assert!(state.accepts_user_manifest(XID, RULES).await);
    assert!(state.accepts_user_manifest("ordinary", TARGET).await);
    assert!(state
        .edx_read_verified_signed(XID, TARGET, DIRECTORY_BYTES)
        .await
        .is_none());
    assert!(state
        .edx_user_page(XID, "", DIRECTORY_BYTES)
        .await
        .is_none());
    let paths = state.list_modified(XID, 0.0).await;
    assert_eq!(paths.len(), 2);
    assert!(!paths.contains_key(TARGET));
    let listed = state
        .edx_verified_signed_list(XID, 1.0, DIRECTORY_BYTES)
        .await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, RULES);
    assert!(state
        .apply_inbound_update(
            XID,
            TARGET,
            None,
            None,
            None,
            None,
            Default::default(),
            vec![]
        )
        .await
        .is_err());
    state.config_set("full_retention", json!(true)).await;
    assert!(!state.selective_user_sync(XID).await);
    assert!(state.accepts_user_manifest(XID, TARGET).await);
}

fn slot(i: usize) -> String {
    format!("data/users/user{i:07}.epix/content.json")
}

#[tokio::test]
async fn replica_page_is_lexical_bounded_and_resumes_after_the_cursor() {
    let temp = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(temp.path());
    let state = directory(&storage).await;
    state.config_set("xid_directory_replica", json!(true)).await;
    for i in (0..=USER_PAGE_LIMIT).rev() {
        install(&state, &storage, &slot(i), json!({"modified":10+i}));
    }
    assert!(state
        .edx_user_page(XID, "../cursor", DIRECTORY_BYTES)
        .await
        .is_none());
    let first = state.edx_user_page(XID, "", DIRECTORY_BYTES).await.unwrap();
    assert_eq!(first.len(), USER_PAGE_LIMIT);
    assert_eq!(first[0].0, slot(0));
    let last = state
        .edx_user_page(XID, &first.last().unwrap().0, DIRECTORY_BYTES)
        .await
        .unwrap();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].0, slot(USER_PAGE_LIMIT));
    assert!(state
        .edx_user_page(XID, &last[0].0, DIRECTORY_BYTES)
        .await
        .unwrap()
        .is_empty());
    storage.write(RULES, b"{}").unwrap();
    assert!(state
        .edx_user_page(XID, "", DIRECTORY_BYTES)
        .await
        .is_none());
}

#[tokio::test]
#[ignore = "explicit scale check with one million in-memory directory paths"]
async fn million_indexed_paths_support_a_single_bundle_read_and_last_page() {
    let temp = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(temp.path());
    let state = directory(&storage).await;
    let bytes = b"selected";
    let selected = slot(999_999);
    let data = selected.replace("content.json", "data.json");
    let paths: BTreeMap<_, _> = (0..999_999).map(|i| (slot(i), Vec::new())).collect();
    state
        .verified_manifest_chains
        .write()
        .unwrap()
        .get_mut(XID)
        .unwrap()
        .extend(paths);
    storage.write(&data, bytes).unwrap();
    install(
        &state,
        &storage,
        &selected,
        json!({"modified":9,"files":{"data.json":{"size":bytes.len(),"sha512":XiteStorage::hash_bytes(bytes)}}}),
    );
    let start = std::time::Instant::now();
    assert_eq!(
        state.xid_bundle_files(XID, "user0999999.epix").await,
        [(data, bytes.to_vec())]
    );
    assert_eq!(
        state
            .edx_verified_signed_list(XID, 0.0, DIRECTORY_BYTES)
            .await
            .len(),
        2
    );
    state.config_set("xid_directory_replica", json!(true)).await;
    let page = state
        .edx_user_page(XID, &slot(999_998), DIRECTORY_BYTES)
        .await
        .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].0, selected);
    eprintln!(
        "one million indexed paths, targeted read, reader listing and last page in {:?}",
        start.elapsed()
    );
}
