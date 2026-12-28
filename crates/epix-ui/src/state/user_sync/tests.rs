use super::*;
use crate::state::{ContentSyncer, XiteEntry, XID_XITE_ADDRESS};
use serde_json::json;

const SITE: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
const ALICE: &str = "data/users/alice.epix/content.json";
const POSTS: &str = "posts/content.json";

async fn forum(storage: XiteStorage) -> Arc<AppState> {
    directory(storage, SITE, SITE).await
}

async fn directory(storage: XiteStorage, key: &str, address: &str) -> Arc<AppState> {
    let state = AppState::new("forum");
    let root = json!({
        "address":address, "modified":1, "user_sync":"selective",
        "includes":{RULES:{},POSTS:{}}, "public_file":{"filename":"avatar.png"}
    });
    state
        .add_xite(
            key,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root.clone()),
            },
        )
        .await;
    let docs = HashMap::from([
        (ROOT.to_owned(), root),
        (RULES.to_owned(), json!({"modified":2,"user_contents":{}})),
        (POSTS.to_owned(), json!({"modified":3})),
        (
            ALICE.to_owned(),
            json!({"modified":4,"files":{"avatar.png":{"size":3}}}),
        ),
    ]);
    for (path, doc) in &docs {
        storage
            .write(path, &serde_json::to_vec(doc).unwrap())
            .unwrap();
    }
    state.replace_verified_manifest_chains(
        address,
        HashMap::from([
            (ROOT.to_owned(), Vec::new()),
            (RULES.to_owned(), vec![RULES.into()]),
            (POSTS.to_owned(), vec![POSTS.into()]),
            (ALICE.to_owned(), vec![RULES.into(), ALICE.into()]),
        ]),
    );
    state
        .verified_manifest_contents
        .write()
        .unwrap()
        .insert(address.into(), docs);
    state
}

const AVATAR: &str = "data/users/alice.epix/avatar.png";

#[tokio::test]
async fn public_image_reader_seeds_only_an_exact_held_picture() {
    let temp = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(temp.path());
    let state = directory(storage.clone(), PUBLIC_IMAGE_STORE, PUBLIC_IMAGE_STORE).await;
    let site = PUBLIC_IMAGE_STORE;
    assert!(!state.advertise_user_store(site).await);
    assert!(!state.serves_user_manifest(site, ALICE).await);
    storage.write(AVATAR, b"ok").unwrap();
    assert!(!state.advertise_user_store(site).await);
    storage.write(AVATAR, b"png").unwrap();
    assert!(state.advertise_user_store(site).await);
    assert!(state.serves_user_manifest(site, ALICE).await);
    for path in [
        AVATAR,
        "data/users/bob.epix/content.json",
        "data/users/alice.epix/posts.json",
    ] {
        assert!(!state.serves_user_manifest(site, path).await);
    }

    // A selected identity still does not subscribe to photos or list users.
    let alice = state.test_link_identity("alice").await;
    state.identity_select(site, Some(&alice)).await.unwrap();
    assert!(!state.accepts_user_manifest(site, ALICE).await);
    assert!(state.local_sync_users(site).await.is_empty());
    assert!(state
        .edx_user_page(site, "", MANIFEST_BYTES)
        .await
        .is_none());
    assert!(!state.list_modified(site, 0.0).await.contains_key(ALICE));
    let list = state
        .edx_verified_signed_list(site, 0.0, MANIFEST_BYTES)
        .await;
    assert!(list.iter().all(|(path, _, _)| path != ALICE));
    assert!(list.iter().any(|(path, _, _)| path == RULES));
}

#[tokio::test]
async fn named_picture_store_bootstraps_and_respects_pause() {
    let temp = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(temp.path());
    let name = "pictures.epix";
    let state = directory(storage.clone(), name, PUBLIC_IMAGE_STORE).await;
    state.set_owned_checked(name, true).await.unwrap();
    assert!(state.advertise_user_store(PUBLIC_IMAGE_STORE).await);
    assert!(!state.serves_user_manifest(name, ALICE).await);
    storage.write(AVATAR, b"png").unwrap();
    for address in [name, PUBLIC_IMAGE_STORE] {
        assert!(state.serves_user_manifest(address, ALICE).await);
        assert!(!state.accepts_user_manifest(address, ALICE).await);
    }
    state.set_serving_checked(name, false).await.unwrap();
    for address in [name, PUBLIC_IMAGE_STORE] {
        assert!(!state.serves_user_manifest(address, ALICE).await);
        assert!(!state.advertise_user_store(address).await);
    }
}

#[tokio::test]
async fn selective_reader_serves_its_author_and_public_includes_only() {
    let temp = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(temp.path());
    let state = forum(storage.clone()).await;
    // An ordinary selective Xite cannot opt cached images into discovery.
    storage.write(AVATAR, b"png").unwrap();
    assert!(!state.serves_user_manifest(SITE, ALICE).await);
    assert!(!state.advertise_user_store(SITE).await);
    assert!(state.uses_user_sync(SITE).await);
    assert!(state.selective_user_sync(SITE).await);
    assert!(state.local_sync_users(SITE).await.is_empty());
    assert!(!state.accepts_user_manifest(SITE, ALICE).await);
    assert!(state.accepts_user_manifest(SITE, POSTS).await);
    let public = state.list_modified(SITE, 0.0).await;
    assert_eq!(public.len(), 3);
    assert!(public.contains_key(POSTS));
    assert!(!public.contains_key(ALICE));
    let alice = state.test_link_identity("alice").await;
    let other = state.test_link_identity("other").await;
    state.identity_select(SITE, Some(&alice)).await.unwrap();
    assert_eq!(state.local_sync_users(SITE).await, ["alice.epix"]);
    assert!(state.accepts_user_manifest(SITE, ALICE).await);
    assert!(
        state
            .accepts_user_manifest(SITE, &format!("{USERS}{alice}/content.json"))
            .await
    );
    assert!(
        !state
            .accepts_user_manifest(SITE, &format!("{USERS}{other}/content.json"))
            .await
    );
    state.identity_select(SITE, Some(&other)).await.unwrap();
    assert!(!state.accepts_user_manifest(SITE, ALICE).await);
    assert!(state.local_sync_users(SITE).await.is_empty());
    assert!(state
        .edx_user_page(SITE, "", MANIFEST_BYTES)
        .await
        .is_none());
    state.config_set("user_sync_mirrors", json!(SITE)).await;
    assert!(state.selective_user_sync(XID_XITE_ADDRESS).await);
    assert!(!state.selective_user_sync(SITE).await);
    assert_eq!(
        state.edx_user_page(SITE, "", MANIFEST_BYTES).await.unwrap(),
        [(ALICE.into(), 4, 0)]
    );
    assert_eq!(state.list_modified(SITE, 0.0).await.len(), 4);
}

#[derive(Default)]
struct Recorder(Mutex<Vec<Vec<String>>>);
#[async_trait::async_trait]
impl ContentSyncer for Recorder {
    async fn sync_user_content(&self, _: &str) -> (u64, Vec<String>) {
        panic!("unexpected global user sync")
    }
    async fn sync_user_directories(&self, address: &str, users: &[String]) -> Result<(), String> {
        assert_eq!(address, SITE);
        self.0.lock().unwrap().push(users.to_vec());
        Ok(())
    }
}

#[tokio::test]
async fn repeated_reads_share_installed_users_and_retry_misses() {
    let temp = tempfile::tempdir().unwrap();
    let state = forum(XiteStorage::new(temp.path())).await;
    let recorder = Arc::new(Recorder::default());
    state.set_content_syncer(recorder.clone()).await;
    let names = vec![
        "alice.epix".to_owned(),
        "alice.epix".to_owned(),
        "bob.epix".to_owned(),
    ];
    assert!(state
        .sync_user_directories(XID_XITE_ADDRESS, &names)
        .await
        .is_err());
    assert!(state.sync_xid_names(SITE, &names).await.is_err());
    let (a, b) = tokio::join!(
        state.sync_user_directories(SITE, &names),
        state.sync_user_directories(SITE, &names)
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(
        *recorder.0.lock().unwrap(),
        [vec!["alice.epix", "bob.epix"], vec!["bob.epix"]]
    );
}

#[test]
fn per_xite_limits_preserve_queues_and_reset_after_a_minute() {
    let requests = Requests::default();
    let first = requests.admit(1, PER_MINUTE).unwrap();
    assert!(requests.admit(1, 1).is_err());
    let second = requests.admit(2, 1).unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    requests.0.lock().unwrap().get_mut(&1).unwrap().started -= Duration::from_secs(61);
    assert!(Arc::ptr_eq(&first, &requests.admit(1, 1).unwrap()));
}

#[test]
fn mirror_config_accepts_only_xite_addresses_and_keeps_xid_separate() {
    let valid = |value: &str| {
        crate::config_form::validate(&HashMap::from([("user_sync_mirrors".into(), value.into())]))
            .is_ok()
    };
    assert!(valid(""));
    assert!(valid(&format!("{SITE}, {SITE}")));
    assert!(!valid("foo.epix"));
    assert!(!valid(XID_XITE_ADDRESS));
    assert!(!valid(&format!("{SITE}, ../invalid")));
}

#[tokio::test]
async fn queued_refresh_rechecks_verified_root_before_network_access() {
    let temp = tempfile::tempdir().unwrap();
    let state = forum(XiteStorage::new(temp.path())).await;
    let recorder = Arc::new(Recorder::default());
    state.set_content_syncer(recorder.clone()).await;
    let generation = state.user_sync_generation(SITE).await.unwrap();
    let queue = state.user_requests.admit(generation, 1).unwrap();
    let guard = queue.lock().await;
    let users = ["alice.epix".to_owned()];
    let request = state.sync_user_directories(SITE, &users);
    tokio::pin!(request);
    tokio::select! {
        biased;
        result = &mut request => panic!("lookup skipped its queue: {result:?}"),
        _ = tokio::task::yield_now() => {}
    }
    state
        .verified_manifest_contents
        .write()
        .unwrap()
        .remove(SITE);
    drop(guard);
    assert!(request.await.is_err());
    assert!(recorder.0.lock().unwrap().is_empty());
}
