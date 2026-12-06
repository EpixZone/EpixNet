//! The publish round-trip over a real TCP socket: node A signs a new
//! content.json version and publishes it; node B's inbound file server
//! verifies the pushed update and applies it. This is the receive half of the
//! Phase 3 publish checkpoint (two Rust nodes propagating an update by push,
//! no polling).

use epix_ui::state::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::json;

fn signed_content(address: &str, privkey: &str, modified: i64) -> (serde_json::Value, Vec<u8>) {
    let mut content = json!({ "address": address, "modified": modified, "files": {} });
    epix_content::sign(&mut content, privkey).unwrap();
    let bytes = serde_json::to_vec(&content).unwrap();
    (content, bytes)
}

#[tokio::test]
async fn far_future_modified_is_rejected() {
    let privkey = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&privkey).unwrap();
    let (v1, v1_bytes) = signed_content(&address, &privkey, 1000);

    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write("content.json", &v1_bytes).unwrap();
    let state = AppState::new("node");
    state.add_xite(&address, XiteEntry { storage, content: Some(v1) }).await;

    // Validly signed, but dated 100 days into the future (EpixNet allows at
    // most now + 1 day): rejected, so a peer can't pin a bogus newest version.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (_far, far_bytes) = signed_content(&address, &privkey, now + 100 * 24 * 60 * 60);
    let err = state
        .apply_inbound_update(
            &address,
            "content.json",
            Some(far_bytes),
            None,
            None,
            None,
            Default::default(),
            Vec::new(),
        )
        .await
        .unwrap_err();
    assert!(err.contains("far future"), "unexpected error: {err}");

    // The served version is unchanged.
    let content = state.content(&address).await.unwrap();
    assert_eq!(content.get("modified").and_then(|m| m.as_i64()), Some(1000));
}

fn signed_with_files(
    address: &str,
    privkey: &str,
    modified: i64,
    files: serde_json::Value,
) -> (serde_json::Value, Vec<u8>) {
    let mut content = json!({ "address": address, "modified": modified, "files": files });
    epix_content::sign(&mut content, privkey).unwrap();
    let bytes = serde_json::to_vec(&content).unwrap();
    (content, bytes)
}

fn declared_file(size: u64, fill: char) -> serde_json::Value {
    json!({ "size": size, "sha512": fill.to_string().repeat(64) })
}

async fn push_root(
    state: &std::sync::Arc<AppState>,
    xite: &str,
    bytes: Vec<u8>,
    modified: f64,
) -> Result<epix_ui::state::InboundUpdate, String> {
    state
        .apply_inbound_update(
            xite,
            "content.json",
            Some(bytes),
            Some(modified),
            None,
            None,
            Default::default(),
            Vec::new(),
        )
        .await
}

// The per-xite size limit must bound the files a downloaded
// root declares, not only the length of content.json. Otherwise a root of a
// few hundred bytes makes the node fetch and store any amount of data.

#[tokio::test]
async fn clone_refuses_root_declaring_more_than_size_limit() {
    let privkey = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&privkey).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new("node");
    // A fresh clone: registered, nothing stored yet.
    state
        .add_xite(&address, XiteEntry { storage: XiteStorage::new(dir.path()), content: None })
        .await;
    state.set_size_limit(&address, 1).await;

    let (_, big) = signed_with_files(
        &address,
        &privkey,
        1000,
        json!({ "big.bin": declared_file(5 * 1024 * 1024, 'a') }),
    );
    let refused = state.begin_staged_root_transaction(&address, &big).await;
    assert!(
        refused.as_ref().is_err_and(|e| e.contains("too large")),
        "a root declaring 5 MiB of required files was staged for download under a 1 MB limit: {:?}",
        refused.map(|_| "Ok(transaction)")
    );
    // Every path is materialized as its own copy, so two paths sharing one
    // hash are charged twice.
    let (_, twins) = signed_with_files(
        &address,
        &privkey,
        1001,
        json!({ "a.bin": declared_file(600 * 1024, 'b'), "b.bin": declared_file(600 * 1024, 'b') }),
    );
    let refused = state.begin_staged_root_transaction(&address, &twins).await;
    assert!(
        refused.as_ref().is_err_and(|e| e.contains("too large")),
        "two 600 KiB paths sharing a hash were staged under a 1 MB limit: {:?}",
        refused.map(|_| "Ok(transaction)")
    );
    // Within the limit still stages.
    let (_, small) = signed_with_files(
        &address,
        &privkey,
        1002,
        json!({ "small.bin": declared_file(512 * 1024, 'c') }),
    );
    state.begin_staged_root_transaction(&address, &small).await.unwrap();
}

#[tokio::test]
async fn push_refuses_root_declaring_more_than_size_limit() {
    let privkey = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&privkey).unwrap();
    let (v1, v1_bytes) = signed_content(&address, &privkey, 1000);
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write("content.json", &v1_bytes).unwrap();
    let state = AppState::new("node");
    state.add_xite(&address, XiteEntry { storage, content: Some(v1) }).await;
    state.set_size_limit(&address, 1).await;

    let (_, big) = signed_with_files(
        &address,
        &privkey,
        2000,
        json!({ "big.bin": declared_file(5 * 1024 * 1024, 'a') }),
    );
    let result = push_root(&state, &address, big, 2000.0).await;
    assert!(
        result.as_ref().is_err_and(|e| e.contains("too large")),
        "a pushed root declaring 5 MiB of required files was accepted under a 1 MB limit: {result:?}"
    );
    let content = state.content(&address).await.unwrap();
    assert_eq!(content.get("modified").and_then(|m| m.as_i64()), Some(1000));
}

// A local working copy (a stored content.json that does not
// verify for the address it is served under) is authoritative locally and is
// never downloaded over. Resync refuses it; an inbound push must too.

#[tokio::test]
async fn push_does_not_overwrite_working_copy_of_another_address() {
    let upstream_key = epix_crypt::new_seed();
    let upstream = epix_crypt::privatekey_to_address(&upstream_key).unwrap();
    let fork = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    // The developer copied upstream's folder to a fork and edits it unsigned.
    let (v1, v1_bytes) = signed_content(&upstream, &upstream_key, 1000);
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write("content.json", &v1_bytes).unwrap();
    storage.write("index.html", b"local edit").unwrap();
    let state = AppState::new("node");
    state.add_xite(&fork, XiteEntry { storage: storage.clone(), content: Some(v1) }).await;

    // Anyone replays upstream's public newer root, addressed either way.
    let (_, v2_bytes) = signed_content(&upstream, &upstream_key, 2000);
    let by_canonical = push_root(&state, &upstream, v2_bytes.clone(), 2000.0).await;
    let by_key = push_root(&state, &fork, v2_bytes, 2000.0).await;
    let content = state.content(&fork).await.unwrap();
    assert_eq!(
        content.get("modified").and_then(|m| m.as_i64()),
        Some(1000),
        "the working copy was replaced by a pushed root (push by canonical: {by_canonical:?}, by key: {by_key:?})"
    );
    assert_eq!(storage.read("content.json").unwrap(), v1_bytes, "content.json on disk replaced");
    assert!(!matches!(by_canonical, Ok(epix_ui::state::InboundUpdate::Applied)), "{by_canonical:?}");
    assert!(!matches!(by_key, Ok(epix_ui::state::InboundUpdate::Applied)), "{by_key:?}");
}

#[tokio::test]
async fn push_does_not_overwrite_edited_root() {
    let privkey = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&privkey).unwrap();
    let (mut edited, _) = signed_content(&address, &privkey, 1000);
    // Hand-edited after signing: no longer verifies.
    edited["title"] = json!("local draft");
    let edited_bytes = serde_json::to_vec(&edited).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write("content.json", &edited_bytes).unwrap();
    let state = AppState::new("node");
    state.add_xite(&address, XiteEntry { storage: storage.clone(), content: Some(edited) }).await;

    let (_, v2_bytes) = signed_content(&address, &privkey, 2000);
    let result = push_root(&state, &address, v2_bytes, 2000.0).await;
    assert_eq!(
        String::from_utf8(storage.read("content.json").unwrap()).unwrap(),
        String::from_utf8(edited_bytes).unwrap(),
        "the edited working copy was replaced by a pushed root: {result:?}"
    );
    assert!(!matches!(result, Ok(epix_ui::state::InboundUpdate::Applied)), "{result:?}");
}

#[tokio::test]
async fn verified_xite_still_accepts_push() {
    let privkey = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&privkey).unwrap();
    let (v1, v1_bytes) = signed_content(&address, &privkey, 1000);
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write("content.json", &v1_bytes).unwrap();
    let state = AppState::new("node");
    state.add_xite(&address, XiteEntry { storage: storage.clone(), content: Some(v1) }).await;

    let (_, v2_bytes) = signed_content(&address, &privkey, 2000);
    let result = push_root(&state, &address, v2_bytes.clone(), 2000.0).await;
    assert!(matches!(result, Ok(epix_ui::state::InboundUpdate::Applied)), "{result:?}");
    assert_eq!(storage.read("content.json").unwrap(), v2_bytes);
}
