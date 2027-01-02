use super::{publish_identity_bundle, SetupError};
use crate::channel::{
    device_bundle_file, ensure_identity_bundle, identity_ctx_for, now_ms, ChannelState,
};
use epix_ui::state::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::sync::Arc;

async fn directory_with_limit(
    state: &AppState,
    key: &str,
    directory: &str,
    storage: &XiteStorage,
    max_size: usize,
) {
    let mut users = json!({
        "address": directory, "inner_path": "data/users/content.json",
        "modified": 1, "files": {},
        "user_contents": {
            "permissions": {}, "cert_signers": {"xid.epix": ["chain"]},
            "permission_rules": {".*": {
                "files_allowed": "data\\.json|data-[0-9a-z]+\\.json", "max_size": max_size
            }}
        }
    });
    epix_content::sign(&mut users, key).unwrap();
    storage
        .write(
            "data/users/content.json",
            &serde_json::to_vec(&users).unwrap(),
        )
        .unwrap();
    let mut root = json!({
        "address": directory, "modified": 1, "files": {},
        "includes": {"data/users/content.json": {}}
    });
    epix_content::sign(&mut root, key).unwrap();
    storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    state
        .add_xite(
            directory,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root),
            },
        )
        .await;
}

async fn assert_over_limit(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    identity: &epix_user::Identity,
) {
    let error = match publish_identity_bundle(state, ms, identity).await {
        Err(SetupError::Transient(error) | SetupError::Definite(error)) => error,
        _ => panic!("expected the signed directory size limit to reject the bundle"),
    };
    assert!(error.contains("Include too large"), "{error}");
    let row = ms
        .identity_db
        .identity_by_auth(&identity.auth_address)
        .unwrap()
        .unwrap();
    assert!(row.bundle_json.is_none());
}

// The signed user manifest now includes a public ML-DSA-65 key, signature,
// pinned fingerprint and file entries. Leave room for the xID credential too.
pub(crate) const SIGNED_USER_HEADROOM: usize = 24 * 1024;

pub(crate) async fn publication_fixture(
    home: &tempfile::TempDir,
    name: &str,
    headroom: usize,
) -> (
    Arc<AppState>,
    Arc<ChannelState>,
    XiteStorage,
    epix_user::Identity,
) {
    let state = AppState::with_data_dir("test", home.path());
    let key = epix_crypt::new_seed();
    let directory = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(home.path().join("data").join(&directory));
    let ms = Arc::new(ChannelState::for_test(
        Arc::new(epix_channel::ChannelDb::memory().unwrap()),
        Arc::new(epix_pairwise_engine::PairwiseEngine),
        directory.clone(),
    ));
    let auth = state.test_support_link_identity(name).await;
    let identity = state
        .identities()
        .await
        .into_iter()
        .find(|id| id.auth_address == auth)
        .unwrap();
    let ctx = identity_ctx_for(&state, &ms, &identity).await.unwrap();
    let bundle = ensure_identity_bundle(&ms, &ctx, &identity.auth_privatekey, 0, now_ms()).unwrap();
    let limit = serde_json::to_vec(&bundle).unwrap().len() + headroom;
    directory_with_limit(&state, &key, &directory, &storage, limit).await;
    (state, ms, storage, identity)
}

#[tokio::test]
async fn oversized_publications_preserve_the_signed_directory() {
    // Even if the bundle fits exactly, the signed manifest counts too.
    let home = tempfile::tempdir().unwrap();
    let (state, ms, storage, identity) = publication_fixture(&home, "bundlecapacity", 0).await;
    let directory = &ms.directory;
    let auth = &identity.auth_address;
    let dir = format!("data/users/{}", identity.xid());
    let primary = format!("{dir}/data.json");
    let manifest = format!("{dir}/content.json");
    assert_over_limit(&state, &ms, &identity).await;
    assert!(!storage.exists(&primary));
    assert!(!storage.exists(&manifest));

    // An upgrade must preserve both the old file and its signature. A stale
    // attempt to claim an empty slot must also fail even if its bytes fit.
    let previous = serde_json::to_vec(&json!({"v": 5, "auth": auth})).unwrap();
    state
        .write_identity_file_signed(directory, &identity, "data.json", &previous, None)
        .await
        .unwrap();
    let signed = storage.read(&manifest).unwrap();
    let content: Value = serde_json::from_slice(&signed).unwrap();
    assert!(content["signs"][auth].is_string());
    assert_over_limit(&state, &ms, &identity).await;
    let error = state
        .write_identity_file_signed(directory, &identity, "data.json", b"{}", None)
        .await
        .unwrap_err();
    assert!(error.contains("File changed"), "{error}");
    assert_eq!(storage.read(&primary).unwrap(), previous);
    assert_eq!(storage.read(&manifest).unwrap(), signed);
    assert!(!storage.exists(&format!("{primary}-old")));
}

#[tokio::test]
async fn insufficient_space_never_downgrades_a_directory_signature() {
    let home = tempfile::tempdir().unwrap();
    let (state, ms, storage, identity) = publication_fixture(&home, "shortmanifest", 4096).await;
    assert_over_limit(&state, &ms, &identity).await;
    assert!(!storage.exists(&format!("data/users/{}/content.json", identity.xid())));
}

#[tokio::test]
async fn a_bundle_that_fits_alone_cannot_replace_a_signed_file_without_its_credential() {
    let home = tempfile::tempdir().unwrap();
    let (state, ms, storage, identity) = publication_fixture(&home, "bundlepartial", 10 * 1024).await;
    let dir = format!("data/users/{}", identity.xid());
    let primary = format!("{dir}/data.json");
    let manifest = format!("{dir}/content.json");
    let auth = &identity.auth_address;
    let previous = serde_json::to_vec(&json!({"v": 5, "auth": auth})).unwrap();
    state
        .write_identity_file_signed(&ms.directory, &identity, "data.json", &previous, None)
        .await
        .unwrap();
    let signed = storage.read(&manifest).unwrap();

    assert_over_limit(&state, &ms, &identity).await;
    assert_eq!(storage.read(&primary).unwrap(), previous);
    assert_eq!(storage.read(&manifest).unwrap(), signed);
    assert!(!storage.exists(&format!("{primary}-old")));
    assert!(!storage.exists(&format!("{dir}/data-key{auth}.json")));

    // Prove this limit admits the bundle and manifest on their own.
    let ctx = identity_ctx_for(&state, &ms, &identity).await.unwrap();
    let bundle = ensure_identity_bundle(&ms, &ctx, &identity.auth_privatekey, 0, now_ms()).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    state
        .write_identity_file_signed(
            &ms.directory,
            &identity,
            "data.json",
            &bytes,
            Some(previous),
        )
        .await
        .unwrap();
    assert_eq!(storage.read(&primary).unwrap(), bytes);
}

#[tokio::test]
async fn publication_waits_for_missing_or_stale_sibling_files() {
    let home = tempfile::tempdir().unwrap();
    let (state, ms, storage, identity) =
        publication_fixture(&home, "bundlesiblings", SIGNED_USER_HEADROOM).await;
    let dir = format!("data/users/{}", identity.xid());
    let manifest = format!("{dir}/content.json");
    let auth = &identity.auth_address;
    let bundle = device_bundle_file(auth);
    let credential = format!("data-key{auth}.json");
    let siblings = [
        ("data.json", br#"{"auth":"epix1first"}"#.as_slice()),
        (
            "data-epix1second.json",
            br#"{"auth":"epix1second"}"#.as_slice(),
        ),
    ];
    for (filename, bytes) in siblings {
        state
            .write_identity_file_signed(&ms.directory, &identity, filename, bytes, None)
            .await
            .unwrap();
    }
    let signed = storage.read(&manifest).unwrap();
    for (filename, bytes) in siblings {
        let path = format!("{dir}/{filename}");
        storage.delete(&path).unwrap();
        for stale in [false, true] {
            if stale {
                storage.write(&path, b"{}").unwrap();
            }
            let result = publish_identity_bundle(&state, &ms, &identity).await;
            let Err(SetupError::Transient(error)) = result else {
                panic!("an incomplete sibling file must defer publication");
            };
            assert!(
                error.contains("Waiting for signed identity file"),
                "{error}"
            );
            assert_eq!(storage.read(&manifest).unwrap(), signed);
            assert_eq!(storage.read(&path).ok(), stale.then(|| b"{}".to_vec()));
            assert!(!storage.exists(&format!("{dir}/{bundle}")));
            assert!(!storage.exists(&format!("{dir}/{credential}")));
        }
        storage.write(&path, bytes).unwrap();
    }
    assert!(publish_identity_bundle(&state, &ms, &identity)
        .await
        .is_ok());
    let signed: Value = serde_json::from_slice(&storage.read(&manifest).unwrap()).unwrap();
    assert!(signed["signs"][auth].is_string());
    let (signer, _) = epix_content::user_proof::pin(&signed).unwrap();
    assert_eq!(signer, identity.auth_address);
    assert!(epix_content::verify_signer(&signed, signer));
    for file in [bundle, credential] {
        let bytes = storage.read(&format!("{dir}/{file}")).unwrap();
        assert_eq!(
            signed["files"][&file]["sha512"],
            XiteStorage::hash_bytes(&bytes)
        );
    }
    for (filename, bytes) in siblings {
        assert_eq!(storage.read(&format!("{dir}/{filename}")).unwrap(), bytes);
    }
}
