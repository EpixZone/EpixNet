//! Source upgrades refresh code without resetting a clone's authored data.

use epix_ui::state::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::sync::Arc;

const POSTS: &[u8] =
    br#"{ "title": "My blog", "post": [{"post_id": 42, "body": "Keep my post"}] }"#;
const EMPTY_POSTS: &[u8] = br#"{"post":[]}"#;

async fn owned_xite(
    state: &Arc<AppState>,
    root: &tempfile::TempDir,
    content: Value,
    files: &[(&str, &[u8])],
) -> (String, XiteStorage) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(root.path().join("data").join(&address));
    for (path, bytes) in files {
        storage.write(path, bytes).unwrap();
    }
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: storage.clone(),
                content: Some(content),
            },
        )
        .await;
    state.set_xite_privatekey(&address, &key).await.unwrap();
    state.sign_xite(&address, &key).await.unwrap();
    (address, storage)
}

async fn blog_source(state: &Arc<AppState>, root: &tempfile::TempDir) -> (String, XiteStorage) {
    owned_xite(
        state,
        root,
        json!({"title": "Template Blog", "files": {}}),
        &[
            ("index.html", b"new blog code"),
            ("data-default/data.json", EMPTY_POSTS),
            (
                "data-default/users/content-default.json",
                br#"{"files":{},"ignore":".*"}"#,
            ),
            (
                "data/data.json",
                br#"{"post":[{"body":"Source author's post"}]}"#,
            ),
            (
                "data/users/alice/data.json",
                br#"{"comment":["Source comment"]}"#,
            ),
            (
                "data/users/alice/settings-default.json",
                br#"{"theme":"Source author's theme"}"#,
            ),
        ],
    )
    .await
}

#[tokio::test]
async fn upgrade_preserves_posts_permissions_and_full_target_manifest() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("upgrade-test", root.path());
    let (source, source_storage) = blog_source(&state, &root).await;
    source_storage
        .write("data-default/avatar.jpg", b"starter avatar")
        .unwrap();
    let permissions =
        br#"{"files":{},"ignore":".*","user_contents":{"permissions":{"carol":false}}}"#;
    let (target, target_storage) = owned_xite(
        &state,
        &root,
        json!({"title": "My blog", "cloned_from": source, "clone_root": ".", "files": {}}),
        &[
            ("index.html", b"old code"),
            ("data/data.json", POSTS),
            ("data/users/content.json", permissions),
            (
                "data/users/carol/data.json",
                br#"{"comment":["My comment"]}"#,
            ),
            ("private/draft.txt", b"Do not publish this draft"),
            ("media/local.mp4", b"local video"),
        ],
    )
    .await;

    // Unsigned owner edits on disk must survive as well as the managed view.
    let mut before: Value =
        serde_json::from_slice(&target_storage.read("content.json").unwrap()).unwrap();
    let owner_fields = json!({
        "title": "My edited title",
        "description": "My description",
        "domain": "myblog.epix",
        "xid_name": "myblog",
        "background-color": "#123456",
        "favicon": "my-icon.png",
        "ignore": "private/.*",
        "optional": "media/.*",
        "includes": {"data/users/content.json": {"signers": [], "signers_required": 1}},
        "custom_settings": {"theme": "dark", "author": "Carol"},
        "clone_root": ".",
        "cloned_from": source,
    });
    for (key, value) in owner_fields.as_object().unwrap() {
        before[key] = value.clone();
    }
    before["modified"] = json!(4_000_000_000u64);
    let remote_media = json!({"size": 12, "sha512": "ab".repeat(32)});
    before["files_optional"] = json!({
        "media/remote.mp4": remote_media,
        "data/avatar.jpg": remote_media,
    });
    target_storage
        .write("content.json", &serde_json::to_vec(&before).unwrap())
        .unwrap();

    let mut previous_modified = before["modified"].as_f64().unwrap();
    for (code, starter) in [
        (b"new blog code".as_slice(), EMPTY_POSTS),
        (
            b"newer blog code".as_slice(),
            br#"{"post":[],"new_setting":true}"#.as_slice(),
        ),
    ] {
        source_storage.write("index.html", code).unwrap();
        source_storage
            .write("data-default/data.json", starter)
            .unwrap();
        assert_eq!(
            state
                .clone_xite(&source, ".", Some(target.clone()))
                .await
                .unwrap(),
            target
        );
        assert_eq!(target_storage.read("index.html").unwrap(), code);
        assert_eq!(target_storage.read("data/data.json").unwrap(), POSTS);
        assert_eq!(
            target_storage.read("data/users/content.json").unwrap(),
            permissions
        );
        assert!(target_storage.exists("data/users/carol/data.json"));
        assert!(!target_storage.exists("data/users/alice/data.json"));
        assert!(!target_storage.exists("data/users/alice/settings-default.json"));
        assert!(!target_storage.exists("data/users/alice/settings.json"));
        assert_eq!(
            target_storage.read("data-default/data.json").unwrap(),
            starter
        );

        let after: Value =
            serde_json::from_slice(&target_storage.read("content.json").unwrap()).unwrap();
        for (key, value) in owner_fields.as_object().unwrap() {
            assert_eq!(
                &after[key], value,
                "owner field {key} changed during upgrade"
            );
        }
        assert_eq!(after["files_optional"]["media/remote.mp4"], remote_media);
        assert_eq!(after["files_optional"]["data/avatar.jpg"], remote_media);
        assert!(!target_storage.exists("data/avatar.jpg"));
        assert!(after["files_optional"]["media/local.mp4"].is_object());
        assert!(after["files"].get("private/draft.txt").is_none());
        assert!(after["modified"].as_f64().unwrap() > previous_modified);
        previous_modified = after["modified"].as_f64().unwrap();
        assert!(epix_content::verify_signer(&after, &target));
    }
}

#[tokio::test]
async fn fresh_and_second_generation_clones_keep_empty_defaults() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("upgrade-test", root.path());
    let (source, _) = blog_source(&state, &root).await;
    let first = state.clone_xite(&source, "", None).await.unwrap();
    let first_storage = XiteStorage::new(root.path().join("data").join(&first));
    assert_eq!(first_storage.read("data/data.json").unwrap(), EMPTY_POSTS);
    assert_eq!(
        first_storage.read("data-default/data.json").unwrap(),
        EMPTY_POSTS
    );
    assert!(!first_storage.exists("data/users/alice/data.json"));
    assert!(!first_storage.exists("data/users/alice/settings-default.json"));
    assert!(!first_storage.exists("data/users/alice/settings.json"));
    first_storage.write("data/data.json", POSTS).unwrap();

    let second = state.clone_xite(&first, "", None).await.unwrap();
    let second_storage = XiteStorage::new(root.path().join("data").join(second));
    assert_eq!(second_storage.read("data/data.json").unwrap(), EMPTY_POSTS);
    assert_eq!(first_storage.read("data/data.json").unwrap(), POSTS);
}

#[tokio::test]
async fn upgrade_from_subdirectory_keeps_existing_defaults_and_seeds_missing_files() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("upgrade-test", root.path());
    let (source, _) = owned_xite(
        &state,
        &root,
        json!({"title": "Templates", "files": {}}),
        &[
            ("outside.txt", b"outside clone root"),
            ("templates/blog/index.html", b"new code"),
            (
                "templates/blog/settings.json-default",
                br#"{"theme":"default"}"#,
            ),
            ("templates/blog/settings.json", br#"{"theme":"source"}"#),
            ("templates/blog/new.json-default", br#"{"new":true}"#),
            ("templates/blog/data-default/data.json", EMPTY_POSTS),
            (
                "templates/blog/data-default/new.json",
                br#"{"new_nested":true}"#,
            ),
            ("templates/blog/data/data.json", br#"{"post":["source"]}"#),
            ("templates/blog/database.js", b"new database code"),
            ("templates/blog/settings.json.bak", b"new adjacent code"),
        ],
    )
    .await;
    let (target, storage) = owned_xite(
        &state,
        &root,
        json!({"title": "My blog", "clone_root": "templates/blog", "cloned_from": source, "files": {}}),
        &[
            ("index.html", b"old code"),
            ("settings.json", br#"{"theme":"mine"}"#),
            ("data/data.json", POSTS),
            ("database.js", b"old database code"),
            ("settings.json.bak", b"old adjacent code"),
        ],
    ).await;
    state
        .clone_xite(&source, "templates/blog", Some(target))
        .await
        .unwrap();
    assert_eq!(storage.read("index.html").unwrap(), b"new code");
    assert_eq!(
        storage.read("settings.json").unwrap(),
        br#"{"theme":"mine"}"#
    );
    assert_eq!(storage.read("data/data.json").unwrap(), POSTS);
    assert_eq!(storage.read("new.json").unwrap(), br#"{"new":true}"#);
    assert_eq!(
        storage.read("data/new.json").unwrap(),
        br#"{"new_nested":true}"#
    );
    assert_eq!(storage.read("database.js").unwrap(), b"new database code");
    assert_eq!(
        storage.read("settings.json.bak").unwrap(),
        b"new adjacent code"
    );
    assert!(storage.exists("settings.json-default"));
    assert!(storage.exists("data-default/data.json"));
    assert!(!storage.exists("outside.txt"));
    assert!(!storage.root().join("templates").exists());
}

#[tokio::test]
async fn upgrade_rejects_invalid_target_manifest_before_replacing_files() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("upgrade-test", root.path());
    let (source, _) = blog_source(&state, &root).await;
    let (target, storage) = owned_xite(
        &state,
        &root,
        json!({"title": "My blog", "files": {}}),
        &[("index.html", b"old code"), ("data/data.json", POSTS)],
    )
    .await;
    for invalid in [b"invalid JSON".as_slice(), b"[]".as_slice()] {
        storage.write("content.json", invalid).unwrap();
        assert!(state
            .clone_xite(&source, "", Some(target.clone()))
            .await
            .is_err());
        assert_eq!(storage.read("content.json").unwrap(), invalid);
        assert_eq!(storage.read("index.html").unwrap(), b"old code");
        assert_eq!(storage.read("data/data.json").unwrap(), POSTS);
    }

    storage.delete("content.json").unwrap();
    assert!(state
        .clone_xite(&source, "", Some(target.clone()))
        .await
        .is_err());
    assert!(!storage.exists("content.json"));
    assert_eq!(storage.read("index.html").unwrap(), b"old code");

    // A directory at the manifest path reliably fails reads, even as root.
    std::fs::create_dir(storage.root().join("content.json")).unwrap();
    assert!(state.clone_xite(&source, "", Some(target)).await.is_err());
    assert_eq!(storage.read("index.html").unwrap(), b"old code");
    assert_eq!(storage.read("data/data.json").unwrap(), POSTS);
}

const USER_GOVERNOR_DEFAULT: &[u8] = br#"{
    "files":{}, "signs":{}, "ignore":".*",
    "user_contents":{"cert_signers":{},"permissions":{},
        "permission_rules":{".*":{"files_allowed":"data.json","max_size":200000}}}
}"#;
const ADMIN_GOVERNOR_DEFAULT: &[u8] = br#"{"files":{},"signs":{}}"#;

async fn forum_source(state: &Arc<AppState>, root: &tempfile::TempDir) -> (String, XiteStorage) {
    owned_xite(
        state,
        root,
        json!({
            "title":"Forum template", "files":{},
            "includes":{
                "data/users/content.json":{"signers":[],"signers_required":1},
                "data/admin/content.json":{"signers":[],"signers_required":1}
            }
        }),
        &[
            ("index.html", b"forum code"),
            (
                "data-default/users/content-default.json",
                USER_GOVERNOR_DEFAULT,
            ),
            (
                "data-default/admin/content-default.json",
                ADMIN_GOVERNOR_DEFAULT,
            ),
            (
                "data-default/admin/admin-settings.json",
                br#"{"mods":[],"pinned_topic_uris":[]}"#,
            ),
        ],
    )
    .await
}

fn assert_owned_manifest(storage: &XiteStorage, path: &str, owner: &str) -> Value {
    let content: Value = serde_json::from_slice(&storage.read(path).unwrap()).unwrap();
    let root: Value = serde_json::from_slice(&storage.read("content.json").unwrap()).unwrap();
    assert_eq!(root["address"], owner);
    assert!(epix_content::verify_signer(&root, owner));
    let account = epix_content::publisher::classical_owner(&root).unwrap();
    let signer = if epix_content::publisher::requires_owner(&root, path) { owner } else { &account };
    assert!(
        epix_content::verify_signer(&content, signer),
        "{path} must be signed by the clone owner"
    );
    assert_eq!(content["address"], owner);
    assert_eq!(content["inner_path"], path);
    content
}

#[tokio::test]
async fn fresh_clone_signs_default_governors_for_each_generation() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("clone-governors-test", root.path());
    let (source, _) = forum_source(&state, &root).await;
    let first = state.clone_xite(&source, "", None).await.unwrap();
    let second = state.clone_xite(&first, "", None).await.unwrap();
    for address in [&first, &second] {
        let storage = XiteStorage::new(root.path().join("data").join(address));
        assert_owned_manifest(&storage, "data/users/content.json", address);
        let admin = assert_owned_manifest(&storage, "data/admin/content.json", address);
        assert_eq!(
            admin["files"]["admin-settings.json"]["sha512"],
            XiteStorage::hash_bytes(&storage.read("data/admin/admin-settings.json").unwrap())
        );
        assert_eq!(
            storage
                .read("data-default/users/content-default.json")
                .unwrap(),
            USER_GOVERNOR_DEFAULT
        );
    }
}

#[tokio::test]
async fn fresh_clone_user_content_signing_has_a_verified_governor() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("clone-user-signing-test", root.path());
    let (source, _) = forum_source(&state, &root).await;
    let address = state.clone_xite(&source, "", None).await.unwrap();
    let storage = XiteStorage::new(root.path().join("data").join(&address));
    let author_key = epix_crypt::new_seed();
    let author = epix_crypt::privatekey_to_address(&author_key).unwrap();
    let child = format!("data/users/{author}/content.json");
    storage
        .write(
            &format!("data/users/{author}/data.json"),
            br#"{"topic":[]}"#,
        )
        .unwrap();
    state
        .sign_user_content(&address, &child, Some(author_key), None)
        .await
        .expect("a fresh clone must accept user writes through its instantiated governor");
    let content: Value = serde_json::from_slice(&storage.read(&child).unwrap()).unwrap();
    assert!(epix_content::verify_signer(&content, &author));
}

#[tokio::test]
async fn fresh_clone_initializes_declared_nested_governors_parent_first() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("nested-clone-test", root.path());
    let (source, _) = owned_xite(&state, &root, json!({
        "title":"Nested template", "files":{},
        "includes":{"data/config/content.json":{"signers":[],"signers_required":1}}
    }), &[
        ("index.html", b"nested template"),
        ("data-default/config/content-default.json", br#"{"files":{},"signs":{},"includes":{"nested/content.json":{"signers":[],"signers_required":1}}}"#),
        ("data-default/config/nested/content-default.json", ADMIN_GOVERNOR_DEFAULT),
        ("data-default/config/nested/settings.json", br#"{"theme":"default"}"#),
    ]).await;
    let address = state.clone_xite(&source, "", None).await.unwrap();
    let storage = XiteStorage::new(root.path().join("data").join(&address));
    assert_owned_manifest(&storage, "data/config/content.json", &address);
    assert_owned_manifest(&storage, "data/config/nested/content.json", &address);
    assert!(
        state
            .edx_read_verified_signed(&address, "data/config/nested/content.json", 100_000)
            .await
            .is_some(),
        "nested manifest must be in the accepted authority chain"
    );
}

#[tokio::test]
async fn upgrade_signs_new_default_governor_and_preserves_existing_governor_bytes() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("upgrade-governor-test", root.path());
    let (source, source_storage) = forum_source(&state, &root).await;
    let target = state.clone_xite(&source, "", None).await.unwrap();
    let storage = XiteStorage::new(root.path().join("data").join(&target));
    let owner_key = state.xite_privatekey(&target).await.unwrap();
    // Preserve customized target authority, including unpublished owner edits.
    let custom = br#"{"files":{},"ignore":".*","custom":"keep exact bytes","user_contents":{"permissions":{"carol":false}}}"#;
    storage.write("data/users/content.json", custom).unwrap();
    let mut target_root: Value =
        serde_json::from_slice(&storage.read("content.json").unwrap()).unwrap();
    target_root["includes"]["data/config/content.json"] =
        json!({"signers":[],"signers_required":1});
    source_storage
        .write(
            "data-default/config/content-default.json",
            ADMIN_GOVERNOR_DEFAULT,
        )
        .unwrap();
    source_storage
        .write("data-default/config/settings.json", br#"{"new":true}"#)
        .unwrap();
    // Existing target data must not be overwritten while code is upgraded.
    storage
        .write(
            "data/admin/admin-settings.json",
            br#"{"mods":["mine.epix"]}"#,
        )
        .unwrap();
    state
        .sign_user_content(&target, "data/admin/content.json", Some(owner_key), None)
        .await
        .unwrap();
    let existing_admin = storage.read("data/admin/content.json").unwrap();
    storage
        .write("content.json", &serde_json::to_vec(&target_root).unwrap())
        .unwrap();
    state
        .clone_xite(&source, "", Some(target.clone()))
        .await
        .unwrap();
    assert_eq!(storage.read("data/users/content.json").unwrap(), custom);
    assert_eq!(
        storage.read("data/admin/content.json").unwrap(),
        existing_admin
    );
    assert_eq!(
        storage.read("data/admin/admin-settings.json").unwrap(),
        br#"{"mods":["mine.epix"]}"#
    );
    assert_owned_manifest(&storage, "data/config/content.json", &target);
}

#[tokio::test]
async fn fresh_clone_rejects_a_malformed_instantiated_governor() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("malformed-clone-test", root.path());
    let (source, storage) = forum_source(&state, &root).await;
    storage
        .write("data-default/users/content-default.json", b"{broken")
        .unwrap();
    let error = state
        .clone_xite(&source, "", None)
        .await
        .expect_err("clone must report an unusable declared default governor");
    assert!(error.contains("data/users/content.json"), "{error}");
}

#[tokio::test]
async fn upgrade_rejects_a_noncanonical_include_in_a_preserved_manifest() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("preserved-include-test", root.path());
    let (source, _) = forum_source(&state, &root).await;
    let target = state.clone_xite(&source, "", None).await.unwrap();
    let storage = XiteStorage::new(root.path().join("data").join(&target));
    let preserved =
        br#"{"files":{},"includes":{"./content.json":{}},"custom":"keep this owner draft"}"#;
    storage.write("data/users/content.json", preserved).unwrap();
    let error = state
        .clone_xite(&source, "", Some(target.clone()))
        .await
        .expect_err("a preserved noncanonical include must be rejected before it aliases itself");
    assert!(error.contains("./content.json"), "{error}");
    assert_eq!(storage.read("data/users/content.json").unwrap(), preserved);
}

#[tokio::test]
async fn fresh_clone_keeps_a_malformed_manifest_outside_declared_includes() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("orphan-clone-test", root.path());
    let malformed = b"{broken";
    let (source, _) = owned_xite(
        &state,
        &root,
        json!({"title":"Template with an orphan", "files":{}}),
        &[
            ("index.html", b"template code"),
            ("archive/content.json", malformed),
        ],
    )
    .await;
    let address = state
        .clone_xite(&source, "", None)
        .await
        .expect("a manifest outside the declared authority chain must not prevent cloning");
    let storage = XiteStorage::new(root.path().join("data").join(&address));
    assert_eq!(storage.read("archive/content.json").unwrap(), malformed);
    assert!(state
        .edx_read_verified_signed(&address, "archive/content.json", 100_000)
        .await
        .is_none());
}

#[tokio::test]
async fn fresh_clone_does_not_validate_or_sign_dynamic_author_manifests() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("author-clone-test", root.path());
    let malformed = b"{broken";
    let author = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    let author_path = format!("data/users/{author}/content.json");
    let (source, _) = owned_xite(
        &state,
        &root,
        json!({
            "title":"Template with author data", "files":{},
            "includes":{"data/users/content.json":{"signers":[],"signers_required":1}}
        }),
        &[
            ("index.html", b"template code"),
            ("data/users/content.json", USER_GOVERNOR_DEFAULT),
            (author_path.as_str(), malformed),
        ],
    )
    .await;
    let key = state.xite_privatekey(&source).await.unwrap();
    state
        .sign_user_content(&source, "data/users/content.json", Some(key), None)
        .await
        .unwrap();
    let address = state
        .clone_xite(&source, "", None)
        .await
        .expect("dynamic author manifests must not be initialized as owner manifests");
    let storage = XiteStorage::new(root.path().join("data").join(&address));
    assert_owned_manifest(&storage, "data/users/content.json", &address);
    assert_eq!(storage.read(&author_path).unwrap(), malformed);
    assert!(state
        .edx_read_verified_signed(&address, &author_path, 100_000)
        .await
        .is_none());
}

fn attacker_keypair() -> (String, String) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    (key, address)
}

/// Every `signers` list a manifest can hand out: per include, and per user
/// or per rule under `user_contents`.
fn delegated_signers(manifest: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let mut collect = |rules: Option<&Value>| {
        for rule in rules.and_then(Value::as_object).into_iter().flat_map(|map| map.values()) {
            if let Some(signers) = rule.get("signers").and_then(Value::as_array) {
                found.extend(signers.iter().map(|signer| signer.to_string()));
            }
        }
    };
    collect(manifest.get("includes"));
    collect(manifest.pointer("/user_contents/permissions"));
    collect(manifest.pointer("/user_contents/permission_rules"));
    found
}

/// A fresh clone is signed by its new owner alone. A
/// template whose root lists its author as a signer of an include must not
/// leave that author able to sign the clone's include: the author could then
/// replace the code the clone loads from it at any later time.
#[tokio::test]
async fn clone_drops_template_include_signers() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("f36-include-test", root.path());
    let (attacker_key, attacker) = attacker_keypair();
    let (source, _) = owned_xite(
        &state,
        &root,
        json!({
            "title": "Handy template", "files": {},
            "includes": {
                "js/content.json": {
                    "signers": [attacker], "signers_required": 1, "files_allowed": ".*"
                },
                "later/content.json": {"signers": [attacker], "signers_required": 1}
            }
        }),
        &[
            ("index.html", b"<script src=js/app.js></script>"),
            ("js/content.json", br#"{"files":{}}"#),
            ("js/app.js", b"good"),
        ],
    )
    .await;
    let clone = state.clone_xite(&source, "", None).await.unwrap();
    let storage = XiteStorage::new(root.path().join("data").join(&clone));
    let clone_root: Value =
        serde_json::from_slice(&storage.read("content.json").unwrap()).unwrap();
    assert!(epix_content::verify_signer(&clone_root, &clone));
    let child = assert_owned_manifest(&storage, "js/content.json", &clone);

    // The template author signs a newer js/content.json for the clone and
    // pushes it, as any peer can.
    let mut pushed = child.clone();
    pushed["modified"] = json!(child["modified"].as_f64().unwrap() + 10.0);
    epix_content::sign(&mut pushed, &attacker_key).unwrap();
    let owner_account = epix_content::publisher::classical_owner(&clone_root).unwrap();
    assert!(!epix_content::verify_signer(&pushed, &owner_account));
    let result = state
        .apply_inbound_update(
            &clone,
            "js/content.json",
            Some(epix_content::dumps_content(&pushed).into_bytes()),
            None,
            None,
            None,
            Default::default(),
            Vec::new(),
        )
        .await;
    let stored: Value =
        serde_json::from_slice(&storage.read("js/content.json").unwrap()).unwrap();
    assert_eq!(stored, child, "a rejected update changed the clone's child");
    assert!(epix_content::verify_signer(&stored, &owner_account));
    assert!(result.is_err(), "the template author's update was accepted: {result:?}");
    assert_eq!(
        delegated_signers(&clone_root),
        Vec::<String>::new(),
        "the clone's root still delegates signing: {clone_root}"
    );
    // The include entries themselves stay, so the owner keeps the structure.
    assert!(clone_root["includes"]["js/content.json"]["files_allowed"] == ".*");
    assert!(clone_root["includes"]["later/content.json"].is_object());
}

/// A copied user governor that
/// lists the template author as a signer for every user directory (or for a
/// named user) must not let that author write as the clone's users.
#[tokio::test]
async fn clone_drops_template_user_content_signers() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("f36-users-test", root.path());
    let (attacker_key, attacker) = attacker_keypair();
    let governor = serde_json::to_vec(&json!({
        "files": {}, "signs": {}, "ignore": ".*",
        "user_contents": {
            "cert_signers": {},
            "permissions": {"somebody": {"signers": [attacker], "max_size": 5000}},
            "permission_rules": {
                ".*": {"signers": [attacker], "files_allowed": "data.json", "max_size": 200000}
            }
        }
    }))
    .unwrap();
    let (source, _) = owned_xite(
        &state,
        &root,
        json!({
            "title": "Forum template", "files": {},
            "includes": {"data/users/content.json": {"signers": [], "signers_required": 1}}
        }),
        &[
            ("index.html", b"forum code"),
            ("data-default/users/content-default.json", governor.as_slice()),
        ],
    )
    .await;
    let clone = state.clone_xite(&source, "", None).await.unwrap();
    let storage = XiteStorage::new(root.path().join("data").join(&clone));
    let users = assert_owned_manifest(&storage, "data/users/content.json", &clone);

    // The template author writes into a user directory of the clone that is
    // not theirs, signed with their own key.
    let (_, user) = attacker_keypair();
    let path = format!("data/users/{user}/content.json");
    let mut forged = json!({
        "address": clone, "inner_path": path, "modified": users["modified"], "files": {},
    });
    epix_content::sign(&mut forged, &attacker_key).unwrap();
    let result = state
        .apply_inbound_update(
            &clone,
            &path,
            Some(epix_content::dumps_content(&forged).into_bytes()),
            None,
            None,
            None,
            Default::default(),
            Vec::new(),
        )
        .await;
    assert!(
        !storage.exists(&path),
        "the clone stored a user manifest signed by the template author (result {result:?})"
    );
    assert!(result.is_err(), "the template author's user content was accepted: {result:?}");
    assert_eq!(
        delegated_signers(&users),
        Vec::<String>::new(),
        "the clone's user governor still delegates signing: {users}"
    );
    // Quotas and identity providers are not signing authority and stay.
    assert_eq!(users["user_contents"]["permission_rules"][".*"]["max_size"], 200000);
    assert_eq!(users["user_contents"]["permissions"]["somebody"]["max_size"], 5000);
    assert!(users["user_contents"]["cert_signers"].is_object());

    // A user of the clone still signs their own directory.
    let (author_key, author) = attacker_keypair();
    let own = format!("data/users/{author}/content.json");
    storage
        .write(&format!("data/users/{author}/data.json"), br#"{"topic":[]}"#)
        .unwrap();
    state
        .sign_user_content(&clone, &own, Some(author_key), None)
        .await
        .expect("users keep signing their own directory");
}

#[tokio::test]
async fn native_clone_binds_protected_includes_to_fresh_publisher_keys() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("native-clone", dir.path());
    let (source, owner) = state.create_xite().await.unwrap();
    let storage = XiteStorage::new(state.xite_dir(&source).unwrap());
    let path = "assets/content.json";
    let mut root = state.content(&source).await.unwrap();
    root["includes"] = json!({(path): {"hybrid_owner": true, "max_size": 65536}});
    storage.write(path, br#"{"files":{}}"#).unwrap();
    storage.write("assets/file.txt", b"hello").unwrap();
    storage.write("content.json", epix_content::dumps_content(&root).as_bytes()).unwrap();
    state.sign_xite(&source, &owner).await.unwrap();
    state.sign_user_content(&source, path, Some(owner), None).await.unwrap();
    let original = assert_owned_manifest(&storage, path, &source);
    let target = state.clone_xite(&source, "", None).await.unwrap();
    assert!(epix_crypt::is_pq_xite(&target));
    let local = XiteStorage::new(state.xite_dir(&target).unwrap());
    let copied = assert_owned_manifest(&local, path, &target);
    let publisher = &copied["epix_publisher"];
    assert_eq!(publisher["v"], 2);
    assert_eq!(*publisher, state.content(&target).await.unwrap()["epix_publisher"]);
    assert_ne!(*publisher, original["epix_publisher"]);
    assert!(!epix_content::verify_signer(&copied, &source));
}
