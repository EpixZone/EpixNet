//! A merger page writes into its merged xites as the identity its own siteInfo
//! shows.
//!
//! Switch xID on a merger page (certXid) selects an identity for the merger
//! alone. The merger page builds its write paths from its own siteInfo
//! (`data/users/<its xid_directory>/`), so the writes and signs it routes into
//! a merged xite (`merged-<type>/<address>/...`) must act as that identity
//! too. They acted as the merged xite's own selection (usually the node
//! default), and the signature never matched the directory: "Valid signs:
//! 0/1". The merged xite's own pages keep their own selection.

use super::*;
use crate::state::XiteEntry;
use epix_xite::XiteStorage;

const MERGED_TYPE: &str = "GitEpix";

struct Fixture {
    _directory: tempfile::TempDir,
    state: Arc<AppState>,
    hub: String,
    hub_key: String,
    storage: XiteStorage,
    merger: String,
    default_id: String,
    picked_id: String,
}

/// A merged xite whose user directories need an xID cert, a merger holding
/// its type, and two identities: the node default and another one.
async fn fixture(default_name: &str, picked_name: &str) -> Fixture {
    fixture_with(default_name, picked_name, json!({})).await
}

/// [`fixture`] with `rules` added to the merged xite's `user_contents`.
async fn fixture_with(default_name: &str, picked_name: &str, rules: Value) -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", directory.path());
    let default_id = state.test_link_identity(default_name).await;
    let picked_id = state.test_link_identity(picked_name).await;
    let hub_key = epix_crypt::new_seed();
    let hub = epix_crypt::privatekey_to_address(&hub_key).unwrap();
    let storage = XiteStorage::new(directory.path().join("data").join(&hub));
    let mut user_contents = json!({ "permissions": {}, "cert_signers": { "xid.epix": ["chain"] } });
    for (key, value) in rules.as_object().unwrap() {
        user_contents[key] = value.clone();
    }
    let mut users = json!({
        "address": hub, "inner_path": "data/users/content.json", "modified": 1.0,
        "user_contents": user_contents,
    });
    epix_content::sign(&mut users, &hub_key).unwrap();
    storage
        .write(
            "data/users/content.json",
            &serde_json::to_vec(&users).unwrap(),
        )
        .unwrap();
    let mut root = json!({
        "address": hub, "modified": 1.0, "merged_type": MERGED_TYPE, "files": {},
        "includes": { "data/users/content.json": {} },
    });
    epix_content::sign(&mut root, &hub_key).unwrap();
    storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    state
        .add_xite(
            &hub,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root),
            },
        )
        .await;
    let merger = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    state
        .add_xite(
            &merger,
            XiteEntry {
                storage: XiteStorage::new(directory.path().join("data").join(&merger)),
                content: Some(json!({ "address": merger, "files": {} })),
            },
        )
        .await;
    state
        .add_permission(&merger, &format!("Merger:{MERGED_TYPE}"))
        .await;
    Fixture {
        _directory: directory,
        state,
        hub,
        hub_key,
        storage,
        merger,
        default_id,
        picked_id,
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn signed(storage: &XiteStorage, path: &str) -> Value {
    serde_json::from_slice(&storage.read(path).unwrap()).unwrap()
}

#[tokio::test]
async fn a_merger_page_signs_merged_content_as_the_xid_it_switched_to() {
    let f = fixture("mi1default", "mi1picked").await;
    let registry = CommandRegistry::with_defaults();
    // Switch xID on the merger page: the merger alone selects the other
    // identity, the merged xite keeps inheriting the default.
    f.state
        .identity_select(&f.merger, Some(&f.picked_id))
        .await
        .unwrap();
    let page = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let merged = |path: &str| format!("merged-{MERGED_TYPE}/{}/{path}", f.hub);

    // What the merger page sees of the merged xite is its own identity.
    let list = registry
        .dispatch(&page, "mergerSiteList", &json!([true]), 1)
        .await
        .unwrap();
    let seen = &list[&f.hub];
    assert_eq!(seen["cert_user_id"], "mi1picked@xid.epix", "{seen}");
    assert_eq!(seen["xid_directory"], "mi1picked.epix");
    assert_eq!(seen["auth_address"], f.picked_id);
    let rules = registry
        .dispatch(
            &page,
            "fileRules",
            &json!([merged("data/users/mi1picked.epix/data.json")]),
            2,
        )
        .await
        .unwrap();
    assert_eq!(rules["signers"], json!([f.picked_id]), "{rules}");

    // Write into the picked xID's directory and sign it: signed as that xID.
    let data = br#"{"pull_requests":[{"title":"Greet the caller","id":1}]}"#;
    registry
        .dispatch(
            &page,
            "fileWrite",
            &json!([merged("data/users/mi1picked.epix/data.json"), b64(data)]),
            3,
        )
        .await
        .unwrap();
    registry
        .dispatch(
            &page,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": merged("data/users/mi1picked.epix/content.json") }),
            4,
        )
        .await
        .unwrap();
    let content = signed(&f.storage, "data/users/mi1picked.epix/content.json");
    assert_eq!(content["cert_user_id"], "mi1picked@xid.epix", "{content}");
    assert!(
        content["signs"][&f.picked_id].is_string(),
        "signed as the picked xID: {content}"
    );
    assert!(content["signs"].get(&f.default_id).is_none());

    let proof = &content["epix_user_proof"];
    assert_eq!(proof["signer"], f.picked_id);
    let key = registry.dispatch(&page, "recordSigningKey", &json!([f.hub]), 6).await.unwrap();
    assert_eq!(proof["ml_dsa_65"], key["ml_dsa_65"]);
    assert_eq!(content["epix_user_pins"][&f.picked_id], key["fingerprint"]);
    assert!(epix_content::verify_signer(&content, &f.picked_id));

    // A signed replacement from the merger page signs the same way.
    let next =
        br#"{"pull_requests":[{"title":"Greet the caller","id":1},{"title":"Second","id":2}]}"#;
    registry
        .dispatch(
            &page,
            "fileWriteSign",
            &json!({
                "inner_path": merged("data/users/mi1picked.epix/data.json"),
                "content_base64": b64(next),
                "expected_base64": b64(data),
            }),
            5,
        )
        .await
        .unwrap();
    let content = signed(&f.storage, "data/users/mi1picked.epix/content.json");
    assert!(content["signs"][&f.picked_id].is_string(), "{content}");
    assert_eq!(
        f.storage
            .read("data/users/mi1picked.epix/data.json")
            .unwrap(),
        next
    );

    // The merged xite's own pages keep their own selection: the default.
    let info = f.state.xite_info(&f.hub).await;
    assert_eq!(info["cert_user_id"], "mi1default@xid.epix");
    assert_eq!(info["identity_scope"], "inherit");
    let own = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    registry
        .dispatch(
            &own,
            "fileWrite",
            &json!(["data/users/mi1default.epix/data.json", b64(b"{}")]),
            6,
        )
        .await
        .unwrap();
    registry
        .dispatch(
            &own,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": "data/users/mi1default.epix/content.json" }),
            7,
        )
        .await
        .unwrap();
    let content = signed(&f.storage, "data/users/mi1default.epix/content.json");
    assert!(content["signs"][&f.default_id].is_string(), "{content}");
    // And the merger page can neither change the default's folder nor sign
    // as the default it did not pick.
    let refused = registry
        .dispatch(
            &page,
            "fileWrite",
            &json!([
                merged("data/users/mi1default.epix/data.json"),
                b64(b"{\"x\":1}")
            ]),
            8,
        )
        .await
        .unwrap_err();
    assert!(
        refused.contains("another xID's folder") && refused.contains("mi1picked@xid.epix"),
        "{refused}"
    );
    assert_eq!(
        f.storage
            .read("data/users/mi1default.epix/data.json")
            .unwrap(),
        b"{}",
        "the default's data is untouched"
    );
    let refused = registry
        .dispatch(
            &page,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": merged("data/users/mi1default.epix/content.json") }),
            9,
        )
        .await
        .unwrap_err();
    assert!(refused.contains("Valid signs: 0/1"), "{refused}");
    let content = signed(&f.storage, "data/users/mi1default.epix/content.json");
    assert!(
        content["signs"][&f.default_id].is_string(),
        "the accepted manifest is untouched: {content}"
    );
}

/// Switch xID leaves the other identity's files alone: a page acting as one
/// xID cannot plant files in, or remove files from, another xID's folder of a
/// xite this node does not own, through its merger or on the xite itself (a
/// tab still on the old siteInfo). The other identity's next sign would have
/// published them as its own. A moderator the xite's rules list as a signer
/// of every folder may, and so may this node on a xite it owns.
#[tokio::test]
async fn a_page_cannot_change_another_xids_folder_of_a_xite_it_does_not_own() {
    let f = fixture("mi4default", "mi4picked").await;
    let registry = CommandRegistry::with_defaults();
    let merged = |path: &str| format!("merged-{MERGED_TYPE}/{}/{path}", f.hub);
    // The default posts through the merged xite's own page.
    let own = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    let original = br#"{"issues":[{"title":"written by the default","id":1}]}"#;
    registry
        .dispatch(
            &own,
            "fileWrite",
            &json!(["data/users/mi4default.epix/data.json", b64(original)]),
            1,
        )
        .await
        .unwrap();
    registry
        .dispatch(
            &own,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": "data/users/mi4default.epix/content.json" }),
            2,
        )
        .await
        .unwrap();
    let manifest = f
        .storage
        .read("data/users/mi4default.epix/content.json")
        .unwrap();

    // The merger page switched to the other xID.
    f.state
        .identity_select(&f.merger, Some(&f.picked_id))
        .await
        .unwrap();
    let page = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let planted = br#"{"issues":[{"title":"PLANTED","id":1}]}"#;
    let data_path = merged("data/users/mi4default.epix/data.json");
    let other = |error: &str| error.contains("another xID's folder");
    let error = registry
        .dispatch(&page, "fileWrite", &json!([data_path, b64(planted)]), 3)
        .await
        .unwrap_err();
    assert!(other(&error), "{error}");
    let new_file = merged("data/users/mi4default.epix/extra.json");
    let error = registry
        .dispatch(&page, "fileWrite", &json!([new_file, b64(b"{}")]), 4)
        .await
        .unwrap_err();
    assert!(other(&error), "{error}");
    let error = registry
        .dispatch(&page, "fileDelete", &json!([data_path]), 5)
        .await
        .unwrap_err();
    assert!(other(&error), "{error}");
    let error = registry
        .dispatch(
            &page,
            "fileWriteSign",
            &json!({ "inner_path": data_path, "content_base64": b64(planted), "expected_base64": b64(original) }),
            6,
        )
        .await
        .unwrap_err();
    assert!(other(&error), "{error}");
    // A page of the xite itself that acts as the other xID, the same.
    f.state
        .identity_select(&f.hub, Some(&f.picked_id))
        .await
        .unwrap();
    for (id, cmd, params) in [
        (
            7,
            "fileWrite",
            json!(["data/users/mi4default.epix/data.json", b64(planted)]),
        ),
        (
            8,
            "fileDelete",
            json!(["data/users/mi4default.epix/data.json"]),
        ),
    ] {
        let error = registry.dispatch(&own, cmd, &params, id).await.unwrap_err();
        assert!(other(&error), "{cmd}: {error}");
    }
    f.state.identity_select(&f.hub, None).await.unwrap();
    // The folder and its manifest are as the default left them; the next sign
    // by the default publishes only what it wrote.
    assert_eq!(
        f.storage
            .read("data/users/mi4default.epix/data.json")
            .unwrap(),
        original
    );
    assert!(!f.storage.exists("data/users/mi4default.epix/extra.json"));
    assert_eq!(
        f.storage
            .read("data/users/mi4default.epix/content.json")
            .unwrap(),
        manifest
    );
    // Its own folder stays open to the page.
    registry
        .dispatch(
            &page,
            "fileWrite",
            &json!([merged("data/users/mi4picked.epix/data.json"), b64(b"{}")]),
            9,
        )
        .await
        .unwrap();

    // On a xite this node owns, its own key signs every folder: no refusal,
    // as in EpixNet's hasFilePermission.
    f.state.set_owned(&f.hub, true).await;
    registry
        .dispatch(&page, "fileWrite", &json!([data_path, b64(planted)]), 10)
        .await
        .unwrap();
    assert_eq!(
        f.storage
            .read("data/users/mi4default.epix/data.json")
            .unwrap(),
        planted
    );
}

/// A moderator the xite's rules list as a signer of every user folder (as
/// Epix Talk lists its admins) keeps changing other folders.
#[tokio::test]
async fn a_moderator_the_rules_list_as_a_signer_may_change_other_folders() {
    let f = fixture_with(
        "mi5default",
        "mi5mod",
        json!({ "permission_rules": { ".*": { "signers": ["mi5mod.epix"] } } }),
    )
    .await;
    let registry = CommandRegistry::with_defaults();
    let own = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    registry
        .dispatch(
            &own,
            "fileWrite",
            &json!(["data/users/mi5default.epix/data.json", b64(b"{\"spam\":1}")]),
            1,
        )
        .await
        .unwrap();
    registry
        .dispatch(
            &own,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": "data/users/mi5default.epix/content.json" }),
            2,
        )
        .await
        .unwrap();
    f.state
        .identity_select(&f.merger, Some(&f.picked_id))
        .await
        .unwrap();
    let page = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let data_path = format!(
        "merged-{MERGED_TYPE}/{}/data/users/mi5default.epix/data.json",
        f.hub
    );
    registry
        .dispatch(&page, "fileWrite", &json!([data_path, b64(b"{}")]), 3)
        .await
        .unwrap();
    registry
        .dispatch(&page, "fileDelete", &json!([data_path]), 4)
        .await
        .unwrap();
    assert!(!f.storage.exists("data/users/mi5default.epix/data.json"));
}

#[tokio::test]
async fn a_merger_page_browsing_without_an_xid_cannot_write_as_the_default() {
    let f = fixture("mi2default", "mi2other").await;
    let registry = CommandRegistry::with_defaults();
    // "None" in the merger's picker: this page browses without an xID, even
    // though the merged xite inherits the node default.
    f.state.identity_select(&f.merger, Some("")).await.unwrap();
    let page = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let merged = |path: &str| format!("merged-{MERGED_TYPE}/{}/{path}", f.hub);

    let list = registry
        .dispatch(&page, "mergerSiteList", &json!([true]), 1)
        .await
        .unwrap();
    assert!(list[&f.hub]["cert_user_id"].is_null(), "{}", list[&f.hub]);
    assert!(list[&f.hub]["auth_address"].is_null());
    let data_path = merged("data/users/mi2default.epix/data.json");
    let error = registry
        .dispatch(&page, "fileWrite", &json!([data_path, b64(b"{}")]), 2)
        .await
        .unwrap_err();
    assert_eq!(error, epix_user::XID_REQUIRED);
    assert!(!f.storage.exists("data/users/mi2default.epix/data.json"));

    // Content the default identity already signed through the merged xite's
    // own page stays out of reach of this page too.
    let own = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    registry
        .dispatch(
            &own,
            "fileWrite",
            &json!(["data/users/mi2default.epix/data.json", b64(b"{}")]),
            3,
        )
        .await
        .unwrap();
    registry
        .dispatch(
            &own,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": "data/users/mi2default.epix/content.json" }),
            4,
        )
        .await
        .unwrap();
    let manifest = f
        .storage
        .read("data/users/mi2default.epix/content.json")
        .unwrap();
    let error = registry
        .dispatch(
            &page,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": merged("data/users/mi2default.epix/content.json") }),
            5,
        )
        .await
        .unwrap_err();
    assert_eq!(error, epix_user::XID_REQUIRED);
    let error = registry
        .dispatch(&page, "fileDelete", &json!([data_path]), 6)
        .await
        .unwrap_err();
    assert_eq!(error, epix_user::XID_REQUIRED);
    let error = registry
        .dispatch(
            &page,
            "fileWriteSign",
            &json!({ "inner_path": data_path, "content_base64": b64(b"{\"y\":2}"), "expected_base64": b64(b"{}") }),
            7,
        )
        .await
        .unwrap_err();
    assert_eq!(error, epix_user::XID_REQUIRED);
    let rules = registry
        .dispatch(&page, "fileRules", &json!([data_path]), 8)
        .await
        .unwrap();
    assert_eq!(rules["signers"], json!([]), "{rules}");
    assert_eq!(
        f.storage
            .read("data/users/mi2default.epix/content.json")
            .unwrap(),
        manifest
    );
    assert_eq!(
        f.storage
            .read("data/users/mi2default.epix/data.json")
            .unwrap(),
        b"{}"
    );
}

/// The spellings the storage resolves to another xID's folder (an empty or
/// `.` part, through the merger or on the xite itself) and the ones a
/// case-insensitive data folder resolves to it are refused like the plain
/// path, for writes and deletes. The page's own folder stays open in any of
/// them, and the bytes land at the plain path.
#[tokio::test]
async fn another_spelling_of_another_xids_folder_is_refused_too() {
    let f = fixture("mi7default", "mi7picked").await;
    let registry = CommandRegistry::with_defaults();
    let merged = |path: &str| format!("merged-{MERGED_TYPE}/{}/{path}", f.hub);
    let own = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    let original = br#"{"issues":[{"title":"written by the default","id":1}]}"#;
    registry
        .dispatch(
            &own,
            "fileWrite",
            &json!(["data/users/mi7default.epix/data.json", b64(original)]),
            1,
        )
        .await
        .unwrap();
    registry
        .dispatch(
            &own,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": "data/users/mi7default.epix/content.json" }),
            2,
        )
        .await
        .unwrap();
    let manifest = f
        .storage
        .read("data/users/mi7default.epix/content.json")
        .unwrap();

    // Both the merger page and the xite's own page act as the other xID.
    f.state
        .identity_select(&f.merger, Some(&f.picked_id))
        .await
        .unwrap();
    f.state
        .identity_select(&f.hub, Some(&f.picked_id))
        .await
        .unwrap();
    let page = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let planted = br#"{"issues":[{"title":"PLANTED","id":1}]}"#;
    let spellings = [
        "data//users/mi7default.epix/data.json",
        "data/./users/mi7default.epix/data.json",
        "data/users//mi7default.epix/data.json",
        "data/users/./mi7default.epix/./data.json",
        "data/users/mi7default.epix//data.json",
        "Data/Users/mi7default.epix/data.json",
        "DATA/users/MI7DEFAULT.EPIX/data.json",
        "data./users/mi7default.epix/data.json",
    ];
    let mut id = 10;
    for spelling in spellings {
        for (session, path) in [(&page, merged(spelling)), (&own, spelling.to_string())] {
            for (cmd, params) in [
                ("fileWrite", json!([path, b64(planted)])),
                ("fileDelete", json!([path])),
            ] {
                id += 1;
                let error = registry
                    .dispatch(session, cmd, &params, id)
                    .await
                    .unwrap_err();
                assert!(
                    error.contains("another xID's folder") && error.contains("mi7picked@xid.epix"),
                    "{cmd} {path}: {error}"
                );
            }
        }
    }
    // Paths that are not plain paths inside the xite are refused outright.
    let not_plain = [
        "data/users/mi7picked.epix/../mi7default.epix/data.json",
        "data\\users\\mi7default.epix\\data.json",
        "data/users/mi7default.epix/data.json/",
    ];
    for path in not_plain {
        for (session, path) in [(&page, merged(path)), (&own, path.to_string())] {
            for (cmd, params) in [
                ("fileWrite", json!([path, b64(planted)])),
                ("fileDelete", json!([path])),
            ] {
                id += 1;
                let error = registry
                    .dispatch(session, cmd, &params, id)
                    .await
                    .unwrap_err();
                assert!(error.contains("not a plain path"), "{cmd} {path}: {error}");
            }
        }
    }
    let error = registry
        .dispatch(
            &own,
            "fileWrite",
            &json!(["./data/users/mi7default.epix/data.json", b64(planted)]),
            99,
        )
        .await
        .unwrap_err();
    assert!(error.contains("not a plain path"), "{error}");
    assert_eq!(
        f.storage
            .read("data/users/mi7default.epix/data.json")
            .unwrap(),
        original,
        "the other xID's data is untouched"
    );
    assert_eq!(
        f.storage
            .read("data/users/mi7default.epix/content.json")
            .unwrap(),
        manifest
    );
    // A lookup of "Data" can find "data" on a case-insensitive volume.
    // Check the actual spelling of each directory entry instead.
    let names = std::fs::read_dir(f.storage.root())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<std::collections::HashSet<_>>();
    assert!(names.contains(std::ffi::OsStr::new("data")));
    for folder in ["Data", "DATA", "data."] {
        assert!(
            !names.contains(std::ffi::OsStr::new(folder)),
            "nothing was written under {folder}/"
        );
    }

    // The page's own folder in another spelling: written at the plain path.
    registry
        .dispatch(
            &page,
            "fileWrite",
            &json!([
                merged("data//users/./mi7picked.epix/data.json"),
                b64(b"{\"own\":1}")
            ]),
            100,
        )
        .await
        .unwrap();
    assert_eq!(
        f.storage
            .read("data/users/mi7picked.epix/data.json")
            .unwrap(),
        b"{\"own\":1}"
    );
    registry
        .dispatch(
            &page,
            "fileDelete",
            &json!([merged("data/./users//mi7picked.epix/data.json")]),
            101,
        )
        .await
        .unwrap();
    assert!(!f.storage.exists("data/users/mi7picked.epix/data.json"));
}

/// With no xID, no spelling of a user folder lets a page post.
#[tokio::test]
async fn another_spelling_of_a_user_folder_still_needs_an_xid() {
    let f = fixture("mi8default", "mi8other").await;
    let registry = CommandRegistry::with_defaults();
    f.state.identity_select(&f.merger, Some("")).await.unwrap();
    f.state.identity_select(&f.hub, Some("")).await.unwrap();
    let page = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let own = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    let merged = |path: &str| format!("merged-{MERGED_TYPE}/{}/{path}", f.hub);
    let mut id = 0;
    for spelling in [
        "data/users/mi8default.epix/data.json",
        "data//users/mi8default.epix/data.json",
        "data/./users/mi8default.epix/data.json",
        "Data/Users/mi8default.epix/data.json",
        "data//users/content.json",
    ] {
        for (session, path) in [(&page, merged(spelling)), (&own, spelling.to_string())] {
            for (cmd, params) in [
                ("fileWrite", json!([path, b64(b"{}")])),
                ("fileDelete", json!([path])),
            ] {
                id += 1;
                let error = registry
                    .dispatch(session, cmd, &params, id)
                    .await
                    .unwrap_err();
                assert_eq!(error, epix_user::XID_REQUIRED, "{cmd} {path}");
            }
        }
    }
    assert!(!f.storage.exists("data/users/mi8default.epix/data.json"));
}

/// sitePublish with sign signs merged user content as the merger's identity,
/// like siteSign.
#[tokio::test]
async fn a_merger_page_publishes_merged_content_signed_as_its_own_xid() {
    let f = fixture("mi6default", "mi6picked").await;
    let registry = CommandRegistry::with_defaults();
    f.state
        .identity_select(&f.merger, Some(&f.picked_id))
        .await
        .unwrap();
    let page = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let merged = |path: &str| format!("merged-{MERGED_TYPE}/{}/{path}", f.hub);
    registry
        .dispatch(
            &page,
            "fileWrite",
            &json!([
                merged("data/users/mi6picked.epix/data.json"),
                b64(b"{\"stars\":[1]}")
            ]),
            1,
        )
        .await
        .unwrap();
    let published = registry
        .dispatch(
            &page,
            "sitePublish",
            &json!({ "privatekey": null, "inner_path": merged("data/users/mi6picked.epix/content.json"), "sign": true }),
            2,
        )
        .await;
    // This node has no EDX transport to publish over, so the publish step
    // itself fails here; the sign before it is what this checks.
    match &published {
        Ok(ok) => assert_eq!(ok, "ok"),
        Err(error) => assert!(error.contains("publishing requires EDX"), "{error}"),
    }
    let content = signed(&f.storage, "data/users/mi6picked.epix/content.json");
    assert_eq!(content["cert_user_id"], "mi6picked@xid.epix", "{content}");
    assert!(
        content["signs"][&f.picked_id].is_string(),
        "signed as the merger's xID: {content}"
    );
    assert!(content["signs"].get(&f.default_id).is_none(), "{content}");
}

/// What a merger's own socket hears of a merged xite: every setSiteInfo the
/// node pushes for it (a cert_changed from Switch xID on the merged xite
/// included) carries the merger's identity fields, because that page's
/// writes there act as the merger's identity. The merged xite's own socket
/// keeps the merged xite's identity.
#[tokio::test]
async fn a_merger_socket_hears_merged_site_info_as_its_own_identity() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    type Ws = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;
    async fn open(state: &Arc<AppState>, server: std::net::SocketAddr, xite: &str) -> Ws {
        let (key, _) = state.wrapper_keys(xite).await;
        let url = format!("ws://{server}/EpixNet-Internal/Websocket?wrapper_key={key}");
        let mut ws = tokio_tungstenite::connect_async(&url).await.unwrap().0;
        let join =
            json!({ "cmd": "channelJoin", "params": { "channels": ["siteChanged"] }, "id": 1 });
        ws.send(Message::Text(join.to_string().into()))
            .await
            .unwrap();
        loop {
            let message = next(&mut ws).await.expect("channelJoin answered");
            if message["cmd"] == "response" && message["to"] == 1 {
                return ws;
            }
        }
    }
    async fn next(ws: &mut Ws) -> Option<Value> {
        loop {
            match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => {
                    return Some(serde_json::from_str(&text).unwrap());
                }
                Ok(Some(Ok(_))) => continue,
                _ => return None,
            }
        }
    }
    /// The setSiteInfo events for `address` up to one carrying `event`.
    async fn site_info_until(ws: &mut Ws, address: &str, event: &str) -> Vec<Value> {
        let mut seen = Vec::new();
        while let Some(message) = next(ws).await {
            if message["cmd"] != "setSiteInfo" || message["params"]["address"] != address {
                continue;
            }
            let done = message["params"]["event"][0] == event;
            seen.push(message["params"].clone());
            if done {
                return seen;
            }
        }
        panic!("no setSiteInfo with {event} for {address}: {seen:?}");
    }

    let f = fixture("mi7default", "mi7picked").await;
    f.state
        .identity_select(&f.merger, Some(&f.picked_id))
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let router = crate::UiServer::new(f.state.clone()).router();
    let serving = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let mut merger = open(&f.state, server, &f.merger).await;
    let mut hub = open(&f.state, server, &f.hub).await;

    // Switch xID on the merged xite's own page: a cert_changed for it.
    f.state
        .identity_select(&f.hub, Some(&f.default_id))
        .await
        .unwrap();
    let heard = site_info_until(&mut merger, &f.hub, "cert_changed").await;
    let changed = heard.last().unwrap();
    assert_eq!(changed["auth_address"], f.picked_id, "{changed}");
    assert_eq!(changed["cert_user_id"], "mi7picked@xid.epix");
    assert_eq!(changed["xid_directory"], "mi7picked.epix");
    assert_eq!(changed["identity_scope"], "xite");
    assert_eq!(
        changed["event"],
        json!(["cert_changed", "mi7picked@xid.epix"])
    );
    let selected: Vec<&Value> = changed["identities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["selected"] == true)
        .collect();
    assert_eq!(selected.len(), 1, "{changed}");
    assert_eq!(selected[0]["auth_address"], f.picked_id);
    let own = site_info_until(&mut hub, &f.hub, "cert_changed").await;
    let own = own.last().unwrap();
    assert_eq!(own["auth_address"], f.default_id, "{own}");
    assert_eq!(own["event"], json!(["cert_changed", "mi7default@xid.epix"]));

    // Any other site info the node pushes for the merged xite, the same.
    f.state.push_xite_info(&f.hub).await;
    let pushed = loop {
        let message = next(&mut merger)
            .await
            .expect("the merged xite's site info");
        if message["cmd"] == "setSiteInfo" && message["params"]["address"] == f.hub {
            break message["params"].clone();
        }
    };
    assert_eq!(pushed["auth_address"], f.picked_id, "{pushed}");
    assert_eq!(pushed["cert_user_id"], "mi7picked@xid.epix");
    assert_eq!(pushed["xid_directory"], "mi7picked.epix");
    assert_eq!(pushed["identity_scope"], "xite");
    serving.abort();
}

// ---- Signing oracles over the node-wide xID key --------------

/// The victim's own hub page posts once, so a signed manifest (with its
/// public `cert_sign`) exists on the hub. Returns that manifest.
async fn f06_victim_posts(f: &Fixture, name: &str) -> Value {
    let registry = CommandRegistry::with_defaults();
    let own = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    let data = format!("data/users/{name}.epix/data.json");
    registry
        .dispatch(&own, "fileWrite", &json!([data, b64(br#"{"post":["mine"]}"#)]), 1)
        .await
        .unwrap();
    registry
        .dispatch(
            &own,
            "siteSign",
            &json!({ "privatekey": null, "inner_path": format!("data/users/{name}.epix/content.json") }),
            2,
        )
        .await
        .unwrap();
    signed(&f.storage, &format!("data/users/{name}.epix/content.json"))
}

/// An unrelated xite with no permission at all: the attacker's page.
async fn f06_attacker_page(f: &Fixture) -> WsSession {
    let attacker = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    f.state
        .add_xite(
            &attacker,
            XiteEntry {
                storage: XiteStorage::new(f._directory.path().join("data").join(&attacker)),
                content: Some(json!({ "address": attacker, "files": {} })),
            },
        )
        .await;
    WsSession::new(f.state.clone(), Some(attacker))
}

/// Push `manifest` to the hub the way a peer's update arrives.
async fn f06_push(f: &Fixture, inner_path: &str, manifest: &Value) -> Result<crate::state::InboundUpdate, String> {
    f.state
        .apply_inbound_update(
            &f.hub,
            inner_path,
            Some(serde_json::to_vec(manifest).unwrap()),
            manifest["modified"].as_f64(),
            None,
            None,
            Default::default(),
            Vec::new(),
        )
        .await
}

/// A page of an unrelated xite must not get a signature from `ecdsaSign`
/// that a hub accepts as the user's own content.json. The page forges a
/// newer manifest for the victim's folder on the hub that drops the victim's
/// file, asks `ecdsaSign` to sign its canonical payload, and pushes it.
#[tokio::test]
async fn ecdsa_sign_is_not_a_manifest_oracle_for_other_xites() {
    let f = fixture("f06avictim", "f06aother").await;
    let path = "data/users/f06avictim.epix/content.json";
    let legit = f06_victim_posts(&f, "f06avictim").await;
    assert!(legit["files"]["data.json"].is_object(), "{legit}");
    let registry = CommandRegistry::with_defaults();
    let page = f06_attacker_page(&f).await;

    let mut forged = legit.clone();
    forged.as_object_mut().unwrap().remove("signs");
    forged["modified"] = json!(legit["modified"].as_f64().unwrap() + 1.0);
    forged["files"] = json!({});
    let signature = registry
        .dispatch(&page, "ecdsaSign", &json!([epix_content::signed_data(&forged)]), 1)
        .await;
    let pushed = match &signature {
        Ok(sig) => {
            forged["signs"] = json!({ f.default_id.clone(): sig });
            Some(f06_push(&f, path, &forged).await)
        }
        Err(_) => None,
    };
    let still = signed(&f.storage, path);
    assert!(
        !matches!(pushed, Some(Ok(_))) && still["files"]["data.json"].is_object(),
        "ecdsaSign from an unrelated page: {signature:?}; forged manifest push: {pushed:?}; \
         victim manifest now: {still}"
    );

    // Even the genuine classical key alone cannot undo enrollment.
    // Both valid signatures still authorize the same update.
    let key = f.state.user_cert_auth_privatekey(&f.hub).await.unwrap();
    let mut genuine = legit.clone();
    genuine.as_object_mut().unwrap().remove("signs");
    genuine["modified"] = json!(legit["modified"].as_f64().unwrap() + 2.0);
    genuine["files"] = json!({});
    let mut downgraded = genuine.clone();
    for field in ["epix_user_proof", "epix_user_pins"] {
        downgraded.as_object_mut().unwrap().remove(field);
    }
    epix_content::sign(&mut downgraded, &key).unwrap();
    assert!(f06_push(&f, path, &downgraded).await.is_err());
    let seed = f.state.derive_consumer_seed(
        "epix/record/ml-dsa-65/v1", &format!("{}/{}", f.hub, f.default_id),
    ).await;
    epix_content::user_proof::sign(&mut genuine, &key, &seed, &f.hub, path).unwrap();
    assert!(f06_push(&f, path, &genuine).await.is_ok(), "control push refused");
    assert!(signed(&f.storage, path)["files"].get("data.json").is_none());
}

/// `ecdsaSign` must not mint a merge-file record as the user either: a
/// record is the same signature over a canonical JSON object.
#[tokio::test]
async fn ecdsa_sign_does_not_sign_record_payloads() {
    let f = fixture("f06bvictim", "f06bother").await;
    let registry = CommandRegistry::with_defaults();
    let page = f06_attacker_page(&f).await;
    let mut record = json!({
        "author": f.default_id, "post_id": 7, "key": "k", "clock": 1,
        "date_added": 1, "body": "forged",
    });
    let signature = registry
        .dispatch(&page, "ecdsaSign", &json!([epix_content::record_signed_data(&record)]), 1)
        .await;
    if let Ok(sig) = &signature {
        record["sign"] = sig.clone();
    }
    let verified = epix_content::verify_record(&record, &[f.default_id.clone()], 1_000);
    assert!(
        signature.is_err() && verified.is_err(),
        "ecdsaSign: {signature:?}; record verifies as the victim: {verified:?}"
    );
    // Plain text still signs with the identity key, as xites use it.
    let text = registry
        .dispatch(&page, "ecdsaSign", &json!(["hello"]), 2)
        .await
        .unwrap();
    assert!(epix_crypt::verify("hello", &f.default_id, text.as_str().unwrap()));
    // Nor a domain-separated content.json payload.
    let domain = epix_content::domain_signed_data(&f.hub, "{\"address\": \"x\"}");
    let refused = registry.dispatch(&page, "ecdsaSign", &json!([domain]), 3).await;
    assert!(refused.is_err(), "the identity key signed a content.json payload: {refused:?}");
}

/// `recordSign` must not double as a manifest oracle: a "record" made of the
/// victim's manifest fields comes back signed over exactly the content.json
/// payload, since only `author` and `post_id` are added.
#[tokio::test]
async fn record_sign_is_not_a_manifest_oracle() {
    let f = fixture("f06cvictim", "f06cother").await;
    let path = "data/users/f06cvictim.epix/content.json";
    let legit = f06_victim_posts(&f, "f06cvictim").await;
    let registry = CommandRegistry::with_defaults();
    let page = f06_attacker_page(&f).await;

    let mut forged = legit.clone();
    forged.as_object_mut().unwrap().remove("signs");
    forged["modified"] = json!(legit["modified"].as_f64().unwrap() + 1.0);
    forged["files"] = json!({});
    forged["post_id"] = json!(1);
    let signed_record = registry.dispatch(&page, "recordSign", &json!([forged]), 1).await;
    let pushed = match &signed_record {
        Ok(record) => {
            let mut manifest = record.clone();
            let sig = manifest.as_object_mut().unwrap().remove("sign").unwrap();
            manifest["signs"] = json!({ f.default_id.clone(): sig });
            Some(f06_push(&f, path, &manifest).await)
        }
        Err(_) => None,
    };
    let still = signed(&f.storage, path);
    assert!(
        !matches!(pushed, Some(Ok(_))) && still["files"]["data.json"].is_object(),
        "recordSign from an unrelated page: {signed_record:?}; manifest push: {pushed:?}; \
         victim manifest now: {still}"
    );
    // Without the cert fields a user folder needs, the signed "record" is no
    // manifest this hub accepts.
    let mut bare = forged.clone();
    for field in ["cert_auth_type", "cert_sign", "cert_user_id", "inner_path", "epix_user_proof", "epix_user_pins"] {
        bare.as_object_mut().unwrap().remove(field);
    }
    let mut manifest = registry.dispatch(&page, "recordSign", &json!([bare]), 3).await.unwrap();
    let sig = manifest.as_object_mut().unwrap().remove("sign").unwrap();
    manifest["signs"] = json!({ f.default_id.clone(): sig });
    let pushed = f06_push(&f, path, &manifest).await;
    assert!(pushed.is_err(), "cert-less manifest accepted: {pushed:?}");
    assert!(signed(&f.storage, path)["files"]["data.json"].is_object());

    // An ordinary record still signs.
    let ordinary = registry
        .dispatch(
            &page,
            "recordSign",
            &json!([{ "nonce": "ab", "clock": 1, "date_added": 1, "body": "hi" }]),
            2,
        )
        .await
        .unwrap();
    assert_eq!(ordinary["author"], f.default_id);
    assert!(epix_content::verify_record(&ordinary, &[f.default_id.clone()], 1_000).is_ok());
}

/// A record `recordSign`
/// returns to an unrelated xite's page is bound to that xite's file (`ctx`),
/// so it does not verify for the hub. The page cannot sign for the hub's file
/// (it may not write there), nor smuggle its own `ctx`. Even a pathless
/// request from an older client binds the proof to the originating hub.
#[tokio::test]
async fn record_sign_output_is_bound_to_its_file() {
    let f = fixture("f06dvictim", "f06dother").await;
    let registry = CommandRegistry::with_defaults();
    let page = f06_attacker_page(&f).await;
    let hub_file = "data/users/f06dvictim.epix/posts.json";
    let hub_context = epix_content::RecordContext::of(&f.hub, hub_file, None);
    let signers = [f.default_id.clone()];
    let body = json!({ "key": "vote", "clock": 1, "date_added": 1, "body": "made elsewhere" });

    // Bound to the attacker's own file: useless on the hub.
    let own = registry
        .dispatch(&page, "recordSign", &json!([body.clone(), hub_file]), 1)
        .await
        .unwrap();
    assert!(own["ctx"].as_str().unwrap().ends_with(hub_file), "{own}");
    assert_eq!(
        epix_content::verify_record_in(&own, &signers, 1_000, &hub_context),
        Err(epix_content::RecordError::WrongContext),
        "a record signed on an unrelated xite verified for the hub"
    );
    // The hub's file needs write access to the hub.
    let refused = registry
        .dispatch(&page, "recordSign", &json!([body.clone(), hub_file, f.hub]), 2)
        .await;
    assert!(refused.is_err(), "{refused:?}");
    // A page-chosen ctx is refused.
    let mut forged = body.clone();
    forged["ctx"] = json!(epix_content::record_context_value(&f.hub, hub_file));
    assert!(registry.dispatch(&page, "recordSign", &json!([forged]), 3).await.is_err());

    // The merger, which may write the hub, gets a record bound to the hub.
    let merger = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let bound = registry
        .dispatch(&merger, "recordSign", &json!([body.clone(), hub_file, f.hub]), 4)
        .await
        .unwrap();
    assert_eq!(epix_content::verify_record_in(&bound, &signers, 1_000, &hub_context), Ok(()));

    // Pathless callers get both signatures, but can no longer reuse
    // them on an unrelated hub, even if it accepts legacy records.
    let legacy = registry.dispatch(&page, "recordSign", &json!([body]), 5).await.unwrap();
    let source = epix_content::RecordContext::of(page.address().unwrap(), hub_file, None);
    assert_eq!(legacy["epix_record_proof"]["v"], 2);
    assert_eq!(epix_content::verify_record_in(&legacy, &signers, 1_000, &source), Ok(()));
    assert_eq!(
        epix_content::verify_record_in(&legacy, &signers, 1_000, &hub_context),
        Err(epix_content::RecordError::WrongContext),
    );
    let required = epix_content::RecordContext::of(&f.hub, hub_file, Some(&json!({ "record_context": "required" })));
    assert_eq!(
        epix_content::verify_record_in(&legacy, &signers, 1_000, &required),
        Err(epix_content::RecordError::MissingContext)
    );
}

#[tokio::test]
async fn hybrid_record_signing_uses_the_selected_identity_and_hub() {
    let f = fixture("hyrecord", "hysecond").await;
    let registry = CommandRegistry::with_defaults();
    let merger = WsSession::new(f.state.clone(), Some(f.merger.clone()));
    let attacker = f06_attacker_page(&f).await;
    let request = json!([f.hub]);
    assert!(registry.dispatch(&attacker, "recordSigningKey", &request, 1).await.is_err());
    let enrollment = registry.dispatch(&merger, "recordSigningKey", &request, 2).await.unwrap();
    assert_eq!(enrollment["hub"], f.hub);
    assert_eq!(enrollment["signer"], f.default_id);
    assert_eq!(enrollment["fingerprint"].as_str().unwrap().len(), 64);
    assert_eq!(enrollment.as_object().unwrap().len(), 5);

    let mut root = f.state.content(&f.hub).await.unwrap();
    root["modified"] = json!(2);
    root["inner_path"] = json!("content.json");
    root["epix_record_keys"] = json!({&f.default_id: enrollment["fingerprint"]});
    epix_content::publisher::sign(&mut root, &f.hub_key, &[2; 32]).unwrap();
    f.storage.write("content.json", &serde_json::to_vec(&root).unwrap()).unwrap();
    f.state.add_xite(&f.hub, XiteEntry {
        storage: f.storage.clone(),
        content: Some(root.clone()),
    }).await;

    let path = "data/users/hyrecord.epix/posts.json";
    let body = json!({"key":"note", "date_added":1, "clock":1, "body":"hello"});
    let signed = registry
        .dispatch(&merger, "recordSign", &json!([body, path, f.hub]), 3)
        .await
        .unwrap();
    let context = epix_content::RecordContext::of(&f.hub, path, Some(&root));
    let signers = std::slice::from_ref(&f.default_id);
    assert_eq!(epix_content::verify_record_in(&signed, signers, 100, &context), Ok(()));
    assert_eq!(signed["epix_record_proof"]["signer"], f.default_id);
    let hub = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    assert!(registry.dispatch(&hub, "recordSign", &json!([body]), 4).await.is_err());
    let forged = json!([{"key":"note", "epix_record_proof": {}}, path]);
    assert!(registry.dispatch(&hub, "recordSign", &forged, 5).await.is_err());
}

/// Upgrade a real chain-certified legacy directory without re-signing its
/// history. All new records use the key from the per-user manifest and only
/// the exact pre-upgrade classical versions are retained.
#[tokio::test]
async fn user_upgrade_freezes_history_and_recovers_from_the_original_profile() {
    let f = fixture_with("migrateid", "secondid", json!({
        "permission_rules": {".": {"merge_files": {
            "comments.json": {"class":"epix-orset-1","max_size":3000000}
        }}}
    })).await;
    let identity = f.state.identity_for(&f.hub).await.unwrap();
    let path = "data/users/migrateid.epix/content.json";
    let file = "data/users/migrateid.epix/comments.json";
    let mut old = json!({"address": f.hub, "inner_path":path, "modified":1,
        "cert_sign":identity.cert_sign, "cert_user_id":identity.cert_user_id(),
        "cert_auth_type":identity.cert_auth_type(), "files":{},
        "files_merged":{"comments.json":{"class":"epix-orset-1"}}});
    epix_content::sign(&mut old, &identity.auth_privatekey).unwrap();
    let classical = |text: &str| {
        let mut record = json!({"author":f.default_id, "post_id":12, "key":"first",
            "date_added":1,"clock":1, "body":text});
        let payload = epix_content::record_signed_data(&record);
        record["sign"] = json!(epix_crypt::sign(&payload, &identity.auth_privatekey).unwrap());
        record
    };
    let legacy = classical("original comment");
    let encode = |records| serde_json::to_vec(&epix_content::make_container(records)).unwrap();
    f.storage.write(file, &encode(vec![legacy.clone()])).unwrap();
    f06_push(&f, path, &old).await.unwrap();
    let commands = CommandRegistry::with_defaults();
    let page = WsSession::new(f.state.clone(), Some(f.hub.clone()));
    let info = commands.dispatch(&page, "serverInfo", &json!([]), 1).await.unwrap();
    assert_eq!(info["hybrid_record_signing"], true);
    let profile = f._directory.path().join("private/users.json");
    let backup = std::fs::read(&profile).unwrap();
    let body = json!({"key":"second", "date_added":2,"clock":2,"body":"new comment"});
    let request = json!([body, file]);
    let fresh = commands.dispatch(&page, "recordSign", &request, 2).await.unwrap();
    let append = json!([file, b64(&encode(vec![fresh.clone()]))]);
    let mut incomplete = old.clone();
    incomplete["modified"] = json!(2);
    let seed = f.state.derive_consumer_seed(
        "epix/record/ml-dsa-65/v1", &format!("{}/{}", f.hub, f.default_id),
    ).await;
    epix_content::user_proof::sign(&mut incomplete, &identity.auth_privatekey, &seed, &f.hub, path).unwrap();
    assert!(f06_push(&f, path, &incomplete).await.is_err());
    assert_eq!(signed(&f.storage, path), old);
    assert_eq!(epix_content::records_of(&signed(&f.storage, file)), vec![legacy.clone()]);
    f.storage.delete(file).unwrap();
    assert!(commands.dispatch(&page, "fileWrite", &append, 3).await.is_err());
    assert!(!f.storage.exists(file));
    f.storage.write(file, &encode(vec![legacy.clone()])).unwrap();
    commands.dispatch(&page, "fileWrite", &append, 3).await.unwrap();
    let sign = json!({"inner_path":path});
    commands.dispatch(&page, "siteSign", &sign, 4).await.unwrap();
    let enrolled = signed(&f.storage, path);
    assert_eq!(enrolled["epix_user_proof"]["signer"], f.default_id);
    assert_eq!(enrolled["epix_user_proof"]["ml_dsa_65"], fresh["epix_record_proof"]["ml_dsa_65"]);
    assert_eq!(enrolled["epix_legacy_records"]["comments.json"], json!([
        epix_content::record::hybrid::legacy_digest(&legacy)
    ]));
    let records = epix_content::records_of(&signed(&f.storage, file));
    assert!(records.contains(&legacy) && records.contains(&fresh));
    let forged = json!([file, b64(&encode(vec![classical("backdated change")]))]);
    assert!(commands.dispatch(&page, "fileWrite", &forged, 5).await.is_err());
    let stripped = json!([path, b64(&serde_json::to_vec(&old).unwrap())]);
    assert!(commands.dispatch(&page, "fileWrite", &stripped, 6).await.is_err());
    assert_eq!(enrolled, signed(&f.storage, path));
    // Restore the profile as it was before the first hybrid signature.
    let recovery = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(recovery.path().join("private")).unwrap();
    std::fs::write(recovery.path().join("private/users.json"), backup).unwrap();
    let recovered = AppState::with_data_dir("test", recovery.path());
    let restored = recovered.sign_record(&f.hub, body.clone()).await.unwrap();
    assert_eq!(restored["author"], f.default_id);
    assert_eq!(restored["epix_record_proof"]["ml_dsa_65"], fresh["epix_record_proof"]["ml_dsa_65"]);
    let another = f.state.sign_record(&f.merger, body).await.unwrap();
    assert_ne!(another["epix_record_proof"]["ml_dsa_65"], fresh["epix_record_proof"]["ml_dsa_65"]);
}
