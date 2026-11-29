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
    for folder in ["Data", "DATA", "data."] {
        assert!(
            !f.storage.root().join(folder).exists(),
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
