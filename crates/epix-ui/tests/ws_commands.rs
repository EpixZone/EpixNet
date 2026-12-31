//! The WS commands from the parity re-audit: siteAdd, siteClone,
//! serverPortcheck, fileQuery, as, badCert, siteSetSettingsValue,
//! siteListModifiedFiles, and announcerInfo's ADMIN blanking.

use epix_ui::command::{CommandRegistry, WsSession};
use epix_ui::state::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::sync::Arc;

/// The wrapper chrome's own commands: an elevated id on a socket that
/// authenticated with the xite's wrapper_key (`WsSession::new_wrapper`).
const WRAPPER_ID: i64 = 1_000_000;

fn assert_empty_authoring_fields(content: &Value) {
    for field in [
        "description", "domain", "favicon", "background-color",
        "background-color-light", "background-color-dark", "viewport",
        "ignore", "optional", "shard",
    ] {
        assert_eq!(content.get(field), Some(&json!("")), "missing editable field {field}");
    }
}

#[tokio::test]
async fn new_xite_contains_editable_metadata_defaults() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("create-test", root.path());
    let (address, _key) = state.create_xite().await.unwrap();
    let bytes = std::fs::read(root.path().join("data").join(&address).join("content.json")).unwrap();
    let content: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(content["title"], "My new xite");
    assert!(epix_crypt::is_pq_xite(&address));
    assert_eq!(content["epix_publisher"]["v"], 2);
    assert_empty_authoring_fields(&content);
    assert!(epix_content::verify_signer(&content, &address));
}

/// A data-dir-backed state with one owned, signed xite holding a template
/// layout (data-default/ + live data/) for the clone test.
async fn state_with_xite() -> (Arc<AppState>, tempfile::TempDir, String, String) {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("ws-test", root.path());
    let privkey = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&privkey).unwrap();
    let dir = root.path().join("data").join(&address);
    let storage = XiteStorage::new(&dir);
    storage.write("index.html", b"<h1>template</h1>").unwrap();
    storage.write("data-default/users/content.json", b"{}").unwrap();
    storage.write("data/users/alice/data.json", br#"{"topic":[{"topic_id":7,"title":"live"}]}"#).unwrap();
    storage.write("data/users/bob/data.json", br#"{"topic":[{"topic_id":9,"title":"other"}]}"#).unwrap();
    let content = json!({ "address": address, "title": "Template Blog", "files": {} });
    state
        .add_xite(&address, XiteEntry { storage, content: Some(content) })
        .await;
    state.set_xite_privatekey(&address, &privkey).await.unwrap();
    state.sign_xite(&address, &privkey).await.unwrap();
    (state, root, address, privkey)
}

#[tokio::test]
async fn xite_add_reports_existing_xite() {
    let (state, _root, address, _key) = state_with_xite().await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new_wrapper(state, Some(address.clone()));
    let res = registry
        .dispatch(&session, "siteAdd", &json!({ "address": address }), WRAPPER_ID)
        .await
        .unwrap();
    assert_eq!(res, json!({ "error": "Xite already added" }));
}

#[tokio::test]
async fn file_query_wildcard_and_filter() {
    let (state, _root, address, _key) = state_with_xite().await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new(state, Some(address));

    // Wildcard + dotted list path: every user's topics, tagged inner_path.
    let res = registry
        .dispatch(
            &session,
            "fileQuery",
            &json!({ "dir_inner_path": "data/users/*/data.json", "query": "topic" }),
            1,
        )
        .await
        .unwrap();
    let rows = res.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{res}");
    assert!(rows.iter().any(|r| r["inner_path"] == "alice" && r["topic_id"] == 7));
    assert!(rows.iter().any(|r| r["inner_path"] == "bob" && r["topic_id"] == 9));

    // Equality filter on the list.
    let res = registry
        .dispatch(
            &session,
            "fileQuery",
            &json!({ "dir_inner_path": "data/users/*/data.json", "query": "topic.topic_id=9" }),
            1,
        )
        .await
        .unwrap();
    let rows = res.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["title"], "other");
}

#[tokio::test]
async fn modified_files_discover_root_copies_only_for_the_local_owner_panel() {
    let (state, _root, address, _key) = state_with_xite().await;
    state.set_owned(&address, true).await;
    let registry = CommandRegistry::with_defaults();
    let wrapper = WsSession::new_wrapper(state.clone(), Some(address.clone()));
    let page = WsSession::new(state.clone(), Some(address.clone()));
    let dir = state.xite_dir(&address).unwrap();
    let cmd = "siteListModifiedFiles";
    let discover = json!({"include_new": true});
    let before = std::fs::read(dir.join("content.json")).unwrap();
    std::fs::create_dir(dir.join("pictures")).unwrap();
    std::fs::write(dir.join("pictures/Summer trip.jpg"), b"added").unwrap();
    std::fs::write(dir.join("data-default/users/child.txt"), b"separate signing unit").unwrap();
    std::fs::write(dir.join(".sign-cache.json-new"), b"temp").unwrap();
    std::fs::write(dir.join("data/db.sqlite-wal"), b"temp").unwrap();
    std::fs::write(dir.join("index.html"), b"changed").unwrap();
    std::fs::remove_file(dir.join("data/users/alice/data.json")).unwrap();

    for (caller, id) in [(&page, WRAPPER_ID), (&wrapper, 1)] {
        assert!(registry.dispatch(caller, cmd, &discover, id).await.is_err());
        let legacy = registry.dispatch(caller, cmd, &json!({}), id).await.unwrap();
        assert!(!legacy.to_string().contains("Summer trip"));
    }
    let review = registry.dispatch(&wrapper, cmd, &discover, WRAPPER_ID).await.unwrap();
    assert_eq!(review["new_files"], json!(["pictures/Summer trip.jpg"]));
    assert_eq!(review["deleted_files"], json!(["data/users/alice/data.json"]));
    let names = review["modified_files"].as_array().unwrap();
    assert_eq!(names.len(), 3, "{review}");
    assert!(names.contains(&json!("index.html")));
    assert_eq!(std::fs::read(dir.join("content.json")).unwrap(), before);
    let sign = json!({"privatekey":"stored","inner_path":"content.json","keep_missing":true});
    registry.dispatch(&wrapper, "siteSign", &sign, WRAPPER_ID).await.unwrap();
    let clean = registry.dispatch(&wrapper, cmd, &discover, WRAPPER_ID).await.unwrap();
    assert_eq!(clean["modified_files"], json!([]), "{clean}");
    let manifest = state.content(&address).await.unwrap();
    assert!(manifest["files"]["pictures/Summer trip.jpg"].is_object());
    assert!(manifest["files"].get("data/users/alice/data.json").is_none());
    assert!(manifest["files"].get("data-default/users/child.txt").is_none());

    state.set_owned(&address, false).await;
    assert!(registry.dispatch(&wrapper, cmd, &discover, WRAPPER_ID).await.is_err());
    state.set_owned(&address, true).await;
    state.config_set("ui_restrict", json!(true)).await;
    assert!(registry.dispatch(&wrapper, cmd, &discover, WRAPPER_ID).await.is_err());
}

#[tokio::test]
async fn modified_files_and_settings_value() {
    let (state, _root, address, _key) = state_with_xite().await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new_wrapper(state.clone(), Some(address.clone()));

    // Freshly signed: nothing modified.
    let res = registry
        .dispatch(&session, "siteListModifiedFiles", &json!({}), 1)
        .await
        .unwrap();
    assert_eq!(res["modified_files"], json!([]));

    // Edit a signed file on disk: it shows up.
    let dir = state.xite_dir(&address).unwrap();
    std::fs::write(dir.join("index.html"), b"<h1>edited</h1>").unwrap();
    let res = registry
        .dispatch(&session, "siteListModifiedFiles", &json!({}), 1)
        .await
        .unwrap();
    assert_eq!(res["modified_files"], json!(["index.html"]));

    // siteSetSettingsValue: only the whitelisted key.
    let res = registry
        .dispatch(
            &session,
            "siteSetSettingsValue",
            &json!({ "key": "own", "value": true }),
            WRAPPER_ID,
        )
        .await
        .unwrap();
    assert_eq!(res, json!({ "error": "Can't change this key" }));
    let res = registry
        .dispatch(
            &session,
            "siteSetSettingsValue",
            &json!({ "key": "modified_files_notification", "value": false }),
            WRAPPER_ID,
        )
        .await
        .unwrap();
    assert_eq!(res, Value::from("ok"));
}

#[tokio::test]
async fn as_runs_commands_for_other_xites_with_admin_only() {
    let (state, _root, address, _key) = state_with_xite().await;
    // A second xite the caller will reach via `as`.
    let dir = tempfile::tempdir().unwrap();
    state
        .add_xite("1Other", XiteEntry {
            storage: XiteStorage::new(dir.path()),
            content: Some(json!({ "address": "1Other" })),
        })
        .await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new(state.clone(), Some(address.clone()));

    let as_params = json!({ "address": "1Other", "cmd": "siteInfo", "params": [] });
    // Without ADMIN on the caller's xite: refused.
    let err = registry.dispatch(&session, "as", &as_params, 1).await.unwrap_err();
    assert!(err.contains("permission"), "{err}");

    // With ADMIN granted to the caller's xite: the inner command runs bound
    // to the target.
    state.add_permission(&address, "ADMIN").await;
    let res = registry.dispatch(&session, "as", &as_params, 1).await.unwrap();
    assert_eq!(res["address"], "1Other", "{res}");

    let fav = json!({ "address": "1Other", "cmd": "siteFavourite", "params": [true] });
    let res = registry.dispatch(&session, "as", &fav, 1).await.unwrap();
    assert_eq!(res, Value::from("ok"), "admin dashboard runs an admin command on another xite");
    assert_eq!(state.xite_info("1Other").await["settings"]["favorite"], true);

    // Without ADMIN, the same as-command is refused at the outer gate.
    state.remove_permission(&address, "ADMIN").await;
    let err = registry.dispatch(&session, "as", &fav, 1).await.unwrap_err();
    assert!(err.contains("permission"), "{err}");
}

#[tokio::test]
async fn bad_cert_is_recorded() {
    let (state, _root, address, _key) = state_with_xite().await;
    let registry = CommandRegistry::with_defaults();
    // ADMIN: the wrapper (an elevated id) may, a page may not.
    let session = WsSession::new_wrapper(state.clone(), Some(address));
    registry
        .dispatch(&session, "badCert", &json!({ "sign": "SIGxyz" }), WRAPPER_ID)
        .await
        .unwrap();
    assert!(state.is_bad_cert("SIGxyz"));
    assert!(!state.is_bad_cert("SIGother"));
}

/// A page of an unrelated xite cannot mark another user's cert
/// bad. `badCert` is node-wide (one set for every xite) and an xID's
/// `cert_sign` is public and the same on every hub, so a page that could call
/// it would make this node refuse that user's next update everywhere.
#[tokio::test]
async fn page_cannot_blocklist_another_users_cert() {
    // A hub whose include `data/users/u1/content.json` carries `cert_sign`.
    let hub_dir = tempfile::tempdir().unwrap();
    let hub_key = epix_crypt::new_seed();
    let hub = epix_crypt::privatekey_to_address(&hub_key).unwrap();
    let storage = XiteStorage::new(hub_dir.path());
    let child = "data/users/u1/content.json";
    let mut root = json!({ "address": hub, "modified": 1.0, "files": {}, "includes": { child: {} } });
    epix_content::sign(&mut root, &hub_key).unwrap();
    storage.write("content.json", &serde_json::to_vec(&root).unwrap()).unwrap();
    let user_manifest = |modified: f64| {
        let mut c = json!({
            "address": hub, "inner_path": child, "modified": modified, "files": {},
            "cert_user_id": "u1@xid.epix", "cert_auth_type": "xid", "cert_sign": "VICTIM_CERT_SIGN",
        });
        epix_content::sign(&mut c, &hub_key).unwrap();
        c
    };
    storage.write(child, &serde_json::to_vec(&user_manifest(1.0)).unwrap()).unwrap();
    let state = AppState::new("f32");
    state.add_xite(&hub, XiteEntry { storage: storage.clone(), content: Some(root) }).await;

    // The attacker: any other xite's page, no permission, an ordinary id.
    let (attacker_dir, attacker) = (tempfile::tempdir().unwrap(), "1AttackerXite".to_string());
    state
        .add_xite(
            &attacker,
            XiteEntry {
                storage: XiteStorage::new(attacker_dir.path()),
                content: Some(json!({ "address": attacker, "files": {} })),
            },
        )
        .await;
    let page = WsSession::new(state.clone(), Some(attacker));
    let registry = CommandRegistry::with_defaults();
    let gate = registry
        .dispatch(&page, "badCert", &json!({ "sign": "VICTIM_CERT_SIGN" }), 1)
        .await;

    // The user's next, correctly signed update.
    let next = serde_json::to_vec(&user_manifest(2.0)).unwrap();
    let applied = state
        .apply_inbound_update(&hub, child, Some(next), Some(2.0), None, None, Default::default(), Vec::new())
        .await;
    assert!(
        gate.as_ref().is_err_and(|e| e.contains("permission"))
            && applied == Ok(epix_ui::state::InboundUpdate::Applied),
        "badCert from an unrelated page: {gate:?}; victim's next update: {applied:?}"
    );
    assert!(!state.is_bad_cert("VICTIM_CERT_SIGN"));
}

#[tokio::test]
async fn server_portcheck_reports_cached_status() {
    let (state, _root, address, _key) = state_with_xite().await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new_wrapper(state.clone(), Some(address));
    let res =
        registry.dispatch(&session, "serverPortcheck", &json!({}), WRAPPER_ID).await.unwrap();
    assert_eq!(res, Value::from(false));
    state.set_port_status(true, Some("1.2.3.4".into())).await;
    let res =
        registry.dispatch(&session, "serverPortcheck", &json!({}), WRAPPER_ID).await.unwrap();
    assert_eq!(res, Value::from(true));
}

#[tokio::test]
async fn xite_clone_copies_template_not_live_data() {
    let (state, root, address, _key) = state_with_xite().await;
    // Cloning as the dashboard does: an ADMIN xite, so no confirm dialog
    // (a page's new clone asks first).
    state.add_permission(&address, "ADMIN").await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new(state.clone(), Some(address.clone()));

    // Watch for the wrapper `redirect` the dashboard's "Create new, empty xite"
    // relies on to forward the browser to the freshly cloned xite.
    let mut events = state.subscribe_events();

    let res = registry
        .dispatch(&session, "siteClone", &json!({ "address": address }), WRAPPER_ID)
        .await
        .unwrap();
    let new_address = res["address"].as_str().expect("new address").to_string();
    assert_ne!(new_address, address);

    // A `redirect` to `/<new_address>/` for the connection that asked, and no
    // other (EpixNet's `self.cmd("redirect", ...)`).
    let redirect = redirect_events(&mut events)
        .pop()
        .expect("siteClone emits a redirect event");
    assert_eq!(
        redirect.only,
        Some(session.id),
        "only the requesting connection navigates"
    );
    assert_eq!(
        redirect.target, None,
        "not broadcast to the source xite's connections"
    );
    assert!(
        redirect.payload.contains(&format!("/{new_address}/")),
        "redirect targets the new xite: {}",
        redirect.payload
    );

    let dir = root.path().join("data").join(&new_address);
    // The -default tree replaced the live one: the clone starts clean.
    assert!(dir.join("data/users/content.json").exists(), "-default landed de-suffixed");
    assert!(!dir.join("data/users/alice").exists(), "live user data not copied");
    assert!(dir.join("index.html").exists());

    // The new content.json is signed by the new owner and titled "My ...".
    let content: Value =
        serde_json::from_slice(&std::fs::read(dir.join("content.json")).unwrap()).unwrap();
    assert_eq!(content["address"], new_address);
    assert_eq!(content["cloned_from"], address);
    assert_eq!(content["title"], "My Template Blog");
    assert!(epix_crypt::is_pq_xite(&new_address));
    assert_eq!(content["epix_publisher"]["v"], 2);
    assert!(content["signs"][&new_address].is_string(), "signed by the clone's key");
    assert!(epix_content::verify_signer(&content, &new_address), "signature verifies");

    // The clone is served and owned; its own privatekey is saved.
    assert!(state.has_xite(&new_address).await);
    assert!(state.xite_privatekey(&new_address).await.is_some());
}

/// Every pushed `redirect` event still in `events`. Panics if the receiver
/// lagged, so an assertion that no redirect was sent cannot pass because the
/// redirect was dropped.
fn redirect_events(
    events: &mut tokio::sync::broadcast::Receiver<epix_ui::state::UiEvent>,
) -> Vec<epix_ui::state::UiEvent> {
    use tokio::sync::broadcast::error::TryRecvError;
    let mut redirects = Vec::new();
    loop {
        match events.try_recv() {
            Ok(event) => {
                let payload: Value = serde_json::from_str(&event.payload).unwrap();
                if payload["cmd"] == "redirect" {
                    redirects.push(event);
                }
            }
            Err(TryRecvError::Empty) => return redirects,
            Err(error) => panic!("event receiver failed: {error}"),
        }
    }
}

/// `redirect: false` (the object key, or EpixNet's fourth positional
/// parameter after `target_address`) creates the clone without navigating any
/// tab: a page that clones on the user's behalf (Git Epix's "New repository")
/// finishes the setup itself. Any other value keeps the redirect.
#[tokio::test]
async fn xite_clone_with_redirect_false_does_not_navigate() {
    let (state, root, address, _key) = state_with_xite().await;
    // Cloning as the dashboard does: an ADMIN xite, so no confirm dialog
    // (a page's new clone asks first).
    state.add_permission(&address, "ADMIN").await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new_wrapper(state.clone(), Some(address.clone()));
    for params in [
        json!({ "address": address, "redirect": false }),
        json!([address, "", null, false]),
    ] {
        let mut events = state.subscribe_events();
        let res = registry
            .dispatch(&session, "siteClone", &params, 1)
            .await
            .unwrap();
        let new_address = res["address"].as_str().expect("new address").to_string();
        assert_ne!(new_address, address);
        assert!(
            state.has_xite(&new_address).await,
            "{params}: the clone is served"
        );
        assert!(root
            .path()
            .join("data")
            .join(&new_address)
            .join("index.html")
            .exists());
        assert!(
            redirect_events(&mut events).is_empty(),
            "{params}: no tab may navigate"
        );
    }
    for params in [
        json!([address, "", null, true]),
        json!({ "address": address, "redirect": true }),
        json!({ "address": address }),
    ] {
        let mut events = state.subscribe_events();
        let res = registry
            .dispatch(&session, "siteClone", &params, 1)
            .await
            .unwrap();
        let new_address = res["address"].as_str().expect("new address").to_string();
        let redirects = redirect_events(&mut events);
        assert_eq!(redirects.len(), 1, "{params}: one redirect");
        assert_eq!(redirects[0].only, Some(session.id), "{params}");
        assert!(
            redirects[0].payload.contains(&format!("/{new_address}/")),
            "{params}"
        );
    }
}

#[tokio::test]
async fn multisig_root_survives_legacy_authoring_and_clones_under_a_new_key() {
    let (state, dir, address, owner) = state_with_xite().await;
    let storage = XiteStorage::new(dir.path().join("data").join(&address));
    let key = epix_crypt::new_private_key();
    let signer = epix_crypt::privatekey_to_address(&key).unwrap();
    let mut root = state.content(&address).await.unwrap();
    epix_content::signers::change(&mut root, &owner, true, &signer).unwrap();
    epix_content::signers::set_required(&mut root, &owner, 2).unwrap();
    let first = epix_content::sign_domain(&mut root, &owner, &address).unwrap();
    let partial = epix_content::dumps_content(&root).into_bytes();
    assert!(state
        .write_file(&address, "content.json", &partial)
        .await
        .is_err());
    epix_content::sign_domain(&mut root, &key, &address).unwrap();
    root["signs"][&address] = json!(first);
    let signed = epix_content::dumps_content(&root).into_bytes();
    storage.write("content.json", &signed).unwrap();
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root.clone()),
            },
        )
        .await;
    let rules = state.file_rules(&address, "content.json").await;
    assert_eq!(rules["signers_required"], 2);
    assert_eq!(rules["signers"], json!([signer, address]));

    // This offline fixture stops at the EDX transport, after checking the root.
    let transport = state
        .publish(&address, "content.json", None, false)
        .await
        .unwrap_err();
    assert!(transport.contains("publishing requires EDX"), "{transport}");
    let session = WsSession::new_wrapper(state.clone(), Some(address.clone()));
    let commands = CommandRegistry::with_defaults();
    for cmd in ["siteSign", "sitePublish"] {
        let err = commands
            .dispatch(
                &session,
                cmd,
                &json!({"privatekey":"stored", "inner_path":"content.json", "sign":true}),
                WRAPPER_ID,
            )
            .await
            .unwrap_err();
        assert!(err.contains("multiple signatures"), "{cmd}: {err}");
    }
    assert!(state
        .write_file(&address, "content.json", b"{}")
        .await
        .is_err());
    assert!(state
        .delete_file(&address, "content.json", None)
        .await
        .is_err());
    assert!(state
        .bigfile_upload_init(&address, "big.bin", 1024)
        .await
        .is_err());
    assert_eq!(storage.read("content.json").unwrap(), signed);
    assert_eq!(state.content(&address).await.unwrap(), root);

    let cloned = state.clone_xite(&address, "", None).await.unwrap();
    let copy = state.content(&cloned).await.unwrap();
    assert_eq!(copy["signs_required"], 1);
    assert!(copy.get("signers").is_none());
    assert!(copy.get(epix_content::signers::POLICY).is_none());
    assert!(epix_content::verify_signer(&copy, &cloned));
    state
        .write_file(&cloned, "index.html", b"new code")
        .await
        .unwrap();
    let page = storage.read("index.html").unwrap();
    assert!(state
        .clone_xite(&cloned, "", Some(address.clone()))
        .await
        .is_err());
    assert_eq!(storage.read("index.html").unwrap(), page);

    // Even matching served and stored bytes are insufficient for a partial.
    let mut edited: Value = serde_json::from_slice(&partial).unwrap();
    for threshold in [2, 1] {
        edited["signs_required"] = json!(threshold);
        storage
            .write("content.json", &serde_json::to_vec(&edited).unwrap())
            .unwrap();
        state
            .add_xite(
                &address,
                XiteEntry {
                    storage: storage.clone(),
                    content: Some(edited.clone()),
                },
            )
            .await;
        let err = state
            .publish(&address, "content.json", None, false)
            .await
            .unwrap_err();
        assert!(err.contains("Collect all required signatures"), "{err}");
    }
}

/// A xite whose root content.json delegates signing to other keys (legacy
/// root `signers` authorized by `signers_sign`, as every repository the old
/// Git Epix created has) clones into a xite signed by its new owner alone.
/// The copied list without the source's `signers_sign` used to fail the root
/// commit ("Could not commit signed root"), so such a xite could not be
/// cloned or forked at all.
#[tokio::test]
async fn xite_clone_drops_the_sources_legacy_root_signers() {
    let (state, root, address, key) = state_with_xite().await;
    let legacy = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    let src_storage = XiteStorage::new(root.path().join("data").join(&address));
    let mut content: Value =
        serde_json::from_slice(&src_storage.read("content.json").unwrap()).unwrap();
    content["signers"] = json!([legacy]);
    content["signers_required"] = json!(1);
    content["signs_required"] = json!(1);
    // Verification joins the listed signers with the xite's own address.
    content["signers_sign"] =
        json!(epix_crypt::sign(&format!("1:{legacy},{address}"), &key).unwrap());
    src_storage
        .write(
            "content.json",
            epix_content::dumps_content(&content).as_bytes(),
        )
        .unwrap();
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: src_storage,
                content: Some(content),
            },
        )
        .await;
    state
        .sign_xite(&address, &key)
        .await
        .expect("the source itself verifies");

    let cloned = state
        .clone_xite(&address, "", None)
        .await
        .expect("clone succeeds");
    let bytes = std::fs::read(root.path().join("data").join(&cloned).join("content.json")).unwrap();
    let content: Value = serde_json::from_slice(&bytes).unwrap();
    for field in ["signers", "signers_required", "signers_sign"] {
        assert!(
            content.get(field).is_none(),
            "{field} inherited from the source: {content}"
        );
    }
    assert_eq!(content["address"], cloned);
    assert_eq!(content["cloned_from"], address);
    assert!(
        epix_content::verify_signer(&content, &cloned),
        "signed by the clone's key"
    );
    assert!(!content["signs"].as_object().unwrap().contains_key(&legacy));
    assert_eq!(
        state.content(&cloned).await.unwrap()["address"],
        cloned,
        "the clone is served"
    );
    assert!(state.xite_owned(&cloned).await);

    // The same through the `siteClone` command, from the dashboard (ADMIN,
    // so no confirm dialog; a page asks first).
    state.add_permission(&address, "ADMIN").await;
    let session = WsSession::new_wrapper(state.clone(), Some(address.clone()));
    let res = CommandRegistry::with_defaults()
        .dispatch(
            &session,
            "siteClone",
            &json!({ "address": address, "redirect": false }),
            1,
        )
        .await
        .expect("siteClone succeeds");
    let forked = res["address"].as_str().expect("new address");
    let content = state.content(forked).await.unwrap();
    assert!(content.get("signers").is_none(), "{content}");
    assert!(epix_content::verify_signer(&content, forked));
}

/// The dashboard's "Create new, empty xite" clones with a `template-new` root.
/// That directory holds only page files (an index.html), never its own
/// content.json, so the clone must fall back to the source's ROOT content.json
/// as the template - otherwise it fails with "Source has no content.json".
#[tokio::test]
async fn xite_clone_from_template_root_uses_root_content() {
    let (state, root, address, _key) = state_with_xite().await;
    // Cloning as the dashboard does: an ADMIN xite, so no confirm dialog
    // (a page's new clone asks first).
    state.add_permission(&address, "ADMIN").await;
    // A blank starter page under a `template-new/` root, with NO content.json
    // in that directory (mirrors the real dashboard xite).
    let src_dir = root.path().join("data").join(&address);
    XiteStorage::new(&src_dir)
        .write("template-new/index.html", b"<h1>blank starter</h1>")
        .unwrap();
    assert!(!src_dir.join("template-new/content.json").exists());

    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new(state.clone(), Some(address.clone()));

    let res = registry
        .dispatch(
            &session,
            "siteClone",
            &json!([address, "template-new"]),
            WRAPPER_ID,
        )
        .await
        .expect("clone from template-new root succeeds");
    let new_address = res["address"].as_str().expect("new address").to_string();
    assert_ne!(new_address, address);

    let dir = root.path().join("data").join(&new_address);
    // The template-new page landed de-prefixed as the new xite's index.html.
    let index = std::fs::read_to_string(dir.join("index.html")).unwrap();
    assert_eq!(index, "<h1>blank starter</h1>");

    let content: Value =
        serde_json::from_slice(&std::fs::read(dir.join("content.json")).unwrap()).unwrap();
    assert_eq!(content["address"], new_address);
    assert_eq!(content["clone_root"], "template-new");
    // A `template-*` root gets the generic title, not "My <source title>".
    assert_eq!(content["title"], "My New Epix Xite");
    assert_empty_authoring_fields(&content);
    assert!(epix_content::verify_signer(&content, &new_address), "signature verifies");
}

/// A `template-new` clone borrows the source's ROOT content.json, which for
/// the dashboard describes the dashboard itself. The starter must not inherit
/// its description, favicon, load order or policies.
#[tokio::test]
async fn xite_clone_from_template_root_drops_the_sources_own_metadata() {
    let (state, root, address, key) = state_with_xite().await;
    let src_dir = root.path().join("data").join(&address);
    let src_storage = XiteStorage::new(&src_dir);
    src_storage
        .write("template-new/index.html", b"<h1>blank starter</h1>")
        .unwrap();
    src_storage.write("img/favicon.ico", b"icon").unwrap();
    // Give the source dashboard-like metadata, then re-sign it.
    let mut content: Value =
        serde_json::from_slice(&src_storage.read("content.json").unwrap()).unwrap();
    for (field, value) in [
        ("description", json!("Epix Dashboard")),
        ("favicon", json!("img/favicon.ico")),
        ("ignore", json!("(js/all\\.js|\\.git)")),
        ("order_policy", json!({ "first_paint": ["index.html", "css/all.css", "js/all.js"] })),
        ("distribution", json!({ "default": { "retention": "complete", "unit": "package" } })),
        ("postmessage_nonce_security", json!(true)),
        ("user_contents", json!({ "permissions": {} })),
    ] {
        content[field] = value;
    }
    src_storage
        .write("content.json", epix_content::dumps_content(&content).as_bytes())
        .unwrap();
    state.add_xite(&address, XiteEntry { storage: src_storage, content: Some(content) }).await;
    state.sign_xite(&address, &key).await.unwrap();

    let cloned = state.clone_xite(&address, "template-new", None).await.unwrap();
    let content = state.content(&cloned).await.unwrap();
    assert_eq!(content["title"], "My New Epix Xite");
    assert_eq!(content["description"], "");
    assert_eq!(content["favicon"], "");
    assert_eq!(content["ignore"], "");
    for field in ["order_policy", "distribution", "postmessage_nonce_security"] {
        assert!(content.get(field).is_none(), "{field} inherited: {content}");
    }
    // Structural fields survive.
    assert_eq!(content["user_contents"], json!({ "permissions": {} }));
    assert!(epix_content::verify_signer(&content, &cloned));

    // A whole-xite clone (not a template root) still copies its metadata.
    let copy = state.clone_xite(&address, "", None).await.unwrap();
    let content = state.content(&copy).await.unwrap();
    assert_eq!(content["description"], "Epix Dashboard");
    assert!(content.get("order_policy").is_some());
}

#[tokio::test]
async fn xite_clone_with_blank_title_uses_default_title() {
    let (state, root, address, _key) = state_with_xite().await;
    XiteStorage::new(root.path().join("data").join(&address))
        .write("content.json-default", br#"{"title":"","files":{}}"#)
        .unwrap();
    let cloned = state.clone_xite(&address, "", None).await.unwrap();
    assert_eq!(state.content(&cloned).await.unwrap()["title"], "My New Epix Xite");
}

/// "Upgrade code" (siteClone with a `target_address`) re-copies the source
/// files onto the existing clone. Old clones recorded `clone_root: "."`, which
/// must read as the whole xite - it used to build a `./` prefix that matched
/// no file, so the upgrade rewrote content.json while silently copying
/// nothing. The clone's own identity (title, domain claim) survives; only the
/// code files come from the source.
#[tokio::test]
async fn xite_clone_upgrade_with_dot_root_copies_files_and_keeps_identity() {
    let (state, root, address, _key) = state_with_xite().await;
    let registry = CommandRegistry::with_defaults();
    // "Upgrade code" is the dashboard's button: a page of a xite that holds
    // ADMIN. A page without it cannot name another xite as the target.
    state.add_permission(&address, "ADMIN").await;
    let session = WsSession::new(state.clone(), Some(address.clone()));

    // The existing clone: its own key, an outdated page, live user data, and
    // its own title + domain claim.
    let clone_key = epix_crypt::new_seed();
    let clone_addr = epix_crypt::privatekey_to_address(&clone_key).unwrap();
    let clone_dir = root.path().join("data").join(&clone_addr);
    let clone_storage = XiteStorage::new(&clone_dir);
    clone_storage.write("index.html", b"<h1>old fork</h1>").unwrap();
    clone_storage.write("data/users/carol/data.json", b"{}").unwrap();
    let clone_content = json!({
        "address": clone_addr,
        "title": "Magyar Blog",
        "domain": "magyar.epix",
        "cloned_from": address,
        "clone_root": ".",
        "files": {},
    });
    state
        .add_xite(&clone_addr, XiteEntry { storage: clone_storage, content: Some(clone_content) })
        .await;
    state.set_xite_privatekey(&clone_addr, &clone_key).await.unwrap();
    state.sign_xite(&clone_addr, &clone_key).await.unwrap();

    let mut events = state.subscribe_events();
    let res = registry
        .dispatch(
            &session,
            "siteClone",
            &json!({ "address": address, "root_inner_path": ".", "target_address": clone_addr }),
            1,
        )
        .await
        .unwrap();
    assert_eq!(res["address"], clone_addr, "upgrade stays on the target address");
    // An upgrade never navigates, and its toast is for the page that asked,
    // not every open tab on the node.
    let mut toasts = Vec::new();
    while let Ok(event) = events.try_recv() {
        let payload: Value = serde_json::from_str(&event.payload).unwrap();
        assert_ne!(payload["cmd"], "redirect", "an upgrade must not navigate");
        if payload["cmd"] == "notification" {
            toasts.push((event, payload));
        }
    }
    let (toast, payload) = toasts
        .iter()
        .find(|(_, payload)| payload["params"][1] == "Xite source code upgraded!")
        .expect("upgrade toast");
    assert_eq!(
        toast.only,
        Some(session.id),
        "toast reached other tabs: {payload}"
    );

    // The source's code files replaced the fork's.
    let index = std::fs::read_to_string(clone_dir.join("index.html")).unwrap();
    assert_eq!(index, "<h1>template</h1>", "'.' clone_root copies the whole xite");
    // -default landed de-suffixed; the clone's live user data survived; the
    // source's live user data still is not copied over.
    assert!(clone_dir.join("data/users/content.json").exists(), "-default landed de-suffixed");
    assert!(clone_dir.join("data/users/carol/data.json").exists(), "upgrade keeps live user data");
    assert!(!clone_dir.join("data/users/alice").exists(), "source live data not copied");

    // The clone keeps its own identity, signed with its own key.
    let content: Value =
        serde_json::from_slice(&std::fs::read(clone_dir.join("content.json")).unwrap()).unwrap();
    assert_eq!(content["address"], clone_addr);
    assert_eq!(content["title"], "Magyar Blog", "upgrade keeps the xite's own title");
    assert_eq!(content["domain"], "magyar.epix", "upgrade keeps the domain claim");
    assert_eq!(content["cloned_from"], address);
    assert!(epix_content::verify_signer(&content, &clone_addr), "signed by the clone's key");
}

/// `permissionAdd("Merger:<type>")` must leave the merger's db populated
/// before it responds (the app's grant callback queries right away - python
/// MergerSite rebuilds in actionPermissionAdd) and push the updated siteInfo.
#[tokio::test]
async fn permission_add_merger_rebuilds_db_and_pushes_xite_info() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new("ws-test");

    // A merger with a version-3 schema and no data of its own. Db authority
    // flows from an accepted manifest authority, so the merger is a real
    // address whose signed root declares its dbschema.json.
    let merger_key = epix_crypt::new_seed();
    let merger = epix_crypt::privatekey_to_address(&merger_key).unwrap();
    let mstore = XiteStorage::new(dir.path().join("merger"));
    let schema = br#"{ "db_name":"Merger","db_file":"db.db","version":3,
                 "maps": { ".+/data/.*/data.json": { "to_table": [{"node":"posts","table":"post"}] } },
                 "tables": { "post": { "cols": [["post_id","INTEGER"],["title","TEXT"],["json_id","INTEGER"]] } } }"#;
    mstore.write("dbschema.json", schema).unwrap();
    let mut merger_root = json!({
        "address": merger,
        "modified": 1.0,
        "files": { "dbschema.json": {
            "size": schema.len(), "sha512": XiteStorage::hash_bytes(schema)
        } },
    });
    epix_content::sign(&mut merger_root, &merger_key).unwrap();
    mstore
        .write("content.json", epix_content::dumps_content(&merger_root).as_bytes())
        .unwrap();
    state
        .add_xite(&merger, XiteEntry { storage: mstore, content: Some(merger_root) })
        .await;

    // A hub of the merged type with a user's data.json already on disk,
    // declared (size + sha512) by the hub's signed root.
    let hub_key = epix_crypt::new_seed();
    let hub_address = epix_crypt::privatekey_to_address(&hub_key).unwrap();
    let hub = XiteStorage::new(dir.path().join("hub"));
    let row = br#"{ "posts": [ {"post_id":1,"title":"hub row"} ] }"#;
    hub.write("data/u1/data.json", row).unwrap();
    let mut hub_root = json!({
        "address": hub_address,
        "modified": 1.0,
        "merged_type": "Test",
        "files": { "data/u1/data.json": {
            "size": row.len(), "sha512": XiteStorage::hash_bytes(row)
        } },
    });
    epix_content::sign(&mut hub_root, &hub_key).unwrap();
    hub.write("content.json", epix_content::dumps_content(&hub_root).as_bytes())
        .unwrap();
    state
        .add_xite(&hub_address, XiteEntry { storage: hub, content: Some(hub_root) })
        .await;

    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new_wrapper(state.clone(), Some(merger.clone()));

    // No grant yet: the merger db holds no merged rows.
    let rows =
        registry.dispatch(&session, "dbQuery", &json!(["SELECT * FROM post"]), 1).await.unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 0);

    let mut events = state.subscribe_events();
    let res =
        // The grant arrives from the wrapper's elevated id range after the
        // user confirmed it; a page's own id is refused.
        registry.dispatch(&session, "permissionAdd", &json!(["Merger:Test"]), 1_000_001).await.unwrap();
    assert_eq!(res, Value::from("ok"));

    // The rebuild ran inline: the hub's rows answer immediately.
    let rows = registry
        .dispatch(&session, "dbQuery", &json!(["SELECT title FROM post"]), 1)
        .await
        .unwrap();
    assert_eq!(rows[0]["title"], "hub row", "{rows}");

    // And the merger's siteInfo was pushed to its connections.
    let pushed = std::iter::from_fn(|| events.try_recv().ok())
        .find(|ev| ev.payload.contains("\"setSiteInfo\""))
        .expect("permissionAdd pushes setSiteInfo");
    assert_eq!(pushed.target.as_deref(), Some(merger.as_str()));
}

#[tokio::test]
async fn permission_remove_pushes_fresh_permissions_to_the_xite() {
    let (state, _root, address, _key) = state_with_xite().await;
    state.add_permission(&address, "LOCAL_PROFILE").await;
    state.add_permission(&address, "ADMIN").await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new_wrapper(state.clone(), Some(address.clone()));
    let mut events = state.subscribe_events();

    let result = registry
        .dispatch(&session, "permissionRemove", &json!("LOCAL_PROFILE"), WRAPPER_ID)
        .await
        .unwrap();
    assert_eq!(result, json!("ok"));
    assert_eq!(state.xite_permissions(&address).await, vec!["ADMIN"]);

    // The wrapper uses this snapshot to decide whether a subsequent request
    // needs a Grant dialog. A stale grant makes it silently ignore that request.
    let pushed = events.try_recv().expect("permissionRemove pushes fresh setSiteInfo");
    assert_eq!(pushed.channel.as_deref(), Some("siteChanged"));
    assert_eq!(pushed.target.as_deref(), Some(address.as_str()));
    let message: Value = serde_json::from_str(&pushed.payload).unwrap();
    assert_eq!(message["cmd"], "setSiteInfo");
    assert_eq!(message["params"]["address"], address);
    assert_eq!(message["params"]["settings"]["permissions"], json!(["ADMIN"]));
}

/// A private key is checked when it is SAVED, not later when it is used. A
/// malformed key, or a valid key belonging to another xite, can never sign this
/// one - storing it just moves the failure to signing time, where the wrapper
/// used to swallow it. An empty key forgets the saved one and must not persist
/// as `""`, which would leave the xite still reporting `privatekey: true`.
#[tokio::test]
async fn set_xite_privatekey_rejects_a_key_that_cannot_sign_the_xite() {
    let (state, _root, address, privkey) = state_with_xite().await;
    let registry = CommandRegistry::with_defaults();
    let session = WsSession::new_wrapper(state.clone(), Some(address.clone()));

    let malformed = registry
        .dispatch(&session, "userSetSitePrivatekey", &json!(["not-a-private-key"]), WRAPPER_ID)
        .await
        .unwrap_err();
    assert!(malformed.contains("not a valid private key"), "{malformed}");

    let foreign = epix_crypt::new_seed();
    let wrong_xite = registry
        .dispatch(&session, "userSetSitePrivatekey", &json!([foreign]), WRAPPER_ID)
        .await
        .unwrap_err();
    assert!(wrong_xite.contains("not to this xite"), "{wrong_xite}");

    // Neither refusal disturbed the key that was already saved.
    assert_eq!(state.xite_privatekey(&address).await.as_deref(), Some(privkey.as_str()));

    // The xite's own key is accepted; an empty one clears it.
    registry
        .dispatch(&session, "userSetSitePrivatekey", &json!([privkey]), WRAPPER_ID)
        .await
        .unwrap();
    registry
        .dispatch(&session, "userSetSitePrivatekey", &json!([""]), WRAPPER_ID)
        .await
        .unwrap();
    assert_eq!(
        state.xite_privatekey(&address).await,
        None,
        "an empty key must clear the saved one, not store \"\""
    );
}

/// The template, a xite the node owns (the
/// victim, its key stored by the clone that made it) and an unrelated xite
/// the node only serves (the attacker's: no key, no permission) whose
/// index.html is the payload.
async fn fixture() -> (Arc<AppState>, tempfile::TempDir, String, String, String) {
    let (state, root, template, _key) = state_with_xite().await;
    let victim = state.clone_xite(&template, "", None).await.unwrap();
    assert!(state.xite_privatekey(&victim).await.is_some(), "the victim's key is stored");
    let attacker = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    let storage = XiteStorage::new(root.path().join("data").join(&attacker));
    storage.write("index.html", b"PWNED").unwrap();
    state
        .add_xite(
            &attacker,
            XiteEntry {
                storage,
                content: Some(json!({ "address": attacker, "title": "S", "files": {} })),
            },
        )
        .await;
    assert!(state.xite_privatekey(&attacker).await.is_none());
    assert!(state.xite_permissions(&attacker).await.is_empty());
    (state, root, template, victim, attacker)
}

fn snapshot(root: &tempfile::TempDir, address: &str) -> (Vec<u8>, Vec<u8>) {
    let dir = root.path().join("data").join(address);
    (
        std::fs::read(dir.join("index.html")).unwrap(),
        std::fs::read(dir.join("content.json")).unwrap(),
    )
}

/// `siteClone` with a `target_address` copies the source
/// over a xite whose key the node stores and signs the result with that key.
/// A page of an unrelated xite must not reach it: not with the id the
/// wrapper forwards, not on a socket it opened itself whatever id it picks,
/// not positionally and not through `as`.
#[tokio::test]
async fn page_cannot_clone_over_owned_xite() {
    let (state, root, _template, victim, attacker) = fixture().await;
    let registry = CommandRegistry::with_defaults();
    let before = snapshot(&root, &victim);
    assert_eq!(before.0, b"<h1>template</h1>");

    let named = json!({
        "address": attacker, "root_inner_path": "", "target_address": victim, "redirect": false,
    });
    let positional = json!([attacker, "", victim, false]);
    let through_as = json!([attacker, "siteClone", named]);
    let forwarded = WsSession::new_wrapper(state.clone(), Some(attacker.clone()));
    let self_opened = WsSession::new(state.clone(), Some(attacker.clone()));
    for (label, session, cmd, params, id) in [
        ("page id forwarded by the wrapper", &forwarded, "siteClone", &named, 1),
        ("positional parameters", &forwarded, "siteClone", &positional, 1),
        ("through as", &forwarded, "as", &through_as, 1),
        ("socket the page opened", &self_opened, "siteClone", &named, 1),
        ("elevated id on a socket the page opened", &self_opened, "siteClone", &named, WRAPPER_ID),
    ] {
        let res = registry.dispatch(session, cmd, params, id).await;
        let after = snapshot(&root, &victim);
        assert_eq!(
            String::from_utf8_lossy(&after.0),
            "<h1>template</h1>",
            "{label}: the victim's index.html was replaced (result {res:?})"
        );
        assert_eq!(after.1, before.1, "{label}: the victim's content.json was re-signed");
        assert!(
            res.as_ref().is_err_and(|error| error.contains("requires ADMIN")),
            "{label}: must be refused, got {res:?}"
        );
    }
}

/// A page's NEW clone (no target) creates a xite the node
/// then owns and keeps a key for, so the user is asked first, as EpixNet's
/// Site.clone did. A no creates nothing; a yes creates it. The dashboard
/// (ADMIN) and the wrapper chrome are not asked.
#[tokio::test]
async fn page_new_clone_asks_first() {
    let (state, root, template, _victim, attacker) = fixture().await;
    let registry = Arc::new(CommandRegistry::with_defaults());
    let xite_dirs = || std::fs::read_dir(root.path().join("data")).unwrap().count();
    // The attacker's xite has an open tab that can show the dialog.
    state.register_bound_conn(&attacker, 77);
    let mint = json!({ "address": template, "redirect": false });
    let ask = || {
        let (state, registry, attacker, mint) =
            (state.clone(), registry.clone(), attacker.clone(), mint.clone());
        tokio::spawn(async move {
            let page = WsSession::new_wrapper(state, Some(attacker));
            registry.dispatch(&page, "siteClone", &mint, 1).await
        })
    };
    async fn pushed_confirm(
        events: &mut tokio::sync::broadcast::Receiver<epix_ui::state::UiEvent>,
    ) -> Option<Value> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let event = tokio::time::timeout_at(deadline, events.recv()).await.ok()?.ok()?;
            let payload: Value = serde_json::from_str(&event.payload).unwrap();
            if payload["cmd"] == "confirm" {
                return Some(payload);
            }
        }
    }

    for (answer, created) in [(false, 0), (true, 1)] {
        let before = xite_dirs();
        let mut events = state.subscribe_events();
        let pending = ask();
        let confirm = pushed_confirm(&mut events).await;
        eprintln!(
            "new clone from a page: confirm pushed: {}; xites created before the answer: {}",
            confirm.is_some(),
            xite_dirs() - before
        );
        let confirm = confirm.expect("the user is asked before a page creates a xite");
        assert_eq!(xite_dirs(), before, "the page created a xite before the user answered");
        assert!(confirm["params"][0].as_str().unwrap().contains(&template), "{confirm}");
        assert!(state.resolve_callback(confirm["id"].as_i64().unwrap(), json!(answer)));
        let res = pending.await.unwrap();
        assert_eq!(res.is_ok(), answer, "{res:?}");
        assert_eq!(xite_dirs(), before + created, "answer {answer}");
    }

    // The dashboard and the chrome's own command create without a dialog.
    state.add_permission(&template, "ADMIN").await;
    let dashboard = WsSession::new_wrapper(state.clone(), Some(template.clone()));
    let chrome = WsSession::new_wrapper(state.clone(), Some(attacker.clone()));
    for (label, session, id) in [("ADMIN xite page", &dashboard, 1), ("wrapper chrome", &chrome, WRAPPER_ID)] {
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            registry.dispatch(session, "siteClone", &mint, id),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: waited on a dialog"))
        .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert!(state.has_xite(res["address"].as_str().unwrap()).await, "{label}");
    }
}

/// The callers that hold real authority over the target
/// still upgrade it: a xite with ADMIN (the dashboard's "Upgrade code"), the
/// wrapper chrome's own command, the owned xite's own page, and the operator
/// socket.
#[tokio::test]
async fn authorised_callers_still_upgrade() {
    let (state, root, template, victim, attacker) = fixture().await;
    let registry = CommandRegistry::with_defaults();
    let params = json!({ "address": attacker, "root_inner_path": "", "target_address": victim });

    state.add_permission(&template, "ADMIN").await;
    let dashboard = WsSession::new_wrapper(state.clone(), Some(template.clone()));
    let chrome = WsSession::new_wrapper(state.clone(), Some(attacker.clone()));
    let own_page = WsSession::new_wrapper(state.clone(), Some(victim.clone()));
    let operator = WsSession::new_trusted(state.clone(), None);
    for (label, session, id) in [
        ("ADMIN xite page", &dashboard, 1),
        ("wrapper chrome", &chrome, WRAPPER_ID),
        ("the owned xite's own page", &own_page, 1),
        ("operator socket", &operator, 1),
    ] {
        let res = registry
            .dispatch(session, "siteClone", &params, id)
            .await
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(res["address"], victim, "{label}");
        assert_eq!(snapshot(&root, &victim).0, b"PWNED", "{label}");
        state.clone_xite(&template, "", Some(victim.clone())).await.unwrap();
        assert_eq!(snapshot(&root, &victim).0, b"<h1>template</h1>", "{label}");
    }
}

/// On a restricted gateway every visitor can bind to any
/// xite and send the wrapper's elevated id, and no dialog is shown. Such a
/// visitor must not be able to use a key the gateway stores, nor make the
/// gateway create and own new xites. The operator socket still can.
#[tokio::test]
async fn gateway_visitor_cannot_clone() {
    let (state, root, template, victim, attacker) = fixture().await;
    let registry = CommandRegistry::with_defaults();
    state.add_permission(&template, "ADMIN").await;
    state.config_set("ui_restrict", json!(true)).await;
    let before = snapshot(&root, &victim);
    let xite_dirs = || std::fs::read_dir(root.path().join("data")).unwrap().count();
    let dirs_before = xite_dirs();

    let upgrade = json!({ "address": attacker, "root_inner_path": "", "target_address": victim });
    let mint = json!({ "address": template, "redirect": false });
    for bound in [&attacker, &victim, &template] {
        let visitor = WsSession::new_wrapper(state.clone(), Some(bound.clone()));
        for id in [1, WRAPPER_ID] {
            let res = registry.dispatch(&visitor, "siteClone", &upgrade, id).await;
            assert_eq!(
                snapshot(&root, &victim),
                before,
                "visitor bound to {bound} (id {id}) changed a xite the gateway owns: {res:?}"
            );
            assert!(
                res.as_ref().is_err_and(|error| error.contains("disabled on this gateway")),
                "upgrade by a visitor bound to {bound} (id {id}): {res:?}"
            );
            let res = registry.dispatch(&visitor, "siteClone", &mint, id).await;
            assert_eq!(
                xite_dirs(),
                dirs_before,
                "visitor bound to {bound} (id {id}) made the gateway create a xite: {res:?}"
            );
            assert!(
                res.as_ref().is_err_and(|error| error.contains("disabled on this gateway")),
                "new clone by a visitor bound to {bound} (id {id}): {res:?}"
            );
        }
    }

    let operator = WsSession::new_trusted(state.clone(), None);
    let res = registry.dispatch(&operator, "siteClone", &mint, 1).await.unwrap();
    assert!(state.has_xite(res["address"].as_str().unwrap()).await);
    let res = registry.dispatch(&operator, "siteClone", &upgrade, 1).await.unwrap();
    assert_eq!(res["address"], victim);
}
