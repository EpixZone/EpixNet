//! Public files are addressed by a signed directory and a pinned digest.
//! No tests connect to a chain, exchange with peers or use a real account.
use async_trait::async_trait;
use epix_ui::{
    command::{CommandRegistry, WsSession, WRAPPER_ID_BASE},
    state::{AppState, ContentSyncer, OnDemandResolver, ResolvedHost, XiteEntry},
};
use epix_xite::XiteStorage;
use serde_json::json;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Lookups(Mutex<Vec<Vec<String>>>);

#[async_trait]
impl ContentSyncer for Lookups {
    async fn sync_user_content(&self, _: &str) -> (u64, Vec<String>) {
        panic!("an image lookup must never request the population")
    }
    async fn sync_user_directories(&self, _: &str, users: &[String]) -> Result<(), String> {
        self.0.lock().unwrap().push(users.to_vec());
        Ok(())
    }
}

async fn store(state: &AppState, dir: &std::path::Path) -> String {
    store_with_file(state, dir, None).await
}

async fn store_with_file(state: &AppState, dir: &std::path::Path, cached: Option<&[u8]>) -> String {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.join("data").join(&address));
    let rules = "data/users/content.json";
    let mut root = json!({
        "address": address, "files": {}, "modified": 1, "user_sync":"selective",
        "public_file":{"filename":"avatar.png","writer":address},
        "includes": {rules: {"signers": [address], "signers_required": 1}}
    });
    let mut directory = json!({
        "address":address, "inner_path":rules, "modified":1, "files":{},
        "user_contents":{"cert_signers":{"xid.epix":["chain"]},"permissions":{},
            "permission_rules":{".*":{"max_size":269312, "files_allowed":"^avatar\\.png$",
                "files_allowed_optional":"^$", "max_size_optional":0}}}
    });
    if let Some(bytes) = cached {
        let name = "alice.epix/avatar.png";
        storage.write(&format!("data/users/{name}"), bytes).unwrap();
        directory["files"][name] = json!({
            "size": bytes.len(), "sha512": XiteStorage::hash_bytes(bytes)
        });
    }
    for (path, content) in [("content.json", &mut root), (rules, &mut directory)] {
        epix_content::sign(content, &key).unwrap();
        storage
            .write(path, epix_content::dumps_content(content).as_bytes())
            .unwrap();
    }
    state
        .add_xite(
            &address,
            XiteEntry {
                storage,
                content: Some(root),
            },
        )
        .await;
    address
}

#[tokio::test]
async fn only_a_permitted_slot_looks_up_one_user() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let address = store(&state, temp.path()).await;
    let recorder = Arc::new(Lookups::default());
    state.set_content_syncer(recorder.clone()).await;
    let caller = store(&state, temp.path()).await;
    let page = WsSession::new_wrapper(state.clone(), Some(caller.clone()));
    let registry = CommandRegistry::with_defaults();
    let url = format!(
        "epix://{address}/data/users/alice.epix/avatar.png?sha512={}",
        "0".repeat(64)
    );
    let get = async |url: String| {
        registry
            .dispatch(&page, "publicFileGet", &json!({"url":url}), 1)
            .await
    };
    assert!(get(url.clone()).await.is_err());
    state
        .add_permission(&caller, &format!("Cors:{address}"))
        .await;
    for invalid in [
        url.replace("alice.epix", "../alice.epix"),
        url.replace("avatar.png", "secret.txt"),
        url.replace("avatar.png", "content.json"),
        url.replace("sha512=", "sha512=x"),
    ] {
        assert!(get(invalid).await.is_err());
    }
    assert!(recorder.0.lock().unwrap().is_empty());
    assert!(get(url).await.is_err());
    assert_eq!(
        *recorder.0.lock().unwrap(),
        vec![vec!["alice.epix".to_string()]]
    );
}

#[tokio::test]
async fn local_read_requires_a_grant_and_exact_cached_bytes_without_sync() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let caller = store(&state, temp.path()).await;
    let bytes = [1, 2, 3];
    let target = store_with_file(&state, temp.path(), Some(&bytes)).await;
    let syncer = Arc::new(Lookups::default());
    state.set_content_syncer(syncer.clone()).await;
    let page = WsSession::new_wrapper(state.clone(), Some(caller.clone()));
    let registry = CommandRegistry::with_defaults();
    let path = "data/users/alice.epix/avatar.png";
    let url = format!(
        "epix://{target}/{path}?sha512={}",
        XiteStorage::hash_bytes(&bytes)
    );
    let local = async |url: &str| {
        registry
            .dispatch(&page, "publicFileGetLocal", &json!({"url":url}), 1)
            .await
    };
    let permission = format!("Cors:{target}");
    assert!(local(&url).await.is_err());
    assert!(state.xite_permissions(&caller).await.is_empty());
    state.add_permission(&caller, &permission).await;
    assert_eq!(local(&url).await.unwrap(), "AQID");
    assert!(local(&url.replace("alice.epix", "bob.epix")).await.is_err());
    assert!(local(&url.replace("avatar.png", "other.png"))
        .await
        .is_err());
    let stale = format!("epix://{target}/{path}?sha512={}", "0".repeat(64));
    assert!(local(&stale).await.is_err());
    state.remove_permission(&caller, &permission).await;
    assert!(local(&url).await.is_err());
    state.add_permission(&caller, &permission).await;
    let storage = XiteStorage::new(temp.path().join("data").join(&target));
    storage.write(path, &[4, 5, 6]).unwrap();
    assert!(local(&url).await.is_err());
    assert!(syncer.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn bounded_reads_enforce_limits_on_existing_files() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let address = store(&state, temp.path()).await;
    let page = WsSession::new_wrapper(state, Some(address));
    let registry = CommandRegistry::with_defaults();
    for max in [json!(1), json!(-1), json!("10000")] {
        let read = json!({"inner_path":"content.json","max_bytes":max});
        assert!(registry.dispatch(&page, "fileGet", &read, 1).await.is_err());
    }
    let read = json!({"inner_path":"content.json","max_bytes":65536});
    assert!(registry
        .dispatch(&page, "fileGet", &read, 1)
        .await
        .unwrap()
        .is_string());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn publishing_requires_the_linked_author_and_preserves_digest_pins() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let address = store(&state, temp.path()).await;
    let auth = state.test_support_link_identity("lockrtest").await;
    state.identity_select(&address, Some(&auth)).await.unwrap();
    let page = WsSession::new_trusted(state.clone(), Some(address.clone()));
    let registry = CommandRegistry::with_defaults();
    let mut write = json!({"address":address,"directory":"other.epix","filename":"avatar.png","content_base64":"AQID"});
    assert!(registry
        .dispatch(&page, "publicFilePublish", &write, 1)
        .await
        .is_err());
    write["directory"] = json!("lockrtest.epix");
    let reply = registry
        .dispatch(&page, "publicFilePublish", &write, 2)
        .await
        .unwrap();
    assert_eq!(reply["published"], false);
    let read = json!({"url":reply["url"]});
    assert_eq!(
        registry
            .dispatch(&page, "publicFileGet", &read, 3)
            .await
            .unwrap(),
        "AQID"
    );
    let prepare = json!({"url":reply["url"], "prepare_only":true});
    assert_eq!(
        registry
            .dispatch(&page, "publicFileGet", &prepare, 6)
            .await
            .unwrap(),
        true
    );
    write["content_base64"] = json!("BAUG");
    let next = registry
        .dispatch(&page, "publicFilePublish", &write, 4)
        .await
        .unwrap();
    assert_ne!(reply["url"], next["url"]);
    assert!(registry
        .dispatch(&page, "publicFileGet", &read, 5)
        .await
        .is_err());
    assert!(registry
        .dispatch(&page, "publicFileGet", &prepare, 7)
        .await
        .is_err());
}

#[tokio::test]
async fn page_cannot_rebind_a_public_file_request() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let address = store(&state, temp.path()).await;
    let registry = CommandRegistry::with_defaults();
    let direct = WsSession::new(state.clone(), Some(address.clone()));
    let page = WsSession::new_wrapper(state.clone(), Some(address.clone()));
    let anonymous = WsSession::new_wrapper(state.clone(), None);
    for cmd in ["publicFileGet", "publicFileGetLocal", "publicFilePublish"] {
        for session in [&direct, &anonymous] {
            let error = registry
                .dispatch(session, cmd, &json!({}), WRAPPER_ID_BASE)
                .await
                .unwrap_err();
            assert!(error.contains("local Xite session"));
        }
        let rebound = json!({"address":address,"cmd":cmd,"params":{}});
        let error = registry
            .dispatch(&page, "as", &rebound, WRAPPER_ID_BASE)
            .await
            .unwrap_err();
        assert!(error.contains("through as"));
        state.config_set("ui_restrict", json!(true)).await;
        let error = registry
            .dispatch(&page, cmd, &json!({}), WRAPPER_ID_BASE)
            .await
            .unwrap_err();
        assert!(error.contains("local Xite session"));
        state.config_set("ui_restrict", json!(false)).await;
    }
}

struct ColdSource {
    state: std::sync::Weak<AppState>,
    storage: XiteStorage,
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl OnDemandResolver for ColdSource {
    async fn resolve(&self, _: &str) -> Option<ResolvedHost> {
        None
    }
    async fn ensure(&self, host: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(host.to_string());
        let bytes = self.storage.read("content.json").unwrap();
        let content = serde_json::from_slice(&bytes).unwrap();
        self.state
            .upgrade()
            .unwrap()
            .add_xite(
                host,
                XiteEntry {
                    content: Some(content),
                    storage: self.storage.clone(),
                },
            )
            .await;
        Ok(())
    }
}

#[tokio::test]
async fn cold_manifest_read_needs_a_grant_and_an_explicit_request() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let caller = store(&state, temp.path()).await;
    let other = tempfile::tempdir().unwrap();
    let target = store(&AppState::new("source"), other.path()).await;
    let resolver = Arc::new(ColdSource {
        state: Arc::downgrade(&state),
        storage: XiteStorage::new(other.path().join("data").join(&target)),
        calls: Mutex::default(),
    });
    state.set_on_demand(resolver.clone()).await;
    let registry = CommandRegistry::with_defaults();
    let page = WsSession::new_wrapper(state.clone(), Some(caller.clone()));
    let mut request = json!({"inner_path":format!("cors-{target}/content.json"),"required":true,"max_bytes":65536});
    assert!(registry
        .dispatch(&page, "fileGet", &request, 1)
        .await
        .is_err());
    state
        .add_permission(&caller, &format!("Cors:{target}"))
        .await;
    let url = format!(
        "epix://{target}/data/users/alice.epix/avatar.png?sha512={}",
        "0".repeat(64)
    );
    assert!(registry
        .dispatch(&page, "publicFileGetLocal", &json!({"url":url}), 5)
        .await
        .is_err());
    request["required"] = json!(false);
    let _ = registry.dispatch(&page, "fileGet", &request, 2).await;
    assert!(resolver.calls.lock().unwrap().is_empty());
    request["required"] = json!(true);
    let answer = registry
        .dispatch(&page, "fileGet", &request, 3)
        .await
        .unwrap();
    assert_eq!(*resolver.calls.lock().unwrap(), vec![target.clone()]);
    let document: serde_json::Value = serde_json::from_str(answer.as_str().unwrap()).unwrap();
    assert_eq!(document["address"], target);
    resolver.storage.write("content.json", b"{}").unwrap();
    assert!(registry
        .dispatch(&page, "fileGet", &request, 4)
        .await
        .is_err());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn publication_prompt_can_be_declined_and_rechecks_identity() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let address = store(&state, temp.path()).await;
    let auth = state.test_support_link_identity("askbefore").await;
    state.identity_select(&address, Some(&auth)).await.unwrap();
    let page = WsSession::new_wrapper(state.clone(), Some(address.clone()));
    state.register_bound_conn(&address, page.id);
    let registry = CommandRegistry::with_defaults();
    let write = json!({"address":address,"directory":"askbefore.epix",
        "filename":"avatar.png","content_base64":"AQID"});
    for change_identity in [false, true] {
        let mut events = state.subscribe_events();
        let answer = async {
            let event = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
                .await
                .unwrap()
                .unwrap();
            let prompt: serde_json::Value = serde_json::from_str(&event.payload).unwrap();
            assert_eq!(prompt["cmd"], "confirm");
            let body = prompt["params"][0].as_str().unwrap();
            assert!(
                body.contains("askbefore.epix")
                    && body.contains("avatar.png")
                    && body.contains(&address)
            );
            if change_identity {
                state.identity_select(&address, Some("")).await.unwrap();
            }
            assert!(state.resolve_callback(prompt["id"].as_i64().unwrap(), json!(change_identity)));
        };
        let (outcome, ()) = tokio::join!(
            registry.dispatch(&page, "publicFilePublish", &write, 1),
            answer
        );
        let error = outcome.unwrap_err();
        assert!(
            error.contains(if change_identity {
                "Identity changed"
            } else {
                "cancelled"
            }),
            "{error}"
        );
        assert!(
            !state
                .xite_file_exists(&address, "data/users/askbefore.epix/avatar.png")
                .await
        );
    }
}

// Release check against the separately signed, public photo store. The
// fixture is supplied by the publisher and contains no private keys.
#[cfg(feature = "test-support")]
#[tokio::test]
#[ignore = "set LOCKR_TEST_BUNDLE to the signed photo store ZIP"]
async fn signed_store_allows_one_photo_without_a_general_read_grant() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use epix_ui::state::{UpdatePayload, DASHBOARD_XITE_ADDRESS, XID_XITE_ADDRESS};
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let bundle = std::env::var("LOCKR_TEST_BUNDLE").unwrap();
    let address = state
        .import_bundle(std::path::Path::new(&bundle))
        .await
        .unwrap()[0]
        .clone();
    let auth = state.test_support_link_identity("lockrphoto").await;
    state
        .identity_select(XID_XITE_ADDRESS, Some(&auth))
        .await
        .unwrap();
    let page = WsSession::new_wrapper(state.clone(), Some(XID_XITE_ADDRESS.into()));
    state.register_bound_conn(XID_XITE_ADDRESS, page.id);
    let registry = CommandRegistry::with_defaults();
    let mut write = json!({"address":address,"directory":"lockrphoto.epix","filename":"avatar.png","content_base64":"AQID"});
    assert!(registry
        .dispatch(&page, "publicFilePublish", &write, 1)
        .await
        .is_err());
    let mut data = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut data, 1, 1);
        encoder.set_color(png::ColorType::Rgb);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&[17, 133, 237])
            .unwrap();
    }
    write["content_base64"] = json!(STANDARD.encode(&data));
    assert!(!state.advertise_user_store(&address).await);
    let author = WsSession::new_trusted(state.clone(), Some(DASHBOARD_XITE_ADDRESS.into()));
    assert!(registry
        .dispatch(&author, "publicFilePublish", &write, 2)
        .await
        .is_err());
    let mut events = state.subscribe_events();
    let approve = async {
        let event = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        let prompt: serde_json::Value = serde_json::from_str(&event.payload).unwrap();
        assert_eq!(prompt["cmd"], "confirm");
        assert!(state.resolve_callback(prompt["id"].as_i64().unwrap(), json!(true)));
    };
    let (reply, ()) = tokio::join!(
        registry.dispatch(&page, "publicFilePublish", &write, 3),
        approve
    );
    let reply = reply.unwrap();
    let caller = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    let read = WsSession::new_wrapper(state.clone(), Some(caller.clone()));
    let request = json!({"url":reply["url"]});
    assert_eq!(
        registry
            .dispatch(&read, "publicFileGet", &request, 4)
            .await
            .unwrap(),
        write["content_base64"]
    );
    assert!(state.xite_permissions(&caller).await.is_empty());
    assert!(state.advertise_user_store(&address).await);
    let manifest = "data/users/lockrphoto.epix/content.json";
    assert!(!state.accepts_user_manifest(&address, manifest).await);

    // Simulate an unsolicited push, then an explicit pull with the PNG already staged.
    let peer_data = tempfile::tempdir().unwrap();
    let peer = AppState::with_data_dir("peer", peer_data.path());
    assert_eq!(
        peer.import_bundle(std::path::Path::new(&bundle))
            .await
            .unwrap()[0],
        address
    );
    let signed = state
        .edx_read_verified_signed(&address, manifest, 512 * 1024)
        .await
        .unwrap();
    assert!(peer
        .apply_inbound_update(
            &address,
            manifest,
            Some(signed.clone()),
            None,
            None,
            None,
            UpdatePayload::default(),
            vec![]
        )
        .await
        .is_err());
    let storage = XiteStorage::new(peer_data.path().join("data").join(&address));
    storage
        .write("data/users/lockrphoto.epix/avatar.png", &data)
        .unwrap();
    let pulled = UpdatePayload {
        defer_required_fetch: true,
        ..Default::default()
    };
    peer.apply_inbound_update(
        &address,
        manifest,
        Some(signed.clone()),
        None,
        None,
        None,
        pulled,
        vec![],
    )
    .await
    .unwrap();
    let guest = WsSession::new_wrapper(peer.clone(), Some(caller.clone()));
    assert_eq!(
        registry
            .dispatch(&guest, "publicFileGet", &request, 5)
            .await
            .unwrap(),
        write["content_base64"]
    );
    assert_eq!(
        peer.edx_read_verified_signed(&address, manifest, 512 * 1024)
            .await
            .unwrap(),
        signed
    );
    assert!(peer.advertise_user_store(&address).await);
    assert!(peer.local_sync_users(&address).await.is_empty());
    assert!(!peer
        .list_modified(&address, 0.0)
        .await
        .contains_key(manifest));
    assert!(peer.xite_permissions(&caller).await.is_empty());
    let prepare = json!({"url":reply["url"], "prepare_only":true});
    assert_eq!(
        registry
            .dispatch(&guest, "publicFileGet", &prepare, 6)
            .await
            .unwrap(),
        true
    );
    check_profile_image(peer, &address, &data, &storage).await;
}

#[cfg(feature = "test-support")]
async fn check_profile_image(
    peer: Arc<AppState>,
    address: &str,
    png: &[u8],
    storage: &XiteStorage,
) {
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    peer.set_ui_loopback(true).await;
    peer.set_ui_port(42222).await;
    let recorder = Arc::new(Lookups::default());
    peer.set_content_syncer(recorder.clone()).await;
    let router = epix_ui::UiServer::new(peer.clone()).router();
    let path = "/data/users/lockrphoto.epix/avatar.png";
    let uri = format!("{path}?sha512={}", XiteStorage::hash_bytes(png));
    let get = async |uri: &str, navigate: bool| {
        let request = Request::builder()
            .uri(uri)
            .header("host", format!("{address}.localhost:42222"));
        let request = if navigate {
            request
                .header("sec-fetch-user", "?1")
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-dest", "document")
                .header("sec-fetch-site", "none")
        } else {
            request
                .header("sec-fetch-mode", "no-cors")
                .header("sec-fetch-dest", "image")
                .header("sec-fetch-site", "cross-site")
        };
        router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    };
    let image = get(&uri, false).await;
    assert_eq!(image.status(), StatusCode::OK);
    assert_eq!(image.headers()["content-type"], "image/png");
    assert_eq!(image.headers()["cache-control"], "no-store");
    assert_eq!(image.headers()["x-content-type-options"], "nosniff");
    assert_eq!(image.headers()["content-security-policy"], "sandbox");
    assert!(!image.headers().contains_key("access-control-allow-origin"));
    assert_eq!(to_bytes(image.into_body(), 256 * 1024).await.unwrap(), png);
    for bad in [
        path.to_string(),
        format!("{uri}&extra=1"),
        format!("{path}?sha512={}", "0".repeat(64)),
    ] {
        assert_eq!(get(&bad, false).await.status(), StatusCode::NOT_FOUND);
    }

    // Passive loads stay local. Pasting a link requests just the named user.
    let missing = uri.replace("lockrphoto", "notcached");
    assert_eq!(get(&missing, false).await.status(), StatusCode::NOT_FOUND);
    assert!(recorder.0.lock().unwrap().is_empty());
    assert_eq!(get(&missing, true).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        *recorder.0.lock().unwrap(),
        vec![vec!["notcached.epix".to_string()]]
    );

    // Same size on disk does not establish the signed revision.
    storage.write(&path[1..], &vec![0; png.len()]).unwrap();
    assert_eq!(get(&uri, false).await.status(), StatusCode::NOT_FOUND);
}
