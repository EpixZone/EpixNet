//! Local fixtures only. A pin names a provider's explicitly exported static asset.
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_ui::{
    command::{CommandRegistry, WsSession, WRAPPER_ID_BASE},
    state::{AppState, OnDemandResolver, ResolvedHost, XiteEntry},
};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

const JS: &[u8] = b"window.showFile = () => true;";
const UNAVAILABLE: &str = "Shared asset unavailable";
const CALLER: &str = "epix1x8g58j92atv2qt8g3akakh6vufu95ps2v9vvfs";

struct Offline;

#[async_trait]
impl OnDemandResolver for Offline {
    async fn resolve(&self, _: &str) -> Option<ResolvedHost> {
        panic!("an asset read may not look up a provider")
    }
    async fn ensure(&self, _: &str) -> Result<(), String> {
        panic!("an asset read may not install a provider")
    }
}

fn reference(address: &str, path: &str, data: &[u8]) -> String {
    format!(
        "epix://{address}/{path}?sha512={}",
        XiteStorage::hash_bytes(data)
    )
}

async fn provider(state: &AppState, dir: &Path, exports: Value) -> (String, XiteStorage) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.join("data").join(&address));
    let file = json!({"sha512": XiteStorage::hash_bytes(JS), "size": JS.len()});
    let mut root = json!({
        "address": address, "modified": 1, "shared_assets": exports,
        "files": {
            "viewer.js": file, "viewer.css": file, "unlisted.js": file,
            "vendor/pdf-worker.js": file, "vendor/pdf.js": file, "pdf-viewer.js": file,
            "data/users/a.epix/viewer.js": file, "code.html": file,
        },
        "files_optional": {"optional.js": file}
    });
    for path in root["files"].as_object().unwrap().keys() {
        storage.write(path, JS).unwrap();
    }
    if root["shared_assets"]
        .as_array()
        .is_some_and(|entries| entries.contains(&json!("large.js")))
    {
        let data = vec![b' '; 2 * 1024 * 1024 + 1];
        for (name, bytes) in [("large.js", &data[..]), ("max.js", &data[1..])] {
            storage.write(name, bytes).unwrap();
            root["files"][name] =
                json!({"sha512": XiteStorage::hash_bytes(bytes), "size":bytes.len()});
        }
    }
    storage.write("optional.js", JS).unwrap();
    epix_content::sign(&mut root, &key).unwrap();
    storage
        .write(
            "content.json",
            epix_content::dumps_content(&root).as_bytes(),
        )
        .unwrap();
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root),
            },
        )
        .await;
    (address, storage)
}

async fn read(page: &WsSession, url: &str) -> Result<Value, String> {
    CommandRegistry::with_defaults()
        .dispatch(page, "sharedAssetGet", &json!({"url":url}), 1)
        .await
}

#[tokio::test]
async fn exports_require_an_installed_provider_and_never_grant_access() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let paths = [
        "viewer.js",
        "viewer.css",
        "pdf-viewer.js",
        "vendor/pdf.js",
        "vendor/pdf-worker.js",
    ];
    let (address, _) = provider(&state, temp.path(), json!(paths)).await;
    let page = WsSession::new_wrapper(state.clone(), Some(CALLER.into()));
    state.set_on_demand(Arc::new(Offline)).await;
    let before = state.xite_permissions(CALLER).await;
    for path in paths {
        let url = reference(&address, path, JS);
        assert_eq!(read(&page, &url).await.unwrap(), STANDARD.encode(JS));
    }
    for url in [
        reference(CALLER, "viewer.js", JS),
        reference(&address, "unlisted.js", JS),
        reference(&address, "viewer.js", b"different revision"),
    ] {
        assert_eq!(read(&page, &url).await.unwrap_err(), UNAVAILABLE);
    }
    assert_eq!(state.xite_permissions(CALLER).await, before);
}

#[tokio::test]
async fn only_required_static_code_can_be_exported() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let paths = [
        "data/users/a.epix/viewer.js",
        "code.html",
        "optional.js",
        "missing.js",
        "../viewer.js",
        ".git/script.js",
        "vendor//pdf.js",
        "vendor/%70df.js",
        "vendor/../viewer.js",
        "data/users/content.json",
        "viewer.js?token=1",
    ];
    let (address, _) = provider(&state, temp.path(), json!(paths)).await;
    let page = WsSession::new_wrapper(state.clone(), Some(CALLER.into()));
    for path in paths {
        assert_eq!(
            read(&page, &reference(&address, path, JS))
                .await
                .unwrap_err(),
            UNAVAILABLE
        );
    }
    for exports in [json!("viewer.js"), json!(["viewer.js", true]), json!(null)] {
        let (address, _) = provider(&state, temp.path(), exports).await;
        assert_eq!(
            read(&page, &reference(&address, "viewer.js", JS))
                .await
                .unwrap_err(),
            UNAVAILABLE
        );
    }
}

#[tokio::test]
async fn size_limit_applies_to_correctly_signed_files() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let (address, _) = provider(&state, temp.path(), json!(["max.js", "large.js"])).await;
    let page = WsSession::new_wrapper(state, Some(CALLER.into()));
    let data = vec![b' '; 2 * 1024 * 1024 + 1];
    let accepted = read(&page, &reference(&address, "max.js", &data[1..]))
        .await
        .unwrap();
    assert_eq!(
        accepted.as_str().unwrap().len(),
        STANDARD.encode(&data[1..]).len()
    );
    assert_eq!(
        read(&page, &reference(&address, "large.js", &data))
            .await
            .unwrap_err(),
        UNAVAILABLE
    );
}

#[tokio::test]
async fn checks_live_policy_exact_bytes_and_active_root() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let (address, storage) = provider(&state, temp.path(), json!(["viewer.js"])).await;
    let page = WsSession::new_wrapper(state.clone(), Some(CALLER.into()));
    let url = reference(&address, "viewer.js", JS);
    state.siteblock_add(&address, "blocked").await;
    assert_eq!(read(&page, &url).await.unwrap_err(), UNAVAILABLE);
    state.siteblock_remove(&address).await;
    assert!(state.set_serving(&address, false).await);
    assert_eq!(read(&page, &url).await.unwrap_err(), UNAVAILABLE);
    assert!(state.set_serving(&address, true).await);
    assert!(read(&page, &url).await.is_ok());
    for content in [vec![1; JS.len()], vec![1; JS.len() + 1], vec![1]] {
        storage.write("viewer.js", &content).unwrap();
        assert_eq!(read(&page, &url).await.unwrap_err(), UNAVAILABLE);
    }
    storage.write("viewer.js", JS).unwrap();
    storage.write("content.json", b"{}").unwrap();
    assert_eq!(read(&page, &url).await.unwrap_err(), UNAVAILABLE);
}

#[tokio::test]
async fn the_caller_needs_a_local_bound_session() {
    let temp = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", temp.path());
    let (address, _) = provider(&state, temp.path(), json!(["viewer.js"])).await;
    let url = reference(&address, "viewer.js", JS);
    let page = WsSession::new_wrapper(state.clone(), Some(CALLER.into()));
    let direct = WsSession::new(state.clone(), Some(CALLER.into()));
    let unbound = WsSession::new_wrapper(state.clone(), None);
    for session in [&direct, &unbound] {
        assert_eq!(read(session, &url).await.unwrap_err(), UNAVAILABLE);
    }
    let rebound = json!({"address":address,"cmd":"sharedAssetGet","params":{"url":url}});
    assert!(CommandRegistry::with_defaults()
        .dispatch(&page, "as", &rebound, WRAPPER_ID_BASE)
        .await
        .is_err());
    state.config_set("ui_restrict", json!(true)).await;
    assert_eq!(read(&page, &url).await.unwrap_err(), UNAVAILABLE);
}
