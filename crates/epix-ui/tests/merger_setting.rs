//! A merger sees exactly one signer-scoped local setting with session consent.
#![cfg(feature = "test-support")]

use epix_ui::{
    command::{CommandRegistry, WsSession, WRAPPER_ID_BASE},
    state::{AppState, XiteEntry},
};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::{path::Path, time::Duration};

const COMMAND: &str = "mergerSetting";
const PERMISSION: &str = "Merger:Albums";

async fn install(state: &AppState, dir: &Path, merged: bool) -> (String, XiteStorage) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.join("data").join(&address));
    let mut root = json!({"address":address, "modified":1, "files":{}});
    if merged {
        root["merged_type"] = json!("Albums");
    }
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
    if merged {
        state.set_xite_privatekey(&address, &key).await.unwrap();
    }
    (address, storage)
}

struct Fixture {
    dir: tempfile::TempDir,
    registry: CommandRegistry,
    page: WsSession,
    caller: String,
    target: String,
    storage: XiteStorage,
    signer: String,
}

fn request(address: &str, action: &str, params: Value) -> Value {
    json!({"address":address,"action":action,"params":params})
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        state.set_ui_loopback(true).await;
        let (caller, _) = install(&state, dir.path(), false).await;
        let (target, storage) = install(&state, dir.path(), true).await;
        let signer = state.test_support_link_identity("photoalbum").await;
        state.identity_select(&caller, Some(&signer)).await.unwrap();
        let page = WsSession::new_wrapper(state.clone(), Some(caller.clone()));
        state.register_bound_conn(&caller, page.id);
        state.add_permission(&caller, PERMISSION).await;
        Self {
            dir,
            registry: CommandRegistry::with_defaults(),
            page,
            caller,
            target,
            storage,
            signer,
        }
    }

    async fn call(&self, action: &str, params: Value) -> Result<Value, String> {
        self.registry
            .dispatch(
                &self.page,
                COMMAND,
                &request(&self.target, action, params),
                1,
            )
            .await
    }

    async fn ask(&self, allow: bool, revoke: bool) -> Result<Value, String> {
        let state = &self.page.state;
        let mut events = state.subscribe_events();
        let prompt = self.call("request", json!({"key":"backup"}));
        let answer = async {
            loop {
                let event = events.recv().await.unwrap();
                let payload: Value = serde_json::from_str(&event.payload).unwrap();
                if payload["cmd"] != "confirm" {
                    continue;
                }
                assert_eq!(event.only, Some(self.page.id));
                let text = payload["params"][0].as_str().unwrap();
                assert!(text.contains(&self.caller) && text.contains(&self.target));
                assert!(text.contains("backup") && text.contains("local setting"));
                let identity = state.identity_for(&self.caller).await.unwrap();
                assert!(text.contains(&identity.xid()));
                if revoke {
                    state.remove_permission(&self.caller, PERMISSION).await;
                    state.add_permission(&self.caller, PERMISSION).await;
                }
                assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(allow)));
                return;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(prompt, answer).0
        })
        .await
        .expect("expected a wrapper confirmation")
    }
}

#[tokio::test]
async fn settings_are_create_only_and_scoped_to_the_approved_key_session_and_target() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let key = json!({"key":"backup"});
    state
        .set_user_xite_settings(&f.target, json!({"other":"untouched"}))
        .await
        .unwrap();
    let caller_settings = state.user_xite_settings(&f.caller).await;
    assert_eq!(
        f.call("status", key.clone()).await.unwrap(),
        json!({"granted":false})
    );
    assert!(f.call("getSetting", key.clone()).await.is_err());
    assert_eq!(f.ask(false, false).await.unwrap(), json!({"granted":false}));
    assert!(f.ask(true, true).await.is_err());
    assert!(f.call("getSetting", key.clone()).await.is_err());
    assert_eq!(f.ask(true, false).await.unwrap(), json!({"granted":true}));
    assert_eq!(
        f.call("status", key.clone()).await.unwrap(),
        json!({"granted":true})
    );
    assert_eq!(
        f.call("getSetting", key.clone()).await.unwrap(),
        json!({"value":null})
    );
    let create = json!({"key":"backup","value":{"version":1}});
    assert_eq!(f.call("createSetting", create.clone()).await.unwrap(), "ok");
    assert!(f.call("createSetting", create).await.is_err());
    assert_eq!(
        f.call("getSetting", key.clone()).await.unwrap(),
        json!({"value":{"version":1}})
    );
    assert_eq!(
        state.user_xite_settings(&f.target).await,
        json!({(format!("backup-{}", f.signer)):{"version":1},"other":"untouched"})
    );
    assert_eq!(state.user_xite_settings(&f.caller).await, caller_settings);
    for (action, params) in [
        ("getSetting", json!({"key":"other"})),
        ("createSetting", json!({"key":"other","value":"bad"})),
        ("status", json!({"key":"<script>"})),
        ("status", json!({"key":"backup","signer":f.signer})),
        ("status", json!({"key":"backup","xid":"photoalbum.epix"})),
        ("createSetting", json!({"key":"backup","value":null})),
        ("getSetting", json!({"key":"backup","address":f.caller})),
        (
            "createSetting",
            json!({"key":"backup","value":"a".repeat(65536)}),
        ),
        ("userGetSettings", json!({})),
        ("userSetSettings", json!({"settings":{}})),
        ("as", json!({})),
    ] {
        assert!(f.call(action, params).await.is_err(), "{action}");
    }
    let new_page = WsSession::new_wrapper(state.clone(), Some(f.caller.clone()));
    state.register_bound_conn(&f.caller, new_page.id);
    let read = request(&f.target, "getSetting", key.clone());
    assert!(f
        .registry
        .dispatch(&new_page, COMMAND, &read, 1)
        .await
        .is_err());
    let (other, _) = install(state, f.dir.path(), true).await;
    let read = request(&other, "getSetting", key.clone());
    assert!(f
        .registry
        .dispatch(&f.page, COMMAND, &read, 1)
        .await
        .is_err());
    state.remove_permission(&f.caller, PERMISSION).await;
    state.add_permission(&f.caller, PERMISSION).await;
    assert!(f.call("getSetting", key).await.is_err());
}

#[tokio::test]
async fn rejects_raw_elevated_unbound_remote_and_restricted_connections() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let status = request(&f.target, "status", json!({"key":"backup"}));
    for session in [
        WsSession::new(state.clone(), Some(f.caller.clone())),
        WsSession::new_wrapper(state.clone(), Some(f.caller.clone())),
        WsSession::new_trusted(state.clone(), Some(f.caller.clone())),
    ] {
        assert!(f
            .registry
            .dispatch(&session, COMMAND, &status, 1)
            .await
            .is_err());
    }
    assert!(f
        .registry
        .dispatch(&f.page, COMMAND, &status, WRAPPER_ID_BASE)
        .await
        .is_err());
    let rebound = json!({"address":f.caller,"cmd":COMMAND,"params":status});
    assert!(f
        .registry
        .dispatch(&f.page, "as", &rebound, WRAPPER_ID_BASE)
        .await
        .is_err());
    state.add_permission(&f.caller, "ADMIN").await;
    assert!(f.call("status", json!({"key":"backup"})).await.is_err());
    state.remove_permission(&f.caller, "ADMIN").await;
    state.set_ui_loopback(false).await;
    assert!(f.call("status", json!({"key":"backup"})).await.is_err());
    state.set_ui_loopback(true).await;
    state.config_set("ui_restrict", json!(true)).await;
    assert!(f.call("status", json!({"key":"backup"})).await.is_err());
}

#[tokio::test]
async fn requires_a_served_signed_target_matching_the_exact_grant_and_owner_key() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let status = || f.call("status", json!({"key":"backup"}));
    state.remove_permission(&f.caller, PERMISSION).await;
    state.add_permission(&f.caller, "Merger:albums").await;
    assert!(status().await.is_err());
    state.add_permission(&f.caller, PERMISSION).await;
    f.ask(true, false).await.unwrap();
    state.set_owned(&f.target, false).await;
    assert!(f.call("getSetting", json!({"key":"backup"})).await.is_err());
    state.set_owned(&f.target, true).await;
    state.set_serving(&f.target, false).await;
    assert!(status().await.is_err());
    state.set_serving(&f.target, true).await;
    let original = f.storage.read("content.json").unwrap();
    f.storage.write("content.json", b"{}").unwrap();
    assert!(status().await.is_err());
    f.storage.write("content.json", &original).unwrap();
    assert!(status().await.is_ok());
    state.set_xite_privatekey(&f.target, "").await.unwrap();
    assert!(status().await.is_err());
}

#[tokio::test]
async fn uses_the_managers_selected_signer_and_the_direct_xites_settings() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let other = state.test_support_link_identity("otheralbum").await;
    state
        .identity_select(&f.target, Some(&other))
        .await
        .unwrap();
    let standalone = WsSession::new(state.clone(), Some(f.target.clone()));
    let first = format!("backup-{}", f.signer);
    let second = format!("backup-{other}");
    let settings = json!({ "backup":"legacy", (first.clone()):"first", (second.clone()):"second" });
    let write = json!({"settings": settings});
    f.registry
        .dispatch(&standalone, "userSetSettings", &write, 1)
        .await
        .unwrap();
    let read = || f.call("getSetting", json!({"key":"backup"}));

    f.ask(true, false).await.unwrap();
    assert_eq!(read().await.unwrap(), json!({"value":"first"}));
    state.identity_select(&f.caller, Some("")).await.unwrap();
    assert!(read().await.is_err());
    state
        .identity_select(&f.caller, Some(&other))
        .await
        .unwrap();
    assert!(read().await.is_err());
    assert_eq!(
        f.call("status", json!({"key":"backup"})).await.unwrap(),
        json!({"granted":false})
    );
    f.ask(true, false).await.unwrap();
    assert_eq!(read().await.unwrap(), json!({"value":"second"}));
    state
        .identity_select(&f.caller, Some(&f.signer))
        .await
        .unwrap();
    assert!(read().await.is_err());
    let direct = f
        .registry
        .dispatch(&standalone, "userGetSettings", &json!({}), 1)
        .await
        .unwrap();
    assert_eq!(direct, settings);
}

#[tokio::test]
async fn a_selection_change_during_confirmation_invalidates_the_prompt() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let mut events = state.subscribe_events();
    let request = f.call("request", json!({"key":"backup"}));
    let switch = async {
        loop {
            let event = events.recv().await.unwrap();
            let payload: Value = serde_json::from_str(&event.payload).unwrap();
            if payload["cmd"] != "confirm" {
                continue;
            }
            state.identity_select(&f.caller, Some("")).await.unwrap();
            assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(true)));
            return;
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(request, switch).0
    })
    .await
    .unwrap();
    assert!(result.is_err());
    state
        .identity_select(&f.caller, Some(&f.signer))
        .await
        .unwrap();
    assert_eq!(
        f.call("status", json!({"key":"backup"})).await.unwrap(),
        json!({"granted":false})
    );
}
