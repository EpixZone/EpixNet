//! An owned merged Xite can share its public profile with one approved
//! manager session. Native keys and standalone permissions stay isolated.
use epix_ui::{
    command::{CommandRegistry, WsSession, WRAPPER_ID_BASE},
    state::{AppState, XiteEntry},
};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::{path::Path, time::Duration};

const COMMAND: &str = "mergerProfile";
const PERMISSION: &str = "Merger:Albums";

async fn install(state: &AppState, dir: &Path, merged: bool) -> (String, XiteStorage) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.join("data").join(&address));
    let mut root = json!({"address":address, "modified":1, "files":{}});
    if merged {
        root["merged_type"] = json!("Albums");
        root["includes"] =
            json!({"data/users/content.json":{"signers":[address],"signers_required":1}});
        let mut parent = json!({
            "address":address,"inner_path":"data/users/content.json","modified":1,"files":{},
            "user_contents":{"cert_signers":{},"permissions":{},
                "permission_rules":{".*":{"max_size":1048576,"files_allowed":"data\\.json"}}}
        });
        epix_content::sign(&mut parent, &key).unwrap();
        storage
            .write(
                "data/users/content.json",
                epix_content::dumps_content(&parent).as_bytes(),
            )
            .unwrap();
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
                assert!(text.contains("backup") && text.contains("publish"));
                if let Some(identity) = state.identity_for(&self.caller).await {
                    assert!(text.contains(&identity.xid()) && text.contains("link"));
                }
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
        json!({"backup":{"version":1},"other":"untouched"})
    );
    assert_eq!(state.user_xite_settings(&f.caller).await, caller_settings);
    for (action, params) in [
        ("getSetting", json!({"key":"other"})),
        ("createSetting", json!({"key":"other","value":"bad"})),
        ("status", json!({"key":"<script>"})),
        ("localProfileList", json!({"key":"backup"})),
        ("localProfileOpen", json!({})),
        ("localProfileCreate", json!({"display_name":"Alice"})),
        ("localProfileUseXid", json!({"xid":"alice.epix"})),
        ("localProfileLinkXid", json!({})),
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
async fn delegated_posts_reuse_the_target_author_and_leave_private_history_intact() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    assert!(f.call("localProfileList", json!({})).await.is_err());
    f.ask(true, false).await.unwrap();
    for address in [&f.caller, &f.target] {
        assert!(!state
            .xite_permissions(address)
            .await
            .iter()
            .any(|p| p == "LOCAL_PROFILE"));
    }
    let standalone = WsSession::new(state.clone(), Some(f.target.clone()));
    state.add_permission(&f.target, "LOCAL_PROFILE").await;
    let created = f
        .registry
        .dispatch(
            &standalone,
            "localProfileCreate",
            &json!({"display_name":"Alice"}),
            1,
        )
        .await
        .unwrap();
    let author = &created["record"]["author"];
    assert!(author.is_string());
    f.registry
        .dispatch(
            &standalone,
            "localProfileGroupCreate",
            &json!({"title":"Personal","profiles":[]}),
            1,
        )
        .await
        .unwrap();
    state.remove_permission(&f.target, "LOCAL_PROFILE").await;
    let post = f
        .call(
            "localProfilePublicPost",
            json!({"room":"updates","text":"Hello"}),
        )
        .await
        .unwrap();
    assert_eq!(&post["record"]["author"], author);
    let public = f.call("localProfileList", json!({})).await.unwrap();
    assert_eq!(&public["profiles"][0]["author"], author);
    assert_eq!(public["profiles"][0]["own"], true);
    assert_eq!(public["public_messages"][0]["text"], "Hello");
    assert!(public.get("groups").is_none() && public.get("private_messages").is_none());
    state.add_permission(&f.target, "LOCAL_PROFILE").await;
    let complete = f
        .registry
        .dispatch(&standalone, "localProfileList", &json!({}), 1)
        .await
        .unwrap();
    assert_eq!(complete["groups"][0]["title"], "Personal");
    assert_eq!(complete["public_messages"], public["public_messages"]);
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
    assert!(f.call("localProfileList", json!({})).await.is_err());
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

#[cfg(feature = "test-support")]
#[tokio::test]
async fn delegated_xid_uses_the_manager_selection_and_preserves_the_target_author() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let alice = state.test_support_link_identity("alice").await;
    let bob = state.test_support_link_identity("bob").await;
    state
        .identity_select(&f.caller, Some(&alice))
        .await
        .unwrap();
    state.identity_select(&f.target, Some(&bob)).await.unwrap();
    f.ask(true, false).await.unwrap();
    let bind = |name: &str| f.call("localProfileUseXid", json!({"xid":name}));
    assert!(bind("bob.epix").await.is_err());
    let record = bind("alice.epix").await.unwrap();
    let profile = &record["record"];
    assert_eq!(profile["display_name"], "alice.epix");
    assert_eq!(profile["xid"]["name"], "alice.epix");
    assert_eq!(profile["signed_profile"]["xid"]["author"], alice);
    let author = profile["author"].as_str().unwrap();
    let path = format!("data/users/{author}/data.json");
    let document: Value = serde_json::from_slice(&f.storage.read(&path).unwrap()).unwrap();
    assert_eq!(document["revision"], 1);
    assert_eq!(document["profile"]["xid"]["name"], "alice.epix");
    let refreshed = bind("alice.epix").await.unwrap();
    assert_eq!(refreshed["record"]["author"], author);
    assert_eq!(
        refreshed["record"]["encryption_key"],
        profile["encryption_key"]
    );
    state.identity_select(&f.caller, Some(&bob)).await.unwrap();
    assert!(bind("alice.epix").await.is_err());
    assert!(f.call("getSetting", json!({"key":"backup"})).await.is_err());
    assert_eq!(
        f.call("status", json!({"key":"backup"})).await.unwrap(),
        json!({"granted":false})
    );
    f.ask(true, false).await.unwrap();
    assert!(bind("bob.epix")
        .await
        .unwrap_err()
        .contains("different xID"));
    assert!(f
        .call(
            "localProfilePublicPost",
            json!({"room":"updates","text":"Wrong author"})
        )
        .await
        .unwrap_err()
        .contains("linked xID"));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn direct_xid_requires_an_explicit_approval_and_rechecks_the_selected_identity() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let auth = state.test_support_link_identity("personal").await;
    state.add_permission(&f.target, "LOCAL_PROFILE").await;
    let page = WsSession::new_wrapper(state.clone(), Some(f.target.clone()));
    state.register_bound_conn(&f.target, page.id);
    let params = json!({"xid":"personal.epix"});
    let raw = WsSession::new(state.clone(), Some(f.target.clone()));
    assert!(f
        .registry
        .dispatch(&raw, "localProfileUseXid", &params, 1)
        .await
        .is_err());
    for (allow, change) in [(false, false), (true, true), (true, false)] {
        state.identity_select(&f.target, Some(&auth)).await.unwrap();
        let mut events = state.subscribe_events();
        let prompt = f.registry.dispatch(&page, "localProfileUseXid", &params, 1);
        let answer = async {
            loop {
                let event = events.recv().await.unwrap();
                let payload: Value = serde_json::from_str(&event.payload).unwrap();
                if payload["cmd"] != "confirm" {
                    continue;
                }
                assert_eq!(event.only, Some(page.id));
                let text = payload["params"][0].as_str().unwrap();
                assert!(text.contains("personal.epix") && text.contains(&f.target));
                if change {
                    state.identity_select(&f.target, Some("")).await.unwrap();
                }
                assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(allow)));
                return;
            }
        };
        let result = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(prompt, answer).0
        })
        .await
        .expect("expected a wrapper confirmation");
        if allow && !change {
            let profile = &result.unwrap()["record"];
            assert_eq!(profile["display_name"], "personal.epix");
            assert_eq!(profile["signed_profile"]["xid"]["author"], auth);
        } else {
            assert!(result.is_err());
            let view = f
                .registry
                .dispatch(&page, "localProfileList", &json!({}), 1)
                .await
                .unwrap();
            assert_eq!(view["profiles"], json!([]));
        }
    }
}
