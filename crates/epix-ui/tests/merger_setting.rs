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
const INDEX: &[u8] = b"[]";

async fn install(state: &AppState, dir: &Path, merged: bool) -> (String, XiteStorage) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.join("data").join(&address));
    let mut root = json!({"address":address, "modified":1, "files":{}});
    if merged {
        root["merged_type"] = json!("Albums");
    } else {
        root["files_optional"] = json!({"index.json": {
            "size": INDEX.len(), "sha512": XiteStorage::hash_bytes(INDEX),
            "b3": epix_blob::ObjId::of(INDEX).to_string()
        }});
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
        self.ask_for("backup", allow, revoke).await
    }

    async fn ask_for(&self, key: &str, allow: bool, revoke: bool) -> Result<Value, String> {
        let state = &self.page.state;
        let mut events = state.subscribe_events();
        let prompt = self.call("request", json!({"key":key}));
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
                assert!(text.contains(key) && text.contains("local setting"));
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

enum Reply {
    Allow,
    Decline,
    Deselect,
    RevokeAndRegrant,
    LockBoxes,
}

impl Fixture {
    fn secret(&self, address: &str, value: &str) -> Value {
        json!({"address": address, "signer": self.signer, "key": "backup", "value": value})
    }

    async fn seal(&self, page: &WsSession, address: &str, value: &str) -> Value {
        let mut params = self.secret(address, value);
        let sealed = self
            .registry
            .dispatch(page, "xidSeal", &params, 1)
            .await
            .unwrap();
        assert_ne!(sealed, value);
        assert!(sealed.is_string());
        params["value"] = sealed;
        params
    }

    // A previous unlock or a merger setting grant never replaces this prompt.
    async fn open(&self, page: &WsSession, params: &Value, reply: Reply) -> Result<Value, String> {
        self.confirm(page, "xidOpen", params, reply).await
    }

    async fn confirm(
        &self,
        page: &WsSession,
        cmd: &str,
        params: &Value,
        reply: Reply,
    ) -> Result<Value, String> {
        let state = &page.state;
        let caller = page.address().unwrap();
        let mut events = state.subscribe_events();
        let open = self.registry.dispatch(page, cmd, params, 1);
        let answer = async {
            loop {
                let event = events.recv().await.unwrap();
                let payload: Value = serde_json::from_str(&event.payload).unwrap();
                if payload["cmd"] != "confirm" {
                    continue;
                }
                assert_eq!(event.only, Some(page.id));
                let text = payload["params"][0].as_str().unwrap();
                assert!(text.contains(caller));
                assert!(text.contains(&state.identity_for(caller).await.unwrap().xid()));
                for name in ["address", "signer"] {
                    assert!(text.contains(params[name].as_str().unwrap()));
                }
                if cmd == "xidBoxUnlock" {
                    assert!(text.contains("local key") && text.contains("session"));
                } else {
                    assert!(text.contains(params["key"].as_str().unwrap()));
                    assert!(!text.contains(params["value"].as_str().unwrap()));
                }
                let allow = match reply {
                    Reply::Allow => true,
                    Reply::Decline => false,
                    Reply::Deselect => {
                        state.identity_select(caller, Some("")).await.unwrap();
                        true
                    }
                    Reply::LockBoxes => {
                        self.registry
                            .dispatch(page, "xidBoxLock", &json!({}), 1)
                            .await
                            .unwrap();
                        true
                    }
                    Reply::RevokeAndRegrant => {
                        state.remove_permission(caller, PERMISSION).await;
                        state.add_permission(caller, PERMISSION).await;
                        true
                    }
                };
                assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(allow)));
                return;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(open, answer).0
        })
        .await
        .expect("each unlock must prompt the calling wrapper")
    }

    async fn reject(&self, page: &WsSession, cmd: &str, params: &Value, id: i64) {
        tokio::time::timeout(
            Duration::from_secs(5),
            self.registry.dispatch(page, cmd, params, id),
        )
        .await
        .expect("invalid requests must fail without asking to unlock")
        .expect_err("request unexpectedly allowed");
    }
}

#[tokio::test]
async fn direct_and_approved_merged_pages_can_open_each_others_sealed_values() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    state
        .identity_select(&f.target, Some(&f.signer))
        .await
        .unwrap();
    let direct = WsSession::new_wrapper(state.clone(), Some(f.target.clone()));
    state.register_bound_conn(&f.target, direct.id);
    let value = "é".repeat(512);
    let sealed = f.seal(&direct, &f.target, &value).await;
    let plaintext = f.secret(&f.target, "short");
    for (cmd, params) in [("xidSeal", &plaintext), ("xidOpen", &sealed)] {
        f.reject(&f.page, cmd, params, 1).await;
    }

    f.ask(true, false).await.unwrap();
    assert_eq!(f.open(&f.page, &sealed, Reply::Allow).await.unwrap(), value);
    let merged = f.seal(&f.page, &f.target, "short").await;
    assert!(f.open(&direct, &merged, Reply::Decline).await.is_err());
    assert_eq!(
        f.open(&direct, &merged, Reply::Allow).await.unwrap(),
        "short"
    );
    assert!(f.open(&direct, &merged, Reply::Deselect).await.is_err());

    let other_page = WsSession::new_wrapper(state.clone(), Some(f.caller.clone()));
    state.register_bound_conn(&f.caller, other_page.id);
    let (other_target, _) = install(state, f.dir.path(), true).await;
    for (cmd, params) in [("xidSeal", plaintext), ("xidOpen", sealed)] {
        f.reject(&other_page, cmd, &params, 1).await;
        let mut changed = params.clone();
        changed["key"] = json!("other");
        f.reject(&f.page, cmd, &changed, 1).await;
        changed = params;
        changed["address"] = json!(other_target);
        f.reject(&f.page, cmd, &changed, 1).await;
    }
    assert!(f
        .open(&f.page, &merged, Reply::RevokeAndRegrant)
        .await
        .is_err());
    f.reject(&f.page, "xidOpen", &merged, 1).await;
}

#[tokio::test]
async fn sealed_values_authenticate_the_xite_key_signer_and_contents() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let f = Fixture::new().await;
    let sealed = f.seal(&f.page, &f.caller, "private").await;
    assert_eq!(
        f.open(&f.page, &sealed, Reply::Allow).await.unwrap(),
        "private"
    );
    let mut bytes = STANDARD.decode(sealed["value"].as_str().unwrap()).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    f.ask(true, false).await.unwrap();
    for (field, replacement) in [
        ("key", json!("other")),
        ("address", json!(f.target)),
        ("value", json!(STANDARD.encode(bytes))),
    ] {
        let mut changed = sealed.clone();
        changed[field] = replacement;
        assert!(f.open(&f.page, &changed, Reply::Allow).await.is_err());
    }
    let state = &f.page.state;
    let other = state.test_support_link_identity("secondalbum").await;
    state
        .identity_select(&f.caller, Some(&other))
        .await
        .unwrap();
    f.reject(&f.page, "xidOpen", &sealed, 1).await;
    let mut switched = sealed;
    switched["signer"] = json!(other);
    assert!(f.open(&f.page, &switched, Reply::Allow).await.is_err());
}

#[tokio::test]
async fn sealing_and_opening_require_exact_parameters_and_a_selected_linked_signer() {
    let f = Fixture::new().await;
    let other = f.page.state.test_support_link_identity("unselected").await;
    let sealed = f.seal(&f.page, &f.caller, "private").await;
    let plaintext = f.secret(&f.caller, "private");
    for (cmd, params, bad_value) in [
        ("xidSeal", &plaintext, "é".repeat(512) + "a"),
        ("xidOpen", &sealed, "invalid base64!".to_string()),
    ] {
        f.reject(&f.page, cmd, &json!([params]), 1).await;
        let mut missing = params.clone();
        missing.as_object_mut().unwrap().remove("signer");
        f.reject(&f.page, cmd, &missing, 1).await;
        for (name, value) in [
            ("extra", json!(true)),
            ("address", json!("album.epix")),
            ("signer", json!(other)),
            ("key", json!("<script>")),
            ("value", json!(null)),
            ("value", json!("")),
            ("value", json!(bad_value)),
        ] {
            let mut invalid = params.clone();
            invalid[name] = value;
            f.reject(&f.page, cmd, &invalid, 1).await;
        }
    }
    f.page
        .state
        .identity_select(&f.caller, Some(""))
        .await
        .unwrap();
    f.reject(&f.page, "xidSeal", &plaintext, 1).await;
    f.reject(&f.page, "xidOpen", &sealed, 1).await;
}

#[tokio::test]
async fn only_an_ordinary_bound_local_page_may_seal_or_open() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let sealed = f.seal(&f.page, &f.caller, "private").await;
    for (cmd, params) in [
        ("xidSeal", f.secret(&f.caller, "private")),
        ("xidOpen", sealed),
    ] {
        for session in [
            WsSession::new(state.clone(), Some(f.caller.clone())),
            WsSession::new_wrapper(state.clone(), Some(f.caller.clone())),
            WsSession::new_trusted(state.clone(), Some(f.caller.clone())),
        ] {
            f.reject(&session, cmd, &params, 1).await;
        }
        f.reject(&f.page, cmd, &params, WRAPPER_ID_BASE).await;
        let rebound = json!({"address":f.caller, "cmd":cmd, "params":params});
        f.reject(&f.page, "as", &rebound, WRAPPER_ID_BASE).await;
        state.add_permission(&f.caller, "ADMIN").await;
        f.reject(&f.page, cmd, &params, 1).await;
        state.remove_permission(&f.caller, "ADMIN").await;
        state.set_ui_loopback(false).await;
        f.reject(&f.page, cmd, &params, 1).await;
        state.set_ui_loopback(true).await;
        state.config_set("ui_restrict", json!(true)).await;
        f.reject(&f.page, cmd, &params, 1).await;
        state.config_set("ui_restrict", json!(false)).await;
    }
}

mod xid_boxes {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use epix_crypt::sealed;

    const UNLOCK: &str = "xidBoxUnlock";
    const LOCK: &str = "xidBoxLock";
    const SEAL: &str = "xidBoxSeal";
    const OPEN: &str = "xidBoxOpen";

    fn scope(address: &str, signer: &str) -> Value {
        json!({"address":address, "signer":signer})
    }

    fn batch(address: &str, signer: &str, packets: &[Value]) -> Value {
        json!({"address":address, "signer":signer, "boxes":packets})
    }

    async fn seal(f: &Fixture, address: &str, signer: &str, public: &Value, msg: &[u8]) -> Value {
        let params = json!({"address":address,"signer":signer,"encryption_key":public,
            "context":"file-1","value":STANDARD.encode(msg)});
        let packet = f
            .registry
            .dispatch(&f.page, SEAL, &params, 1)
            .await
            .unwrap();
        assert_eq!(
            STANDARD.decode(packet.as_str().unwrap()).unwrap().len(),
            1160 + msg.len()
        );
        json!({"context":"file-1","box":packet})
    }

    #[tokio::test]
    async fn box_keys_and_consent_are_bound_to_the_session_xite_and_identity() {
        let f = Fixture::new().await;
        let state = &f.page.state;
        let who = scope(&f.caller, &f.signer);
        let keys = f
            .confirm(&f.page, UNLOCK, &who, Reply::Allow)
            .await
            .unwrap();
        assert_eq!(keys.as_object().unwrap().len(), 2);
        assert_eq!(
            STANDARD
                .decode(keys["scope_key"].as_str().unwrap())
                .unwrap()
                .len(),
            32
        );
        let public = &keys["encryption_key"];
        let expected = state
            .derive_consumer_seed(sealed::XID_RECIPIENT_DOMAIN, &f.signer)
            .await;
        assert_eq!(public, &json!(sealed::public_key(&expected)));
        let packet = seal(&f, &f.caller, &f.signer, public, &[0, 255]).await;
        let request = batch(&f.caller, &f.signer, &[packet]);
        let read = || f.registry.dispatch(&f.page, OPEN, &request, 1);
        assert_eq!(read().await.unwrap(), json!(["AP8="]));
        // Materializing an optional index advances the data epoch. The
        // same signer can continue reading without another prompt.
        state
            .edx_materialize_file(
                &f.caller,
                "index.json",
                epix_blob::ObjId::of(INDEX),
                INDEX,
                None,
            )
            .await
            .unwrap();
        assert_eq!(read().await.unwrap(), json!(["AP8="]));
        let another = WsSession::new_wrapper(state.clone(), Some(f.caller.clone()));
        state.register_bound_conn(&f.caller, another.id);
        f.reject(&another, OPEN, &request, 1).await;

        assert_eq!(
            f.registry
                .dispatch(&f.page, LOCK, &json!({}), 1)
                .await
                .unwrap(),
            "ok"
        );
        f.reject(&f.page, OPEN, &request, 1).await;
        for reply in [Reply::Decline, Reply::LockBoxes] {
            assert!(f.confirm(&f.page, UNLOCK, &who, reply).await.is_err());
            f.reject(&f.page, OPEN, &request, 1).await;
        }
        assert_eq!(
            f.confirm(&f.page, UNLOCK, &who, Reply::Allow)
                .await
                .unwrap(),
            keys
        );
        state.identity_select(&f.caller, Some("")).await.unwrap();
        state
            .identity_select(&f.caller, Some(&f.signer))
            .await
            .unwrap();
        f.reject(&f.page, OPEN, &request, 1).await;
        assert!(f
            .confirm(&f.page, UNLOCK, &who, Reply::Deselect)
            .await
            .is_err());
        f.reject(&f.page, UNLOCK, &who, 1).await;
    }

    #[tokio::test]
    async fn recipient_can_open_only_their_own_matching_boxes_in_a_batch() {
        let f = Fixture::new().await;
        let state = &f.page.state;
        let other = state.test_support_link_identity("recipient").await;
        let seed = state
            .derive_consumer_seed(sealed::XID_RECIPIENT_DOMAIN, &other)
            .await;
        let key = json!(sealed::public_key(&seed));
        let msg = vec![0xff; 4096];
        // Send before either user has unlocked. The wrapper only needs public data.
        let packet = seal(&f, &f.caller, &other, &key, &msg).await;
        let wrong = seal(&f, &f.caller, &f.signer, &key, b"wrong signer").await;
        let mut changed = packet.clone();
        changed["context"] = json!("file-2");
        let request = batch(&f.caller, &other, &[changed, packet, wrong]);
        let who = scope(&f.caller, &other);
        f.reject(&f.page, UNLOCK, &who, 1).await;
        let sender = f
            .confirm(&f.page, UNLOCK, &scope(&f.caller, &f.signer), Reply::Allow)
            .await
            .unwrap();
        f.reject(&f.page, OPEN, &request, 1).await;
        state
            .identity_select(&f.caller, Some(&other))
            .await
            .unwrap();
        f.reject(&f.page, OPEN, &request, 1).await;
        let reader = f
            .confirm(&f.page, UNLOCK, &who, Reply::Allow)
            .await
            .unwrap();
        assert_eq!(reader["encryption_key"], key);
        assert_ne!(reader["scope_key"], sender["scope_key"]);
        assert_eq!(
            f.registry
                .dispatch(&f.page, OPEN, &request, 1)
                .await
                .unwrap(),
            json!([null, STANDARD.encode(msg), null])
        );
    }

    #[tokio::test]
    async fn merged_boxes_share_only_the_approved_target_scope_and_recheck_permission() {
        let f = Fixture::new().await;
        let state = &f.page.state;
        let who = scope(&f.target, &f.signer);
        f.reject(&f.page, UNLOCK, &who, 1).await;
        f.ask(true, false).await.unwrap();
        f.reject(&f.page, UNLOCK, &who, 1).await;
        f.ask_for("fileKey", true, false).await.unwrap();
        let keys = f
            .confirm(&f.page, UNLOCK, &who, Reply::Allow)
            .await
            .unwrap();
        let packet = seal(&f, &f.target, &f.signer, &keys["encryption_key"], b"x").await;
        let request = batch(&f.target, &f.signer, std::slice::from_ref(&packet));
        assert_eq!(
            f.registry
                .dispatch(&f.page, OPEN, &request, 1)
                .await
                .unwrap(),
            json!(["eA=="])
        );

        state
            .identity_select(&f.target, Some(&f.signer))
            .await
            .unwrap();
        let direct = WsSession::new_wrapper(state.clone(), Some(f.target.clone()));
        state.register_bound_conn(&f.target, direct.id);
        f.reject(&direct, OPEN, &request, 1).await;
        assert_eq!(
            f.confirm(&direct, UNLOCK, &who, Reply::Allow)
                .await
                .unwrap(),
            keys
        );
        assert_eq!(
            f.registry
                .dispatch(&direct, OPEN, &request, 1)
                .await
                .unwrap(),
            json!(["eA=="])
        );

        f.ask(true, false).await.unwrap();
        f.ask_for("fileKey", true, false).await.unwrap();
        f.reject(&f.page, OPEN, &request, 1).await;
        assert!(f
            .confirm(&f.page, UNLOCK, &who, Reply::RevokeAndRegrant)
            .await
            .is_err());
        let home = scope(&f.caller, &f.signer);
        let local = f
            .confirm(&f.page, UNLOCK, &home, Reply::Allow)
            .await
            .unwrap();
        assert_eq!(local["encryption_key"], keys["encryption_key"]);
        assert_ne!(local["scope_key"], keys["scope_key"]);
        let moved = batch(&f.caller, &f.signer, &[packet]);
        assert_eq!(
            f.registry.dispatch(&f.page, OPEN, &moved, 1).await.unwrap(),
            json!([null])
        );
    }

    #[tokio::test]
    async fn box_commands_validate_structure_lengths_and_transport() {
        let f = Fixture::new().await;
        let state = &f.page.state;
        let who = scope(&f.caller, &f.signer);
        let keys = f
            .confirm(&f.page, UNLOCK, &who, Reply::Allow)
            .await
            .unwrap();
        let packet = seal(&f, &f.caller, &f.signer, &keys["encryption_key"], &[0]).await;
        let valid = json!({"address":f.caller, "signer":f.signer, "encryption_key":keys["encryption_key"],
            "context":"file-1", "value":"AA=="});
        for (field, bad) in [
            ("extra", json!(false)),
            ("encryption_key", json!("invalid")),
            ("context", json!("é".repeat(513))),
            ("value", json!("")),
            ("value", json!(STANDARD.encode(vec![0; 4097]))),
            ("value", json!("AA")),
        ] {
            let mut params = valid.clone();
            params[field] = bad;
            f.reject(&f.page, SEAL, &params, 1).await;
        }
        for values in [
            vec![],
            vec![packet.clone(); 33],
            vec![json!({"box":"bad","context":""})],
            vec![json!({"box":packet["box"],"context":"","other":true})],
            vec![json!(["file-1", packet["box"]])],
        ] {
            f.reject(&f.page, OPEN, &batch(&f.caller, &f.signer, &values), 1)
                .await;
        }
        let request = batch(&f.caller, &f.signer, &[packet]);
        for (cmd, params) in [
            (UNLOCK, who),
            (OPEN, request),
            (SEAL, valid),
            (LOCK, json!({})),
        ] {
            for page in [
                WsSession::new(state.clone(), Some(f.caller.clone())),
                WsSession::new_wrapper(state.clone(), Some(f.caller.clone())),
                WsSession::new_trusted(state.clone(), Some(f.caller.clone())),
            ] {
                f.reject(&page, cmd, &params, 1).await;
            }
            f.reject(&f.page, cmd, &json!([params]), 1).await;
            f.reject(&f.page, cmd, &params, WRAPPER_ID_BASE).await;
            let rebound = json!({"address":f.caller,"cmd":cmd,"params":params});
            f.reject(&f.page, "as", &rebound, WRAPPER_ID_BASE).await;
            state.add_permission(&f.caller, "ADMIN").await;
            f.reject(&f.page, cmd, &params, 1).await;
            state.remove_permission(&f.caller, "ADMIN").await;
            state.set_ui_loopback(false).await;
            f.reject(&f.page, cmd, &params, 1).await;
            state.set_ui_loopback(true).await;
            state.config_set("ui_restrict", json!(true)).await;
            f.reject(&f.page, cmd, &params, 1).await;
            state.config_set("ui_restrict", json!(false)).await;
        }
    }
}
