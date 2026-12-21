//! One-shot EDX lookups for a Xite's own signed user directories.

use super::{WsCommand, WsSession};
use async_trait::async_trait;
use epix_content::user_sync::{valid_user, LOOKUP_LIMIT};
use serde_json::Value;

pub(super) const COMMAND: &str = "userSync";
pub(super) struct UserSync;

fn requested_users(params: &Value) -> Result<Vec<String>, String> {
    let users = params
        .as_object()
        .filter(|fields| fields.len() == 1)
        .and_then(|fields| fields.get("users"))
        .and_then(Value::as_array)
        .ok_or("userSync expects only a users array")?;
    if users.is_empty() || users.len() > LOOKUP_LIMIT {
        return Err(format!("userSync requires 1 to {LOOKUP_LIMIT} users"));
    }
    users
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|user| valid_user(user))
                .map(str::to_owned)
                .ok_or_else(|| "Invalid user directory identifier".to_owned())
        })
        .collect()
}

#[async_trait]
impl WsCommand for UserSync {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, session: &WsSession, params: &Value) -> Result<Value, String> {
        // Never resolve a caller-supplied target, including CORS and merger
        // paths. The state layer checks this registration's signed opt-in.
        let address = session.address()?;
        let users = requested_users(params)?;
        if !session.state.is_serving(address).await {
            return Err("userSync requires an active Xite".into());
        }
        session.state.sync_user_directories(address, &users).await?;
        // As with siteUpdate, completion does not prove that any peer held
        // the requested data. The Xite can check its own files afterwards.
        Ok(Value::from("ok"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::{CommandRegistry, WRAPPER_ID_BASE};
    use crate::state::{AppState, ContentSyncer, XiteEntry};
    use epix_xite::XiteStorage;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const AUTHOR: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";

    #[derive(Default)]
    struct Recorder(Mutex<Vec<(String, Vec<String>)>>);

    #[async_trait]
    impl ContentSyncer for Recorder {
        async fn sync_user_content(&self, _: &str) -> (u64, Vec<String>) {
            panic!("userSync must never request the full population")
        }

        async fn sync_user_directories(
            &self,
            address: &str,
            users: &[String],
        ) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .push((address.to_owned(), users.to_vec()));
            Ok(())
        }
    }

    async fn install(state: &AppState, dir: &std::path::Path, selective: bool) -> String {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let storage = XiteStorage::new(dir.join(&address));
        let rules = "data/users/content.json";
        let mut root = json!({
            "address": address, "files": {}, "modified": 1,
            "includes": {rules: {"signers": [address], "signers_required": 1}}
        });
        if selective {
            root["user_sync"] = json!("selective");
        }
        let mut directory = json!({
            "address": address, "inner_path": rules, "modified": 1, "files": {},
            "user_contents": {"permission_rules": {".*": {"max_size": 65536}}}
        });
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
    async fn bound_page_can_refresh_only_its_own_selected_users() {
        let temp = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let address = install(&state, temp.path(), true).await;
        let page = WsSession::new_wrapper(state.clone(), Some(address.clone()));
        let recorder = Arc::new(Recorder::default());
        state.set_content_syncer(recorder.clone()).await;
        let registry = CommandRegistry::with_defaults();
        for params in [
            json!(["alice.epix"]),
            json!({"users": "alice.epix"}),
            json!({"users": []}),
            json!({"users": vec!["alice.epix"; LOOKUP_LIMIT + 1]}),
            json!({"users": ["alice.epix", null]}),
            json!({"users": ["alice.epix", "../bob.epix"]}),
            json!({"users": ["cors-other/data/users/bob.epix"]}),
            json!({"users": ["merged-forum/other/data/users/bob.epix"]}),
            json!({"users": ["alice.epix"], "address": AUTHOR}),
            json!({"users": ["alice.epix"], "inner_path": "content.json"}),
        ] {
            assert!(
                registry.dispatch(&page, COMMAND, &params, 1).await.is_err(),
                "{params}"
            );
        }
        assert!(recorder.0.lock().unwrap().is_empty());
        let params = json!({"users": ["alice.epix", AUTHOR]});
        assert_eq!(
            registry
                .dispatch(&page, "userSync", &params, 2)
                .await
                .unwrap(),
            "ok"
        );
        let calls = recorder.0.lock().unwrap();
        assert_eq!(
            &*calls,
            &[(address, vec!["alice.epix".to_owned(), AUTHOR.to_owned()])]
        );
    }

    #[tokio::test]
    async fn user_sync_requires_an_active_opted_in_origin_and_refuses_rebinding() {
        let temp = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let enabled = install(&state, temp.path(), true).await;
        let ordinary = install(&state, temp.path(), false).await;
        let recorder = Arc::new(Recorder::default());
        state.set_content_syncer(recorder.clone()).await;
        let registry = CommandRegistry::with_defaults();
        let params = json!({"users": ["alice.epix"]});
        for target in [None, Some(ordinary.clone()), Some(AUTHOR.into())] {
            let page = WsSession::new(state.clone(), target);
            assert!(registry.dispatch(&page, COMMAND, &params, 1).await.is_err());
        }
        let wrapper = WsSession::new_wrapper(state.clone(), Some(ordinary));
        let rebound = json!({"address": enabled, "cmd": COMMAND, "params": params});
        let error = registry
            .dispatch(&wrapper, "as", &rebound, WRAPPER_ID_BASE)
            .await
            .unwrap_err();
        assert!(error.contains("through as"));
        let page = WsSession::new_wrapper(state.clone(), Some(enabled.clone()));
        state.config_set("ui_restrict", json!(true)).await;
        let denied = registry
            .dispatch(&page, COMMAND, &params, WRAPPER_ID_BASE)
            .await
            .unwrap_err();
        assert!(denied.contains("gateway"));
        state.config_set("ui_restrict", json!(false)).await;
        assert!(state.set_serving(&enabled, false).await);
        assert!(registry.dispatch(&page, COMMAND, &params, 1).await.is_err());
        assert!(recorder.0.lock().unwrap().is_empty());
        assert_eq!(state.xite_addresses().await.len(), 2);
    }
}
