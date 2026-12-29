//! Consent for one local setting on an owned merged Xite. The selected
//! signing address is part of both the grant and the stored setting name.
use super::{html_escape, AppState};
use crate::command::{validate_grantable_permission, WsCommand, WsSession};
use async_trait::async_trait;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "mergerSetting";
pub(crate) const UNAVAILABLE: &str = "An active owned merged Xite and a local wrapper are required";
const DENIED: &str = "Request approval for this merged Xite first";
const INVALID: &str = "Invalid mergerSetting parameters";

const MAX_REQUEST: usize = 64 * 1024;
const MAX_ROOT: u64 = 16 * 1024 * 1024;

pub(crate) struct MergerSetting;

#[derive(Clone, PartialEq)]
pub(crate) struct Approval {
    caller: String,
    address: String,
    key: String,
    user_id: String,
    permission: String,
    xid: String,
    signer: String,
    caller_generation: u64,
    caller_epoch: u64,
    target_generation: u64,
}

impl Approval {
    async fn snapshot(
        state: &AppState,
        id: u64,
        caller: &str,
        address: &str,
        key: &str,
    ) -> Result<Self, String> {
        if address == caller
            || !epix_crypt::is_xite_address(address)
            || !epix_crypt::is_xite_address(caller)
            || state.ui_restrict().await
            || !state.ui_is_loopback().await
            || state.conn_xite(id).as_deref() != Some(caller)
            || state.siteblock_reason(caller).await.is_some()
            || state.siteblock_reason(address).await.is_some()
        {
            return Err(UNAVAILABLE.into());
        }
        let (user_id, xid, signer) = {
            let user = state.user.read().await;
            if user.xite_privatekey(address).is_none() {
                return Err(UNAVAILABLE.into());
            }
            let id = user.identity_for(caller).ok_or("Select a linked xID")?;
            if !epix_content::xid::valid_name(&id.xid())
                || !epix_crypt::is_valid_address(&id.auth_address)
            {
                return Err(UNAVAILABLE.into());
            }
            (
                user.master_address.clone(),
                id.xid(),
                id.auth_address.clone(),
            )
        };
        // The live registry must agree with both signed roots on disk.
        for name in [caller, address] {
            state
                .edx_read_verified_signed(name, "content.json", MAX_ROOT)
                .await
                .ok_or(UNAVAILABLE)?;
        }
        let xites = state.xites.read().await;
        let manager = xites.get(caller).ok_or(UNAVAILABLE)?;
        let target = xites.get(address).ok_or(UNAVAILABLE)?;
        let roots = state
            .verified_manifest_contents
            .read()
            .map_err(|_| UNAVAILABLE)?;
        for (name, xite) in [(caller, manager), (address, target)] {
            let root = roots
                .get(name)
                .and_then(|m| m.get("content.json"))
                .ok_or(UNAVAILABLE)?;
            if !xite.settings.serving
                || xite.registered_address.as_deref() != Some(name)
                || root["address"] != name
                || xite.content.as_ref() != Some(root)
            {
                return Err(UNAVAILABLE.into());
            }
        }
        let kind = target
            .content
            .as_ref()
            .and_then(|c| c["merged_type"].as_str())
            .ok_or(UNAVAILABLE)?;
        let permission = format!("Merger:{kind}");
        if !target.settings.own
            || validate_grantable_permission(&permission).is_err()
            || !manager.settings.permissions.contains(&permission)
            || manager.settings.permissions.iter().any(|p| p == "ADMIN")
        {
            return Err(UNAVAILABLE.into());
        }
        Ok(Self {
            caller: caller.to_string(),
            address: address.to_string(),
            key: key.to_string(),
            user_id,
            xid,
            signer,
            permission,
            caller_generation: manager.membership_generation,
            caller_epoch: state.db_source_epoch(caller),
            target_generation: target.membership_generation,
        })
    }

    fn question(&self) -> String {
        format!(
            concat!(
                "<strong>Allow access to one local setting for this session?</strong><br>",
                "<bdi>{}</bdi> can read <bdi>{}</bdi> for <bdi>{}</bdi> on <bdi>{}</bdi> ",
                "and create it if missing."
            ),
            html_escape(&self.caller),
            html_escape(&self.key),
            html_escape(&self.xid),
            html_escape(&self.address),
        )
    }

    fn check_user(&self, user: &epix_user::User) -> Result<(), String> {
        let selected = user.identity_for(&self.caller).ok_or(DENIED)?;
        if user.master_address != self.user_id
            || user.xite_privatekey(&self.address).is_none()
            || selected.auth_address != self.signer
            || selected.xid() != self.xid
        {
            return Err(DENIED.into());
        }
        Ok(())
    }

    async fn setting(&self, state: &AppState, value: Option<&Value>) -> Result<Value, String> {
        let full_key = format!("{}-{}", self.key, self.signer);
        let key = full_key.as_str();
        let Some(value) = value else {
            let user = state.user.read().await;
            self.check_user(&user)?;
            return Ok(json!({"value": user.xite_settings(&self.address)[key]}));
        };
        state
            .change_sidebar_user(|user| {
                self.check_user(user)?;
                let mut settings = user.xite_settings(&self.address);
                if settings.get(key).is_some() {
                    return Err("This setting already exists".into());
                }
                settings[key] = value.clone();
                user.set_xite_settings(&self.address, settings)?;
                Ok(json!("ok"))
            })
            .await
    }
}

fn fields(params: &Value, names: &[&str]) -> Result<(), String> {
    let object = params.as_object().ok_or(INVALID)?;
    if names.len() != object.len() || !names.iter().all(|name| object.contains_key(*name)) {
        return Err(INVALID.into());
    }
    Ok(())
}

fn setting_key(params: &Value) -> Result<&str, String> {
    let key = params["key"].as_str().ok_or(INVALID)?;
    if key.len() > 64
        || !key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        || matches!(key, "constructor" | "prototype")
    {
        return Err(INVALID.into());
    }
    Ok(key)
}

#[async_trait]
impl WsCommand for MergerSetting {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, session: &WsSession, request: &Value) -> Result<Value, String> {
        if !session.wrapper || session.admin || session.trusted {
            return Err(UNAVAILABLE.into());
        }
        fields(request, &["address", "action", "params"])?;
        if serde_json::to_vec(request).map_err(|_| INVALID)?.len() > MAX_REQUEST {
            return Err(INVALID.into());
        }
        let state = &session.state;
        let caller = session.address()?;
        let address = request["address"].as_str().ok_or(INVALID)?;
        let action = request["action"].as_str().ok_or(INVALID)?;
        let params = &request["params"];
        let required: &[&str] = match action {
            "status" | "request" | "getSetting" => &["key"],
            "createSetting" if !params["value"].is_null() => &["key", "value"],
            _ => return Err(INVALID.into()),
        };
        fields(params, required)?;

        // Serialize only this connection while asking. Do not hold the node's
        // identity or permission lock while the user considers the prompt.
        let mut slot = session.merger_setting.lock().await;
        let key = setting_key(params)?;
        let approval = Approval::snapshot(state, session.id, caller, address, key).await?;
        let granted = slot.as_ref() == Some(&approval);
        if action == "status" || (action == "request" && granted) {
            return Ok(json!({"granted":granted}));
        }
        if action == "request" {
            if !state
                .confirm_to(
                    Some(session.id),
                    caller,
                    &approval.question(),
                    "Allow for this session",
                )
                .await
            {
                return Ok(json!({"granted":false}));
            }
            if Approval::snapshot(state, session.id, caller, address, key).await? != approval {
                return Err(DENIED.into());
            }
            *slot = Some(approval);
            return Ok(json!({"granted":true}));
        }
        if !granted {
            return Err(DENIED.into());
        }

        // Serialize with permission changes only for the local access. A
        // revoke and re-grant cannot resurrect an earlier session approval.
        let _metadata = state.metadata_persistence_lock.lock().await;
        if state.db_source_epoch(caller) != approval.caller_epoch {
            return Err(DENIED.into());
        }
        approval.setting(state, params.get("value")).await
    }
}
