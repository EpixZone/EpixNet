//! Delegation is scoped to one wrapper, master identity and owned, merged Xite.
//! No persistent profile permission or generic cross-Xite command is granted.
use super::{protocol, AppState, Keys, LocalProfileCommand, Operation, WsCommand, WsSession};
use crate::{command::validate_grantable_permission, state::html_escape};
use async_trait::async_trait;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "mergerProfile";
pub(crate) const UNAVAILABLE: &str = "An active owned merged Xite and a local wrapper are required";
const DENIED: &str = "Request approval for this merged Xite first";
const INVALID: &str = "Invalid mergerProfile parameters";

pub(crate) struct MergerProfile;

#[derive(Clone, PartialEq)]
pub(crate) struct Approval {
    caller: String,
    address: String,
    key: String,
    user_id: String,
    permission: String,
    selected: Option<(String, String)>,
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
            || state.local_profile_canonical(caller).await? != caller
            || state.local_profile_canonical(address).await? != address
        {
            return Err(UNAVAILABLE.into());
        }
        let (user_id, selected) = {
            let user = state.user.read().await;
            if user.xite_privatekey(address).is_none() {
                return Err(UNAVAILABLE.into());
            }
            let selected = user
                .identity_for(caller)
                .map(|id| (id.xid(), id.auth_address.clone()));
            (user.master_address.clone(), selected)
        };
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
            selected,
            permission,
            caller_generation: manager.membership_generation,
            caller_epoch: state.db_source_epoch(caller),
            target_generation: target.membership_generation,
        })
    }

    pub(super) async fn check(&self, state: &AppState, id: u64) -> Result<(), String> {
        if Self::snapshot(state, id, &self.caller, &self.address, &self.key).await? != *self {
            return Err(DENIED.into());
        }
        Ok(())
    }

    fn question(&self) -> String {
        let publication = self.selected.as_ref().map_or_else(String::new, |(name, _)| {
            format!(
                "It can create or update your public profile and link <bdi>{}</bdi> to its history.<br>",
                html_escape(name)
            )
        });
        format!(
            concat!(
                "<strong>Allow public profile access for this session?</strong><br>",
                "<bdi>{}</bdi> can read public profiles and messages, ",
                "and publish messages as you on <bdi>{}</bdi>.<br>{}",
                "It can also read the local setting <bdi>{}</bdi> and create it if missing. ",
                "Only allow this if you trust this Xite with that setting."
            ),
            html_escape(&self.caller),
            html_escape(&self.address),
            publication,
            html_escape(&self.key)
        )
    }

    fn check_user(&self, user: &epix_user::User) -> Result<(), String> {
        let selected = user
            .identity_for(&self.caller)
            .map(|id| (id.xid(), id.auth_address.clone()));
        if user.master_address != self.user_id
            || user.xite_privatekey(&self.address).is_none()
            || self.selected != selected
        {
            return Err(DENIED.into());
        }
        Ok(())
    }

    async fn setting(&self, state: &AppState, value: Option<&Value>) -> Result<Value, String> {
        let key = self.key.as_str();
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
impl WsCommand for MergerProfile {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, session: &WsSession, request: &Value) -> Result<Value, String> {
        if !session.wrapper || session.admin || session.trusted {
            return Err(UNAVAILABLE.into());
        }
        fields(request, &["address", "action", "params"])?;
        if serde_json::to_vec(request).map_err(|_| INVALID)?.len() > protocol::MAX_RECORD {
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
            "localProfileList" => &[],
            "localProfileUseXid" => &["xid"],
            "localProfilePublicPost" => &["room", "text"],
            _ => return Err(INVALID.into()),
        };
        fields(params, required)?;

        // Serialize only this connection while asking. Do not hold the node's
        // identity or permission lock while the user considers the prompt.
        let mut slot = session.merger_profile.lock().await;
        let key = if params.get("key").is_some() {
            setting_key(params)?
        } else {
            &slot.as_ref().ok_or(DENIED)?.key
        };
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
            approval.check(state, session.id).await?;
            *slot = Some(approval);
            return Ok(json!({"granted":true}));
        }
        if !granted {
            return Err(DENIED.into());
        }

        let guard = state.local_profile_lock.clone().lock_owned().await;
        approval.check(state, session.id).await?;
        let command = match action {
            "getSetting" | "createSetting" => {
                return approval.setting(state, params.get("value")).await
            }
            "localProfileList" => LocalProfileCommand::List,
            "localProfileUseXid" => LocalProfileCommand::UseXid,
            "localProfilePublicPost" => LocalProfileCommand::PublicPost,
            _ => return Err(INVALID.into()),
        };
        let (keys, identity) = {
            let user = state.user.read().await;
            approval.check_user(&user)?;
            let identity = user.identity_for(caller);
            (
                Keys::from_seed(&user.master_seed, address)?,
                identity.cloned(),
            )
        };
        let operation = Operation {
            state: state.clone(),
            address: address.to_string(),
            params: params.clone(),
            keys,
            user_id: approval.user_id.clone(),
            identity,
            origin: session.id,
            delegated: Some(approval),
            guard,
        };
        tokio::spawn(async move { command.execute(operation).await })
            .await
            .map_err(|_| "Local profile operation failed".to_string())?
    }
}
