//! Notification consent stays on this device and is independent of a xite's
//! subscription queries. Only the bound wrapper can ask for a change.
use super::{html_escape, AppState};
use crate::{
    command::{WsCommand, WsSession},
    config_schema::mobile_sync_minutes,
};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

const FILE: &str = "private/mobile-notifications.json";
pub(super) type Preferences = BTreeMap<String, bool>;

pub(super) fn load(root: Option<&Path>) -> Preferences {
    root.and_then(|root| std::fs::read(root.join(FILE)).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

impl AppState {
    /// Update just this registration. Serialize the entire read-modify-write,
    /// and publish the new preference only after durable replacement succeeds.
    pub async fn set_mobile_notifications(
        &self,
        address: &str,
        enabled: bool,
    ) -> Result<(), String> {
        if address.is_empty() {
            return Err("Missing xite address".into());
        }
        // The worker owns the lock through both durable replacement and
        // publication, even if the caller disconnects during the write.
        let state = self.owned_state();
        let address = address.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut current = state.mobile_notifications.blocking_write();
            if current.get(&address).copied().unwrap_or(false) == enabled {
                return Ok(());
            }
            let mut next = current.clone();
            if enabled {
                next.insert(address, true);
            } else {
                next.remove(&address);
            }
            if let Some(root) = &state.data_root {
                let path = root.join(FILE);
                let bytes = serde_json::to_vec(&next).map_err(|e| e.to_string())?;
                Self::write_durable_private_file(&path, &bytes)?;
            }
            *current = next;
            Ok(())
        })
        .await
        .map_err(|error| error.to_string())?
    }

    async fn mobile_notification_consent(&self, address: &str) -> bool {
        self.mobile_notifications.read().await.get(address) == Some(&true)
    }

    /// Explicit opt-in plus both mute switches. Mutes never erase consent.
    pub async fn mobile_notifications_enabled(&self, address: &str) -> bool {
        if !self.mobile_notification_consent(address).await {
            return false;
        }
        let config = self.config.read().await;
        !muted(&config, address)
    }

    pub async fn mobile_notification_xites(&self) -> Vec<String> {
        let preferences = self.mobile_notifications.read().await;
        let config = self.config.read().await;
        preferences
            .iter()
            .filter(|(address, enabled)| **enabled && !muted(&config, address))
            .map(|(address, _)| address.clone())
            .collect()
    }
}

fn muted(config: &serde_json::Map<String, Value>, address: &str) -> bool {
    let on = |value: &Value| {
        value.as_bool() == Some(true) || matches!(value.as_str(), Some("true" | "on" | "1"))
    };
    config.get("notification_muted").is_some_and(on)
        || config
            .get("notification_site_muted")
            .and_then(|m| m.get(address))
            .is_some_and(on)
}

pub(crate) enum MobileNotificationCommand {
    Status,
    Set,
}

#[async_trait]
impl WsCommand for MobileNotificationCommand {
    fn name(&self) -> &'static str {
        match self {
            Self::Status => "mobileNotificationStatus",
            Self::Set => "mobileNotificationSet",
        }
    }

    async fn handle(&self, session: &WsSession, params: &Value) -> Result<Value, String> {
        self.run(
            session,
            params,
            cfg!(any(target_os = "android", target_os = "ios")),
        )
        .await
    }
}

impl MobileNotificationCommand {
    async fn run(
        &self,
        session: &WsSession,
        params: &Value,
        mobile: bool,
    ) -> Result<Value, String> {
        let state = &session.state;
        let address = session.address()?;
        if !session.wrapper || state.ui_restrict().await {
            return Err("Mobile notification preferences require a local xite wrapper".into());
        }
        match self {
            Self::Status if !params.as_array().is_some_and(Vec::is_empty) => {
                return Err("mobileNotificationStatus takes no parameters".into());
            }
            Self::Status => {}
            Self::Set => {
                let enabled = params
                    .as_object()
                    .filter(|o| o.len() == 1)
                    .and_then(|o| o.get("enabled")?.as_bool())
                    .ok_or("mobileNotificationSet requires only a boolean enabled field")?;
                if mobile {
                    change_consent(session, address, enabled).await?;
                }
            }
        }
        let interval = state
            .config_get("mobile_sync_interval_minutes")
            .await
            .as_ref()
            .and_then(mobile_sync_minutes)
            .unwrap_or(0);
        Ok(json!({
            "supported": mobile,
            "enabled": mobile && state.mobile_notification_consent(address).await,
            "interval_minutes": interval,
        }))
    }
}

async fn change_consent(session: &WsSession, address: &str, enabled: bool) -> Result<(), String> {
    let state = &session.state;
    if enabled && !state.mobile_notification_consent(address).await {
        // Never fan a consent dialog out to other tabs or merger xites.
        let body = format!(
            "Allow <b>{}</b> to send notifications on this device during background sync?",
            html_escape(address)
        );
        if !state
            .confirm_to(Some(session.id), address, &body, "Allow")
            .await
        {
            return Ok(());
        }
        if state.ui_restrict().await {
            return Err("Mobile notifications are disabled on this gateway".into());
        }
    }
    state.set_mobile_notifications(address, enabled).await
}

#[cfg(test)]
mod tests;
