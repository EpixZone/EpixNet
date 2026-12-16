//! Conversations of apps other than mail that the move from an earlier
//! release set aside in `private/channels/unclaimed.db`. No page reads that
//! file. The operator can see how many conversations each app left there and
//! delete the file, from the Config page or with these commands.

use async_trait::async_trait;
use epix_channel::UnclaimedApp;
use epix_ui::state::AppState;
use epix_ui::{WsCommand, WsSession};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

/// These commands are for the operator: a trusted session, or a xite the
/// user gave ADMIN. The pages of a channel xite are refused, because the file
/// holds what other apps received.
async fn operator_ok(s: &WsSession) -> Result<(), String> {
    if s.trusted {
        return Ok(());
    }
    if s.state.ui_restrict().await {
        return Err("Channels are unavailable on public gateways".to_string());
    }
    let xite = s
        .address()
        .map_err(|_| "channels: no xite bound".to_string())?;
    if s.state
        .xite_permissions(xite)
        .await
        .iter()
        .any(|p| p == "ADMIN")
    {
        return Ok(());
    }
    Err("this command needs the ADMIN permission".to_string())
}

fn private_folder(state: &AppState) -> Option<PathBuf> {
    state.data_root_path().map(|root| root.join("private"))
}

/// What was set aside on this node, per app. Empty when the node keeps no
/// files, when nothing was set aside and when the file cannot be read.
pub(crate) async fn set_aside(state: &Arc<AppState>) -> Vec<UnclaimedApp> {
    let Some(private) = private_folder(state) else {
        return Vec::new();
    };
    tokio::task::spawn_blocking(move || epix_channel::unclaimed_apps(&private))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// What was set aside for an identity goes when the node no longer has the
/// identity, like its mail and its keys. The file is in the node's private
/// folder and not in any channel's, so it is cleaned here.
pub(crate) fn forget_identity(state: &AppState, auth_address: &str) {
    let Some(private) = private_folder(state) else {
        return;
    };
    let _ = epix_channel::forget_unclaimed_identity(&private, auth_address);
}

/// `channelUnclaimed()` - the conversations of other apps that the move from
/// an earlier release set aside: `{apps: [{app, threads, messages}]}`.
pub struct ChannelUnclaimed;
#[async_trait]
impl WsCommand for ChannelUnclaimed {
    fn name(&self) -> &'static str {
        "channelUnclaimed"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        operator_ok(s).await?;
        let Some(private) = private_folder(&s.state) else {
            return Ok(json!({ "apps": [] }));
        };
        let apps = tokio::task::spawn_blocking(move || epix_channel::unclaimed_apps(&private))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let apps: Vec<Value> = apps
            .iter()
            .map(|a| json!({ "app": a.app, "threads": a.threads, "messages": a.messages }))
            .collect();
        Ok(json!({ "apps": apps }))
    }
}

/// `channelUnclaimedDelete()` - delete the set-aside conversations for good:
/// `{deleted}` says whether there were any.
pub struct ChannelUnclaimedDelete;
#[async_trait]
impl WsCommand for ChannelUnclaimedDelete {
    fn name(&self) -> &'static str {
        "channelUnclaimedDelete"
    }
    async fn handle(&self, s: &WsSession, _p: &Value) -> Result<Value, String> {
        operator_ok(s).await?;
        let Some(private) = private_folder(&s.state) else {
            return Ok(json!({ "deleted": false }));
        };
        let deleted = tokio::task::spawn_blocking(move || epix_channel::delete_unclaimed(&private))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        Ok(json!({ "deleted": deleted }))
    }
}

/// Add to an identity's channel status on the Config page what is true of
/// the node and not of one identity: why the channel's pool is not carried
/// (`refusal`), and what was set aside, with a button that deletes it.
pub(crate) fn add_node_notes(status: &mut Value, refusal: Option<&str>, apps: &[UnclaimedApp]) {
    let mut notes: Vec<String> = Vec::new();
    if let Some(why) = refusal {
        notes.push(why.to_string());
    }
    if !apps.is_empty() {
        let threads: i64 = apps.iter().map(|a| a.threads).sum();
        let per_app: Vec<String> = apps
            .iter()
            .map(|a| format!("{}: {}", a.app, a.threads))
            .collect();
        notes.push(format!(
            "{threads} conversation{} of other apps ({}) from an earlier release {} set aside, and no page can open {}",
            if threads == 1 { "" } else { "s" },
            per_app.join(", "),
            if threads == 1 { "is" } else { "are" },
            if threads == 1 { "it" } else { "them" },
        ));
        if let Some(actions) = status["actions"].as_array_mut() {
            actions.push(json!({
                "cmd": "channelUnclaimedDelete",
                "params": [],
                "label": "Delete the set-aside conversations",
            }));
        }
    }
    if notes.is_empty() {
        return;
    }
    let detail = status["detail"].as_str().unwrap_or_default();
    let mut parts: Vec<&str> = Vec::new();
    if !detail.is_empty() {
        parts.push(detail);
    }
    parts.extend(notes.iter().map(String::as_str));
    status["detail"] = Value::String(parts.join(". "));
}

#[cfg(test)]
mod tests {
    use super::{add_node_notes, ChannelUnclaimed, ChannelUnclaimedDelete};
    use epix_channel::UnclaimedApp;
    use epix_ui::state::{AppState, XiteEntry};
    use epix_ui::{WsCommand, WsSession};
    use epix_xite::XiteStorage;
    use serde_json::json;

    #[tokio::test]
    async fn only_the_operator_sees_and_deletes_what_was_set_aside() {
        let home = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("unclaimed", home.path());
        let folder = home.path().join("private").join("channels");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("unclaimed.db");

        let operator = WsSession::new_trusted(state.clone(), None);
        // Epix Mail's own pages read mail, and never what other apps received.
        let mail = WsSession::new(state.clone(), Some(crate::channel::mail_xite().to_string()));
        let admin_xite = "1Dashboard";
        state
            .add_xite(
                admin_xite,
                XiteEntry {
                    storage: XiteStorage::new(home.path().join("data")),
                    content: None,
                },
            )
            .await;
        let dashboard = WsSession::new(state.clone(), Some(admin_xite.into()));

        // Nothing was set aside on this node.
        assert_eq!(
            ChannelUnclaimed
                .handle(&operator, &json!([]))
                .await
                .unwrap(),
            json!({ "apps": [] })
        );
        assert!(ChannelUnclaimed.handle(&mail, &json!([])).await.is_err());
        assert!(
            ChannelUnclaimed
                .handle(&dashboard, &json!([]))
                .await
                .is_err(),
            "a xite without ADMIN is refused"
        );
        state.add_permission(admin_xite, "ADMIN").await;
        assert!(ChannelUnclaimed
            .handle(&dashboard, &json!([]))
            .await
            .is_ok());

        // A page cannot delete the file; the operator can.
        std::fs::write(&file, b"set aside").unwrap();
        assert!(ChannelUnclaimedDelete
            .handle(&mail, &json!([]))
            .await
            .is_err());
        assert!(file.exists());
        assert_eq!(
            ChannelUnclaimedDelete
                .handle(&operator, &json!([]))
                .await
                .unwrap(),
            json!({ "deleted": true })
        );
        assert!(!file.exists());
        assert_eq!(
            ChannelUnclaimedDelete
                .handle(&operator, &json!([]))
                .await
                .unwrap(),
            json!({ "deleted": false })
        );
    }

    #[test]
    fn the_config_page_says_what_is_true_of_the_node() {
        let published = json!({
            "state": "published",
            "detail": "data/users/alice.epix/data.json, 2 peers",
            "actions": [{ "cmd": "channelIdentitySetEnabled" }],
        });
        // Nothing to add: the status is as it was.
        let mut status = published.clone();
        add_node_notes(&mut status, None, &[]);
        assert_eq!(status, published);

        let refusal = "this node does not carry the pool of epix1mail: pow_bits 4 is below 16";
        let apps = [
            UnclaimedApp {
                app: "forum".into(),
                threads: 2,
                messages: 5,
            },
            UnclaimedApp {
                app: "talk".into(),
                threads: 1,
                messages: 2,
            },
        ];
        add_node_notes(&mut status, Some(refusal), &apps);
        let detail = status["detail"].as_str().unwrap();
        assert!(
            detail.starts_with("data/users/alice.epix/data.json, 2 peers"),
            "{detail}"
        );
        assert!(detail.contains(refusal), "{detail}");
        assert!(
            detail.contains("3 conversations of other apps (forum: 2, talk: 1)"),
            "{detail}"
        );
        let actions = status["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[1]["cmd"], "channelUnclaimedDelete");
        assert_eq!(actions[1]["params"], json!([]));

        // One conversation is not "conversations".
        let mut status = published.clone();
        add_node_notes(&mut status, None, &apps[1..]);
        let detail = status["detail"].as_str().unwrap();
        assert!(
            detail.contains("1 conversation of other apps (talk: 1)"),
            "{detail}"
        );
    }
}
