//! A signed declaration names direct dependencies. It never authorizes a
//! download, a permission grant, or executing a dependency's own startup code.
use super::{AppState, WsCommand, WsSession};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;

pub(super) const COMMAND: &str = "xitePrerequisite";
const ROOT_LIMIT: u64 = 4 * 1024 * 1024;
const INVALID: &str = "Invalid or undeclared Xite prerequisite";

#[derive(Default)]
pub(super) struct XitePrerequisite {
    // Reject concurrent dialogs instead of queueing prompts after a dismissal.
    prompt: Mutex<()>,
}

#[derive(Deserialize, PartialEq)]
struct Dependency {
    address: String,
    title: String,
    required: bool,
}

async fn declaration(s: &WsSession, address: &str) -> Result<Dependency, String> {
    let caller = s.address()?;
    if (!s.wrapper && !s.trusted) || s.state.ui_restrict().await {
        return Err("Prerequisites require a local Xite session".into());
    }
    if !epix_crypt::is_xite_address(address) || !s.state.is_serving(caller).await {
        return Err(INVALID.into());
    }
    let bytes = s
        .state
        .edx_read_verified_signed(caller, "content.json", ROOT_LIMIT)
        .await
        .ok_or(INVALID)?;
    let root: Value = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    let owner = root["address"].as_str().ok_or(INVALID)?;
    if (epix_crypt::is_xite_address(caller) && caller != owner)
        || (caller != owner && s.state.siteblock_reason(caller).await.is_some())
        || s.state.siteblock_reason(owner).await.is_some()
        || s.state.siteblock_reason(address).await.is_some()
    {
        return Err(INVALID.into());
    }
    declared(&root, owner, address)
}

// The publisher's label appears in a native consent prompt. Keep it on
// one line and reject bidirectional overrides that could disguise the text.
fn valid_title(title: &str) -> bool {
    !title.trim().is_empty()
        && title.len() <= 100
        && !title.chars().any(|c| {
            c.is_control()
                || matches!(c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' |
                    '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
}

fn declared(root: &Value, owner: &str, address: &str) -> Result<Dependency, String> {
    let entries = root["prerequisites"]
        .as_array()
        .filter(|v| v.len() <= 8)
        .ok_or(INVALID)?;
    let mut seen = std::collections::HashSet::new();
    let mut found = None;
    for entry in entries {
        let dep = Dependency::deserialize(entry).map_err(|_| INVALID)?;
        if !epix_crypt::is_xite_address(&dep.address)
            || dep.address.bytes().any(|c| c.is_ascii_uppercase())
            || dep.address == owner
            || !seen.insert(dep.address.clone())
            || !valid_title(&dep.title)
        {
            return Err(INVALID.into());
        }
        if dep.address == address {
            found = Some(dep);
        }
    }
    found.ok_or_else(|| INVALID.into())
}

async fn status(state: &AppState, address: &str) -> Result<&'static str, String> {
    if let Some((key, _)) = state.live_registration(address).await {
        if key != address && state.siteblock_reason(&key).await.is_some() {
            return Err(INVALID.into());
        }
        // Avoid walking the whole file tree on each progress poll.
        if state.is_cloning(address) || !state.xite_core_complete(address).await {
            return Ok("downloading");
        }
        // Core presence alone can include editable local copies. An installed
        // prerequisite needs an accepted signed manifest at this address.
        let root = state
            .edx_read_verified_signed(&key, "content.json", ROOT_LIMIT)
            .await;
        return root
            .map(|_| "ready")
            .ok_or_else(|| "Unverified prerequisite".into());
    }
    if state.has_any_alias(address).await {
        return Err("Prerequisite is paused or unavailable".into());
    }
    if state.clone_attempt_running(address) {
        return Ok("downloading");
    }
    Ok("missing")
}

// A foreign Xite's siteInfo includes identities and settings. Only expose
// known download counters and public state codes, never peer or file details.
async fn clone_progress(state: &AppState, address: &str) -> Value {
    let info = state.xite_info(address).await;
    let progress = &info["clone_status"];
    let Some(stage) = progress["state"].as_str() else {
        return Value::Null;
    };
    let reason = progress["reason"].as_str().filter(|reason| {
        matches!(
            *reason,
            "no_peers"
                | "files_unavailable"
                | "content_unverified"
                | "offline_policy"
                | "tor_bootstrapping"
                | "private_bootstrapping"
                | "private_unavailable"
        )
    });
    json!({
        "state": stage,
        "reason": reason,
        "attempt": progress["attempt"].as_u64(),
        "next_retry_at": progress["next_retry_at"].as_i64(),
        "peers": progress["peers"].as_u64(),
        "started_task_num": info["started_task_num"].as_u64(),
        "tasks": info["tasks"].as_u64(),
        "bad_files": info["bad_files"].as_u64(),
        "peers_serving": info["peers_serving"].as_u64()
    })
}

async fn reply(s: &WsSession, dep: &Dependency, status: &str) -> Value {
    let progress = if status == "downloading" {
        clone_progress(&s.state, &dep.address).await
    } else {
        Value::Null
    };
    let result = json!({
        "address": dep.address, "title": dep.title, "required": dep.required,
        "status": status, "clone_status": progress
    });
    // The wrapper can trust this connection-scoped event without matching
    // responses to request IDs chosen by the caller's iframe.
    if s.wrapper {
        s.state.push_event_routed(
            "setPrerequisite",
            result.clone(),
            None,
            None,
            None,
            Some(s.id),
        );
    }
    result
}

#[async_trait]
impl WsCommand for XitePrerequisite {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, s: &WsSession, params: &Value) -> Result<Value, String> {
        let address = params["address"].as_str().ok_or(INVALID)?;
        let download = match params.get("download") {
            None => false,
            Some(value) => value.as_bool().ok_or(INVALID)?,
        };
        let dep = declaration(s, address).await?;
        let current = status(&s.state, address).await?;
        if !download || current != "missing" {
            return Ok(reply(s, &dep, current).await);
        }
        if !s.wrapper || s.state.no_new_xites().await {
            return Err(
                "Downloading a prerequisite requires a local wrapper with new Xites enabled".into(),
            );
        }
        let _guard = self
            .prompt
            .try_lock()
            .map_err(|_| "Another prerequisite request is pending")?;
        let kind = if dep.required { "required" } else { "optional" };
        let body = format!(
            "Download the {kind} Xite <bdi>{}</bdi> (<code>{address}</code>)? \
             This adds it to your node and may seed its files to peers.",
            crate::state::html_escape(&dep.title)
        );
        if !s
            .state
            .confirm_to(Some(s.id), s.address()?, &body, "Download")
            .await
        {
            return Ok(reply(s, &dep, "declined").await);
        }
        // The Xite, block list and local settings can all change mid-dialog.
        if declaration(s, address).await? != dep || s.state.no_new_xites().await {
            return Err("The prerequisite or installation policy changed".into());
        }
        let current = status(&s.state, address).await?;
        if current != "missing" {
            return Ok(reply(s, &dep, current).await);
        }
        // The normal resolver registers the Xite before its core files finish.
        // Later read-only checks report the detached clone's actual progress.
        reply(s, &dep, "downloading").await;
        if !s.state.ensure_xite(address).await {
            reply(s, &dep, "error").await;
            return Err("Could not start the prerequisite download".into());
        }
        match status(&s.state, address).await {
            Ok(current) => Ok(reply(s, &dep, current).await),
            Err(error) => {
                reply(s, &dep, "error").await;
                Err(error)
            }
        }
    }
}
