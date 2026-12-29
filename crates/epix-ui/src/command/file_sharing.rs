//! A file read grant lets a page ask about the signed files it can read.
//! Only the node's own confirmation can change the local seeding preference.
use super::{cors_route, WsCommand, WsSession};
use crate::state::{html_escape, FileSharing};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashSet;
use tokio::sync::Mutex;

pub(super) const COMMANDS: [&str; 2] = ["fileSharing", "fileSetSharing"];
const INVALID: &str = "Choose 1 to 256 distinct signed files from one Xite";
const UNAVAILABLE: &str = "File sharing unavailable for this selection";
const SESSION: &str = "File sharing requires a local Xite session";

pub(super) enum SharingCommand {
    Get,
    Set(Mutex<()>),
}

pub(super) struct Selection {
    pub(super) address: String,
    pub(super) paths: Vec<String>,
    admin_route: bool,
}

fn safe_label(text: &str) -> bool {
    !text.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' |
                '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

impl Selection {
    // Parse exactly one route. Never expand a directory, a glob, or a merger.
    fn parse(caller: &str, params: &Value) -> Result<Self, String> {
        let values = params["inner_paths"]
            .as_array()
            .filter(|values| (1..=256).contains(&values.len()))
            .ok_or(INVALID)?;
        let paths = values
            .iter()
            .map(|v| v.as_str().ok_or(INVALID))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_paths(caller, params.get("address"), &paths)
    }

    // Callers that can only use their own files or a Cors read grant
    // always pass None for the dashboard route.
    pub(super) fn from_paths(
        caller: &str,
        dashboard: Option<&Value>,
        values: &[&str],
    ) -> Result<Self, String> {
        let first = *values.first().ok_or(INVALID)?;
        let (address, prefix, admin_route) = match (dashboard, cors_route(first)) {
            (Some(Value::String(address)), None) => (address.as_str(), String::new(), true),
            (Some(_), _) => return Err(INVALID.into()),
            (None, Some(address)) => (address, format!("cors-{address}/"), false),
            (None, None) => (caller, String::new(), false),
        };
        if !epix_crypt::is_xite_address(address) || address.bytes().any(|c| c.is_ascii_uppercase())
        {
            return Err(INVALID.into());
        }
        let mut seen = HashSet::new();
        let mut paths = Vec::with_capacity(values.len());
        for value in values {
            let path = value.strip_prefix(&prefix).ok_or(INVALID)?;
            if path.len() > 4096
                || path.starts_with("cors-")
                || path.starts_with("merged-")
                || !epix_content::verify::is_valid_relative_path(path)
                || !safe_label(path)
                || !seen.insert(path)
            {
                return Err(INVALID.into());
            }
            paths.push(path.to_owned());
        }
        Ok(Self {
            address: address.to_owned(),
            paths,
            admin_route,
        })
    }

    async fn snapshot(&self, s: &WsSession, write: bool) -> Result<FileSharing, String> {
        let caller = s.address()?;
        if s.state.ui_restrict().await
            || (write && !s.wrapper)
            || (!s.trusted
                && (!s.wrapper
                    || !s.state.ui_is_loopback().await
                    || s.state.conn_xite(s.id).as_deref() != Some(caller)))
        {
            return Err(SESSION.into());
        }
        if !safe_label(caller)
            || !s.state.is_serving(caller).await
            || s.state.siteblock_reason(caller).await.is_some()
            || s.state.siteblock_reason(&self.address).await.is_some()
        {
            return Err(UNAVAILABLE.into());
        }
        // Resolve only installed, verified declarations. The state layer checks
        // ADMIN or Cors against the caller's registration while resolving the target.
        s.state
            .file_sharing(caller, &self.address, &self.paths, self.admin_route)
            .await
            .map_err(|_| UNAVAILABLE.into())
    }

    pub(super) fn file_list(&self) -> String {
        // Show the complete range only when every numbered chunk is present.
        // A request that sneaks in a different path gets an explicit list.
        if self.paths.len() > 1 {
            if let Some(prefix) = self.paths[0].strip_suffix("/0.bin") {
                if self
                    .paths
                    .iter()
                    .enumerate()
                    .all(|(i, p)| *p == format!("{prefix}/{i}.bin"))
                {
                    return format!(
                        "<bdi><code>{}/</code></bdi> (0.bin through {}.bin)",
                        html_escape(prefix),
                        self.paths.len() - 1
                    );
                }
            }
        }
        let files = self
            .paths
            .iter()
            .map(|p| format!("<bdi><code>{}</code></bdi>", html_escape(p)))
            .collect::<Vec<_>>()
            .join("<br>");
        format!("<span style=\"display:block;max-height:8em;overflow:auto;overflow-wrap:anywhere\">{files}</span>")
    }

    fn question(&self, caller: &str, sharing: bool) -> String {
        let action = if sharing {
            "Share with peers"
        } else {
            "Stop sharing with peers"
        };
        let count = self.paths.len();
        let noun = if count == 1 { "file" } else { "files" };
        format!(
            "<strong>{action}?</strong> <bdi>{}</bdi> requests a change for {count} {noun} \
             from <bdi>{}</bdi>.<br>{}<br>\
             This affects identical copies on this node across Xites and can affect \
             packages containing these files. Your local files stay on this device.",
            html_escape(caller),
            html_escape(&self.address),
            self.file_list()
        )
    }
}

fn result(state: &FileSharing) -> Value {
    json!({"sharing":state.sharing, "serving":state.serving, "mixed":state.mixed})
}

#[async_trait]
impl WsCommand for SharingCommand {
    fn name(&self) -> &'static str {
        match self {
            Self::Get => COMMANDS[0],
            Self::Set(_) => COMMANDS[1],
        }
    }

    async fn handle(&self, s: &WsSession, params: &Value) -> Result<Value, String> {
        let selection = Selection::parse(s.address()?, params)?;
        let Self::Set(prompt) = self else {
            return Ok(result(&selection.snapshot(s, false).await?));
        };
        let sharing = params["sharing"]
            .as_bool()
            .ok_or("Expected a boolean sharing value")?;
        let _guard = prompt
            .try_lock()
            .map_err(|_| "Another file sharing request is pending")?;
        let before = selection.snapshot(s, true).await?;
        if !before.mixed && before.sharing == sharing {
            return Ok(result(&before));
        }
        let caller = s.address()?;
        let body = selection.question(caller, sharing);
        let button = if sharing { "Share" } else { "Stop sharing" };
        if !s.state.confirm_to(Some(s.id), caller, &body, button).await {
            let mut response = result(&before);
            response["declined"] = json!(true);
            return Ok(response);
        }

        // A wrapper, grant, registration or file revision can change while the
        // dialog is open. Consent applies only to the original selection.
        if selection.snapshot(s, true).await? != before {
            return Err("The file selection changed. Please try again.".into());
        }
        let after = s
            .state
            .set_file_sharing(&before, sharing)
            .await
            .map_err(|_| "Could not update file sharing")?;
        Ok(result(&after))
    }
}
