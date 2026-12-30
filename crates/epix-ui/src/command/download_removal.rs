//! Request removal of exact downloaded revisions. Read permissions let a
//! Xite ask. Only the bound local wrapper can approve the request.
use super::{file_sharing::Selection, WsCommand, WsSession};
use crate::state::html_escape;
use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::Mutex;

pub(super) const COMMAND: &str = "fileRemoveLocal";
pub(super) const SESSION: &str = "Removing downloads requires a local Xite page";
const INVALID: &str = "Choose 1 to 256 distinct files with signed hashes from one Xite";
const UNAVAILABLE: &str = "These downloads are unavailable or protected";

#[derive(Default)]
pub(super) struct RemoveLocal(Mutex<()>);

struct Downloads {
    selection: Selection,
    files: Vec<(String, String)>,
}

impl Downloads {
    fn parse(caller: &str, params: &Value) -> Result<Self, String> {
        if params.as_object().is_none_or(|obj| obj.len() != 1) {
            return Err(INVALID.into());
        }
        let files = params["files"]
            .as_array()
            .filter(|items| (1..=256).contains(&items.len()))
            .ok_or(INVALID)?;
        let mut paths = Vec::with_capacity(files.len());
        let mut hashes = Vec::with_capacity(files.len());
        for file in files {
            if file.as_object().is_none_or(|obj| obj.len() != 2) {
                return Err(INVALID.into());
            }
            paths.push(file["inner_path"].as_str().ok_or(INVALID)?);
            let digest = file["sha512"].as_str().ok_or(INVALID)?;
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(INVALID.into());
            }
            hashes.push(digest.to_owned());
        }
        let selection = Selection::from_paths(caller, None, &paths)?;
        let files = selection.paths.iter().cloned().zip(hashes).collect();
        Ok(Self { selection, files })
    }

    async fn check_session(&self, s: &WsSession, caller: &str) -> Result<(), String> {
        if !s.wrapper
            || s.trusted
            || s.admin
            || s.state.ui_restrict().await
            || !s.state.ui_is_loopback().await
            || s.state.conn_xite(s.id).as_deref() != Some(caller)
            || !s.state.is_serving(caller).await
            || s.state.siteblock_reason(caller).await.is_some()
            || s.state
                .siteblock_reason(&self.selection.address)
                .await
                .is_some()
        {
            return Err(SESSION.into());
        }
        Ok(())
    }

    fn question(&self, caller: &str, count: usize, bytes: i64) -> String {
        let total = if bytes >= 1024 * 1024 {
            format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
        } else {
            format!("{bytes} bytes")
        };
        let noun = if count == 1 { "download" } else { "downloads" };
        format!(
            "<strong>Remove {count} local {noun}?</strong> <bdi>{}</bdi> asks to remove the downloaded files in this selection from <bdi>{}</bdi> ({total}).<br>{}<br>Only this device is affected. You may need a peer to download the files again.",
            html_escape(caller), html_escape(&self.selection.address), self.selection.file_list()
        )
    }
}

#[async_trait]
impl WsCommand for RemoveLocal {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, s: &WsSession, params: &Value) -> Result<Value, String> {
        let caller = s.address()?;
        let request = Downloads::parse(caller, params)?;
        let _guard = self
            .0
            .try_lock()
            .map_err(|_| "Another removal is pending")?;
        request.check_session(s, caller).await?;
        let approved = s
            .state
            .preview_downloads(caller, &request.selection.address, &request.files)
            .await
            .map_err(|_| UNAVAILABLE)?;
        if approved.count == 0 {
            return Ok(json!({"removed": 0}));
        }
        let body = request.question(caller, approved.count, approved.bytes());
        if !s
            .state
            .confirm_to(Some(s.id), caller, &body, "Remove downloads")
            .await
        {
            return Ok(json!({"removed": 0, "declined": true}));
        }
        request.check_session(s, caller).await?;
        // The state layer rechecks both registrations, access and local
        // versions under the mutation lock before touching any file.
        let removed = s
            .state
            .remove_preview_downloads(&approved)
            .await
            .map_err(|_| UNAVAILABLE)?;
        Ok(json!({"removed":removed}))
    }
}
