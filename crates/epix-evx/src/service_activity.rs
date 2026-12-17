//! Read-only operator activity and workspace accounting.
use super::{now_unix, xite_id, EvxService, Run, Trigger, PLUGIN_NAME};
use crate::limits::{ceiling, HOST_CEILING};
use epix_ui::AppState;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

#[derive(Clone, Serialize)]
struct ActivityRow {
    xite: String,
    program: String,
    trigger: &'static str,
    occurrence: Option<String>,
    started_unix: u64,
}

#[derive(Default)]
struct LiveRows {
    next: u64,
    running: BTreeMap<u64, ActivityRow>,
    queued: BTreeMap<u64, ActivityRow>,
}

#[derive(Default)]
pub(super) struct LiveActivity(Mutex<LiveRows>);

impl LiveActivity {
    fn rows(&self) -> MutexGuard<'_, LiveRows> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn queued(&self, xite: &str, program: &str, run: &Run, now: u64) -> Operation<'_> {
        let (trigger, occurrence) = match run {
            Run::Once { .. } => (Trigger::Once, None),
            Run::Job {
                occurrence,
                trigger,
                ..
            } => (*trigger, Some(occurrence.invocation.occurrence.clone())),
        };
        let mut rows = self.rows();
        let id = rows.next;
        rows.next += 1;
        rows.queued.insert(
            id,
            ActivityRow {
                xite: xite.to_string(),
                program: program.to_string(),
                trigger: trigger.name(),
                occurrence,
                started_unix: now,
            },
        );
        Operation { activity: self, id }
    }

    fn snapshot(&self, xite: Option<&str>) -> (Vec<ActivityRow>, Vec<ActivityRow>) {
        let rows = self.rows();
        let cap = evx_state::MAX_RUNS as usize;
        (
            rows.running
                .values()
                .filter(|row| xite.is_none_or(|site| row.xite == site))
                .take(cap)
                .cloned()
                .collect(),
            rows.queued
                .values()
                .filter(|row| xite.is_none_or(|site| row.xite == site))
                .take(cap)
                .cloned()
                .collect(),
        )
    }
}

pub(super) struct Operation<'a> {
    activity: &'a LiveActivity,
    id: u64,
}

impl Operation<'_> {
    pub(super) fn start(&self, now: u64) {
        let mut rows = self.activity.rows();
        if let Some(mut row) = rows.queued.remove(&self.id) {
            row.started_unix = now;
            rows.running.insert(self.id, row);
        }
    }
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        let mut rows = self.activity.rows();
        rows.queued.remove(&self.id);
        rows.running.remove(&self.id);
    }
}

impl EvxService {
    /// Operator-only snapshot. Reading it does not inspect manifests, refresh
    /// a grant, register a job, or touch an invocation's workspace.
    pub async fn activity(&self, app: &AppState, xite: Option<&str>) -> Result<Value, String> {
        if let Some(xite) = xite {
            xite_id(xite)?;
        }
        let now = now_unix()?;
        let plugin_enabled = app.plugin_enabled(PLUGIN_NAME).await;
        let execution_ready = self.execution_ready().is_ok();
        let (running, queued) = self.activity.snapshot(xite);
        let jobs = self
            .state
            .activity_jobs(xite, now)
            .map_err(|e| format!("EVX state: {e}"))?;
        let scheduled: Vec<_> = jobs
            .into_iter()
            .map(|job| {
                let waiting_reason = if !plugin_enabled {
                    Some("plugin_disabled")
                } else if !execution_ready {
                    Some("unsupported_host")
                } else {
                    None
                };
                json!({"xite":job.xite, "job":job.job, "program":job.program,
                   "next_due_unix":job.next_due_unix, "waiting_reason":waiting_reason})
            })
            .collect();
        let history = self
            .state
            .activity_runs(xite)
            .map_err(|e| format!("EVX state: {e}"))?;
        let runs: Vec<_> = history
            .into_iter()
            .map(|(xite, run)| {
                json!({
                    "xite":xite, "program":run.program, "trigger":run.trigger,
                    "started_unix":run.started_unix, "finished_unix":run.finished_unix,
                    "status":run.status, "message":run.message, "occurrence":run.occurrence,
                    "cpu_seconds":run.cpu_seconds, "peak_rss":run.peak_rss,
                })
            })
            .collect();
        Ok(
            json!({"as_of_unix":now, "running":running, "queued":queued, "scheduled":scheduled, "runs":runs}),
        )
    }

    /// Report actual persistent workspace usage independently of executable
    /// availability, declaration integrity or the existence of an active grant.
    pub fn workspace_usage(&self, xite: &str) -> Result<Value, String> {
        xite_id(xite)?;
        let now = now_unix()?;
        let grant = self
            .state
            .xite_grant(xite)
            .map_err(|e| format!("EVX state: {e}"))?
            .map(|(grant, _)| grant)
            .filter(|grant| grant.enabled && grant.expires_unix.is_none_or(|expiry| expiry > now));
        let limit = grant.as_ref().map(|g| g.limits.storage_bytes);
        let cap = grant.map_or(HOST_CEILING.storage_bytes, |g| ceiling(&g.capabilities).storage_bytes);
        let usage = self.workspace_totals(xite);
        Ok(
            json!({"xite":xite, "used_bytes":usage.map(|(bytes, _)| bytes),
            "entries":usage.map(|(_, entries)| entries), "limit_bytes":limit,
            "host_ceiling_bytes":cap}),
        )
    }

    fn workspace_totals(&self, xite: &str) -> Option<(u64, usize)> {
        #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
        if let Some(apple) = &self.apple {
            return apple.workspace_usage(xite);
        }
        let service = evx_workspace::open_root(&self.root).ok()?;
        let workspaces = service.open_dir("workspaces").ok()?;
        match workspaces.stat(xite).ok()? {
            None => Some((0, 0)),
            #[cfg(mobile_evx)]
            Some(_) => crate::mobile_host::usage(&workspaces.open_dir(xite).ok()?),
            #[cfg(not(mobile_evx))]
            Some(_) => evx_workspace::usage(&workspaces.open_dir(xite).ok()?).ok(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_tracks_waiting_running_and_completion_without_leaking_tokens() {
        let live = LiveActivity::default();
        let first = live.queued(
            "first",
            "main",
            &Run::Once {
                source_digest: None,
                terminal: None,
                token: None,
                #[cfg(mobile_evx)]
                epoch: 0,
            },
            1,
        );
        let second = live.queued(
            "second",
            "main",
            &Run::Once {
                source_digest: None,
                terminal: None,
                token: Some("private-code".into()),
                #[cfg(mobile_evx)]
                epoch: 0,
            },
            2,
        );
        first.start(3);
        let (active, waiting) = live.snapshot(None);
        assert_eq!(active[0].xite, "first");
        assert_eq!(active[0].started_unix, 3);
        assert_eq!(waiting[0].xite, "second");
        assert_eq!(waiting[0].trigger, "once");
        assert!(!serde_json::to_string(&waiting)
            .unwrap()
            .contains("private-code"));
        assert!(live.snapshot(Some("second")).0.is_empty());
        drop(first);
        second.start(4);
        assert!(live.snapshot(None).1.is_empty());
        assert_eq!(live.snapshot(None).0[0].xite, "second");
        drop(second);
        assert!(live.snapshot(None).0.is_empty());
    }

    #[test]
    fn activity_quota_reports_a_missing_or_ungranted_workspace_without_creating_it() {
        let temp = tempfile::tempdir().unwrap();
        let service = EvxService::open(temp.path().join("evx"), None).unwrap();
        let workspace = service.workspace_dir("example");
        let usage = service.workspace_usage("example").unwrap();
        assert!(!workspace.exists());
        assert_eq!(usage["used_bytes"], 0);
        assert_eq!(usage["entries"], 0);
        assert_eq!(usage["host_ceiling_bytes"], HOST_CEILING.storage_bytes);
        assert!(usage["limit_bytes"].is_null());
        #[cfg(not(mobile_evx))]
        {
            std::fs::create_dir_all(workspace.join("sub")).unwrap();
            std::fs::write(workspace.join("sub").join("data"), b"stored").unwrap();
        }
        #[cfg(mobile_evx)]
        {
            // The interpreter accounts for logical files in its one snapshot.
            std::fs::create_dir_all(&workspace).unwrap();
            std::fs::write(
                workspace.join("workspace.json"),
                br#"{"sub/data":"stored","empty":""}"#,
            )
            .unwrap();
        }
        let usage = service.workspace_usage("example").unwrap();
        assert_eq!(usage["used_bytes"], 6);
        assert_eq!(usage["entries"], 2);
        assert!(service.workspace_usage("../example").is_err());
        #[cfg(unix)]
        {
            let elsewhere = service.workspace_dir("alias");
            std::os::unix::fs::symlink(&workspace, elsewhere).unwrap();
            assert!(service.workspace_usage("alias").unwrap()["used_bytes"].is_null());
        }
    }

    #[tokio::test]
    async fn activity_is_available_before_a_grant_and_with_plugin_disabled() {
        let temp = tempfile::tempdir().unwrap();
        let service = EvxService::open(temp.path().join("evx"), None).unwrap();
        let app = AppState::new("test");
        app.set_plugin_enabled(PLUGIN_NAME, false).await;
        let result = service.activity(&app, Some("empty")).await.unwrap();
        for group in ["running", "queued", "scheduled", "runs"] {
            assert_eq!(result[group], json!([]));
        }
        assert!(result["as_of_unix"].as_u64().is_some());
    }
}
