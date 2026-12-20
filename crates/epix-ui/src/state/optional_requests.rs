//! A user's outstanding whole-file selections. Only the signed object and
//! path are durable. Transfer progress lives in EDX, and retry timing and
//! cancellation signals belong to the current process.
use super::{now_secs, AppState};
use futures_util::{stream, StreamExt};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

#[derive(Default)]
pub(super) struct OptionalRequests {
    pub(super) changed: watch::Sender<()>,
    active: Mutex<HashMap<String, HashSet<String>>>,
}

impl AppState {
    /// Local wrapper only. Never put the user's selection history in siteInfo.
    pub async fn pending_optional_downloads(&self, address: &str) -> Vec<String> {
        self.xites
            .read()
            .await
            .get(address)
            .map(|x| x.settings.requested_optional.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub async fn cancel_optional_download(
        &self,
        address: &str,
        path: &str,
    ) -> Result<bool, String> {
        self.remove_optional_request(address, path, None).await
    }

    async fn remove_optional_request(
        &self,
        address: &str,
        path: &str,
        expected: Option<&str>,
    ) -> Result<bool, String> {
        let removed = self
            .change_xite_settings_if(address, |settings| {
                let requests = &mut settings.requested_optional;
                if expected.is_some() && requests.get(path).map(String::as_str) != expected {
                    return false;
                }
                requests.remove(path).is_some()
            })
            .await?;
        if removed {
            if expected.is_none() {
                self.optional_requests.changed.send_replace(());
            }
            self.push_xite_info(address).await;
        }
        Ok(removed)
    }

    pub(super) async fn optional_object(&self, address: &str, path: &str) -> Option<String> {
        let (entry, _, true) = self.declared_entry(address, path).await? else {
            return None;
        };
        epix_blob::ObjId::from_hex(entry.get("b3")?.as_str()?).map(|id| id.to_string())
    }

    /// Record consent before starting I/O. A disconnected HTTP client or a
    /// request deadline must leave the exact file available to the next tick.
    pub(crate) async fn request_optional_file(
        &self,
        address: &str,
        path: &str,
    ) -> Result<bool, String> {
        if self.ui_restrict().await {
            return self.file_need(address, path).await;
        }
        let object = self
            .optional_object(address, path)
            .await
            .ok_or("no downloadable optional object")?;
        let added = self
            .change_xite_settings_if(address, |settings| {
                let requests = &mut settings.requested_optional;
                if !settings.serving
                    || !settings.download_optional
                    || requests.get(path) == Some(&object)
                {
                    return false;
                }
                requests.insert(path.to_owned(), object.clone());
                true
            })
            .await?;
        if added {
            self.push_xite_info(address).await;
        }
        self.fetch_selected_file(address, path, &object, false)
            .await
    }

    async fn still_selected(&self, address: &str, path: &str, object: &str) -> bool {
        if self.siteblock_reason(address).await.is_some() {
            return false;
        }
        self.xites.read().await.get(address).is_some_and(|x| {
            x.settings.serving
                && x.settings.download_optional
                && x.settings
                    .requested_optional
                    .get(path)
                    .is_some_and(|id| id == object)
        })
    }

    async fn fetch_selected_file(
        &self,
        address: &str,
        path: &str,
        object: &str,
        background: bool,
    ) -> Result<bool, String> {
        let mut changes = self.optional_requests.changed.subscribe();
        if !self.still_selected(address, path, object).await {
            return Err("Optional download paused or cancelled".into());
        }
        // A new publication must not replace an explicitly selected download
        // with different bytes at the same path.
        if self.optional_object(address, path).await.as_deref() != Some(object) {
            self.remove_optional_request(address, path, Some(object))
                .await?;
            return Err("The selected file changed or was removed".into());
        }
        let fetch = self.file_need_at(address, path, background, None, Some(object));
        tokio::pin!(fetch);
        let result = loop {
            tokio::select! {
                biased;
                _ = changes.changed() => {
                    if !self.still_selected(address, path, object).await {
                        return Err("Optional download paused or cancelled".into());
                    }
                }
                result = &mut fetch => break result,
            }
        };
        if matches!(result, Ok(true)) {
            self.remove_optional_request(address, path, Some(object))
                .await?;
        }
        result
    }

    pub(super) fn wake_selected_for(&self, address: &str) {
        self.clone_retry_dirty
            .lock()
            .unwrap()
            .insert(address.to_owned());
        self.download_retry_wake.notify_one();
    }

    async fn selected_xites(&self) -> HashSet<String> {
        self.xites
            .read()
            .await
            .iter()
            .filter(|(_, x)| {
                x.content.is_some()
                    && x.settings.serving
                    && x.settings.download_optional
                    && !x.settings.requested_optional.is_empty()
            })
            .map(|(address, _)| address.clone())
            .collect()
    }

    pub(super) async fn wake_requested_downloads(&self) {
        for address in self.selected_xites().await {
            self.wake_selected_for(&address);
        }
    }

    /// Each file has its own clock. A long-running transfer cannot hold an
    /// entire Xite's queue. New peers bypass the delay of waiting files only.
    pub(super) async fn retry_selected_downloads(
        self: &Arc<Self>,
        schedule: &mut HashMap<String, (u32, i64)>,
        dirty: &HashSet<String>,
    ) -> HashSet<String> {
        let mut watched = HashSet::new();
        if self.boot_restore_pending() || !self.edx_fetcher_ready().await {
            return watched;
        }
        for address in self.selected_xites().await {
            if self.siteblock_reason(&address).await.is_some() {
                continue;
            }
            let mut batch = Vec::new();
            let mut refresh = false;
            for path in self.pending_optional_downloads(&address).await {
                let key = format!("selected:{address}/{path}");
                watched.insert(key.clone());
                if dirty.contains(&address) {
                    schedule.remove(&key);
                }
                let (fails, due) = schedule.get(&key).copied().unwrap_or_default();
                if due > now_secs() || !self.reserve_download(&address, &path) {
                    continue;
                }
                let delay = (30i64 << fails.min(4)).min(300);
                schedule.insert(key, (fails.saturating_add(1), now_secs() + delay));
                refresh |= fails > 0;
                batch.push(path);
            }
            if !batch.is_empty() {
                let state = self.clone();
                tokio::spawn(async move {
                    state.retry_selected_for(&address, batch, refresh).await;
                });
            }
        }
        watched
    }

    fn reserve_download(&self, address: &str, path: &str) -> bool {
        if self
            .file_need_locks
            .lock()
            .unwrap()
            .contains_key(&(address.into(), path.into()))
        {
            return false;
        }
        let mut active = self.optional_requests.active.lock().unwrap();
        let site = active.entry(address.to_owned()).or_default();
        site.len() < 3 && site.insert(path.to_owned())
    }

    async fn retry_selected_for(&self, address: &str, paths: Vec<String>, refresh: bool) {
        // A cached peer need not hold these objects. Once the first pass
        // fails, ask trackers for fresh peers even if the table is nonempty.
        self.ensure_optional_peers(address, refresh).await;
        stream::iter(paths)
            .for_each_concurrent(3, |path| async move {
                let object = self
                    .xites
                    .read()
                    .await
                    .get(address)
                    .and_then(|x| x.settings.requested_optional.get(&path).cloned());
                if let Some(object) = object {
                    let _ = self
                        .fetch_selected_file(address, &path, &object, true)
                        .await;
                }
                let mut active = self.optional_requests.active.lock().unwrap();
                if let Some(site) = active.get_mut(address) {
                    site.remove(&path);
                    if site.is_empty() {
                        active.remove(address);
                    }
                }
            })
            .await;
    }
}
