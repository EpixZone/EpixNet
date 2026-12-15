//! Make verified child updates readable independently of slower authors.

use super::{
    canonical_address, edx_want_from_staged, AppState, EdxBatchProgress, EdxWant, PeerAddr,
};
use futures_util::{stream, StreamExt};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

const PROMOTIONS: usize = 4;
pub(super) const PREFETCH_PAGE: usize = 32;
const PREFETCH_PAGES: usize = 2;

struct ActiveSync<'a> {
    counts: &'a Mutex<HashMap<String, usize>>,
    keys: Vec<String>,
}

impl Drop for ActiveSync<'_> {
    fn drop(&mut self) {
        let mut active = self.counts.lock().unwrap();
        for key in &self.keys {
            if let Some(count) = active.get_mut(key) {
                *count -= 1;
                if *count == 0 {
                    active.remove(key);
                }
            }
        }
    }
}

impl AppState {
    /// Include serving aliases on the same storage tree. An unrelated
    /// registration under a different root must keep its own work.
    async fn child_sync_keys(&self, address: &str) -> Vec<String> {
        let canonical = {
            let xites = self.xites.read().await;
            let Some(entry) = self.resolve_xite(&xites, address) else {
                return vec![address.to_string()];
            };
            canonical_address(entry.content.as_ref(), address)
        };
        self.alias_keys(&canonical, address).await
    }

    /// Inbound pushes park required files while the sync owns a batch.
    /// Cancellation must restore ordinary inline fetching too.
    #[must_use]
    pub async fn begin_child_sync(&self, address: &str) -> impl Drop + '_ {
        let keys = self.child_sync_keys(address).await;
        let mut active = self.active_child_syncs.lock().unwrap();
        for key in &keys {
            *active.entry(key.clone()).or_default() += 1;
        }
        ActiveSync {
            counts: &self.active_child_syncs,
            keys,
        }
    }

    pub(super) fn child_sync_active(&self, keys: &[String], canonical: &str) -> bool {
        let active = self.active_child_syncs.lock().unwrap();
        active.contains_key(canonical) || keys.iter().any(|key| active.contains_key(key))
    }

    /// A lock timeout also reports Deferred but leaves nothing to fetch.
    /// Only a staged manifest with a complete merge can replace a retry.
    pub fn has_staged_child(&self, address: &str, path: &str) -> bool {
        self.pending_child_relays
            .lock()
            .unwrap()
            .values()
            .any(|relay| {
                relay.inner_path == path
                    && relay.staged_bytes.is_some()
                    && !relay.merge_pending
                    && relay.keys.iter().any(|key| key == address)
            })
    }

    // Snapshot keys only. Pending payloads can contain large merge deltas.
    fn pending_keys_for(&self, aliases: &[String]) -> Vec<String> {
        self.pending_child_relays
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, relay)| {
                !relay.merge_pending && relay.keys.iter().any(|k| aliases.contains(k))
            })
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Group missing plain objects by governing manifest. Encrypted files
    /// need the individual transaction's salt and use the final pass.
    pub(super) async fn deferred_child_batch(&self, address: &str) -> Vec<(String, EdxWant)> {
        let aliases = self.child_sync_keys(address).await;
        let storage = {
            let xites = self.xites.read().await;
            let Some(xite) = self.resolve_xite(&xites, address) else {
                return Vec::new();
            };
            xite.storage.clone()
        };
        let mut batch = Vec::new();
        for key in self.pending_keys_for(&aliases) {
            let relay = self.pending_child_relays.lock().unwrap().get(&key).cloned();
            let Some(relay) = relay else { continue };
            let Some(raw) = relay
                .staged_bytes
                .as_deref()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            else {
                continue;
            };
            if raw.get("edx_salt").is_some()
                || raw["files_shard"]
                    .as_object()
                    .is_some_and(|shards| !shards.is_empty())
            {
                continue;
            }
            let staged = Self::staged_child_edx_content(&relay.inner_path, &raw);
            for file in relay.files {
                let Some((id, size)) = edx_want_from_staged(&staged, &file.inner_path) else {
                    continue;
                };
                if !storage.verify(&file.inner_path, &file.sha512) {
                    batch.push((
                        key.clone(),
                        EdxWant {
                            inner_path: file.inner_path,
                            id: Some(id),
                            size: Some(size),
                            authority: None,
                            store_only: true,
                        },
                    ));
                }
            }
        }
        batch
    }

    /// Fetch through one shared session per page. Each child can commit as
    /// soon as its own last object arrives, even if the batch is still open.
    pub async fn prefetch_deferred_children(
        self: &Arc<Self>,
        address: &str,
        peers: &[PeerAddr],
    ) -> usize {
        let batch = self.deferred_child_batch(address).await;
        let count = batch.len();
        let Some((_, first)) = batch.first() else {
            return 0;
        };
        self.push_clone_event(
            address,
            serde_json::json!(["file_added", first.inner_path]),
            serde_json::json!({}),
        );
        let state = self.clone();
        let address = address.to_owned();
        let peers = peers.to_vec();
        self.prefetch_child_batches(batch, move |wants, progress| {
            let state = state.clone();
            let address = address.clone();
            let peers = peers.clone();
            async move {
                state
                    .edx_fetch_files(&address, wants, peers, None, Some(progress))
                    .await
            }
        })
        .await;
        count
    }

    pub(super) async fn prefetch_child_batches<F, Fut>(
        self: &Arc<Self>,
        batch: Vec<(String, EdxWant)>,
        fetch: F,
    ) where
        F: Fn(Vec<EdxWant>, EdxBatchProgress) -> Fut,
        Fut: std::future::Future,
    {
        let mut remaining = HashMap::<String, usize>::new();
        for (key, _) in &batch {
            *remaining.entry(key.clone()).or_default() += 1;
        }
        // A single slow object on the first page must not keep later
        // pages from starting. Bound both the sessions and local commits.
        let remaining = Mutex::new(remaining);
        stream::iter(batch)
            .chunks(PREFETCH_PAGE)
            .for_each_concurrent(PREFETCH_PAGES, |entries| async {
                let mut owners = HashMap::new();
                let mut wants = Vec::new();
                for (key, want) in entries {
                    owners.insert(want.inner_path.clone(), key);
                    wants.push(want);
                }

                // Deliver at most one callback per requested path. A missing
                // callback leaves the relay for the final sweep below.
                let (tx, rx) = mpsc::channel(wants.len());
                let owners = Mutex::new(owners);
                let progress: EdxBatchProgress = Arc::new(move |path, _, _| {
                    if let Some(key) = owners.lock().unwrap().remove(path) {
                        let _ = tx.try_send(key);
                    }
                });
                let page = fetch(wants, progress);
                tokio::join!(page, self.promote_ready_children(rx, &remaining));
            })
            .await;
    }

    async fn promote_ready_children(
        self: &Arc<Self>,
        mut rx: mpsc::Receiver<String>,
        remaining: &Mutex<HashMap<String, usize>>,
    ) {
        stream::poll_fn(|cx| rx.poll_recv(cx))
            .filter_map(|key| {
                let mut counts = remaining.lock().unwrap();
                let left = counts
                    .get_mut(&key)
                    .expect("callback belongs to this batch");
                *left -= 1;
                std::future::ready((*left == 0).then_some(key))
            })
            .for_each_concurrent(PROMOTIONS / PREFETCH_PAGES, |key| async move {
                self.promote_pending_child_relay(&key, true).await;
            })
            .await;
    }

    /// Recover missed callbacks, late arrivals, and files requiring an
    /// individual transaction. Never wait for work from another xite.
    pub async fn promote_deferred_children(self: &Arc<Self>, address: &str) {
        let keys = self.pending_keys_for(&self.child_sync_keys(address).await);
        self.promote_child_keys(keys).await;
    }

    /// Periodic recovery also covers xites without an active page. Leave
    /// current batches to their own pass instead of competing for the lock.
    pub(super) async fn retry_pending_child_relays(self: &Arc<Self>) {
        let active: HashSet<_> = self
            .active_child_syncs
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        let keys = self
            .pending_child_relays
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, relay)| {
                !relay.merge_pending && !relay.keys.iter().any(|k| active.contains(k))
            })
            .map(|(key, _)| key.clone())
            .collect();
        self.promote_child_keys(keys).await;
    }

    pub(super) async fn promote_child_keys(self: &Arc<Self>, keys: Vec<String>) {
        stream::iter(keys)
            .for_each_concurrent(PROMOTIONS, |key| async move {
                self.promote_pending_child_relay(&key, false).await;
            })
            .await;
    }
}
