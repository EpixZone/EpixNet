//! Share a running user-content pull between clone, update and resync callers.

use super::{canonical_address, AppState};
use std::collections::{hash_map::Entry, HashMap};
use std::sync::Mutex;
use tokio::sync::watch;

/// Some hooks ingest each file as it lands and return no bulk byte count.
#[derive(Clone, Copy, Default)]
pub(super) struct Pull {
    pub(super) bytes: u64,
    pub(super) changed: bool,
}

pub(super) type Passes = Mutex<HashMap<(u64, bool), Shared>>;

pub(super) struct Shared {
    result: watch::Receiver<Pull>,
    canonical: String,
    root: std::path::PathBuf,
    committed: bool,
}

pub(super) enum Pass<'a> {
    Run(Running<'a>),
    Finished(Pull),
}

pub(super) struct Running<'a> {
    state: &'a AppState,
    pub(super) address: String,
    pub(super) generation: u64,
    downloaded: bool,
    result: watch::Sender<Pull>,
}

impl Running<'_> {
    pub(super) fn finish(self, mut pull: Pull) -> Pull {
        if let Some(shared) = self
            .state
            .user_content_syncs
            .lock()
            .unwrap()
            .get(&(self.generation, self.downloaded))
        {
            pull.changed |= shared.committed;
        }
        // A woken waiter can immediately request another update. Retire this
        // entry first so that new request cannot reuse a completed result.
        let result = self.result.clone();
        drop(self);
        let _ = result.send(pull);
        pull
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        // Remove before the sender closes. On cancellation waiters can then
        // elect a replacement without joining the abandoned pass again.
        self.state
            .user_content_syncs
            .lock()
            .unwrap()
            .remove(&(self.generation, self.downloaded));
    }
}

impl AppState {
    // Deferred children can commit in a prefetch callback after the hook
    // collected its paths. Only a successful commit counts, never staging
    // or rebuilding the verified index over unchanged files.
    pub(super) fn note_synced_child(&self, canonical: &str, root: &std::path::Path) {
        for shared in self.user_content_syncs.lock().unwrap().values_mut() {
            if shared.canonical == canonical && shared.root == root {
                shared.committed = true;
            }
        }
    }

    pub(super) async fn join_user_content_sync(&self, address: &str, generation: u64) -> Pass<'_> {
        loop {
            let mut result = {
                let xites = self.xites.read().await;
                let Some(caller) = xites.get(address) else {
                    return Pass::Finished(Pull::default());
                };
                if !caller.settings.serving || caller.membership_generation != generation {
                    return Pass::Finished(Pull::default());
                }

                // As in alias_keys, prefer a registered signed address sharing
                // the same tree. Its membership generation is unique across
                // all registrations, including a delete and re-add at this path.
                let canonical = canonical_address(caller.content.as_ref(), address);
                let (target, owner) = xites
                    .get_key_value(&canonical)
                    .filter(|(_, xite)| {
                        xite.settings.serving && xite.storage.root() == caller.storage.root()
                    })
                    .or_else(|| {
                        xites
                            .iter()
                            .filter(|(key, xite)| {
                                xite.settings.serving
                                    && xite.storage.root() == caller.storage.root()
                                    && canonical_address(xite.content.as_ref(), key) == canonical
                            })
                            .min_by_key(|(_, xite)| xite.membership_generation)
                    })
                    .expect("the serving caller is a candidate");
                // Before this marker is set, inbound child writes are rejected.
                // A newly completed clone must never join that early pass.
                let downloaded = owner.settings.downloaded.is_some();
                let mut syncs = self.user_content_syncs.lock().unwrap();
                match syncs.entry((owner.membership_generation, downloaded)) {
                    Entry::Occupied(entry) => entry.get().result.clone(),
                    Entry::Vacant(entry) => {
                        let (result, receiver) = watch::channel(Pull::default());
                        entry.insert(Shared {
                            result: receiver,
                            canonical,
                            root: owner.storage.root().to_owned(),
                            committed: false,
                        });
                        return Pass::Run(Running {
                            state: self,
                            address: target.clone(),
                            generation: owner.membership_generation,
                            downloaded,
                            result,
                        });
                    }
                }
            };
            // A completed pass reports its outcome to every update caller.
            // Only its owner performs transfer accounting and UI refreshes.
            // A closed channel without a result means the owner was aborted.
            if result.changed().await.is_ok() {
                return Pass::Finished(if self.xite_update_is_current(address, generation).await {
                    *result.borrow()
                } else {
                    Pull::default()
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{AppState, ContentSyncer, XiteEntry, DASHBOARD_XITE_ADDRESS as ADDRESS};
    use epix_xite::XiteStorage;
    use futures_util::poll;
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };
    use tempfile::TempDir;
    use tokio::sync::Notify;

    #[derive(Default)]
    struct DelayedSync {
        calls: AtomicU64,
        release: Notify,
    }

    #[async_trait::async_trait]
    impl ContentSyncer for DelayedSync {
        async fn sync_user_content(&self, address: &str) -> (u64, Vec<String>) {
            assert_eq!(address, ADDRESS);
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            self.release.notified().await;
            (17 + n, vec![])
        }
    }

    fn entry(dir: &TempDir) -> XiteEntry {
        XiteEntry {
            storage: XiteStorage::new(dir.path().join(ADDRESS)),
            content: Some(json!({"address": ADDRESS, "files": {}})),
        }
    }

    async fn setup() -> (TempDir, Arc<AppState>, Arc<DelayedSync>) {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("content-sync");
        let hook = Arc::new(DelayedSync::default());
        state.set_content_syncer(hook.clone()).await;
        state.add_xite(ADDRESS, entry(&dir)).await;
        (dir, state, hook)
    }

    #[tokio::test]
    async fn aliases_share_one_pull_and_refresh_but_later_requests_start_a_new_pass() {
        let (dir, state, hook) = setup().await;
        state.add_xite("forum.epix", entry(&dir)).await;
        let mut events = state.subscribe_events();
        let mut alias = Box::pin(state.sync_user_content("forum.epix"));
        let mut raw = Box::pin(state.sync_user_content(ADDRESS));
        assert!(poll!(&mut alias).is_pending());
        assert!(poll!(&mut raw).is_pending());
        assert_eq!(hook.calls.load(Ordering::SeqCst), 1);
        hook.release.notify_waiters();
        assert_eq!(tokio::join!(alias, raw), (17, 17));
        assert_eq!(events.try_recv().unwrap().target.as_deref(), Some(ADDRESS));
        assert!(events.try_recv().is_err(), "only one completion refresh");

        hook.release.notify_one();
        assert_eq!(state.sync_user_content(ADDRESS).await, 18);
    }

    #[tokio::test]
    async fn dropping_a_waiter_keeps_the_pull_and_aborting_the_owner_elects_one_successor() {
        let (_dir, state, hook) = setup().await;
        let mut first = Box::pin(state.sync_user_content(ADDRESS));
        let mut cancelled = Box::pin(state.sync_user_content(ADDRESS));
        let mut second = Box::pin(state.sync_user_content(ADDRESS));
        let mut third = Box::pin(state.sync_user_content(ADDRESS));
        assert!(poll!(&mut first).is_pending());
        assert!(poll!(&mut cancelled).is_pending());
        drop(cancelled);
        assert!(poll!(&mut second).is_pending());
        assert!(poll!(&mut third).is_pending());
        assert_eq!(hook.calls.load(Ordering::SeqCst), 1);
        drop(first);
        assert!(poll!(&mut second).is_pending());
        assert!(poll!(&mut third).is_pending());
        assert_eq!(hook.calls.load(Ordering::SeqCst), 2);
        hook.release.notify_waiters();
        assert_eq!(tokio::join!(second, third), (18, 18));
        assert!(state.user_content_syncs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn replacement_cannot_join_a_deleted_registration() {
        let (dir, state, hook) = setup().await;
        let mut first = Box::pin(state.sync_user_content(ADDRESS));
        let mut waiter = Box::pin(state.sync_user_content(ADDRESS));
        assert!(poll!(&mut first).is_pending());
        assert!(poll!(&mut waiter).is_pending());
        assert!(state.remove_xite(ADDRESS).await);
        state.add_xite(ADDRESS, entry(&dir)).await;
        let mut replacement = Box::pin(state.sync_user_content(ADDRESS));
        assert!(poll!(&mut replacement).is_pending());
        assert_eq!(hook.calls.load(Ordering::SeqCst), 2);
        hook.release.notify_waiters();
        assert_eq!(tokio::join!(first, waiter, replacement), (0, 0, 18));
        assert_eq!(hook.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_completed_clone_cannot_join_an_early_startup_pass() {
        let (_dir, state, hook) = setup().await;
        state
            .xites
            .write()
            .await
            .get_mut(ADDRESS)
            .unwrap()
            .settings
            .downloaded = None;
        let mut early = Box::pin(state.sync_user_content(ADDRESS));
        assert!(poll!(&mut early).is_pending());
        assert!(state.mark_downloaded(ADDRESS).await);
        let mut ready = Box::pin(state.sync_user_content(ADDRESS));
        assert!(poll!(&mut ready).is_pending());
        assert_eq!(hook.calls.load(Ordering::SeqCst), 2);
        hook.release.notify_waiters();
        assert_eq!(tokio::join!(early, ready), (17, 18));
    }
}
