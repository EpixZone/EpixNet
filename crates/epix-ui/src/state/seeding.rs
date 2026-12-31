//! Hold cached files during the first check of available peers. A verified
//! newer version stops optional transfers until its replacement is committed.
//! No publisher connection or renewable approval is required.
use super::{AppState, ManagedXite, ObjectDeclarationCandidate};
use epix_blob::ObjId;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const RETRY: Duration = Duration::from_secs(5);

struct Replica {
    address: String,
    generation: u64,
    startup: bool,
    replacing: bool,
    requested: Mutex<Option<Instant>>,
}

impl Replica {
    fn allow(&self, state: &AppState, optional: bool) -> bool {
        if !self.startup && (!optional || !self.replacing) {
            return true;
        }
        let now = Instant::now();
        let mut last = self.requested.lock().expect("seeding retry");
        if last.is_none_or(|time| now.saturating_duration_since(time) >= RETRY) {
            *last = Some(now);
            state.queue_registered_update(&self.address, self.generation);
        }
        false
    }
}

#[derive(Default)]
pub(super) struct Seeding {
    active: bool,
    replicas: HashMap<String, Replica>,
    withdrawn: HashSet<ObjId>,
}

impl Seeding {
    fn register(&mut self, canonical: &str, key: &str, xite: &ManagedXite) {
        let modified = xite
            .content
            .as_ref()
            .and_then(|root| root["modified"].as_f64())
            .unwrap_or_default();
        let pending = xite
            .settings
            .cache
            .pending_seed_revision
            .is_some_and(|rev| rev > modified);
        self.replicas.insert(
            canonical.to_string(),
            Replica {
                address: key.to_string(),
                generation: xite.membership_generation,
                startup: true,
                replacing: pending || self.replicas.get(canonical).is_some_and(|r| r.replacing),
                requested: Mutex::new(None),
            },
        );
    }
}

impl AppState {
    pub async fn hold_cached_files_until_sync(&self) {
        let xites = self.xites.read().await;
        let mut held = self.seeding.write().expect("seeding");
        held.active = true;
        held.replicas.clear();
        for (key, xite) in xites.iter() {
            let canonical = super::canonical_address(xite.content.as_ref(), key);
            held.register(&canonical, key, xite);
        }
        for (key, xite) in xites.iter().filter(|(_, x)| x.settings.own) {
            held.replicas
                .remove(&super::canonical_address(xite.content.as_ref(), key));
        }
    }

    pub(super) fn register_seeding(&self, canonical: &str, xites: &HashMap<String, ManagedXite>) {
        let mut held = self.seeding.write().expect("seeding");
        if !held.active {
            return;
        }
        let mut selected = None;
        for (key, xite) in xites {
            if super::canonical_address(xite.content.as_ref(), key) != canonical {
                continue;
            }
            if xite.settings.own {
                held.replicas.remove(canonical);
                return;
            }
            if selected.is_none() || key == canonical {
                selected = Some((key, xite));
            }
        }
        if let Some((key, xite)) = selected {
            held.register(canonical, key, xite);
        }
    }

    pub(super) fn awaiting_seed_check(&self, canonical: &str) -> bool {
        self.seeding
            .read()
            .expect("seeding")
            .replicas
            .get(canonical)
            .is_some_and(|r| r.startup)
    }

    /// Even the last reachable seeder can restart. Complete the startup
    /// check once the candidate set is exhausted, including an empty set.
    /// Only release the verified index for this registration. A concurrent
    /// push can already be staging a replacement, which stays blocked.
    pub async fn finish_cached_seed_check(&self, address: &str, generation: u64) {
        let xites = self.xites.read().await;
        let Some(xite) = xites.get(address) else {
            return;
        };
        if !xite.settings.serving || xite.membership_generation != generation {
            return;
        }
        let canonical = super::canonical_address(xite.content.as_ref(), address);
        if !self.awaiting_seed_check(&canonical)
            || (address != canonical && !address.ends_with(".epix"))
            || self
                .pending_updates
                .lock()
                .unwrap()
                .contains_key(&canonical)
            || self.with_verified_manifest(&canonical, "content.json", |root| {
                Some(root) == xite.content.as_ref()
            }) != Some(true)
        {
            return;
        }
        if let Some(replica) = self
            .seeding
            .write()
            .expect("seeding")
            .replicas
            .get_mut(&canonical)
        {
            replica.startup = false;
        }
    }

    pub(super) fn forget_seeding(&self, canonical: &str) {
        self.seeding
            .write()
            .expect("seeding")
            .replicas
            .remove(canonical);
    }

    // A fully verified update may still be waiting for its required files.
    pub(super) fn suspend_optional_seeding(&self, canonical: &str) {
        if let Some(replica) = self
            .seeding
            .write()
            .expect("seeding")
            .replicas
            .get_mut(canonical)
        {
            replica.replacing = true;
        }
    }

    // Save only a revision when a verified update cannot finish. This
    // protects restarts without copying manifests or writing on every check.
    pub(super) async fn remember_deferred_revision(&self, canonical: &str, modified: f64) {
        let mut changed = false;
        {
            let mut xites = self.xites.write().await;
            for (key, xite) in xites.iter_mut() {
                if xite.settings.own
                    || super::canonical_address(xite.content.as_ref(), key) != canonical
                {
                    continue;
                }
                let pending = &mut xite.settings.cache.pending_seed_revision;
                if pending.is_none_or(|prior| prior < modified) {
                    *pending = Some(modified);
                    changed = true;
                }
            }
        }
        if changed {
            self.persist_xites().await;
        }
    }

    /// Invalidate before swapping the index, including on an unsolicited push.
    pub(super) fn withhold_replaced_files(
        &self,
        canonical: &str,
        previous: &[ObjectDeclarationCandidate],
        next: &[ObjectDeclarationCandidate],
    ) {
        let mut held = self.seeding.write().expect("seeding");
        let Some(replica) = held.replicas.get_mut(canonical) else {
            return;
        };
        replica.replacing = true;
        if replica.startup {
            let current: HashSet<_> = next.iter().map(|entry| entry.id).collect();
            held.withdrawn.extend(
                previous
                    .iter()
                    .map(|entry| entry.id)
                    .filter(|id| !current.contains(id)),
            );
        }
    }

    pub(super) fn committed_seed_root(&self, canonical: &str, owner: bool, still_pending: bool) {
        let mut held = self.seeding.write().expect("seeding");
        if owner {
            held.replicas.remove(canonical);
            return;
        }
        if let Some(replica) = held.replicas.get_mut(canonical) {
            replica.startup = false;
            replica.replacing = still_pending;
        }
    }

    pub(super) fn sharing_permitted(&self, id: &ObjId) -> bool {
        let Ok(held) = self.seeding.read() else {
            return false;
        };
        let withdrawn = held.withdrawn.contains(id) || self.retirements.contains(id);
        if !held.active && !withdrawn && held.replicas.is_empty() {
            return true;
        }
        let Ok(paths) = self.edx_paths.read() else {
            return false;
        };
        let Some(entries) = paths.get(id) else {
            if withdrawn || !held.active {
                return false;
            }
            // A removed Xite can leave verified groups in the sparse cache
            // without a manifest claim. Only a current declaration can seed
            // a partial object. Complete standalone pool objects still work.
            drop(paths);
            drop(held);
            return self.edx_store.try_read().is_ok_and(|store| {
                store
                    .as_ref()
                    .is_some_and(|store| matches!(store.info(*id), Ok(Some((_, true)))))
            });
        };
        // Another current declaration can still serve a shared object.
        entries.iter().any(|entry| {
            held.replicas
                .get(&entry.canonical)
                .is_none_or(|replica| replica.allow(self, entry.optional))
        })
    }

    pub(super) fn seeding_unrestricted(&self) -> bool {
        self.seeding.read().is_ok_and(|held| {
            held.withdrawn.is_empty() && held.replicas.values().all(|r| !r.startup && !r.replacing)
        }) && self.retirements.is_empty()
    }
}
