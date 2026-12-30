//! A peer match confirms required assets at startup. Optional payloads also
//! need the publisher's confirmation of the exact root. Local reads never
//! pass through this gate.
use super::{AppState, ManagedXite, ObjectDeclarationCandidate, PeerAddr};
use epix_blob::ObjId;
use futures_util::{stream, StreamExt};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct PublisherReply {
    pub proof: Vec<u8>,
    pub connected: Arc<dyn Fn() -> bool + Send + Sync>,
}

// Expire even if a partition leaves the transport half open. Renew on demand.
const VALIDITY: Duration = Duration::from_secs(60);
const RENEW_BEFORE: Duration = Duration::from_secs(20);
const RETRY: Duration = Duration::from_secs(5);

struct Confirmation {
    until: Instant,
    connected: Arc<dyn Fn() -> bool + Send + Sync>,
}

struct Replica {
    address: String,
    generation: u64,
    startup: bool,
    revision: Arc<()>,
    confirmed: Option<Confirmation>,
    requested: Mutex<Option<Instant>>,
}

impl Replica {
    fn remaining(&self, now: Instant) -> Duration {
        self.confirmed
            .as_ref()
            .filter(|c| (c.connected)())
            .map_or(Duration::ZERO, |c| c.until.saturating_duration_since(now))
    }

    fn allow(&self, state: &AppState, optional: bool) -> bool {
        if !self.startup && !optional {
            return true;
        }
        let now = Instant::now();
        let left = self.remaining(now);
        if left <= RENEW_BEFORE {
            let mut last = self.requested.lock().expect("seeding retry");
            if last.is_none_or(|time| now.saturating_duration_since(time) >= RETRY) {
                *last = Some(now);
                state.queue_registered_update(&self.address, self.generation);
            }
        }
        !self.startup && !left.is_zero()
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
        self.replicas.insert(
            canonical.to_string(),
            Replica {
                address: key.to_string(),
                generation: xite.membership_generation,
                startup: true,
                revision: Arc::new(()),
                confirmed: None,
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

    pub(super) fn forget_seeding(&self, canonical: &str) {
        self.seeding
            .write()
            .expect("seeding")
            .replicas
            .remove(canonical);
    }

    // A fully verified update may still be waiting for its required files.
    // Invalidate both the current approval and outstanding challenges now.
    pub(super) fn suspend_optional_seeding(&self, canonical: &str) {
        if let Some(replica) = self
            .seeding
            .write()
            .expect("seeding")
            .replicas
            .get_mut(canonical)
        {
            replica.confirmed = None;
            replica.revision = Arc::new(());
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
        replica.confirmed = None;
        replica.revision = Arc::new(());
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

    pub(super) fn committed_seed_root(&self, canonical: &str, owner: bool) {
        let mut held = self.seeding.write().expect("seeding");
        if owner {
            held.replicas.remove(canonical);
            return;
        }
        if let Some(replica) = held.replicas.get_mut(canonical) {
            replica.startup = false;
            self.queue_registered_update(&replica.address, replica.generation);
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
        self.seeding
            .read()
            .is_ok_and(|held| held.replicas.is_empty() && held.withdrawn.is_empty())
            && self.retirements.is_empty()
    }
}

impl AppState {
    // Only ask peers which actually answered the normal manifest probe.
    // Reuse their existing authenticated connections. Failure to obtain a
    // proof does not turn a successful metadata sync into a failed download.
    pub(super) async fn confirm_seed_root(
        &self,
        address: &str,
        generation: u64,
        canonical: &str,
        responders: Vec<PeerAddr>,
    ) {
        let Some(revision) = self
            .seeding
            .read()
            .expect("seeding")
            .replicas
            .get(canonical)
            .filter(|r| r.remaining(Instant::now()) <= RENEW_BEFORE)
            .map(|r| r.revision.clone())
        else {
            return;
        };
        if responders.is_empty() {
            return;
        }
        let has_payload = self
            .verified_manifest_contents
            .read()
            .expect("verified_manifest_contents")
            .get(canonical)
            .is_some_and(|docs| {
                docs.values().any(|doc| {
                    doc["files_optional"]
                        .as_object()
                        .is_some_and(|f| !f.is_empty())
                        || doc["includes"].as_object().is_some_and(|rules| {
                            rules.values().any(|rule| rule["optional_page"] == true)
                        })
                })
            });
        if !has_payload {
            return;
        }
        let Some(fetcher) = self.edx_fetcher.read().await.clone() else {
            return;
        };
        let Some(bytes) = self
            .edx_read_verified_signed(
                address,
                "content.json",
                epix_edx::fetch::MAX_SIGNED_BYTES as u64,
            )
            .await
        else {
            return;
        };
        let Ok(root) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return;
        };
        let bytes = Arc::new(bytes);
        let probes = stream::iter(responders)
            .map(|peer| {
                let fetcher = fetcher.clone();
                let bytes = bytes.clone();
                let site = canonical.to_string();
                async move {
                    let nonce = super::root_freshness::nonce()?;
                    let until = Instant::now() + VALIDITY;
                    let reply = tokio::time::timeout(
                        peer.connect_timeout(),
                        fetcher.root_freshness(peer, &site, nonce),
                    )
                    .await
                    .ok()??;
                    let valid = tokio::task::spawn_blocking(move || {
                        super::root_freshness::verify(&site, &bytes, nonce, &reply.proof)
                    })
                    .await
                    .ok()?;
                    (valid && (reply.connected)() && until > Instant::now()).then_some(
                        Confirmation {
                            until,
                            connected: reply.connected,
                        },
                    )
                }
            })
            .buffer_unordered(4);
        tokio::pin!(probes);
        while let Some(result) = probes.next().await {
            let Some(confirmation) = result else { continue };
            // The network and signature checks ran outside every Xite lock.
            // Never transfer an approval across removal or a racing update.
            let xites = self.xites.read().await;
            let Some(xite) = xites.get(address) else {
                return;
            };
            let modified = root["modified"].as_f64().unwrap_or_default();
            if !xite.settings.serving
                || xite.membership_generation != generation
                || xite.content.as_ref() != Some(&root)
                || self.pending_root_blocks(canonical, modified, ObjId::of(&bytes))
            {
                return;
            }
            if let Some(replica) = self
                .seeding
                .write()
                .expect("seeding")
                .replicas
                .get_mut(canonical)
            {
                if Arc::ptr_eq(&replica.revision, &revision) {
                    replica.confirmed = Some(confirmation);
                }
            }
            return;
        }
    }

    pub(super) fn matched_seed_root(&self, canonical: &str) {
        if let Some(r) = self
            .seeding
            .write()
            .expect("seeding")
            .replicas
            .get_mut(canonical)
        {
            r.startup = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_link_does_not_extend_the_proof_and_renewals_coalesce() {
        let state = AppState::new("test");
        let now = Instant::now();
        let mut replica = Replica {
            address: "site".into(),
            generation: 42,
            startup: false,
            revision: Arc::new(()),
            confirmed: Some(Confirmation {
                until: now + VALIDITY,
                connected: Arc::new(|| true),
            }),
            requested: Mutex::new(None),
        };
        assert!(replica.allow(&state, true));
        assert_eq!(replica.remaining(now + VALIDITY), Duration::ZERO);
        replica.confirmed.as_mut().unwrap().until = now;
        assert!(!replica.allow(&state, true));
        assert!(replica.allow(&state, false));
        let mut queued = state.xite_update_requests.lock().unwrap();
        assert_eq!(queued.remove("site"), Some(42));
        drop(queued);
        assert!(!replica.allow(&state, true));
        assert!(state.xite_update_requests.lock().unwrap().is_empty());
    }
}
