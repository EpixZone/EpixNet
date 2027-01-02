//! Keep a return path to readers which cannot accept inbound connections.

use super::{canonical_address, now_secs, AppState, PeerAddr};
use std::collections::{HashMap, HashSet};

impl AppState {
    /// Resolve a signed wire address to the local registration which owns
    /// its live session. Never bind a copied tree served at a different
    /// raw address, or silently bypass a paused canonical registration.
    pub async fn live_registration(&self, canonical: &str) -> Option<(String, u64)> {
        let xites = self.xites.read().await;
        let (key, entry) = xites.get_key_value(canonical).or_else(|| {
            xites.iter().find(|(key, x)| {
                !epix_crypt::is_xite_address(key)
                    && x.settings.serving
                    && canonical_address(x.content.as_ref(), key) == canonical
            })
        })?;
        (entry.settings.serving && canonical_address(entry.content.as_ref(), key) == canonical)
            .then(|| (key.clone(), entry.membership_generation))
    }

    pub(super) async fn outbound_peers(&self, address: &str, limit: usize) -> Vec<PeerAddr> {
        let nets = self.dialable_networks().await;
        self.xites
            .read()
            .await
            .get(address)
            .map(|x| x.peers.outbound(limit, nets, now_secs()))
            .unwrap_or_default()
    }

    /// Only authenticated sessions that requested this Xite are registered
    /// here. They cannot be dialed back and get little opportunity to earn
    /// the reputation that keeps regular seeders in the first relay batch.
    pub(super) async fn live_readers(&self, address: &str, modified: f64) -> Vec<PeerAddr> {
        const MAX_READERS: usize = 16;
        let nets = self.dialable_networks().await;
        let now = now_secs();
        let xites = self.xites.read().await;
        let Some(xite) = xites.get(address) else {
            return Vec::new();
        };
        let canonical = canonical_address(xite.content.as_ref(), address);
        let mut seen = HashSet::new();
        let mut peers: Vec<_> = xites
            .iter()
            .filter(|(key, other)| {
                other.settings.serving
                    && other.storage.root() == xite.storage.root()
                    && canonical_address(other.content.as_ref(), key) == canonical
            })
            .flat_map(|(_, other)| other.peers.peers())
            .filter(|p| p.addr.is_session() && nets.can_dial(&p.addr) && p.retry_after <= now)
            .filter(|p| seen.insert(&p.addr))
            .map(|p| p.addr.clone())
            .collect();
        // Bound concurrent transfers, rotating the sample on busy relays.
        if peers.len() > MAX_READERS {
            let offset = (modified as usize).wrapping_mul(MAX_READERS) % peers.len();
            peers.rotate_left(offset);
            peers.truncate(MAX_READERS);
        }
        peers
    }

    /// Same-version merges update the data file without another manifest
    /// event. Each open alias needs a notification under its own identity.
    pub(super) async fn open_aliases(&self, address: &str) -> Vec<String> {
        let xites = self.xites.read().await;
        let Some(source) = xites.get(address) else {
            return Vec::new();
        };
        let canonical = canonical_address(source.content.as_ref(), address);
        self.bound_conns
            .lock()
            .unwrap()
            .keys()
            .filter(|key| {
                key.as_str() != address
                    && (!epix_crypt::is_xite_address(key) || **key == canonical)
                    && xites.get(*key).is_some_and(|x| {
                        x.settings.serving
                            && x.storage.root() == source.storage.root()
                            && canonical_address(x.content.as_ref(), key) == canonical
                    })
            })
            .cloned()
            .collect()
    }

    pub fn live_view_opened(&self) -> std::sync::Arc<tokio::sync::Notify> {
        self.live_view_opened.clone()
    }

    /// Separate from an ordinary page bind. A wake can invalidate an
    /// apparently open socket even while every PEX slot is occupied.
    pub fn live_network_wake(&self) -> std::sync::Arc<tokio::sync::Notify> {
        self.live_network_wake.clone()
    }

    pub async fn recover_live_link(&self, peer: &PeerAddr) -> bool {
        let Some(fetcher) = self.edx_fetcher.read().await.clone() else {
            return false;
        };
        fetcher.recover_live_link(peer).await
    }

    // On cold launch the foreground wake can precede the first WebSocket.
    // A newly opened view and its permitted hubs may have missed that wake.
    pub(super) async fn request_open_updates(&self) {
        let xites = self.xites.read().await;
        for (address, x) in self.live_views(&xites) {
            if x.sync.needs_check() || x.settings.permissions.iter().any(|p| p == "LOCAL_PROFILE") {
                self.queue_registered_update(address, x.membership_generation);
            }
        }
    }

    pub async fn live_view_keys(&self) -> HashSet<String> {
        let xites = self.xites.read().await;
        self.live_views(&xites)
            .into_iter()
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// A merger page reads its hubs, so include them even when the page
    /// itself has no peers in common with the hubs.
    fn live_views<'a>(
        &self,
        xites: &'a HashMap<String, super::ManagedXite>,
    ) -> Vec<(&'a String, &'a super::ManagedXite)> {
        let open: HashSet<_> = self.bound_conns.lock().unwrap().keys().cloned().collect();
        if open.is_empty() {
            return Vec::new();
        }
        let merger_types: HashSet<_> = open
            .iter()
            .filter_map(|key| xites.get(key))
            .filter(|x| x.settings.serving)
            .flat_map(|x| &x.settings.permissions)
            .filter_map(|p| p.strip_prefix("Merger:"))
            .collect();
        xites
            .iter()
            .filter(|(key, x)| {
                x.settings.serving
                    && x.settings.downloaded.is_some()
                    && (open.contains(*key)
                        || x.content
                            .as_ref()
                            .and_then(|root| root.get("merged_type"))
                            .and_then(|v| v.as_str())
                            .is_some_and(|t| merger_types.contains(t)))
            })
            .collect()
    }

    /// A post can change while the site's root stays exactly the same.
    pub async fn live_user_view(&self, address: &str) -> bool {
        let xites = self.xites.read().await;
        self.live_views(&xites).iter().any(|(key, x)| {
            *key == address
                && x.content
                    .as_ref()
                    .and_then(|c| c["includes"].as_object())
                    .is_some_and(|includes| !includes.is_empty())
        })
    }

    pub async fn live_view_peers(&self, limit: usize, round: usize) -> Vec<(String, PeerAddr)> {
        self.select_live_peers(limit, round, false).await
    }

    /// A wake may retry a first missed dial, never a repeatedly failing
    /// peer. Recheck the view and route after waiting for the old dial.
    pub async fn can_retry_live_peer(&self, peer: &PeerAddr) -> bool {
        if self.offline_by_policy()
            || peer.is_session()
            || !self.dialable_networks().await.can_dial(peer)
            || self.is_own_peer(peer).await
        {
            return false;
        }
        let xites = self.xites.read().await;
        self.live_views(&xites).into_iter().any(|(key, x)| {
            (!epix_crypt::is_xite_address(key) || canonical_address(x.content.as_ref(), key) == *key)
                && x.peers.get(peer).is_some_and(|p| {
                    p.is_connectable() && p.connection_errors <= 1 && p.probe_failures == 0
                })
        })
    }

    /// Several open pages can share a relay. Check each socket once and
    /// wake every page using it, even when they outnumber the probe slots.
    pub async fn live_recovery_peers(&self, round: usize) -> HashMap<PeerAddr, Vec<String>> {
        let mut peers: HashMap<PeerAddr, Vec<String>> = HashMap::new();
        for (address, peer) in self.select_live_peers(usize::MAX, round, true).await {
            if peers.len() < 8 || peers.contains_key(&peer) {
                peers.entry(peer).or_default().push(address);
            }
        }
        peers
    }

    async fn select_live_peers(
        &self,
        limit: usize,
        round: usize,
        recovering: bool,
    ) -> Vec<(String, PeerAddr)> {
        if limit == 0 {
            return Vec::new();
        }
        let nets = self.dialable_networks().await;
        let now = now_secs();
        let xites = self.xites.read().await;
        let mut sites = self.live_views(&xites);
        if sites.is_empty() {
            return Vec::new();
        }
        let offset = if recovering {
            round
        } else {
            round.wrapping_mul(limit)
        } % sites.len();
        sites.rotate_left(offset);
        let mut out = Vec::new();
        let mut backups = Vec::new();
        for (key, xite) in sites {
            let canonical = canonical_address(xite.content.as_ref(), key);
            if epix_crypt::is_xite_address(key) && canonical != *key {
                continue;
            }
            // Only a network wake may inspect the registry's last-resort
            // peer. This neither resets its reputation nor opens a socket.
            let mut peers = xite.peers.outbound(2, nets, now).into_iter().filter(|p| {
                nets.can_dial(p)
                    && (recovering || xite.peers.get(p).is_some_and(|p| p.retry_after <= now))
            });
            if let Some(first) = peers.next() {
                out.push((canonical.clone(), first));
                if out.len() == limit {
                    return out;
                }
                if let Some(second) = peers.next() {
                    backups.push((canonical, second));
                }
            }
        }
        out.extend(backups.into_iter().take(limit - out.len()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{XiteEntry, XiteStorage};
    use serde_json::json;

    fn address() -> String {
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap()
    }

    #[tokio::test]
    async fn open_feed_watches_only_serving_hubs_of_the_granted_type() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("reader");
        let page = address();
        let hub = address();
        let other = address();
        for (key, kind) in [(&page, ""), (&hub, "EpixPost"), (&other, "Other")] {
            state
                .add_xite(
                    key,
                    XiteEntry {
                        storage: XiteStorage::new(dir.path().join(key)),
                        content: Some(json!({
                            "address": key, "files": {}, "merged_type": kind,
                            "includes": {"data/users/content.json":{}}
                        })),
                    },
                )
                .await;
        }
        let peer = PeerAddr::parse("127.0.0.1:26552").unwrap();
        state.add_peers(&hub, [peer.clone()]).await;
        state.add_peers(&other, [peer.clone()]).await;
        state.register_bound_conn(&page, 1);
        assert!(state.live_view_peers(8, 0).await.is_empty());
        assert!(!state.can_retry_live_peer(&peer).await);
        state.add_permission(&page, "Merger:EpixPost").await;
        assert!(state.live_user_view(&hub).await);
        assert!(!state.live_user_view(&other).await);
        assert_eq!(
            state.live_view_keys().await,
            HashSet::from([page.clone(), hub.clone()])
        );
        assert_eq!(
            state.live_view_peers(8, 0).await,
            vec![(hub.clone(), peer.clone())]
        );
        assert_eq!(
            state.live_recovery_peers(0).await,
            HashMap::from([(peer.clone(), vec![hub.clone()])])
        );
        assert!(state.can_retry_live_peer(&peer).await);
        state.set_offline_by_policy(true);
        assert!(!state.can_retry_live_peer(&peer).await);
        state.set_offline_by_policy(false);
        assert!(state.set_serving(&hub, false).await);
        assert!(!state.can_retry_live_peer(&peer).await);
        assert!(state.live_view_peers(8, 1).await.is_empty());
        assert!(state.live_recovery_peers(1).await.is_empty());
        assert!(state.set_serving(&hub, true).await);
        state.note_edx_dials(&hub, vec![(peer.clone(), false)]).await;
        assert!(state.can_retry_live_peer(&peer).await);
        state.note_edx_dials(&hub, vec![(peer.clone(), false)]).await;
        assert!(!state.can_retry_live_peer(&peer).await);
        state.unregister_bound_conn(&page, 1);
        assert!(!state.live_user_view(&hub).await);
        assert!(state.live_view_peers(8, 2).await.is_empty());
        assert!(state.live_recovery_peers(2).await.is_empty());
    }

    #[tokio::test]
    async fn a_shared_relay_costs_one_wake_check_for_many_pages() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("reader");
        let shared = PeerAddr::parse("127.0.0.1:26552").unwrap();
        let separate = PeerAddr::parse("127.0.0.1:26553").unwrap();
        for i in 0..11 {
            let key = address();
            state
                .add_xite(
                    &key,
                    XiteEntry {
                        storage: XiteStorage::new(dir.path().join(&key)),
                        content: Some(json!({"address": key, "files": {}})),
                    },
                )
                .await;
            let peer = if i == 10 { &separate } else { &shared };
            state.add_peers(&key, [peer.clone()]).await;
            state.register_bound_conn(&key, i);
        }
        let checks = state.live_recovery_peers(0).await;
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[&shared].len(), 10);
        assert_eq!(checks[&separate].len(), 1);
    }

    #[tokio::test]
    async fn file_done_reaches_open_alias_of_same_tree_only() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("reader");
        let canonical = address();
        let alias = "forum.epix";
        for (i, (key, folder)) in [
            (canonical.as_str(), "shared"),
            (alias, "shared"),
            ("other.epix", "other"),
            ("paused.epix", "shared"),
        ]
        .into_iter()
        .enumerate()
        {
            state
                .add_xite(
                    key,
                    XiteEntry {
                        storage: XiteStorage::new(dir.path().join(folder)),
                        content: Some(json!({"address":canonical, "files":{}})),
                    },
                )
                .await;
            state.register_bound_conn(key, i as u64 + 1);
        }
        state
            .xites
            .write()
            .await
            .get_mut("paused.epix")
            .unwrap()
            .settings
            .serving = false;
        let mut events = state.subscribe_events();
        let path = "data/users/test/posts.json";
        state
            .push_xite_info_file_done(&canonical, path, Some(1))
            .await;
        let direct = events.try_recv().unwrap();
        assert_eq!(direct.target.as_deref(), Some(canonical.as_str()));
        assert!(!direct.target_only);
        let copy = events.try_recv().unwrap();
        assert_eq!(copy.target.as_deref(), Some(alias));
        assert!(copy.target_only);
        assert_eq!(copy.exclude, Some(1));
        let body: serde_json::Value = serde_json::from_str(&copy.payload).unwrap();
        assert_eq!(body["params"]["address"], alias);
        assert_eq!(body["params"]["event"], json!(["file_done", path]));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn alias_only_readers_get_bounded_pushes_and_no_control_dials() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("relay");
        let canonical = address();
        let alias = "forum.epix";
        state
            .add_xite(
                alias,
                XiteEntry {
                    storage: XiteStorage::new(dir.path()),
                    content: Some(json!({"address":canonical,"files":{}})),
                },
            )
            .await;
        let (key, generation) = state.live_registration(&canonical).await.unwrap();
        assert_eq!(key, alias);
        let peer = PeerAddr::parse("127.0.0.1:26552").unwrap();
        for n in 1..=20 {
            let reader = PeerAddr::Session {
                id: [n; 32],
                network: peer.ip_type(),
            };
            assert!(state.record_session_peer(alias, generation, reader).await);
        }
        let first = state.live_readers(alias, 10.0).await;
        let next = state.live_readers(alias, 11.0).await;
        assert_eq!(first.len(), 16);
        assert!(next.iter().any(|p| !first.contains(p)));
        assert!(state.propagation_peers(8).await.is_empty());
        state.add_peers(alias, [peer.clone()]).await;
        assert_eq!(state.propagation_peers_for_round(8, 1).await, vec![peer]);
        state.set_serving(alias, false).await;
        assert!(state.live_registration(&canonical).await.is_none());
        assert!(state.live_readers(alias, 11.0).await.is_empty());
    }
}
