//! A live connection is node-wide. Evidence that a peer serves one Xite is
//! scoped to the authenticated session that returned its signed root.
use super::{canonical_address, AppState};
use epix_blob::ObjId;
use serde_json::Value;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::Notify;

#[derive(Default)]
pub struct LivePeerCounts {
    pub total: usize,
    /// Canonical Xite -> fingerprint of a returned root -> distinct identities.
    pub roots: HashMap<String, HashMap<ObjId, LiveHosts>>,
}

/// The same host may serve over two networks. Count it once in the total
/// and once on each network, regardless of how many transfer lanes it uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct LiveHosts {
    pub total: usize,
    pub onion: usize,
    pub i2p: usize,
    pub local: usize,
    pub ip: usize,
    pub rns: usize,
}

impl LivePeerCounts {
    /// Compare parsed documents, including signatures. JSON whitespace can
    /// differ between the served file and the local verified index.
    pub fn fingerprint(root: &Value) -> Option<ObjId> {
        serde_json::to_vec(root).ok().map(|bytes| ObjId::of(&bytes))
    }
}

#[derive(Default)]
struct Monitor {
    total: usize,
    browser: (bool, bool),
    verified: HashMap<String, (u64, Option<ObjId>)>,
}

impl Monitor {
    async fn publish(&mut self, state: &AppState, counts: LivePeerCounts) {
        // Index updates also cover a new root which finished verification
        // after its network response arrived. Never accept a peer's claim.
        self.verified
            .retain(|key, _| counts.roots.contains_key(key));
        let mut hosts = HashMap::new();
        for (key, replies) in counts.roots {
            let epoch = state.verified_index_epoch(&key);
            let cached = self.verified.entry(key.clone()).or_insert((epoch, None));
            if cached.0 != epoch || cached.1.is_none() {
                let index = state
                    .verified_manifest_contents
                    .read()
                    .expect("verified manifests");
                *cached = (
                    epoch,
                    index
                        .get(&key)
                        .and_then(|m| m.get("content.json"))
                        .and_then(LivePeerCounts::fingerprint),
                );
            }
            if let Some(&n) = cached.1.and_then(|id| replies.get(&id)) {
                hosts.insert(key, (epoch, n));
            }
        }
        let previous = {
            let mut live = state.live_hosts.write().expect("live hosts");
            std::mem::replace(&mut *live, hosts.clone())
        };
        let total_changed = self.total != counts.total;
        self.total = counts.total;
        if state.events.receiver_count() == 0 {
            return;
        }
        // The native browser can change routing without changing any peers.
        // Reuse this node-wide tick so open dashboards don't wait for churn.
        let browser = state.browser_settings().await;
        if total_changed || self.browser != browser {
            self.browser = browser;
            state.push_server_info().await;
        }
        if previous == hosts {
            return;
        }
        let changed: Vec<_> = state
            .xites
            .read()
            .await
            .iter()
            .filter_map(|(key, entry)| {
                let canonical = canonical_address(entry.content.as_ref(), key);
                (previous.get(&canonical) != hosts.get(&canonical)).then(|| key.clone())
            })
            .collect();
        for address in changed {
            state.push_xite_info(&address).await;
        }
    }
}

impl AppState {
    pub(crate) async fn live_peer_counts(&self) -> LivePeerCounts {
        if self.offline_by_policy() {
            return LivePeerCounts::default();
        }
        let fetcher = self.edx_fetcher.read().await.clone();
        fetcher.map_or_else(LivePeerCounts::default, |f| f.live_peer_counts())
    }

    pub(super) fn hosts_for(
        &self,
        address: &str,
        content: Option<&Value>,
        serving: bool,
    ) -> LiveHosts {
        if !serving || content.is_none() || self.offline_by_policy() {
            return LiveHosts::default();
        }
        let canonical = canonical_address(content, address);
        if epix_crypt::is_xite_address(address) && canonical != address {
            return LiveHosts::default();
        }
        // A manifest can change between monitor ticks. Don't carry over
        // the previous verification while the new root is being checked.
        let epoch = self.verified_index_epoch(&canonical);
        self.live_hosts
            .read()
            .expect("live hosts")
            .get(&canonical)
            .filter(|(verified, _)| *verified == epoch)
            .map(|(_, hosts)| *hosts)
            .unwrap_or_default()
    }

    /// One sampler per node. Read local link state only. A disconnect, idle
    /// expiry or Xite disappearing must also push zero to an open dashboard.
    pub async fn monitor_live_peers(self: Arc<Self>, shutdown: Arc<Notify>) {
        let mut monitor = Monitor::default();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.notified() => return,
                _ = tick.tick() => monitor.publish(&self, self.live_peer_counts().await).await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{XiteEntry, DASHBOARD_XITE_ADDRESS as ADDRESS};
    use epix_xite::XiteStorage;
    use serde_json::json;

    #[tokio::test]
    async fn hosting_requires_a_current_verified_root_and_pushes_loss_to_aliases() {
        let state = AppState::new("test");
        let dir = tempfile::tempdir().unwrap();
        let root = json!({"address": ADDRESS, "files": {}, "modified": 10});
        let alias = "dashboard.epix";
        for key in [ADDRESS, alias] {
            state
                .add_xite(
                    key,
                    XiteEntry {
                        storage: XiteStorage::new(dir.path()),
                        content: Some(root.clone()),
                    },
                )
                .await;
        }
        let counts = || LivePeerCounts {
            total: 5,
            roots: HashMap::from([(
                ADDRESS.to_owned(),
                HashMap::from([
                    (
                        LivePeerCounts::fingerprint(&root).unwrap(),
                        LiveHosts {
                            total: 2,
                            onion: 1,
                            i2p: 1,
                            ..Default::default()
                        },
                    ),
                    (
                        LivePeerCounts::fingerprint(&json!({"address":ADDRESS})).unwrap(),
                        LiveHosts {
                            total: 3,
                            i2p: 3,
                            ..Default::default()
                        },
                    ),
                ]),
            )]),
        };
        let mut monitor = Monitor::default();
        monitor.publish(&state, counts()).await;
        assert_eq!(state.xite_info(ADDRESS).await["connected_peers"], 0);
        assert_eq!(state.server_info().await["connected_peers"], 0);
        let mut events = state.subscribe_events();
        state.verified_manifest_contents.write().unwrap().insert(
            ADDRESS.to_owned(),
            HashMap::from([("content.json".to_owned(), root.clone())]),
        );
        state.bump_verified_index_epoch(ADDRESS);
        monitor.publish(&state, counts()).await;
        for name in [ADDRESS, alias] {
            assert_eq!(state.xite_info(name).await["connected_peers"], 2);
            assert_eq!(
                state.sidebar_details(name).await["connected_by_network"]["i2p"],
                1
            );
        }
        assert_eq!(
            state.hosts_for(alias, Some(&root), false),
            LiveHosts::default()
        );
        // The stats page shows the same figure beside its own peer counts,
        // which here are empty: no address was ever saved for this xite.
        assert!(state.stats_html().await.contains("<td>2</td><td>0/0/0</td>"));
        assert_eq!(events.len(), 2);
        for _ in 0..2 {
            let event = events.try_recv().unwrap();
            let message: Value = serde_json::from_str(&event.payload).unwrap();
            assert_eq!(message["params"]["connected_peers"], 2);
        }
        monitor.publish(&state, counts()).await;
        assert!(events.try_recv().is_err(), "unchanged counts stay quiet");
        state.bump_verified_index_epoch(ADDRESS);
        assert_eq!(state.xite_info(ADDRESS).await["connected_peers"], 0);
        assert_eq!(state.xite_info(alias).await["connected_peers"], 0);
        monitor.publish(&state, counts()).await;
        assert_eq!(state.xite_info(alias).await["connected_peers"], 2);
        assert_eq!(events.len(), 2, "matching proof republishes both rows");
        while events.try_recv().is_ok() {}
        state.set_offline_by_policy(true);
        assert_eq!(state.xite_info(alias).await["connected_peers"], 0);
        assert_eq!(
            state.sidebar_details(alias).await["connected_by_network"]["i2p"],
            0
        );
        state.set_offline_by_policy(false);
        monitor.publish(&state, LivePeerCounts::default()).await;
        let mut losses = 0;
        while let Ok(event) = events.try_recv() {
            let message: Value = serde_json::from_str(&event.payload).unwrap();
            if message["cmd"] == "setSiteInfo" {
                assert_eq!(message["params"]["connected_peers"], 0);
                losses += 1;
            }
        }
        assert_eq!(losses, 2);
    }
}
