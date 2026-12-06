//! The value store: `key (xite hash) -> peers hosting it`, with expiry.

use crate::id::NodeId;
use epix_core::PeerAddr;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Cap on peers kept per key. Announce is unauthenticated (any node can claim
/// any address for any key), so an attacker could otherwise loop distinct
/// fabricated onion/i2p addresses and grow one key's list without bound. When
/// full, the oldest entry is evicted - a genuine host re-announces every round,
/// so real peers churn back in while a one-shot flood ages out. K-per-key is
/// far above the K closest honest announcers a real xite attracts.
const MAX_PEERS_PER_KEY: usize = 128;

/// Cap on peer entries across ALL keys. The key of an Announce is any 32
/// bytes the sender picks, so the per-key cap alone let one peer allocate a
/// fresh entry per message, forever. A node only stores keys it is among the
/// K closest to, so honest use sits far below this (about 6 MB when full).
/// When full, an announce that would add an entry is dropped: refreshes of
/// known hosts still land, and trackers and PEX keep working for the rest.
const MAX_STORED_PEERS: usize = 65_536;

/// How often expired entries are swept out (and at most how often a sweep is
/// retried while the store is full, so a flood cannot buy a full scan per
/// message).
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const FULL_SWEEP_EVERY: Duration = Duration::from_secs(1);

pub struct PeerStore {
    entries: HashMap<NodeId, Vec<(PeerAddr, Instant)>>,
    ttl: Duration,
    /// Entries across all keys (kept in step with `entries`).
    stored: usize,
    last_sweep: Instant,
}

impl PeerStore {
    pub fn new(ttl: Duration) -> Self {
        Self { entries: HashMap::new(), ttl, stored: 0, last_sweep: Instant::now() }
    }

    /// Record that `peer` hosts `key` (refreshes the timestamp if already known).
    pub fn add(&mut self, key: NodeId, peer: PeerAddr) {
        if let Some(entry) =
            self.entries.get_mut(&key).and_then(|list| list.iter_mut().find(|(p, _)| *p == peer))
        {
            entry.1 = Instant::now();
            return;
        }
        let since_sweep = self.last_sweep.elapsed();
        if since_sweep >= self.ttl.min(SWEEP_EVERY)
            || (self.stored >= MAX_STORED_PEERS && since_sweep >= FULL_SWEEP_EVERY)
        {
            self.expire();
        }
        let ttl = self.ttl;
        let list_len = self.entries.get(&key).map_or(0, Vec::len);
        // A full key list makes room below by evicting within the key, so
        // only a NEW entry beyond the global cap is refused.
        if list_len < MAX_PEERS_PER_KEY && self.stored >= MAX_STORED_PEERS {
            return;
        }
        let list = self.entries.entry(key).or_default();
        if list.len() >= MAX_PEERS_PER_KEY {
            // Drop expired first; only evict the oldest if still full.
            let before = list.len();
            list.retain(|(_, t)| t.elapsed() < ttl);
            self.stored -= before - list.len();
            if list.len() >= MAX_PEERS_PER_KEY {
                if let Some(oldest) = (0..list.len()).min_by_key(|&i| list[i].1) {
                    list.remove(oldest);
                    self.stored -= 1;
                }
            }
        }
        list.push((peer, Instant::now()));
        self.stored += 1;
    }

    /// The non-expired peers hosting `key`.
    pub fn get(&self, key: &NodeId) -> Vec<PeerAddr> {
        self.entries
            .get(key)
            .map(|list| {
                list.iter()
                    .filter(|(_, t)| t.elapsed() < self.ttl)
                    .map(|(p, _)| p.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Peer entries currently held, across every key (expired ones included
    /// until a sweep drops them).
    pub fn len(&self) -> usize {
        self.stored
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop expired entries.
    pub fn expire(&mut self) {
        for list in self.entries.values_mut() {
            list.retain(|(_, t)| t.elapsed() < self.ttl);
        }
        self.entries.retain(|_, list| !list.is_empty());
        self.stored = self.entries.values().map(Vec::len).sum();
        self.last_sweep = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_dedups_peers() {
        let mut store = PeerStore::new(Duration::from_secs(60));
        let key = NodeId::hash(b"site");
        let a = PeerAddr::parse("1.1.1.1:1").unwrap();
        let b = PeerAddr::parse("2.2.2.2:2").unwrap();
        store.add(key, a.clone());
        store.add(key, b.clone());
        store.add(key, a.clone()); // refresh, not duplicate
        let peers = store.get(&key);
        assert_eq!(peers.len(), 2);
        assert!(peers.contains(&a) && peers.contains(&b));
        assert!(store.get(&NodeId::hash(b"other")).is_empty());
    }

    #[test]
    fn per_key_peer_count_is_capped() {
        let mut store = PeerStore::new(Duration::from_secs(3600));
        let key = NodeId::hash(b"site");
        // A flood of distinct fabricated addresses for one key.
        for i in 0..(MAX_PEERS_PER_KEY + 50) {
            store.add(key, PeerAddr::parse(&format!("10.0.{}.{}:1", i / 250, i % 250)).unwrap());
        }
        assert_eq!(store.get(&key).len(), MAX_PEERS_PER_KEY, "list stays capped");

        // A genuine host that keeps announcing is retained (re-announce
        // refreshes its timestamp, so it is never the oldest evicted).
        let host = PeerAddr::parse("203.0.113.9:26552").unwrap();
        for _ in 0..10 {
            store.add(key, host.clone());
            for i in 0..20 {
                store.add(key, PeerAddr::parse(&format!("11.0.{}.{}:1", i / 250, i % 250)).unwrap());
            }
        }
        assert!(store.get(&key).contains(&host), "re-announcing host survives the cap");
    }

    /// Announce is unauthenticated and its key is any 32
    /// bytes the peer picks, so the store must stay bounded across keys, not
    /// only per key.
    #[test]
    fn store_is_bounded_across_keys() {
        let mut store = PeerStore::new(Duration::from_secs(3600));
        let peer = PeerAddr::parse("203.0.113.9:26552").unwrap();
        for i in 0u32..200_000 {
            store.add(NodeId::hash(&i.to_le_bytes()), peer.clone());
        }
        assert!(
            store.len() <= 65_536,
            "200,000 announces for fresh keys left {} entries in the store",
            store.len()
        );
    }

    /// Expired entries must actually be reclaimed. `get`
    /// filters them out, but nothing ever removed them, so every key ever
    /// announced stayed allocated until restart.
    #[test]
    fn expired_keys_are_reclaimed() {
        let mut store = PeerStore::new(Duration::from_millis(20));
        let peer = PeerAddr::parse("203.0.113.9:26552").unwrap();
        for i in 0u32..1_000 {
            store.add(NodeId::hash(&i.to_le_bytes()), peer.clone());
        }
        std::thread::sleep(Duration::from_millis(60));
        // Ordinary traffic after the TTL has passed.
        store.add(NodeId::hash(b"fresh"), peer.clone());
        assert!(
            store.len() <= 1,
            "{} expired entries are still held after their TTL",
            store.len() - 1
        );
        assert_eq!(store.get(&NodeId::hash(b"fresh")), vec![peer]);
    }
}
