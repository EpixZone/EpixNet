//! Limit outbound work per Xite and network before it can open a socket. Discovery, the
//! node-wide control pool and serving inbound requests have separate limits.
//! Taking an incoming session for an outbound request does use a slot.

use super::{Link, LinkActivityState, LinkKey, LinkPool, PeerAddr, PooledLink, XiteUse};
use epix_core::PeerNetwork;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::time::{Duration, Instant};

// One endpoint can serve many Xites over one control link. Count it once
// across all Xites, including while its first dial is still in progress.
const MAX_XITE_ENDPOINTS: usize = 128;
const HOST_ROTATION_INTERVAL: Duration = Duration::from_secs(60);
type Links = HashMap<LinkKey, PooledLink>;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    busy: bool,
    host: bool,
    last: Instant,
}

#[derive(Default)]
pub(super) struct PeerBudget {
    endpoints: HashMap<PeerAddr, HashMap<String, Lease>>,
    last_rotation: HashMap<(String, PeerNetwork), Instant>,
}

struct Lease {
    users: usize,
    retained: bool,
    retiring: bool,
    last: Instant,
}

/// Hold through the request, including any dial. Aborted tasks and failed
/// dials return their slot without requiring a separate cleanup task.
#[must_use]
pub(super) struct XitePermit {
    pool: Arc<LinkPool>,
    peer: PeerAddr,
    address: String,
}

impl LinkPool {
    /// Object bytes can be identical across unrelated Xites. A cache hit
    /// may reuse only lanes still admitted for the requesting Xite.
    pub(super) fn xite_lanes(&self, address: &str) -> Vec<super::Conn> {
        let budget = self.peer_budget.lock().expect("peer budget");
        let links = self.conns.lock().expect("link pool");
        links
            .iter()
            .filter_map(|((peer, _), link)| {
                let lease = budget.endpoints.get(peer)?.get(address)?;
                (lease.retained && !lease.retiring && !link.conn.is_closed())
                    .then(|| link.conn.clone())
            })
            .collect()
    }

    pub(super) fn reserve_xite(
        self: &Arc<Self>,
        address: &str,
        peer: &PeerAddr,
        limit: usize,
    ) -> Option<XitePermit> {
        self.reserve(address, peer, limit, XiteUse::Request)
    }

    /// A full set of hosts can all have the same old manifest. Occasionally
    /// try a different source without increasing the connection limit.
    pub(super) fn reserve_xite_probe(
        self: &Arc<Self>,
        address: &str,
        peer: &PeerAddr,
        limit: usize,
    ) -> Option<XitePermit> {
        self.reserve(address, peer, limit, XiteUse::RootProbe)
    }

    /// A manifest host need not have the requested private object. Allow
    /// the object search to replace an idle host with another candidate.
    pub(super) fn reserve_xite_fallback(
        self: &Arc<Self>,
        address: &str,
        peer: &PeerAddr,
        limit: usize,
    ) -> Option<XitePermit> {
        self.reserve(address, peer, limit, XiteUse::ObjectSearch)
    }

    fn reserve(
        self: &Arc<Self>,
        address: &str,
        peer: &PeerAddr,
        limit: usize,
        purpose: XiteUse,
    ) -> Option<XitePermit> {
        // Always take budget before conns. Neither lock spans an await.
        let mut budget = self.peer_budget.lock().expect("peer budget");
        let mut links = self.conns.lock().expect("link pool");
        budget.reap(&mut links);
        let network = peer.peer_network();
        let occupied = budget.trim(address, network, limit, &mut links);
        if let Some(lease) = budget
            .endpoints
            .get_mut(peer)
            .and_then(|e| e.get_mut(address))
        {
            if lease.retiring {
                return None;
            }
            lease.users += 1;
        } else {
            let replacement = if occupied >= limit {
                let allow_host = match purpose {
                    XiteUse::Request => false,
                    XiteUse::RootProbe => !budget
                        .last_rotation
                        .contains_key(&(address.to_owned(), network)),
                    XiteUse::ObjectSearch => true,
                };
                let (victim, rank) = budget
                    .ranks(address, network, &links)
                    .into_iter()
                    .filter(|(_, rank)| !rank.busy && (allow_host || !rank.host))
                    .min_by(|(_, a), (_, b)| a.cmp(b))?;
                Some((victim.clone(), rank.host))
            } else {
                None
            };
            // Work out both limits first. Detaching a shared or warm link
            // frees a Xite slot but can leave the node-wide pool full.
            if !budget.endpoints.contains_key(peer) && budget.endpoints.len() >= MAX_XITE_ENDPOINTS
            {
                let frees_endpoint = replacement.as_ref().is_some_and(|(p, _)| {
                    budget.endpoints[p].len() == 1
                        && (p.is_session()
                            || !links.iter().any(|((q, _), l)| q == p && l.borrowed()))
                });
                if !frees_endpoint {
                    // If we're already replacing one peer for this Xite,
                    // rotating another must leave that reservation intact.
                    let can_swap = replacement.is_none() && !matches!(purpose, XiteUse::Request);
                    budget.rotate_endpoint(address, can_swap, &mut links)?;
                }
            }
            if let Some((victim, host)) = replacement {
                budget.release(address, HashSet::from([victim]), &mut links);
                if host && matches!(purpose, XiteUse::RootProbe) {
                    budget
                        .last_rotation
                        .insert((address.to_owned(), network), Instant::now());
                }
            }
            budget.endpoints.entry(peer.clone()).or_default().insert(
                address.to_owned(),
                Lease {
                    users: 1,
                    retained: false,
                    retiring: false,
                    last: Instant::now(),
                },
            );
        }
        Some(XitePermit {
            pool: self.clone(),
            peer: peer.clone(),
            address: address.to_owned(),
        })
    }

    pub(super) fn set_xite_limit(&self, address: &str, limit: usize) {
        let mut budget = self.peer_budget.lock().expect("peer budget");
        let mut links = self.conns.lock().expect("link pool");
        budget.reap(&mut links);
        // Settings apply to every network, including ones with no new
        // dials. A paused Xite releases its idle leases on all of them.
        for network in PeerNetwork::ALL {
            budget.trim(address, network, limit, &mut links);
        }
    }
}

impl PeerBudget {
    fn reap(&mut self, links: &mut Links) {
        // A cached transfer can hold lane 1 after lane 0 has gone away. The
        // endpoint is live until its last reusable lane disappears.
        let now = Instant::now();
        self.last_rotation
            .retain(|_, last| now.saturating_duration_since(*last) < HOST_ROTATION_INTERVAL);
        links.retain(|(peer, _), link| {
            link.reusable(now)
                && (self.endpoints.get(peer).is_none_or(|e| !e.is_empty()) || link.borrowed())
        });
        let live: HashSet<_> = links.keys().map(|(p, _)| p).collect();
        self.endpoints.retain(|peer, leases| {
            if live.contains(peer) {
                return true;
            }
            leases.retain(|_, lease| lease.users > 0);
            !leases.is_empty()
        });
    }

    /// Retiring an active lease blocks new requests but lets its current
    /// users finish. Lowering a limit can retire many leases in one pass.
    fn trim(
        &mut self,
        address: &str,
        network: PeerNetwork,
        limit: usize,
        links: &mut Links,
    ) -> usize {
        let count = self
            .endpoints
            .iter()
            .filter(|(peer, leases)| {
                peer.peer_network() == network && leases.get(address).is_some_and(|l| !l.retiring)
            })
            .count();
        if count > limit {
            let extra = count - limit;
            let mut ranked: Vec<_> = self.ranks(address, network, links).into_iter().collect();
            ranked.select_nth_unstable_by(extra - 1, |(_, a), (_, b)| a.cmp(b));
            let victims = ranked
                .into_iter()
                .take(extra)
                .map(|(peer, _)| peer.clone())
                .collect();
            self.release(address, victims, links);
        }
        count.min(limit)
    }

    /// One pass over the endpoints and one over all lanes, even when a
    /// hundred Xites share the same set of relays.
    fn ranks<'a>(
        &'a self,
        address: &str,
        network: PeerNetwork,
        links: &Links,
    ) -> HashMap<&'a PeerAddr, Rank> {
        let mut candidates: HashMap<_, _> = self
            .endpoints
            .iter()
            .filter(|(peer, _)| peer.peer_network() == network)
            .filter_map(|(peer, leases)| {
                let lease = leases.get(address)?;
                (!lease.retiring).then_some((
                    peer,
                    Rank {
                        busy: lease.users > 0,
                        host: false,
                        last: lease.last,
                    },
                ))
            })
            .collect();
        for ((peer, _), link) in links {
            let Some(rank) = candidates.get_mut(peer) else {
                continue;
            };
            rank.busy |= link.busy_for_xite();
            rank.host |= link
                .activity
                .roots
                .lock()
                .expect("link roots")
                .get(address)
                .is_some_and(|root| root.seen.elapsed() < LinkActivityState::ROOT_TTL);
        }
        candidates
    }

    fn release(&mut self, address: &str, mut victims: HashSet<PeerAddr>, links: &mut Links) {
        victims.retain(|peer| {
            let leases = self.endpoints.get_mut(peer).unwrap();
            let lease = leases.get_mut(address).unwrap();
            if lease.users > 0 {
                lease.retiring = true;
                return false;
            }
            leases.remove(address);
            true
        });
        // A cache or node-wide warm pool may still hold a lane. Keep it
        // accounted until its last borrower releases it, then reap it.
        let mut borrowed = HashSet::new();
        links.retain(|(peer, _), link| {
            if !victims.contains(peer) {
                return true;
            }
            link.activity
                .roots
                .lock()
                .expect("link roots")
                .remove(address);
            if !self.endpoints[peer].is_empty() || peer.is_session() {
                return true;
            }
            if link.borrowed() {
                borrowed.insert(peer.clone());
                return true;
            }
            false
        });
        for peer in victims {
            if self.endpoints[&peer].is_empty() && !borrowed.contains(&peer) {
                self.endpoints.remove(&peer);
            }
        }
    }

    /// Preserve a live source per Xite across all networks before allocating
    /// extra peers. Only inspect the current pool, after reaping dead links.
    fn rotate_endpoint(&mut self, address: &str, can_swap: bool, links: &mut Links) -> Option<()> {
        let mut busy = HashSet::new();
        // Some(peer) is the Xite's sole host. None means that at least two
        // distinct endpoints served its root. Extra lanes are not backups.
        let mut sources = HashMap::<&str, Option<&PeerAddr>>::new();
        let mut confirmed = HashSet::new();
        let now = Instant::now();
        for ((peer, _), link) in links.iter() {
            let Some(leases) = self.endpoints.get(peer) else {
                continue;
            };
            if link.borrowed_from_pool() {
                busy.insert(peer);
            }
            for (name, root) in link.activity.roots.lock().expect("link roots").iter() {
                let Some((xite, lease)) = leases.get_key_value(name) else {
                    continue;
                };
                if lease.retained
                    && !lease.retiring
                    && now.saturating_duration_since(root.seen) < LinkActivityState::ROOT_TTL
                {
                    // A stale or unverified reply cannot replace the only
                    // host that matched a locally verified manifest.
                    if root.matched_idle.is_some() {
                        if confirmed.insert(xite) {
                            sources.remove(xite.as_str());
                        }
                    } else if confirmed.contains(xite) {
                        continue;
                    }
                    let sole = sources.entry(xite).or_insert(Some(peer));
                    if *sole != Some(peer) {
                        *sole = None;
                    }
                }
            }
        }
        let victim = self.rotation_victim(address, can_swap, &busy, &sources)?;
        let retired = self.endpoints.remove(&victim).unwrap();
        links.retain(|(peer, _), link| {
            if *peer != victim {
                return true;
            }
            if !peer.is_session() {
                return false;
            }
            link.activity
                .roots
                .lock()
                .expect("link roots")
                .retain(|address, _| !retired.contains_key(address));
            true
        });
        Some(())
    }

    fn rotation_victim(
        &self,
        address: &str,
        can_swap: bool,
        busy: &HashSet<&PeerAddr>,
        sources: &HashMap<&str, Option<&PeerAddr>>,
    ) -> Option<PeerAddr> {
        // Include pending dials here so a batch cannot take several other
        // Xites' last hosts while its first connection is still opening.
        let admitted = self
            .endpoints
            .values()
            .any(|leases| leases.contains_key(address));
        self.endpoints
            .iter()
            .filter_map(|(peer, leases)| {
                let own = leases.contains_key(address);
                if (own && !can_swap) || busy.contains(peer) || leases.values().any(|l| l.users > 0)
                {
                    return None;
                }
                let displaced = leases
                    .keys()
                    .filter(|xite| sources.get(xite.as_str()) == Some(&Some(peer)))
                    .count();
                // When no spare exists, a probe can rotate its own source.
                // Only an unserved Xite can displace somebody else's last
                // host, so the first 128 Xites cannot pin the pool forever.
                let own_last = sources.get(address) == Some(&Some(peer));
                if admitted && displaced > usize::from(own_last) {
                    return None;
                }
                let last = leases.values().map(|l| l.last).max();
                Some(((displaced, own, leases.len(), last), peer))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, peer)| peer.clone())
    }
}

impl XitePermit {
    pub(super) fn commit(&self, link: &Link) {
        let mut budget = self.pool.peer_budget.lock().expect("peer budget");
        if !link.0.is_closed() {
            self.lease(&mut budget).retained = true;
        }
    }

    /// An authenticated peer may have no data. Free its place for the
    /// next candidate without cancelling another request for the same peer.
    pub(super) fn discard(&self) {
        let mut budget = self.pool.peer_budget.lock().expect("peer budget");
        let lease = self.lease(&mut budget);
        if lease.users == 1 {
            lease.retained = false;
        }
    }

    fn lease<'a>(&self, budget: &'a mut PeerBudget) -> &'a mut Lease {
        budget
            .endpoints
            .get_mut(&self.peer)
            .unwrap()
            .get_mut(&self.address)
            .unwrap()
    }
}

impl Drop for XitePermit {
    fn drop(&mut self) {
        let mut budget = self.pool.peer_budget.lock().expect("peer budget");
        let lease = self.lease(&mut budget);
        lease.last = Instant::now();
        lease.users -= 1;
        if lease.users == 0 && (!lease.retained || lease.retiring) {
            let mut links = self.pool.conns.lock().expect("link pool");
            budget.release(
                &self.address,
                HashSet::from([self.peer.clone()]),
                &mut links,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edx::{Conn, ConnHandle, Direction, PeerIdentity, LINK_POOL_IDLE};
    use tokio::io::DuplexStream;

    fn peer(id: usize) -> PeerAddr {
        PeerAddr::Ip(([192, 0, 2, 1], 20_000 + id as u16).into())
    }

    fn onion(id: usize) -> PeerAddr {
        PeerAddr::Onion {
            host: format!("peer{id}"),
            port: 26552,
        }
    }

    fn i2p(id: usize) -> PeerAddr {
        PeerAddr::I2p {
            dest: format!("peer{id}.b32"),
            port: 0,
        }
    }

    fn connect(pool: &LinkPool, peer: &PeerAddr, lane: u8) -> DuplexStream {
        let (local, remote) = tokio::io::duplex(1024);
        let (conn, _incoming) = Conn::start(local, true);
        let identity = PeerIdentity {
            node_pk: peer.to_string().into_bytes(),
            address: String::new(),
            caps: 0,
            version: "test".into(),
        };
        let reg = Arc::new(ConnHandle::new(Direction::Out, peer.clone()));
        pool.store(
            peer.clone(),
            lane,
            (conn, identity, reg, None, LinkActivityState::new()),
        );
        remote
    }

    fn signed(pool: &Arc<LinkPool>, address: &str, peer: &PeerAddr, limit: usize) {
        let permit = pool.reserve_xite(address, peer, limit).unwrap();
        let link = pool.live(peer, 0).unwrap();
        permit.commit(&link);
        let reply = format!(r#"{{"address":"{address}","modified":1}}"#);
        link.3.note_root(address, Some(reply.as_bytes()));
    }

    #[tokio::test(start_paused = true)]
    async fn eight_hosts_per_network_with_independent_rotation_and_live_limits() {
        let pool = Arc::new(LinkPool::default());
        let mut remotes = Vec::new();
        for network in [onion, i2p] {
            for id in 1..=8 {
                let p = network(id);
                remotes.push(connect(&pool, &p, 0));
                signed(&pool, "talk", &p, 8);
                tokio::time::advance(Duration::from_millis(1)).await;
            }
            assert!(pool.reserve_xite("talk", &network(9), 8).is_none());
        }
        assert_eq!(pool.xite_lanes("talk").len(), 16);
        assert_eq!(pool.live_peer_counts().total, 16);
        for network in [i2p, onion] {
            let p = network(9);
            let probe = pool.reserve_xite_probe("talk", &p, 8).unwrap();
            assert!(pool.live(&network(1), 0).is_none());
            remotes.push(connect(&pool, &p, 0));
            signed(&pool, "talk", &p, 8);
            drop(probe);
            assert!(pool.reserve_xite_probe("talk", &network(10), 8).is_none());
        }
        assert_eq!(pool.xite_lanes("talk").len(), 16);
        let reading = pool.reserve_xite("talk", &i2p(2), 8).unwrap();
        pool.set_xite_limit("talk", 1);
        assert_eq!(pool.xite_lanes("talk").len(), 2);
        assert!(pool.live(&i2p(2), 0).is_some());
        assert!(pool.live(&onion(9), 0).is_some());
        pool.set_xite_limit("talk", 0);
        assert!(pool.live(&onion(9), 0).is_none());
        assert!(pool.live(&i2p(2), 0).is_some());
        drop(reading);
        assert_eq!(pool.live_peer_counts().total, 0);
    }

    #[test]
    fn mixed_pending_dials_obey_both_their_network_and_the_shared_node_cap() {
        let pool = Arc::new(LinkPool::default());
        let mut pending = Vec::new();
        for id in 0..MAX_XITE_ENDPOINTS / 2 {
            let xite = format!("site-{}", id / 8);
            for network in [onion, i2p] {
                pending.push(pool.reserve_xite(&xite, &network(id), 8).unwrap());
                if id % 8 == 7 {
                    assert!(pool
                        .reserve_xite_fallback(&xite, &network(id + 1), 8)
                        .is_none());
                }
            }
        }
        assert_eq!(pending.len(), MAX_XITE_ENDPOINTS);
        assert!(pool.reserve_xite("another", &i2p(999), 8).is_none());
        assert!(pool.reserve_xite("another", &onion(0), 8).is_some());
        drop(pending.pop());
        assert!(pool.reserve_xite("another", &i2p(999), 8).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_xite_probes_one_new_host_per_minute() {
        let pool = Arc::new(LinkPool::default());
        let mut remotes = Vec::new();
        for id in 1..=8 {
            remotes.push(connect(&pool, &peer(id), 0));
            signed(&pool, "talk", &peer(id), 8);
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert!(pool.reserve_xite("talk", &peer(9), 8).is_none());
        let probe = pool.reserve_xite_probe("talk", &peer(9), 8).unwrap();
        assert!(pool.live(&peer(1), 0).is_none());
        assert!(pool.reserve_xite_probe("talk", &peer(10), 8).is_none());
        remotes.push(connect(&pool, &peer(9), 0));
        signed(&pool, "talk", &peer(9), 8);
        drop(probe);
        assert_eq!(pool.live_peer_counts().total, 8);
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(pool.reserve_xite_probe("talk", &peer(10), 8).is_none());
        assert!(pool.reserve_xite_probe("talk", &peer(9), 8).is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
        let _next = pool.reserve_xite_probe("talk", &peer(10), 8).unwrap();
        assert!(pool.live(&peer(2), 0).is_none());
        assert_eq!(pool.live_peer_counts().total, 7);
        tokio::time::advance(HOST_ROTATION_INTERVAL).await;
        pool.set_xite_limit("other", 8);
        assert!(pool.peer_budget.lock().unwrap().last_rotation.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn probes_prefer_idle_non_hosts_without_spending_the_host_rotation() {
        let pool = Arc::new(LinkPool::default());
        let mut remotes = vec![connect(&pool, &peer(1), 0)];
        signed(&pool, "post", &peer(1), 3);
        for id in 2..=3 {
            tokio::time::advance(Duration::from_millis(1)).await;
            let permit = pool.reserve_xite("post", &peer(id), 3).unwrap();
            remotes.push(connect(&pool, &peer(id), 0));
            permit.commit(&pool.live(&peer(id), 0).unwrap());
        }
        for id in 4..=5 {
            let _probe = pool.reserve_xite_probe("post", &peer(id), 3).unwrap();
            assert!(pool.live(&peer(id - 2), 0).is_none());
            assert!(pool.live(&peer(1), 0).is_some());
            remotes.push(connect(&pool, &peer(id), 0));
            signed(&pool, "post", &peer(id), 3);
        }
        let _probe = pool.reserve_xite_probe("post", &peer(6), 3).unwrap();
        assert!(pool.live(&peer(1), 0).is_none());
        assert!(pool.reserve_xite_probe("post", &peer(7), 3).is_none());
    }

    #[tokio::test]
    async fn a_single_busy_slot_cannot_be_rotated_and_does_not_consume_a_probe() {
        let pool = Arc::new(LinkPool::default());
        let _remote = connect(&pool, &peer(1), 0);
        signed(&pool, "a", &peer(1), 1);
        signed(&pool, "b", &peer(1), 1);
        let request = pool.reserve_xite("a", &peer(1), 1).unwrap();
        assert!(pool.reserve_xite_probe("a", &peer(2), 1).is_none());
        drop(request);
        let transfer = pool.live(&peer(1), 0).unwrap();
        assert!(pool.reserve_xite_probe("a", &peer(2), 1).is_none());
        drop(transfer);
        let _probe = pool.reserve_xite_probe("a", &peer(2), 1).unwrap();
        assert!(pool.live(&peer(1), 0).is_some(), "still serving b");
        let _independent = pool.reserve_xite_probe("b", &peer(3), 1).unwrap();
        assert!(pool.live(&peer(1), 0).is_none());
    }

    #[tokio::test]
    async fn warm_keepalive_can_yield_a_slot_without_losing_its_socket() {
        let pool = Arc::new(LinkPool::default());
        let _remote = connect(&pool, &peer(1), 0);
        signed(&pool, "a", &peer(1), 1);
        let warm = pool.live(&peer(1), 0).unwrap();
        warm.3
            .warm_holders
            .store(1, std::sync::atomic::Ordering::Relaxed);
        let transfer = pool.live(&peer(1), 0).unwrap();
        assert!(pool.reserve_xite_probe("a", &peer(2), 1).is_none());
        drop(transfer);
        let _probe = pool.reserve_xite_probe("a", &peer(2), 1).unwrap();
        assert!(pool.live(&peer(1), 0).unwrap().0.same_connection(&warm.0));
        assert!(pool.live_peer_counts().roots.is_empty());
    }

    #[tokio::test]
    async fn rejected_node_admission_preserves_the_old_host_and_probe() {
        let pool = Arc::new(LinkPool::default());
        let _remote = connect(&pool, &peer(0), 0);
        signed(&pool, "a", &peer(0), 1);
        signed(&pool, "b", &peer(0), 1);
        let mut active: Vec<_> = (1..MAX_XITE_ENDPOINTS)
            .map(|id| {
                pool.reserve_xite("bulk", &peer(id), MAX_XITE_ENDPOINTS)
                    .unwrap()
            })
            .collect();
        let newcomer = peer(MAX_XITE_ENDPOINTS);
        assert!(pool.reserve_xite_probe("a", &newcomer, 1).is_none());
        assert!(pool.live_peer_counts().roots.contains_key("a"));
        drop(active.pop());
        let _probe = pool.reserve_xite_probe("a", &newcomer, 1).unwrap();
        assert!(!pool.live_peer_counts().roots.contains_key("a"));
        assert!(pool.live_peer_counts().roots.contains_key("b"));
    }

    #[test]
    fn concurrent_requests_share_a_slot_and_cancel_independently() {
        let pool = Arc::new(LinkPool::default());
        let first = pool.reserve_xite("a", &peer(1), 1).unwrap();
        let second = pool.reserve_xite("a", &peer(1), 1).unwrap();
        assert!(pool.reserve_xite("a", &peer(2), 1).is_none());
        drop(first);
        assert!(pool.reserve_xite("a", &peer(2), 1).is_none());
        assert!(pool.reserve_xite("b", &peer(2), 1).is_some());
        drop(second);
        assert!(pool.reserve_xite("a", &peer(2), 1).is_some());
        assert!(pool.peer_budget.lock().unwrap().endpoints.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn one_slot_covers_all_lanes_and_survives_a_borrowed_transfer() {
        let pool = Arc::new(LinkPool::default());
        let p = peer(1);
        let _remote = connect(&pool, &p, 0);
        let _extra = connect(&pool, &p, 1);
        signed(&pool, "a", &p, 1);
        let transfer = pool.live(&p, 1).unwrap();
        pool.live(&p, 0).unwrap().0.shutdown();
        tokio::time::advance(LINK_POOL_IDLE).await;
        assert!(pool.reserve_xite("a", &peer(2), 1).is_none());
        assert!(!transfer.0.is_closed());
        drop(transfer);
        assert!(pool.reserve_xite("a", &peer(2), 1).is_some());
        assert!(pool.conns.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn idle_probe_slots_allow_fallback_without_accumulating_sockets() {
        let pool = Arc::new(LinkPool::default());
        let mut remotes = Vec::new();
        for id in 0..12 {
            let p = peer(id);
            let permit = pool.reserve_xite("a", &p, 1).unwrap();
            remotes.push(connect(&pool, &p, 0));
            permit.commit(&pool.live(&p, 0).unwrap());
            assert_eq!(pool.conns.lock().unwrap().len(), 1);
        }
        signed(&pool, "a", &peer(11), 1);
        assert!(pool.reserve_xite("a", &peer(13), 1).is_none());
        let missing = pool.reserve_xite("a", &peer(11), 1).unwrap();
        missing.discard();
        drop(missing);
        assert!(pool.conns.lock().unwrap().is_empty());
        assert!(pool.reserve_xite("a", &peer(13), 1).is_some());
    }

    #[tokio::test]
    async fn private_object_fallback_can_replace_one_idle_manifest_host() {
        let pool = Arc::new(LinkPool::default());
        let p = peer(1);
        let _remote = connect(&pool, &p, 0);
        signed(&pool, "private", &p, 1);
        assert!(pool.reserve_xite("private", &peer(2), 1).is_none());
        let transfer = pool.live(&p, 0).unwrap();
        assert!(pool.reserve_xite_fallback("private", &peer(2), 1).is_none());
        drop(transfer);
        let lookup = pool.reserve_xite_fallback("private", &peer(2), 1).unwrap();
        assert!(pool.conns.lock().unwrap().is_empty());
        let _other = connect(&pool, &peer(2), 0);
        lookup.commit(&pool.live(&peer(2), 0).unwrap());
        assert!(pool.reserve_xite_fallback("private", &peer(3), 1).is_none());
        drop(lookup);
        assert_eq!(pool.conns.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn discarding_a_miss_only_spares_borrowed_lanes_until_released() {
        let pool = Arc::new(LinkPool::default());
        let p = peer(1);
        let permit = pool.reserve_xite("x", &p, 1).unwrap();
        let _control = connect(&pool, &p, 0);
        let _extra = connect(&pool, &p, 1);
        let holder = pool.live(&p, 1).unwrap();
        permit.commit(&holder);
        permit.discard();
        drop(permit);
        assert!(pool.live(&p, 0).is_none());
        assert!(!holder.0.is_closed());
        assert_eq!(pool.peer_budget.lock().unwrap().endpoints.len(), 1);
        drop(holder);
        let _another = pool.reserve_xite("x", &peer(2), 1).unwrap();
        assert!(pool.conns.lock().unwrap().is_empty());
        assert_eq!(pool.peer_budget.lock().unwrap().endpoints.len(), 1);
    }

    #[tokio::test]
    async fn lowering_one_limit_preserves_shared_links_and_active_requests() {
        let pool = Arc::new(LinkPool::default());
        let a = peer(1);
        let b = peer(2);
        let _first = connect(&pool, &a, 0);
        let _second = connect(&pool, &b, 0);
        signed(&pool, "one", &a, 2);
        signed(&pool, "two", &a, 1);
        signed(&pool, "one", &b, 2);
        let transfer = pool.reserve_xite("one", &b, 2).unwrap();
        pool.set_xite_limit("one", 1);
        let counts = pool.live_peer_counts();
        assert_eq!(counts.total, 2);
        assert_eq!(
            counts.roots["one"].values().map(|h| h.total).sum::<usize>(),
            1
        );
        assert_eq!(
            counts.roots["two"].values().map(|h| h.total).sum::<usize>(),
            1
        );
        assert!(pool.reserve_xite("one", &a, 1).is_none());
        pool.set_xite_limit("one", 0);
        assert!(pool.live(&b, 0).is_some());
        drop(transfer);
        assert!(pool.live(&b, 0).is_none());
        assert!(pool.live(&a, 0).is_some());
        assert!(pool.reserve_xite("one", &a, 2).is_some());
    }

    #[tokio::test]
    async fn accepted_links_share_one_outbound_slot_until_the_transfer_finishes() {
        let pool = Arc::new(LinkPool::default());
        let accept = |id| {
            let peer = PeerAddr::Session {
                id: [id; 32],
                network: epix_core::IpType::Onion,
            };
            let (local, remote) = tokio::io::duplex(1024);
            let (server, _incoming) = Conn::start(local, false);
            let identity = PeerIdentity {
                node_pk: vec![id; 32],
                address: String::new(),
                caps: 0,
                version: "test".into(),
            };
            let reg = Arc::new(ConnHandle::new(Direction::In, peer.clone()));
            pool.store(
                peer.clone(),
                0,
                (
                    server.new_holder_group(),
                    identity,
                    reg,
                    None,
                    LinkActivityState::new(),
                ),
            );
            (peer, server, remote)
        };
        let (first, server, _remote) = accept(1);
        let (second, _server, _other) = accept(2);
        let permit = pool.reserve_xite("a", &first, 1).unwrap();
        let transfer = pool.live(&first, 0).unwrap();
        permit.commit(&transfer);
        drop(permit);
        assert!(pool.reserve_xite("a", &second, 1).is_none());
        assert!(pool.reserve_xite_fallback("a", &second, 1).is_none());

        // With all other slots active, node-wide rotation must also wait.
        let _active: Vec<_> = (1..MAX_XITE_ENDPOINTS)
            .map(|id| {
                pool.reserve_xite("bulk", &peer(id), MAX_XITE_ENDPOINTS)
                    .unwrap()
            })
            .collect();
        assert!(pool.reserve_xite("b", &second, 1).is_none());
        drop(transfer);
        let _permit = pool.reserve_xite("a", &second, 1).unwrap();
        assert!(pool.live(&first, 0).unwrap().0.same_connection(&server));
    }

    #[tokio::test]
    async fn releasing_a_reverse_route_never_closes_the_accepted_session() {
        let pool = Arc::new(LinkPool::default());
        let session = PeerAddr::Session {
            id: [33; 32],
            network: epix_core::IpType::Onion,
        };
        let _remote = connect(&pool, &session, 0);
        signed(&pool, "test", &session, 1);
        assert!(pool.reserve_xite("test", &onion(1), 1).is_none());
        assert!(pool.reserve_xite("test", &i2p(1), 1).is_some());
        pool.set_xite_limit("test", 0);
        assert!(pool.live(&session, 0).is_some());
        assert!(pool.live_peer_counts().roots.is_empty());
    }

    #[tokio::test]
    async fn a_hundred_xites_share_the_node_limit_and_rotate_idle_links() {
        let pool = Arc::new(LinkPool::default());
        let mut permits = Vec::new();
        let mut remotes = Vec::new();
        let shared = peer(0);
        remotes.push(connect(&pool, &shared, 0));
        let reading = pool.reserve_xite("xite-0", &shared, 8).unwrap();
        for i in 0..100 {
            let xite = format!("xite-{i}");
            signed(&pool, &xite, &shared, 8);
            for j in 1..8 {
                if let Some(permit) = pool.reserve_xite(&xite, &peer(i * 8 + j), 8) {
                    permits.push(permit);
                }
            }
        }
        // One retained source and 127 outstanding dials. No active dial
        // can be stolen, even when many later Xites need a turn.
        assert_eq!(permits.len(), MAX_XITE_ENDPOINTS - 1);
        drop(permits);
        drop(reading);
        for i in 0..100 {
            let xite = format!("xite-{i}");
            for j in 1..8 {
                let p = peer(i * 8 + j);
                let permit = pool.reserve_xite(&xite, &p, 8).unwrap();
                remotes.push(connect(&pool, &p, 0));
                permit.commit(&pool.live(&p, 0).unwrap());
                assert!(pool.conns.lock().unwrap().len() <= MAX_XITE_ENDPOINTS);
            }
        }
        assert_eq!(pool.conns.lock().unwrap().len(), MAX_XITE_ENDPOINTS);
        assert!(pool.live(&shared, 0).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_hundred_disjoint_xites_keep_a_root_host_after_all_1600_probes() {
        let pool = Arc::new(LinkPool::default());
        let mut remotes = Vec::new();
        for i in 0..100 {
            let address = format!("xite-{i}");
            for network in [onion, i2p] {
                for j in 0..8 {
                    let p = network(i * 8 + j);
                    let _probe = pool.reserve_xite_probe(&address, &p, 8).unwrap();
                    remotes.push(connect(&pool, &p, 0));
                    signed(&pool, &address, &p, 8);
                    assert!(pool.conns.lock().unwrap().len() <= MAX_XITE_ENDPOINTS);
                }
            }
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        let counts = pool.live_peer_counts();
        assert_eq!(counts.total, MAX_XITE_ENDPOINTS);
        assert_eq!(counts.roots.len(), 100);
    }

    fn fill_with_pending(pool: &Arc<LinkPool>, start: usize) -> Vec<XitePermit> {
        (start..MAX_XITE_ENDPOINTS)
            .map(|i| {
                pool.reserve_xite("busy", &peer(i), MAX_XITE_ENDPOINTS)
                    .unwrap()
            })
            .collect()
    }

    #[tokio::test]
    async fn a_shared_spare_yields_before_another_xites_only_host_with_two_lanes() {
        let pool = Arc::new(LinkPool::default());
        let _only = connect(&pool, &peer(0), 0);
        signed(&pool, "only", &peer(0), 8);
        let _extra = connect(&pool, &peer(0), 1);
        pool.live(&peer(0), 1)
            .unwrap()
            .3
            .note_root("only", Some(br#"{"address":"only","modified":1}"#));
        let _first = connect(&pool, &peer(1), 0);
        let _second = connect(&pool, &peer(2), 0);
        for i in 1..=2 {
            signed(&pool, "post", &peer(i), 8);
            signed(&pool, "talk", &peer(i), 8);
        }
        let _active = fill_with_pending(&pool, 3);
        let _probe = pool.reserve_xite_probe("new", &peer(999), 8).unwrap();
        assert!(pool.live(&peer(0), 0).is_some());
        assert_eq!(pool.live_peer_counts().roots.len(), 3);
        assert_eq!(pool.live_peer_counts().total, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn stale_roots_do_not_displace_a_match_or_extend_idle_lifetime() {
        let pool = Arc::new(LinkPool::default());
        let mut remotes = Vec::new();
        for i in 0..3 {
            let p = peer(i);
            remotes.push(connect(&pool, &p, 0));
            signed(&pool, "post", &p, 8);
            if i == 0 {
                let link = pool.live(&p, 0).unwrap();
                link.3.note_root_digest(
                    "post",
                    Some(epix_blob::ObjId::of(b"current")),
                    Some(epix_edx::server::MATCHED_ROOT_IDLE),
                );
            }
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        let _active = fill_with_pending(&pool, 3);
        let _probe = pool.reserve_xite_probe("new", &peer(999), 8).unwrap();
        assert_eq!(pool.live_peer_counts().total, 2);
        tokio::time::advance(LINK_POOL_IDLE).await;
        assert_eq!(pool.live_peer_counts().total, 1);
        assert!(pool.conns.lock().unwrap().contains_key(&(peer(0), 0)));
        tokio::time::advance(epix_edx::server::IDLE_TIMEOUT - LINK_POOL_IDLE).await;
        assert_eq!(pool.live_peer_counts().total, 1, "the next scheduled check can reuse the match");
        tokio::time::advance(epix_edx::server::MATCHED_ROOT_IDLE - epix_edx::server::IDLE_TIMEOUT).await;
        assert_eq!(pool.live_peer_counts().total, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn matching_get_signed_keeps_the_ordinary_remote_deadline() {
        let pool = Arc::new(LinkPool::default());
        let p = peer(1);
        let _remote = connect(&pool, &p, 0);
        signed(&pool, "post", &p, 8);
        let activity = pool.live(&p, 0).unwrap().3;
        let digest = activity.roots.lock().unwrap()["post"].id;
        let file = br#"{"address":"post","modified":1}"#;
        activity.note_checked_root("post", Some(file), Some(digest));
        tokio::time::advance(LINK_POOL_IDLE).await;
        assert_eq!(pool.live_peer_counts().total, 1);
        tokio::time::advance(epix_edx::server::IDLE_TIMEOUT - LINK_POOL_IDLE).await;
        assert_eq!(pool.live_peer_counts().total, 0);
    }

    #[tokio::test]
    async fn a_full_pool_rotates_the_requesters_own_host_before_another_xites_last() {
        let pool = Arc::new(LinkPool::default());
        let _first = connect(&pool, &peer(0), 0);
        let _second = connect(&pool, &peer(1), 0);
        signed(&pool, "post", &peer(0), 8);
        signed(&pool, "talk", &peer(1), 8);
        let _active = fill_with_pending(&pool, 2);
        let transfer = pool.live(&peer(0), 0).unwrap();
        assert!(pool.reserve_xite_probe("post", &peer(201), 8).is_none());
        drop(transfer);
        let _probe = pool.reserve_xite_probe("post", &peer(201), 8).unwrap();
        assert!(pool.live(&peer(0), 0).is_none());
        assert!(pool.reserve_xite_probe("post", &peer(202), 8).is_none());
        assert!(pool.live(&peer(1), 0).is_some());
        // Leave a path into the network for Xites beyond the node cap.
        let _new = pool.reserve_xite_probe("new", &peer(203), 8).unwrap();
        assert!(pool.live(&peer(1), 0).is_none());
    }
}
