//! `epix-peer` - the per-xite peer registry.
//!
//! A xite knows a set of peers, discovered from trackers / PEX / the DHT /
//! Reticulum announces. Each [`Peer`] carries its address, a live connection
//! flag, a reputation, and byte counters. [`Peers`] aggregates them into the
//! counts the UI reports (connected / connectable / onion / I2P / local / total) and
//! hands the worker a list of addresses to pull from.
//!
//! "Connectable" mirrors EpixNet: a peer we learned about only because it dialed
//! us (its listen port is unknown, encoded as `:0`) is *not* connectable; onion
//! and Reticulum peers always are.

use epix_core::{PeerAddr, PeerNetwork};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};

/// Keep the first peer and the order within each network. A batch capped
/// after this step can reach another network even with a deep first queue.
pub fn interleave_networks(peers: &mut Vec<PeerAddr>) {
    interleave(peers, PeerAddr::peer_network);
}

fn by_network<T>(items: impl IntoIterator<Item = T>, network: impl Fn(&T) -> PeerNetwork) -> Vec<Vec<T>> {
    let mut groups: Vec<(PeerNetwork, Vec<T>)> = Vec::new();
    for item in items {
        let route = network(&item);
        if let Some((_, bucket)) = groups.iter_mut().find(|(n, _)| *n == route) {
            bucket.push(item);
        } else {
            groups.push((route, vec![item]));
        }
    }
    groups.into_iter().map(|(_, bucket)| bucket).collect()
}

fn interleave<T>(items: &mut Vec<T>, network: impl Fn(&T) -> PeerNetwork) -> usize {
    let Some(first) = items.first().map(&network) else { return 0 };
    if items.iter().all(|p| network(p) == first) {
        return 1;
    }
    let groups = by_network(items.drain(..), network);
    let mut queues: Vec<_> = groups.into_iter().map(Vec::into_iter).collect();
    let rounds = queues.iter().map(ExactSizeIterator::len).max().unwrap_or(0);
    for _ in 0..rounds {
        items.extend(queues.iter_mut().filter_map(Iterator::next));
    }
    queues.len()
}

/// Which peer networks this node can currently DIAL. Computed by the host
/// (which knows the transport/Tor/I2P state) and passed into
/// [`Peers::connectable_dialable`], so this crate needs no transport
/// dependency. Distinct from inbound reachability: a node with no published
/// onion service can still dial onion peers if its Tor client is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialableNets {
    /// IP peers are reachable directly or through a ready Tor exit route.
    pub clearnet: bool,
    /// Tor onion dialing (the Tor client is up).
    pub onion: bool,
    /// I2P dialing (transport composed in and the session is Ready).
    pub i2p: bool,
    /// Reticulum mesh dialing (transport up).
    pub rns: bool,
}

impl DialableNets {
    /// Every network dialable - the permissive default for tests/tools.
    pub fn all() -> Self {
        Self { clearnet: true, onion: true, i2p: true, rns: true }
    }

    /// Can this node currently dial `addr`?
    pub fn can_dial(&self, addr: &PeerAddr) -> bool {
        match addr {
            PeerAddr::Ip(_) => self.clearnet,
            PeerAddr::Onion { .. } => self.onion,
            PeerAddr::I2p { .. } => self.i2p,
            PeerAddr::Rns(_) => self.rns,
            PeerAddr::Session { network, .. } => match network {
                epix_core::IpType::Ipv4 | epix_core::IpType::Ipv6 => {
                    self.clearnet && !epix_core::route_all_via_overlay()
                }
                epix_core::IpType::Onion => self.onion,
                epix_core::IpType::I2p => self.i2p,
                epix_core::IpType::Rns => self.rns,
            },
        }
    }
}

/// How many benched peers [`PeerRegistry::connectable_dialable`] will hand
/// back when NOTHING is due. Small on purpose: this is the "everything is
/// backed off" path, so every candidate is one we already know is failing,
/// and over an overlay each attempt costs a circuit. Enough to recover if the
/// bench is wrong, few enough that a xite full of dead onions stops churning
/// circuits.
const BENCHED_FANOUT: usize = 2;

/// How long a peer's data history counts toward [`Peers::connectable_for_data`]'s
/// slot preference. A time bound, not a filter: long enough to span a bulk
/// pass's between-file gaps and retry rounds, short enough that yesterday's
/// seeder does not keep outranking a replica that appeared today. Peers with
/// no (or stale) history still compete on the normal ranking and through the
/// explore rotation, so a fresh replica is never locked out of the slots.
const DATA_HISTORY_SECS: i64 = 6 * 3600;

/// The [`BENCHED_FANOUT`] peers closest to leaving their dial backoff.
/// Ordering by `retry_after` means the ones benched longest ago (shortest
/// remaining wait) are retried first, and it is stable across calls, so a pass
/// does not rotate through the whole dead set one peer at a time.
fn soonest_due<'a>(peers: impl Iterator<Item = &'a Peer>) -> Vec<&'a Peer> {
    let mut due: Vec<&Peer> = peers.collect();
    due.sort_by_key(|p| p.retry_after);
    due.truncate(BENCHED_FANOUT);
    due
}

/// Cooldown before the health prober re-checks a benched peer: ~30s doubling
/// per consecutive failure to a ~10-minute cap, plus deterministic jitter
/// (a hash of address + attempt, up to a quarter of the base) so peers
/// benched together do not re-probe in lockstep. Capped far below the dial
/// backoff's hour: the prober's whole point is spotting a recovered peer
/// within minutes.
///
/// Onion repeat offenders keep doubling PAST that cap, to a 2-hour ceiling:
/// every onion probe is a circuit build plus a descriptor fetch, and
/// re-probing a set of long-dead onions every ~10 minutes is the churn that
/// gets guards run into HSDir rate limiting. Still bounded, so a peer that
/// comes back is spotted within 2h at worst - and one answered probe or dial
/// (note_probe_ok / note_connect_ok) resets the streak the escalation is
/// driven by, so a recovering peer drops straight back to short cooldowns.
pub fn probe_cooldown_secs(addr: &PeerAddr, failures: u32) -> i64 {
    let (cap, max_shift) =
        if matches!(addr, PeerAddr::Onion { .. }) { (7200, 8) } else { (600, 5) };
    let shift = failures.saturating_sub(1).min(max_shift);
    let base = (30i64 << shift).min(cap);
    let mut h = std::collections::hash_map::DefaultHasher::new();
    addr.to_string().hash(&mut h);
    failures.hash(&mut h);
    base + (h.finish() % (base as u64 / 4 + 1)) as i64
}

/// A benched peer whose probe cooldown has expired - what the background
/// health prober re-checks.
#[derive(Debug, Clone)]
pub struct ProbeCandidate {
    pub addr: PeerAddr,
    /// Consecutive failures so far (dial failures plus failed probes).
    pub failures: u32,
    /// How long the peer has been benched (seconds since the streak began).
    pub benched_secs: i64,
    /// When the probe cooldown expired. Callers merging candidates across
    /// registries order by this (most overdue first): it is the fair-queue
    /// key - a served peer's stamp advances, a waiting peer's does not - so
    /// no candidate is starved when the prober is oversubscribed.
    pub probe_after: i64,
}

/// How long a peer has been known, as a coarse bucket: brand new, around for
/// a day, a week, or longer. Used only to break ties in peer selection.
///
/// Coarse on purpose. The signal we want is "has this peer stuck around",
/// which is a question about orders of magnitude, not seconds; comparing raw
/// timestamps would order every peer by discovery time and quietly turn a
/// tiebreak into the dominant term. A peer with no stamp (a fresh entry, or
/// one restored from a pre-durability `peers.json`) reads as brand new,
/// which is the honest answer.
fn durability_bucket(p: &Peer, now: i64) -> u8 {
    const DAY: i64 = 24 * 3600;
    if p.time_found <= 0 {
        return 0;
    }
    match now.saturating_sub(p.time_found) {
        d if d >= 30 * DAY => 3,
        d if d >= 7 * DAY => 2,
        d if d >= DAY => 1,
        _ => 0,
    }
}

/// One known peer of a xite.
#[derive(Debug, Clone)]
pub struct Peer {
    pub addr: PeerAddr,
    /// Reputation; higher = preferred. Adjusted by success/failure.
    pub reputation: i32,
    /// Unix time the peer was first seen. Locally persisted (`peers.json`),
    /// because how LONG a peer has been around is the only durability signal
    /// there is: a node that has served this xite for months is a better bet
    /// than one discovered a minute ago, and resetting it on every restart
    /// made every peer look equally new forever. Never sent to peers - a
    /// self-reported age would just be claimed by whoever benefits from it.
    pub time_found: i64,
    /// Unix time of the last successful response (0 = never).
    pub time_response: i64,
    /// Unix time the peer last DELIVERED verified data bytes to us (0 =
    /// never). Strictly stronger than `time_response`/reputation: a peer can
    /// handshake, answer bitfields and serve metadata forever without ever
    /// serving a byte of content (the gateway non-seeder), and reputation
    /// cannot tell the two apart. Recorded from fetch reports, consumed by
    /// [`Peers::connectable_for_data`]. Locally persisted, never sent to
    /// peers.
    pub time_data: i64,
    /// Consecutive connection failures.
    pub connection_errors: u32,
    /// Unix time before which selection skips the peer (exponential backoff
    /// after failures). Persisted locally (`peers.json`) so a restart does not
    /// hand every benched peer a fresh dial slot, but never sent to peers, so
    /// it stays wire-safe.
    pub retry_after: i64,
    /// Unix time before which the health prober skips the peer. Its own
    /// cooldown, separate from `retry_after`: probes cap at ~10min (2h for
    /// repeat-offender onions, see [`probe_cooldown_secs`]) while the dial
    /// backoff grows to an hour, so a recovered peer is spotted quickly
    /// without the streaming path ever redialing it. Locally persisted, like
    /// `retry_after`.
    pub probe_after: i64,
    /// Unix time the current failure streak began (0 = not benched).
    /// Locally persisted, like `retry_after`.
    pub benched_since: i64,
    /// Consecutive failed health probes since the last dial failure. Kept
    /// apart from `connection_errors` on purpose: probes run on their own
    /// clock (minutes, not fetch demand), so folding them into the dial
    /// streak would manufacture eviction-grade error counts and reputation
    /// docks for a peer no fetch ever asked for. Locally persisted, like
    /// `retry_after`.
    pub probe_failures: u32,
    /// Whether we currently hold a live connection to the peer.
    pub connected: bool,
    pub bytes_recv: u64,
    pub bytes_sent: u64,
}

impl Peer {
    pub fn new(addr: PeerAddr, now: i64) -> Self {
        Self {
            addr,
            reputation: 0,
            time_found: now,
            time_response: 0,
            time_data: 0,
            connection_errors: 0,
            retry_after: 0,
            probe_after: 0,
            benched_since: 0,
            probe_failures: 0,
            connected: false,
            bytes_recv: 0,
            bytes_sent: 0,
        }
    }

    /// Stable registry key (the address string).
    pub fn key(&self) -> String {
        self.addr.to_string()
    }

    /// A dial + handshake succeeded: clear the failure state and backoff,
    /// stamp the response time, and reward the peer.
    pub fn note_connect_ok(&mut self, now: i64) {
        self.connected = true;
        self.time_response = now;
        self.connection_errors = 0;
        self.retry_after = 0;
        self.probe_after = 0;
        self.benched_since = 0;
        self.probe_failures = 0;
        self.reputation += 1;
    }

    /// The whole consecutive-failure streak: dial failures plus the probes
    /// that failed since. Drives the probe cooldown, so the interval keeps
    /// growing whichever path records the failure.
    fn failure_streak(&self) -> u32 {
        self.connection_errors.saturating_add(self.probe_failures)
    }

    /// A dial or handshake failed/timed out: back the peer off exponentially
    /// (EpixNet-style `min(3600, 15 << errors)` seconds) so selection stops
    /// burning time on it every pass, and dock its reputation. Also stamps the
    /// probe cooldown, so the health prober never re-checks the peer more than
    /// once per interval regardless of who recorded the failure.
    pub fn note_connect_fail(&mut self, now: i64) {
        self.connected = false;
        self.connection_errors += 1;
        self.reputation -= 1;
        let shift = self.connection_errors.min(8);
        self.retry_after = now + (15i64 << shift).min(3600);
        // `== 0`, not "first error": a peer restored from disk mid-streak
        // has errors > 0 with no stamp yet, and must not keep a zero stamp
        // (which reads as a bench as old as the epoch) forever.
        if self.benched_since == 0 {
            self.benched_since = now;
        }
        self.probe_after = now + probe_cooldown_secs(&self.addr, self.failure_streak());
    }

    /// A health probe's dial + Ping answered: lift the dial backoff so
    /// selection may retry the peer at once, and re-arm the probe cooldown.
    /// Deliberately NOT [`Self::note_connect_ok`]: a ping is strictly weaker
    /// evidence than the fetch-level failures that bench a peer (a zombie
    /// handshakes fine but never serves), so the error streak, reputation and
    /// response stamp are left for a real fetch to clear - resetting them
    /// here pinned the backoff at its first rung and resurrected
    /// ping-alive-but-fetch-dead peers every cooldown.
    pub fn note_probe_ok(&mut self, now: i64) {
        self.retry_after = 0;
        self.probe_failures = 0;
        self.probe_after = now + probe_cooldown_secs(&self.addr, self.connection_errors);
    }

    /// A health probe went unanswered: keep the peer benched (the dial
    /// backoff re-arms so selection stays away) and grow the probe cooldown.
    /// The dial streak and reputation are NOT touched - probes run every few
    /// minutes with zero fetch demand, so counting them as connection errors
    /// would walk any benched peer to the eviction threshold and deep
    /// negative reputation far faster than the dial path ever could.
    pub fn note_probe_fail(&mut self, now: i64) {
        self.probe_failures = self.probe_failures.saturating_add(1);
        let streak = self.failure_streak();
        self.retry_after = now + (15i64 << streak.min(8)).min(3600);
        self.probe_after = now + probe_cooldown_secs(&self.addr, streak);
        if self.benched_since == 0 {
            self.benched_since = now;
        }
    }

    /// A file downloaded from the peer and verified: the strongest positive
    /// signal a peer can give.
    pub fn note_file_ok(&mut self, now: i64) {
        self.time_response = now;
        self.reputation += 1;
    }

    /// The peer delivered verified data groups in a fetch: stamp its data
    /// history. Deliberately NOT a reputation event - the fetch paths already
    /// score outcomes; this records the one fact reputation loses, that the
    /// peer actually served content bytes.
    pub fn note_data_served(&mut self, now: i64) {
        self.time_data = now;
    }

    /// Whether the peer served data recently enough to earn a fetch-slot
    /// preference (see [`Peers::connectable_for_data`]).
    fn has_recent_data(&self, now: i64) -> bool {
        self.time_data != 0 && now.saturating_sub(self.time_data) < DATA_HISTORY_SECS
    }

    /// A file fetch failed (refused, timed out, or hash mismatch). Reputation
    /// only - the dial itself worked, and the peer may serve other files, so
    /// it is deprioritized rather than backed off.
    pub fn note_file_fail(&mut self) {
        self.reputation -= 1;
    }

    /// Count reverse sessions on the network that accepted them.
    pub fn is_onion(&self) -> bool {
        self.addr.ip_type() == epix_core::IpType::Onion
    }

    pub fn is_i2p(&self) -> bool {
        self.addr.ip_type() == epix_core::IpType::I2p
    }

    /// Can we dial it? IP peers with a real listen port, plus all onion/RNS
    /// peers. An IP peer with port 0 only ever dialed us - not connectable.
    pub fn is_connectable(&self) -> bool {
        match &self.addr {
            PeerAddr::Ip(sa) => sa.port() != 0,
            PeerAddr::Onion { port, .. } => *port != 0,
            // I2P is addressed by destination, not port - always dialable.
            PeerAddr::I2p { .. } | PeerAddr::Rns(_) => true,
            PeerAddr::Session { .. } => self.addr.is_wellformed(),
        }
    }

    /// A private/loopback LAN peer.
    pub fn is_local(&self) -> bool {
        match &self.addr {
            PeerAddr::Ip(SocketAddr::V4(v4)) => {
                v4.ip().is_private() || v4.ip().is_loopback() || v4.ip().is_link_local()
            }
            PeerAddr::Ip(SocketAddr::V6(v6)) => {
                let ip = IpAddr::V6(*v6.ip());
                ip.is_loopback()
            }
            _ => false,
        }
    }
}

/// Network counts cover all known endpoints, including disconnected ones.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerCounts {
    pub total: usize,
    pub connected: usize,
    pub connectable: usize,
    pub onion: usize,
    pub i2p: usize,
    pub local: usize,
}

/// Most peers one xite's table holds. Every discovery path (trackers, DHT,
/// PEX, update dial-back hints, LAN) ends in this table and none of them
/// proves an address exists, so without a ceiling any peer could grow it
/// without limit: it is held in memory, walked and sorted on every selection
/// pass, written whole to `peers.json` and reloaded at boot. Sized like a
/// large BitTorrent peer list, far above what selection can dial through.
pub const MAX_PEERS: usize = 4_000;

/// A xite's peer set, bounded at [`MAX_PEERS`].
#[derive(Debug, Default)]
pub struct Peers {
    map: HashMap<String, Peer>,
}

impl Peers {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Insert a peer if unknown (returns whether it was newly added).
    pub fn add(&mut self, addr: PeerAddr, now: i64) -> bool {
        self.restore(Peer::new(addr, now))
    }

    /// Add many peers, returning how many were new.
    pub fn add_many(&mut self, addrs: impl IntoIterator<Item = PeerAddr>, now: i64) -> usize {
        addrs.into_iter().filter(|a| self.add(a.clone(), now)).count()
    }

    /// Insert a peer carrying learned state (the boot restore) if unknown.
    /// A full table ([`MAX_PEERS`]) admits it only by dropping an entry
    /// that never proved itself; with none left to drop it is refused.
    pub fn restore(&mut self, peer: Peer) -> bool {
        let key = peer.key();
        if self.map.contains_key(&key) {
            return false;
        }
        if self.map.len() >= MAX_PEERS && !self.evict_unproven() {
            return false;
        }
        self.map.insert(key, peer);
        true
    }

    /// Make room in a full table by dropping the least valuable peer that
    /// has never proved itself: not connected, never answered, never served
    /// data. Most failures first, then lowest reputation, then oldest, so a
    /// flood of invented addresses churns through other unproven entries
    /// and can never push out a peer that actually worked. Live session
    /// handles are not gossip and are never dropped here.
    fn evict_unproven(&mut self) -> bool {
        let victim = self
            .map
            .iter()
            .filter(|(_, p)| {
                !p.connected && p.time_response == 0 && p.time_data == 0 && !p.addr.is_session()
            })
            .max_by_key(|(_, p)| {
                (
                    p.connection_errors,
                    std::cmp::Reverse(p.reputation),
                    std::cmp::Reverse(p.time_found),
                )
            })
            .map(|(key, _)| key.clone());
        match victim {
            Some(key) => self.map.remove(&key).is_some(),
            None => false,
        }
    }

    pub fn get(&self, addr: &PeerAddr) -> Option<&Peer> {
        self.map.get(&addr.to_string())
    }

    pub fn get_mut(&mut self, addr: &PeerAddr) -> Option<&mut Peer> {
        self.map.get_mut(&addr.to_string())
    }

    pub fn peers(&self) -> impl Iterator<Item = &Peer> {
        self.map.values()
    }

    /// Mark a peer connected/disconnected, updating `time_response` on connect.
    pub fn set_connected(&mut self, addr: &PeerAddr, connected: bool, now: i64) {
        if let Some(peer) = self.map.get_mut(&addr.to_string()) {
            peer.connected = connected;
            if connected {
                peer.time_response = now;
                peer.connection_errors = 0;
            }
        }
    }

    /// Reconcile every peer's live-connection flag against the addresses the
    /// caller actually holds links to: members are marked connected (as
    /// [`Self::set_connected`] would), everyone else is cleared. The clearing
    /// half is the point - individual connect notes only ever SET the flag,
    /// nothing marks a dropped link disconnected, and one stale `connected`
    /// in an idle registry permanently hid the peer from the health prober's
    /// any-registry exclusion.
    pub fn sync_connected(&mut self, live: &std::collections::HashSet<String>, now: i64) {
        for peer in self.map.values_mut() {
            if live.contains(&peer.addr.to_string()) {
                peer.connected = true;
                peer.time_response = now;
                peer.connection_errors = 0;
            } else {
                peer.connected = false;
            }
        }
    }

    /// Drop peers that keep failing and haven't answered recently (or ever).
    /// Without eviction a dead address - a node's old port after a config
    /// change, or an adopted ephemeral port - stays in the table forever,
    /// gets persisted to peers.json, and keeps spreading to other nodes via
    /// PEX. Six consecutive failures is past the backoff ceiling, so the
    /// peer got a fair retry window before it is dropped; a currently
    /// connected peer is never evicted. Returns how many were removed.
    pub fn evict_dead(&mut self, now: i64) -> usize {
        const MAX_ERRORS: u32 = 6;
        const RESPONSE_GRACE_SECS: i64 = 4 * 3600;
        self.retain(|p| {
            if p.connected || p.connection_errors < MAX_ERRORS {
                return true;
            }
            p.time_response != 0 && now - p.time_response < RESPONSE_GRACE_SECS
        })
    }

    /// Drop every peer failing the predicate, returning how many were
    /// removed. The persist janitor uses this to purge entries that never
    /// belonged (malformed placeholder shapes, the node's own addresses).
    pub fn retain(&mut self, keep: impl Fn(&Peer) -> bool) -> usize {
        let before = self.map.len();
        self.map.retain(|_, p| keep(p));
        before - self.map.len()
    }

    /// Record transferred bytes against a peer.
    pub fn record_transfer(&mut self, addr: &PeerAddr, recv: u64, sent: u64) {
        if let Some(peer) = self.map.get_mut(&addr.to_string()) {
            peer.bytes_recv += recv;
            peer.bytes_sent += sent;
        }
    }

    /// The connectable peer addresses (for the worker), best reputation first.
    /// Network-blind and backoff-blind; prefer [`Self::connectable_dialable`]
    /// when the caller knows which networks it can dial.
    pub fn connectable(&self, limit: usize) -> Vec<PeerAddr> {
        let mut peers: Vec<&Peer> = self.map.values().filter(|p| p.is_connectable()).collect();
        peers.sort_by(|a, b| b.reputation.cmp(&a.reputation));
        peers.into_iter().take(limit).map(|p| p.addr.clone()).collect()
    }

    /// The peers a sync pass should actually try: connectable, on a network
    /// this node can dial right now, and not in failure backoff - so a
    /// clearnet-only node stops handing the worker onion/i2p peers it can
    /// never reach (which crowded reachable peers out of the `limit`), and
    /// dead peers stop being redialed every pass.
    ///
    /// Ordering: REPUTATION first, then dialable clearnet before overlay (a
    /// direct socket is faster than a circuit) as the tiebreak, then fewer
    /// connection errors, then most recent response. Reputation must outrank
    /// the network preference: on a xite with more clearnet peers than the
    /// limit, a network-first sort returns an all-clearnet list forever, and
    /// an overlay-only publisher (the one peer that HAS a pending update's
    /// files) is never dialed no matter how often the clearnet peers fail.
    /// Reputation-first converges: one failed pass sinks the useless peers
    /// below the untried ones.
    ///
    /// Fallback: if the filters leave nothing but connectable peers exist,
    /// degrade gracefully - first drop the backoff filter (all candidates
    /// backed off: retrying a few early beats idling), then the network filter
    /// (an overlay-only xite on a node whose overlay is still warming up must
    /// still get candidates rather than starve). A node with any reachable
    /// peer can therefore never regress to an empty list.
    ///
    /// Both fallbacks are capped at [`BENCHED_FANOUT`], and take the peers
    /// CLOSEST TO DUE rather than the whole benched set. Returning all of them
    /// meant every pass re-dialed every dead peer - and with a xite whose
    /// peers are all unreachable onions, each of those dials is a Tor circuit
    /// and a descriptor fetch that fails. Measured on the gateway, that churn
    /// ran arti's guards up to a 70% circuit failure rate, at which point it
    /// disables the guard; with its guards disabled the onion service could
    /// not publish its descriptor (3829 upload timeouts in 24h), so the node
    /// went unreachable over Tor entirely. Recovery does not depend on this
    /// path anyway: the background prober re-checks benched peers on their own
    /// cooldown and lifts the backoff the moment one answers.
    pub fn connectable_dialable(&self, limit: usize, nets: DialableNets, now: i64) -> Vec<PeerAddr> {
        Self::sample(&self.ranked_dialable(nets, now, false, true), limit, now, 1)
    }

    /// A root check can retain hosts independently on each network. Sample
    /// each ranked list before combining them, so one busy network cannot
    /// crowd all the others out of either the proven or the rotating slots.
    pub fn connectable_for_updates(
        &self,
        limit: usize,
        nets: DialableNets,
        now: i64,
        eligible: impl Fn(&PeerAddr) -> bool,
    ) -> Vec<PeerAddr> {
        self.connectable_for_updates_with_live(limit, nets, now, eligible, |_| false)
    }

    /// Check already open links before a fresh dial can evict them. Apply
    /// this preference within each sample so it cannot change which peers
    /// are checked, suppress exploration or crowd out another network.
    pub fn connectable_for_updates_with_live(
        &self,
        limit: usize,
        nets: DialableNets,
        now: i64,
        eligible: impl Fn(&PeerAddr) -> bool,
        reusable: impl Fn(&PeerAddr) -> bool,
    ) -> Vec<PeerAddr> {
        let ranked = self.ranked_dialable(nets, now, false, true);
        let ready = ranked.into_iter().filter(|p| {
            nets.can_dial(&p.addr) && (p.connected || p.retry_after <= now) && eligible(&p.addr)
        });
        let groups = by_network(ready, |p| p.addr.peer_network());
        let mut out = Vec::new();
        for peers in groups {
            let mut sample = Self::sample(&peers, limit, now, 1);
            // Snapshot liveness once per selected peer, before reserving
            // the newcomer slot. Preserve rankings within each tier.
            sample.sort_by_cached_key(|peer| !reusable(peer));
            // Give a new source a chance against a full set of old hosts.
            // Keep room at the front for the best peer and an announcing seed.
            if limit >= 3 && peers.len() >= limit {
                if let Some(p) = peers.iter()
                    .filter(|p| p.time_response == 0 && p.connection_errors == 0
                        && !p.addr.is_session() && now.saturating_sub(p.time_found) <= 300)
                    .max_by_key(|p| p.time_found)
                {
                    if !sample[..2].contains(&p.addr) {
                        sample.retain(|peer| *peer != p.addr);
                        sample.insert(2, p.addr.clone());
                    }
                }
            }
            out.extend(sample);
        }
        interleave_networks(&mut out);
        out
    }

    /// [`Self::connectable_dialable`] for DATA-fetch session slots: peers
    /// that recently delivered verified data bytes ([`Peer::note_data_served`],
    /// within [`DATA_HISTORY_SECS`]) rank ahead of everything else. Reputation
    /// alone cannot make that cut - a metadata responder earns ConnectOk/
    /// FileOk credit forever without serving a content byte, and at 8 session
    /// slots such a peer squats a dial slot every fetch while an actual byte
    /// source sits below the cut. A preference, never a filter: peers with no
    /// history keep their normal ranking and the explore rotation still
    /// samples them, so a fresh replica gets its first chance to serve.
    pub fn connectable_for_data(&self, limit: usize, nets: DialableNets, now: i64) -> Vec<PeerAddr> {
        let mut ranked = self.ranked_dialable(nets, now, true, true);
        // A data session still has one total work budget. Spread each tier
        // across networks without promoting unproven peers over byte sources.
        let known = ranked.partition_point(|peer| peer.has_recent_data(now));
        let mut unproven = ranked.split_off(known);
        let proven_routes = interleave(&mut ranked, |p| p.addr.peer_network());
        let other_routes = interleave(&mut unproven, |p| p.addr.peer_network());
        ranked.extend(unproven);
        Self::sample(&ranked, limit, now, proven_routes.max(other_routes))
    }

    /// Outbound addresses for control requests and the ordinary relay
    /// fanout. A reverse session can serve files and take updates, but the
    /// dialer does not install a control provider on its end of the link.
    pub fn outbound(&self, limit: usize, nets: DialableNets, now: i64) -> Vec<PeerAddr> {
        Self::sample(&self.ranked_dialable(nets, now, false, false), limit, now, 1)
    }

    fn ranked_dialable(
        &self,
        nets: DialableNets,
        now: i64,
        prefer_data: bool,
        include_sessions: bool,
    ) -> Vec<&Peer> {
        let connectable: Vec<&Peer> = self.map.values()
            .filter(|p| (include_sessions || !p.addr.is_session()) && p.is_connectable())
            .collect();
        let mut peers: Vec<&Peer> = connectable
            .iter()
            .copied()
            .filter(|p| nets.can_dial(&p.addr) && p.retry_after <= now)
            .collect();
        if peers.is_empty() {
            peers = soonest_due(connectable.iter().copied().filter(|p| nets.can_dial(&p.addr)));
        }
        if peers.is_empty() {
            peers = soonest_due(connectable.iter().copied());
        }
        // Clearnet first normally (a direct socket beats a circuit) - but in
        // Tor-always mode that inverts: an onion peer is one rendezvous, while
        // an Ip peer needs an exit circuit out to a host that is usually not
        // even reachable from the outside. Preferring clearnet there spends
        // every slot on doomed exit dials while the onion seed sits unused.
        let prefer_overlay = epix_core::route_all_via_overlay();
        let net_rank = |p: &Peer| {
            let overlay = p.addr.is_overlay();
            if overlay == prefer_overlay {
                0
            } else {
                1
            }
        };
        // Data history outranks reputation when the caller asked for it: the
        // whole point is overriding a ranking that reputation gets wrong.
        let data_rank = |p: &Peer| if prefer_data && p.has_recent_data(now) { 0u8 } else { 1 };
        peers.sort_by(|a, b| {
            data_rank(a)
                .cmp(&data_rank(b))
                .then(b.reputation.cmp(&a.reputation))
                .then(net_rank(a).cmp(&net_rank(b)))
                .then(a.connection_errors.cmp(&b.connection_errors))
                // Among peers that are otherwise equally good, prefer the one
                // that has been around longest. Content survives because
                // somebody keeps seeding it, and the peers most likely to
                // still be there in a month are the ones that were already
                // there last month. Bucketed rather than raw so it breaks
                // ties without becoming a ranking of its own - a peer found
                // an hour ago must not outrank a healthier one found now.
                .then(durability_bucket(b, now).cmp(&durability_bucket(a, now)))
                .then(b.time_response.cmp(&a.time_response))
        });
        peers
    }

    fn sample(peers: &[&Peer], limit: usize, now: i64, routes: usize) -> Vec<PeerAddr> {
        if peers.len() <= limit || limit <= routes {
            return peers.iter().take(limit).map(|p| p.addr.clone()).collect();
        }
        // Exploit + explore: half the sample follows the ranking, the rest
        // rotates through the remaining candidates (advancing with time), so
        // every known peer gets sampled within a bounded number of passes.
        // Pure ranking starved the tail: a stale-but-responsive peer nets
        // zero reputation per pass (ConnectOk +1, FileFail -1) and so keeps
        // its slot forever, while the one peer that actually has a new
        // version - ranked last if it is overlay-only - never gets dialed.
        let keep = (limit / 2).max(routes);
        let mut out: Vec<PeerAddr> = peers.iter().take(keep).map(|p| p.addr.clone()).collect();
        let rest = &peers[keep..];
        // Advance a full window per minute, so successive retry passes walk
        // disjoint slices of the tail and the whole registry is covered in
        // ceil(rest/window) passes rather than one position at a time.
        let window = (limit - keep).min(rest.len()).max(1);
        let offset = (((now.max(0) as usize) / 60) * window) % rest.len();
        for i in 0..window {
            out.push(rest[(offset + i) % rest.len()].addr.clone());
        }
        out
    }

    /// Benched peers due for a health probe: a failure streak, not connected,
    /// connectable, on a dialable network, and past their probe cooldown
    /// ([`probe_cooldown_secs`]). Most overdue first, capped at `limit`.
    /// Healthy peers (no streak) and in-use peers never appear, so a probe
    /// can never land on a peer the streaming path is happily using, and the
    /// cooldown gate bounds probe frequency per peer.
    pub fn probe_candidates(
        &self,
        nets: DialableNets,
        now: i64,
        limit: usize,
    ) -> Vec<ProbeCandidate> {
        let mut due: Vec<&Peer> = self
            .map
            .values()
            .filter(|p| {
                !p.connected
                    && p.connection_errors > 0
                    && p.is_connectable()
                    && nets.can_dial(&p.addr)
                    && p.probe_after <= now
            })
            .collect();
        due.sort_by_key(|p| p.probe_after);
        due.into_iter()
            .take(limit)
            .map(|p| ProbeCandidate {
                addr: p.addr.clone(),
                failures: p.failure_streak(),
                benched_secs: (now - p.benched_since).max(0),
                probe_after: p.probe_after,
            })
            .collect()
    }

    pub fn counts(&self) -> PeerCounts {
        let mut c = PeerCounts { total: self.map.len(), ..Default::default() };
        for peer in self.map.values() {
            if peer.connected {
                c.connected += 1;
            }
            if peer.is_connectable() {
                c.connectable += 1;
            }
            if peer.is_onion() {
                c.onion += 1;
            }
            if peer.is_i2p() {
                c.i2p += 1;
            }
            if peer.is_local() {
                c.local += 1;
            }
        }
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> PeerAddr {
        PeerAddr::parse(s).unwrap()
    }

    fn tor(n: usize) -> PeerAddr {
        PeerAddr::Onion { host: format!("onion{n}"), port: 26552 }
    }

    fn i2p(n: usize) -> PeerAddr {
        PeerAddr::I2p { dest: format!("router{n}.b32"), port: 26552 }
    }

    #[test]
    fn mixed_batches_keep_the_first_source_and_intra_network_order() {
        let session = PeerAddr::Session { id: [42; 32], network: epix_core::IpType::I2p };
        let mut peers = vec![i2p(1), session.clone(), i2p(3), tor(1), tor(2)];
        interleave_networks(&mut peers);
        assert_eq!(peers, [i2p(1), tor(1), session, tor(2), i2p(3)]);
    }

    #[test]
    fn updates_fill_each_network_without_widening_transfer_or_relay_limits() {
        let now = 10_000;
        let mut peers = Peers::new();
        for i in 0..80 {
            let addr = tor(i);
            peers.add(addr.clone(), 1);
            peers.get_mut(&addr).unwrap().reputation = 100 - i as i32;
        }
        for i in 0..10 {
            peers.add(i2p(i), 1);
        }
        peers.get_mut(&i2p(0)).unwrap().note_connect_fail(now);
        let nets = DialableNets::all();
        let selected = peers.connectable_for_updates(8, nets, now, |p| *p != i2p(1));
        assert_eq!(selected.len(), 16);
        assert_eq!(selected[0], tor(0));
        assert!(selected.chunks_exact(2).all(|pair| {
            pair[0].peer_network() == PeerNetwork::Tor && pair[1].peer_network() == PeerNetwork::I2p
        }));
        assert!(!selected.contains(&i2p(0)) && !selected.contains(&i2p(1)));
        assert_eq!(peers.outbound(8, nets, now).len(), 8);
        assert_eq!(peers.connectable_for_updates(1, nets, now, |_| true).len(), 2);
        let data = peers.connectable_for_data(8, nets, now);
        assert_eq!(data.len(), 8);
        assert_eq!(data[1].peer_network(), PeerNetwork::I2p);
        assert!(!data.contains(&i2p(0)));
        peers.get_mut(&i2p(2)).unwrap().note_data_served(now);
        assert_eq!(peers.connectable_for_data(1, nets, now), [i2p(2)]);
        assert!(peers.connectable_for_data(0, nets, now).is_empty());
    }

    #[test]
    fn each_full_network_explores_a_new_contact() {
        let now = 10_000;
        let mut peers = Peers::new();
        for addr in [tor, i2p] {
            for i in 0..64 {
                peers.add(addr(i), 1);
                peers.get_mut(&addr(i)).unwrap().reputation = 100 - i as i32;
            }
            peers.add(addr(64), now);
        }
        let selected = peers.connectable_for_updates(10, DialableNets::all(), now, |_| true);
        for addr in [tor, i2p] {
            assert!(selected[..2].contains(&addr(0)));
            assert!(selected[..6].contains(&addr(64)));
        }
        let mut live_first = peers.connectable_for_updates_with_live(
            10, DialableNets::all(), now, |_| true, |p| *p == tor(3) || *p == i2p(4),
        );
        assert!(live_first[..2].contains(&tor(3)) && live_first[..2].contains(&i2p(4)));
        assert_eq!(live_first[4..6], selected[4..6]);
        assert_eq!(selected.len(), live_first.len());
        assert!(selected.iter().all(|peer| live_first.contains(peer)));
        live_first.retain(|p| *p != tor(3) && *p != i2p(4) && *p != tor(64) && *p != i2p(64));
        assert_eq!(live_first[..4], selected[..4]);
    }

    #[test]
    fn selection_rotates_through_the_tail_over_time() {
        // 30 equal-reputation clearnet peers, one onion peer (ranked last by
        // net_rank), sample limit 10. With pure ranking the onion never
        // appeared; the rotation half of the sample must reach it within a
        // bounded number of minute-spaced passes.
        let mut peers = Peers::default();
        for i in 0..30 {
            peers.add(ip(&format!("10.0.0.{}:15441", i + 1)), 0);
        }
        let onion = ip("expyuzz4wqqyqhjn.onion:15441");
        peers.add(onion.clone(), 0);

        let mut seen_onion = false;
        let mut all_seen: std::collections::HashSet<String> = Default::default();
        for pass in 0..8 {
            let sample = peers.connectable_dialable(10, DialableNets::all(), pass * 60);
            assert_eq!(sample.len(), 10);
            for a in &sample {
                all_seen.insert(a.to_string());
                if *a == onion {
                    seen_onion = true;
                }
            }
        }
        assert!(seen_onion, "the tail-ranked onion peer was never sampled");
        assert_eq!(all_seen.len(), 31, "every known peer gets a turn across passes");
    }

    #[test]
    fn classifies_peers() {
        let clearnet = Peer::new(ip("8.8.8.8:15441"), 0);
        assert!(clearnet.is_connectable() && !clearnet.is_onion() && !clearnet.is_local());

        let inbound_only = Peer::new(ip("8.8.8.8:0"), 0);
        assert!(!inbound_only.is_connectable(), "port 0 = dialed us, not connectable");

        let lan = Peer::new(ip("192.168.1.5:15441"), 0);
        assert!(lan.is_local() && lan.is_connectable());

        let onion = Peer::new(ip("expyuzz4wqqyqhjn.onion:15441"), 0);
        assert!(onion.is_onion() && onion.is_connectable() && !onion.is_local());
    }

    #[test]
    fn network_counts_include_saved_endpoints_and_reverse_sessions() {
        use epix_core::IpType;

        let mut peers = Peers::new();
        let i2p = ip("example.b32.i2p:26552");
        let incoming = PeerAddr::Session { id: [1; 32], network: IpType::I2p };
        peers.add_many([
            i2p.clone(),
            i2p,
            incoming.clone(),
            ip("expyuzz4wqqyqhjn.onion:26552"),
            PeerAddr::Session { id: [2; 32], network: IpType::Onion },
            ip("192.168.1.1:26552"),
        ], 100);
        peers.set_connected(&incoming, true, 200);
        let counts = peers.counts();
        assert_eq!(counts.total, 5);
        assert_eq!(counts.connected, 1);
        assert_eq!(counts.i2p, 2);
        assert_eq!(counts.onion, 2);
        assert_eq!(counts.local, 1);
    }

    #[test]
    fn registry_counts_and_dedupes() {
        let mut peers = Peers::new();
        assert_eq!(peers.add_many([ip("8.8.8.8:15441"), ip("192.168.0.2:15441"), ip("expyuzz4wqqyqhjn.onion:15441")], 100), 3);
        assert_eq!(peers.add(ip("8.8.8.8:15441"), 100), false, "dedupe");
        assert!(peers.add(ip("8.8.8.8:0"), 100), "different port = different peer");

        peers.set_connected(&ip("8.8.8.8:15441"), true, 200);
        peers.record_transfer(&ip("8.8.8.8:15441"), 1000, 40);

        let c = peers.counts();
        assert_eq!(c.total, 4);
        assert_eq!(c.connected, 1);
        assert_eq!(c.onion, 1);
        assert_eq!(c.local, 1);
        assert_eq!(c.connectable, 3, "the :0 peer is not connectable");

        assert_eq!(peers.get(&ip("8.8.8.8:15441")).unwrap().bytes_recv, 1000);
        assert_eq!(peers.connectable(10).len(), 3);
    }

    /// Networks: clearnet only (the common cold-start node).
    fn clearnet_only() -> DialableNets {
        DialableNets { clearnet: true, onion: false, i2p: false, rns: false }
    }

    #[test]
    fn dialable_filter_excludes_unreachable_networks() {
        let mut peers = Peers::new();
        peers.add(ip("8.8.8.8:15441"), 0);
        peers.add(ip("expyuzz4wqqyqhjn.onion:15441"), 0);

        // A clearnet-only node gets only the clearnet peer...
        let got = peers.connectable_dialable(10, clearnet_only(), 100);
        assert_eq!(got, vec![ip("8.8.8.8:15441")]);

        // ...but an onion-only xite still gets its onion peer (fallback)
        // instead of an empty list.
        let mut onion_only = Peers::new();
        onion_only.add(ip("expyuzz4wqqyqhjn.onion:15441"), 0);
        let got = onion_only.connectable_dialable(10, clearnet_only(), 100);
        assert_eq!(got, vec![ip("expyuzz4wqqyqhjn.onion:15441")]);

        // With Tor dialable, both come back, clearnet preferred.
        let got = peers.connectable_dialable(10, DialableNets::all(), 100);
        assert_eq!(got[0], ip("8.8.8.8:15441"));
        assert_eq!(got.len(), 2);
    }

    #[test]
    fn backoff_excludes_then_readmits_failed_peers() {
        let mut peers = Peers::new();
        peers.add(ip("1.1.1.1:15441"), 0);
        peers.add(ip("2.2.2.2:15441"), 0);

        // 1.1.1.1 failed a dial at t=100: backed off 30s (15 << 1).
        peers.get_mut(&ip("1.1.1.1:15441")).unwrap().note_connect_fail(100);
        let got = peers.connectable_dialable(10, DialableNets::all(), 101);
        assert_eq!(got, vec![ip("2.2.2.2:15441")], "backed-off peer skipped");

        // After the window it comes back (ranked last: reputation dropped).
        let got = peers.connectable_dialable(10, DialableNets::all(), 200);
        assert_eq!(got, vec![ip("2.2.2.2:15441"), ip("1.1.1.1:15441")]);

        // Repeated failures grow the window exponentially, capped at 3600.
        let p = peers.get_mut(&ip("1.1.1.1:15441")).unwrap();
        for _ in 0..10 {
            p.note_connect_fail(1000);
        }
        assert_eq!(p.retry_after, 1000 + 3600, "cap");
        assert_eq!(p.connection_errors, 11);

        // A success clears everything.
        p.note_connect_ok(2000);
        assert_eq!(p.connection_errors, 0);
        assert_eq!(p.retry_after, 0);
        assert!(p.connected);

        // If EVERY candidate is backed off, selection degrades to retrying
        // them rather than returning nothing.
        let mut all_down = Peers::new();
        all_down.add(ip("3.3.3.3:15441"), 0);
        all_down.get_mut(&ip("3.3.3.3:15441")).unwrap().note_connect_fail(100);
        let got = all_down.connectable_dialable(10, DialableNets::all(), 101);
        assert_eq!(got, vec![ip("3.3.3.3:15441")], "never starve the caller");
    }

    #[test]
    fn probe_cooldown_doubles_to_a_cap_with_deterministic_jitter() {
        let addr = ip("5.5.5.5:15441");
        // Base ~30s doubling per failure, capped at 600s; jitter adds at most
        // a quarter of the base on top.
        for (failures, base) in [(1, 30), (2, 60), (3, 120), (4, 240), (5, 480), (6, 600), (20, 600)]
        {
            let cd = probe_cooldown_secs(&addr, failures);
            assert!(
                cd >= base && cd <= base + base / 4,
                "failures={failures}: {cd} outside [{base}, {}]",
                base + base / 4
            );
            assert_eq!(cd, probe_cooldown_secs(&addr, failures), "jitter is deterministic");
        }
        // The jitter source is the address + attempt, so two peers benched at
        // the same instant still spread out (for at least one attempt count).
        let other = ip("6.6.6.6:15441");
        assert!(
            (1..=6).any(|n| probe_cooldown_secs(&addr, n) != probe_cooldown_secs(&other, n)),
            "different addresses never de-synchronized"
        );
    }

    #[test]
    fn probe_candidates_wait_out_the_cooldown_then_come_due() {
        let mut peers = Peers::new();
        let down = ip("1.1.1.1:15441");
        peers.add(down.clone(), 0);
        peers.add(ip("2.2.2.2:15441"), 0);
        peers.get_mut(&down).unwrap().note_connect_fail(100);

        // Inside the cooldown: nothing to probe (never more than once per
        // interval).
        assert!(peers.probe_candidates(DialableNets::all(), 101, 10).is_empty());

        // Past it: due, reporting the streak and bench age. The healthy
        // 2.2.2.2 (no failures) is never a candidate.
        let cd = probe_cooldown_secs(&down, 1);
        let due = peers.probe_candidates(DialableNets::all(), 100 + cd, 10);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].addr, down);
        assert_eq!(due[0].failures, 1);
        assert_eq!(due[0].benched_secs, cd);
    }

    #[test]
    fn failed_probes_grow_the_cooldown_and_a_success_reinstates() {
        let mut peers = Peers::new();
        let down = ip("1.1.1.1:15441");
        peers.add(down.clone(), 0);

        // Each failed probe advances the cooldown exponentially (up to the
        // cap) - the peer is due only after the grown interval, never sooner.
        let mut now = 100;
        for attempt in 1..=8u32 {
            peers.get_mut(&down).unwrap().note_connect_fail(now);
            let cd = probe_cooldown_secs(&down, attempt);
            assert!(
                peers.probe_candidates(DialableNets::all(), now + cd - 1, 10).is_empty(),
                "attempt {attempt}: probed before its cooldown"
            );
            let due = peers.probe_candidates(DialableNets::all(), now + cd, 10);
            assert_eq!(due.len(), 1, "attempt {attempt}");
            now += cd;
        }
        // Streak of 8, but the interval stays at the ~10min cap (+ jitter).
        assert!(probe_cooldown_secs(&down, 8) <= 750, "cap holds (600s + 25% jitter)");
        assert_eq!(
            peers.get(&down).unwrap().benched_since,
            100,
            "the streak start survives re-benching"
        );

        // The peer answers a probe: backoff cleared, selection returns it
        // immediately, and it is no longer a probe candidate.
        peers.get_mut(&down).unwrap().note_connect_ok(now);
        assert!(peers
            .connectable_dialable(10, DialableNets::all(), now + 1)
            .contains(&down));
        peers.set_connected(&down, false, now);
        assert!(peers.probe_candidates(DialableNets::all(), now + 3600, 10).is_empty());
    }

    /// When every peer is backed off, selection hands back only the few
    /// closest to due - not the whole dead set. A xite whose peers are all
    /// unreachable onions otherwise re-dialed all of them on every pass, and
    /// each of those is a Tor circuit that fails; on the gateway that churn
    /// pushed arti's guards to a 70% circuit failure rate, it disabled them,
    /// and the onion service stopped being able to publish its descriptor.
    #[test]
    fn an_all_benched_registry_retries_only_the_soonest_due() {
        let mut peers = Peers::new();
        let now = 1_000i64;
        // Six dead peers, benched with increasing remaining wait.
        for i in 0..6u32 {
            let a = ip(&format!("10.0.0.{}:26552", i + 1));
            peers.add(a.clone(), 0);
            let p = peers.get_mut(&a).unwrap();
            p.note_connect_fail(now);
            p.retry_after = now + 100 + i as i64 * 10;
        }
        let got = peers.connectable_dialable(10, DialableNets::all(), now);
        assert_eq!(got.len(), BENCHED_FANOUT, "only a couple retried, not all six: {got:?}");

        // And they are the ones closest to leaving backoff.
        for (i, addr) in got.iter().enumerate() {
            let want = format!("10.0.0.{}:26552", i + 1);
            assert_eq!(addr.to_string(), want, "retry #{i} is the soonest due");
        }

        // Once one is genuinely due, the normal path returns it and the
        // capped fallback is not used at all.
        let due = peers.connectable_dialable(10, DialableNets::all(), now + 105);
        assert_eq!(due.len(), 1, "only the peer whose backoff expired: {due:?}");
    }

    #[test]
    fn probe_outcomes_leave_the_dial_streak_and_reputation_alone() {
        let mut peers = Peers::new();
        let down = ip("1.1.1.1:15441");
        peers.add(down.clone(), 0);
        let p = peers.get_mut(&down).unwrap();
        p.note_connect_fail(100);
        let rep = p.reputation;

        // Failed probes: the cooldown and dial backoff grow, but the error
        // streak and reputation stay - probes run with zero fetch demand and
        // must not manufacture eviction streaks or deep negative rank.
        p.note_probe_fail(200);
        p.note_probe_fail(400);
        assert_eq!(p.connection_errors, 1);
        assert_eq!(p.probe_failures, 2);
        assert_eq!(p.reputation, rep);
        assert!(p.retry_after > 400, "selection stays away while probes fail");
        assert!(p.probe_after > 400);

        // An answered probe lifts the dial backoff only: selectable again,
        // but the streak waits for a real fetch - a ping cannot prove the
        // peer serves data, and clearing the streak here resurrected
        // handshake-only zombies every cooldown.
        p.note_probe_ok(500);
        assert_eq!(p.retry_after, 0);
        assert_eq!(p.probe_failures, 0);
        assert_eq!(p.connection_errors, 1);
        assert_eq!(p.reputation, rep);
        assert!(p.probe_after > 500, "not immediately re-probed");

        // The real fetch success is what fully heals it.
        p.note_connect_ok(600);
        assert_eq!(p.connection_errors, 0);
        assert_eq!(p.benched_since, 0);
    }

    #[test]
    fn sync_connected_marks_members_and_clears_the_rest() {
        let mut peers = Peers::new();
        peers.add(ip("1.1.1.1:15441"), 0);
        peers.add(ip("2.2.2.2:15441"), 0);
        // 2.2.2.2 connected once; the link is long gone but the flag stuck.
        peers.get_mut(&ip("2.2.2.2:15441")).unwrap().note_connect_ok(50);

        let live: std::collections::HashSet<String> =
            [ip("1.1.1.1:15441").to_string()].into();
        peers.sync_connected(&live, 100);
        let held = peers.get(&ip("1.1.1.1:15441")).unwrap();
        assert!(held.connected);
        assert_eq!(held.time_response, 100);
        assert!(
            !peers.get(&ip("2.2.2.2:15441")).unwrap().connected,
            "a dropped link's flag is cleared"
        );
    }

    #[test]
    fn healthy_connected_and_undialable_peers_are_never_probed() {
        let mut peers = Peers::new();
        // Healthy: no failure streak.
        peers.add(ip("1.1.1.1:15441"), 0);
        // Benched but currently connected (in use): a probe would be a second
        // link into a peer the streaming path already holds.
        peers.add(ip("2.2.2.2:15441"), 0);
        let p = peers.get_mut(&ip("2.2.2.2:15441")).unwrap();
        p.note_connect_fail(0);
        p.connected = true;
        // Benched onion peer on a node that cannot dial onion.
        peers.add(ip("expyuzz4wqqyqhjn.onion:15441"), 0);
        peers.get_mut(&ip("expyuzz4wqqyqhjn.onion:15441")).unwrap().note_connect_fail(0);
        // Benched inbound-only peer (port 0): not connectable, nothing to probe.
        peers.add(ip("3.3.3.3:0"), 0);
        peers.get_mut(&ip("3.3.3.3:0")).unwrap().note_connect_fail(0);

        assert!(peers.probe_candidates(clearnet_only(), 100_000, 10).is_empty());

        // With Tor dialable the benched onion peer is the one candidate.
        let due = peers.probe_candidates(DialableNets::all(), 100_000, 10);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].addr, ip("expyuzz4wqqyqhjn.onion:15441"));
    }

    #[test]
    fn evict_dead_drops_never_working_peers_after_repeated_failures() {
        let mut peers = Peers::new();
        peers.add(ip("9.9.9.9:4833"), 0); // a stale port that never answers
        peers.add(ip("8.8.8.8:15441"), 0); // untouched, healthy candidate

        // Five failures: still kept (inside the retry window).
        for _ in 0..5 {
            peers.get_mut(&ip("9.9.9.9:4833")).unwrap().note_connect_fail(100);
        }
        assert_eq!(peers.evict_dead(200), 0);
        assert_eq!(peers.len(), 2);

        // The sixth failure crosses the threshold: evicted, so it stops being
        // persisted and PEX-shared. The untried peer stays.
        peers.get_mut(&ip("9.9.9.9:4833")).unwrap().note_connect_fail(100);
        assert_eq!(peers.evict_dead(200), 1);
        assert_eq!(peers.len(), 1);
        assert!(peers.get(&ip("8.8.8.8:15441")).is_some());
    }

    #[test]
    fn evict_dead_spares_recently_working_and_connected_peers() {
        let now = 10_000;
        let mut peers = Peers::new();

        // Worked an hour ago, now failing: kept (grace window).
        peers.add(ip("1.1.1.1:15441"), 0);
        let p = peers.get_mut(&ip("1.1.1.1:15441")).unwrap();
        p.time_response = now - 3600;
        for _ in 0..8 {
            p.note_connect_fail(now);
        }
        p.time_response = now - 3600; // note_connect_fail doesn't touch it, be explicit

        // Currently connected: never evicted regardless of error count.
        peers.add(ip("2.2.2.2:15441"), 0);
        let p = peers.get_mut(&ip("2.2.2.2:15441")).unwrap();
        p.connection_errors = 20;
        p.connected = true;

        // Last answered days ago and keeps failing: evicted.
        peers.add(ip("3.3.3.3:15441"), 0);
        let p = peers.get_mut(&ip("3.3.3.3:15441")).unwrap();
        p.time_response = now - 7 * 86_400;
        p.connection_errors = 20;

        assert_eq!(peers.evict_dead(now), 1);
        assert!(peers.get(&ip("1.1.1.1:15441")).is_some(), "recent responder kept");
        assert!(peers.get(&ip("2.2.2.2:15441")).is_some(), "connected peer kept");
        assert!(peers.get(&ip("3.3.3.3:15441")).is_none(), "long-dead peer dropped");
    }

    #[test]
    fn overlay_publisher_gets_selected_despite_a_clearnet_majority() {
        // The gateway stall: ~19 connectable clearnet peers serving the OLD
        // xite version and one onion publisher holding a pending update's
        // files, selection limit 10. Every pass the clearnet peers connect
        // fine but fail the file hashes (reputation drops, no backoff). The
        // publisher must be selected after the first failed pass - with the
        // old network-first ordering it never was, and the update stalled
        // forever.
        let mut peers = Peers::new();
        for i in 1..=19 {
            peers.add(ip(&format!("10.0.0.{i}:26552")), 0);
        }
        let publisher = ip("6m4j2es4wom2xyhlvj4vjmsdsabqascped5d7t7knz3w2ku5hqlywwid.onion:26552");
        peers.add(publisher.clone(), 0);

        let mut committed = false;
        for pass in 0..3 {
            let selected = peers.connectable_dialable(10, DialableNets::all(), 100 + pass);
            assert_eq!(selected.len(), 10);
            if selected.contains(&publisher) {
                committed = true;
                break;
            }
            // Each selected clearnet peer connects but serves stale files:
            // ConnectOk then two FileFails, like the real retry pass.
            for addr in selected {
                let p = peers.get_mut(&addr).unwrap();
                p.note_connect_ok(100 + pass);
                p.note_file_fail();
                p.note_file_fail();
            }
        }
        assert!(committed, "the onion publisher was never selected");
    }

    #[test]
    fn selection_orders_by_reputation_then_errors_then_recency() {
        let mut peers = Peers::new();
        for (a, rep, errs, resp) in [
            ("1.1.1.1:1", 5, 0, 50),
            ("2.2.2.2:1", 5, 2, 90),
            ("3.3.3.3:1", 9, 0, 10),
            ("4.4.4.4:1", 5, 0, 90),
        ] {
            peers.add(ip(a), 0);
            let p = peers.get_mut(&ip(a)).unwrap();
            p.reputation = rep;
            p.connection_errors = errs;
            p.time_response = resp;
        }
        let got = peers.connectable_dialable(10, DialableNets::all(), 100);
        assert_eq!(
            got,
            vec![ip("3.3.3.3:1"), ip("4.4.4.4:1"), ip("1.1.1.1:1"), ip("2.2.2.2:1")],
            "reputation first, then fewer errors, then most recent response"
        );
    }

    #[test]
    fn a_long_held_peer_wins_a_tie_but_never_outranks_a_healthier_one() {
        const DAY: i64 = 24 * 3600;
        let now = 60 * DAY;
        let mut peers = Peers::new();
        // Identical on every existing criterion; only their age differs.
        for (a, found) in [("1.1.1.1:1", now - 60), ("2.2.2.2:1", now - 40 * DAY)] {
            peers.add(ip(a), 0);
            let p = peers.get_mut(&ip(a)).unwrap();
            p.reputation = 5;
            p.time_response = 90;
            p.time_found = found;
        }
        assert_eq!(
            peers.connectable_dialable(10, DialableNets::all(), now),
            vec![ip("2.2.2.2:1"), ip("1.1.1.1:1")],
            "the peer that has been seeding for a month goes first"
        );

        // But durability is a TIEBREAK: a fresher peer with better standing
        // still wins, or "old" would become its own ranking.
        peers.add(ip("3.3.3.3:1"), 0);
        let p = peers.get_mut(&ip("3.3.3.3:1")).unwrap();
        p.reputation = 9;
        p.time_response = 90;
        p.time_found = now;
        assert_eq!(
            peers.connectable_dialable(10, DialableNets::all(), now)[0],
            ip("3.3.3.3:1"),
            "reputation still dominates age"
        );
    }

    #[test]
    fn an_unknown_or_future_age_reads_as_brand_new() {
        const DAY: i64 = 24 * 3600;
        let now = 60 * DAY;
        let mut peers = Peers::new();
        peers.add(ip("1.1.1.1:1"), 0);
        let p = peers.get_mut(&ip("1.1.1.1:1")).unwrap();
        p.time_found = 0; // restored from a peers.json that had no stamp
        assert_eq!(durability_bucket(p, now), 0);

        peers.add(ip("2.2.2.2:1"), 0);
        let p = peers.get_mut(&ip("2.2.2.2:1")).unwrap();
        p.time_found = now + 10 * DAY; // clock skew, or an edited file
        assert_eq!(durability_bucket(p, now), 0, "a future stamp buys nothing");

        peers.add(ip("3.3.3.3:1"), 0);
        let p = peers.get_mut(&ip("3.3.3.3:1")).unwrap();
        p.time_found = now - 8 * DAY;
        assert_eq!(durability_bucket(p, now), 2);
    }

    #[test]
    fn onion_probe_cooldown_escalates_past_the_cap_but_stays_bounded() {
        let onion = ip("expyuzz4wqqyqhjn.onion:15441");
        let clear = ip("1.1.1.1:15441");
        // Early failures: both networks stay on the short doubling ladder.
        assert!(probe_cooldown_secs(&onion, 1) < 60);
        assert!(probe_cooldown_secs(&clear, 1) < 60);
        // A repeat-offender onion keeps growing past the old 600s ceiling...
        assert!(probe_cooldown_secs(&onion, 6) > 600, "escalation starts where the cap was");
        assert!(probe_cooldown_secs(&onion, 8) > probe_cooldown_secs(&onion, 6) + 600);
        // ...but is bounded at ~2h (plus a quarter of jitter), so a peer that
        // comes back is still re-checked within a bounded window.
        for f in [9, 12, 100] {
            let cd = probe_cooldown_secs(&onion, f);
            assert!((7200..7200 + 7200 / 4 + 1).contains(&cd), "failures={f}: {cd}");
        }
        // Clearnet is untouched: cheap probes keep the ~10min ceiling.
        for f in [6, 12, 100] {
            let cd = probe_cooldown_secs(&clear, f);
            assert!(cd <= 600 + 600 / 4, "failures={f}: {cd}");
        }
    }

    #[test]
    fn data_history_outranks_reputation_only_for_data_selection_and_decays() {
        let now = 100_000;
        let mut peers = Peers::new();
        // The gateway case: a metadata responder with a big reputation that
        // never served a content byte, and a seeder whose failed passes left
        // it slightly negative but which delivered data minutes ago.
        let squatter = ip("1.1.1.1:15441");
        let seeder = ip("2.2.2.2:15441");
        for (a, rep) in [(&squatter, 100), (&seeder, -2)] {
            peers.add(a.clone(), 0);
            peers.get_mut(a).unwrap().reputation = rep;
        }
        peers.get_mut(&seeder).unwrap().note_data_served(now - 300);

        let data = peers.connectable_for_data(10, DialableNets::all(), now);
        assert_eq!(data[0], seeder, "the peer with data history takes the first slot");
        let plain = peers.connectable_dialable(10, DialableNets::all(), now);
        assert_eq!(plain[0], squatter, "non-data selection keeps the reputation order");
        assert!(data.contains(&squatter), "a preference, not a filter");

        // Stale history buys nothing: past the window the normal ranking is
        // back, so an old seeder cannot outrank a replica forever.
        peers.get_mut(&seeder).unwrap().time_data = now - DATA_HISTORY_SECS - 1;
        let decayed = peers.connectable_for_data(10, DialableNets::all(), now);
        assert_eq!(decayed[0], squatter, "expired data history falls back to reputation");
    }

    /// The bound must not become a way to push good peers out: a full table
    /// admits a new address only at the expense of an entry that never
    /// proved itself, and refuses it when every entry has.
    #[test]
    fn full_table_evicts_only_unproven_peers() {
        let addr = |n: u32| {
            PeerAddr::Ip(SocketAddr::from((std::net::Ipv4Addr::from(0x2d00_0000 + n), 20_000)))
        };
        let mut peers = Peers::new();
        for n in 0..MAX_PEERS as u32 {
            peers.add(addr(n), 1_000);
        }
        // Peers 0..10 answered, peer 10 is connected, peer 11 served data;
        // peer 12 never answered and has the most failures.
        for n in 0..10 {
            peers.get_mut(&addr(n)).unwrap().note_connect_ok(2_000);
            peers.get_mut(&addr(n)).unwrap().connected = false;
        }
        peers.get_mut(&addr(10)).unwrap().connected = true;
        peers.get_mut(&addr(11)).unwrap().note_data_served(2_000);
        peers.get_mut(&addr(12)).unwrap().note_connect_fail(2_000);

        let fresh = addr(1_000_000);
        assert!(peers.add(fresh.clone(), 3_000), "a full table still learns a new peer");
        assert_eq!(peers.len(), MAX_PEERS);
        assert!(peers.get(&fresh).is_some());
        assert!(peers.get(&addr(12)).is_none(), "the failing, never-answered peer went first");
        for n in 0..12 {
            assert!(peers.get(&addr(n)).is_some(), "proven peer {n} was pushed out");
        }

        // A table with nothing but proven peers refuses the newcomer.
        let mut proven = Peers::new();
        for n in 0..MAX_PEERS as u32 {
            proven.add(addr(n), 1_000);
            proven.get_mut(&addr(n)).unwrap().note_connect_ok(2_000);
        }
        assert!(!proven.add(fresh.clone(), 3_000));
        assert_eq!(proven.len(), MAX_PEERS);
        assert!(proven.get(&fresh).is_none());
    }

    /// Every discovery path (PEX, update dial-back hints,
    /// trackers, DHT) ends in this table, and none of them proves an address
    /// exists. Whatever a peer sends, one xite's table must stay bounded: it
    /// is held in memory, sorted on every selection pass, written to
    /// peers.json and reloaded at boot.
    #[test]
    fn peer_table_is_bounded() {
        let mut peers = Peers::new();
        for n in 0..20_000u32 {
            let ip = std::net::Ipv4Addr::from(0x2d00_0000 + n);
            peers.add(PeerAddr::Ip(SocketAddr::from((ip, 20_000))), 1_000);
        }
        assert!(peers.len() <= 4_000, "one xite's peer table grew to {} entries", peers.len());
    }
}
