//! One registration's progress for this process. Persisted peer counts and
//! tracker replies say nothing about whether this copy has been checked.
use super::{AppState, PeerAddr, UpdateOutcome};
use epix_core::PeerNetwork;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// The exact bytes verified at the start of this pass and the identity
/// of the parsed manifest used by the live host monitor.
pub struct VerifiedRoot {
    pub(super) bytes: Vec<u8>,
    pub(super) fingerprint: epix_blob::ObjId,
}

impl VerifiedRoot {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn fingerprint(&self) -> epix_blob::ObjId {
        self.fingerprint
    }
}

/// A match is only valid for the supplied verified root. A full reply
/// still has to pass normal signer, version and file verification.
pub enum SignedReply {
    Unchanged,
    Bytes(Vec<u8>),
}

pub(super) enum RootProbe {
    Matched,
    NoUpdate,
    Newer(Vec<u8>, PeerAddr, f64),
}

/// Keep the per-network limit even when replies arrive out of order. A
/// free I2P slot should start another I2P check while Tor is still busy.
pub(super) struct ProbeQueue<'a> {
    pending: VecDeque<&'a PeerAddr>,
    active: HashMap<PeerNetwork, usize>,
    limit: usize,
}

impl<'a> ProbeQueue<'a> {
    pub(super) fn new(peers: &'a [PeerAddr], limit: usize) -> Self {
        Self { pending: peers.iter().collect(), active: HashMap::new(), limit }
    }

    pub(super) fn start(&mut self) -> Option<(PeerNetwork, &'a PeerAddr)> {
        // Finish against the same slot even if routing changes mid-probe.
        let (index, network) = self.pending.iter().enumerate().find_map(|(index, peer)| {
            let network = peer.peer_network();
            (self.active.get(&network).copied().unwrap_or(0) < self.limit)
                .then_some((index, network))
        })?;
        let peer = self.pending.remove(index)?;
        *self.active.entry(network).or_default() += 1;
        Some((network, peer))
    }

    pub(super) fn finish(&mut self, network: PeerNetwork) {
        *self.active.get_mut(&network).expect("probe was active") -= 1;
    }
}

#[derive(Default)]
pub(super) struct SyncProgress {
    last: Option<UpdateOutcome>,
    pub(super) checked_once: bool,
    // A successful Epix announce proves that this exact endpoint answers,
    // even if the returned list of *other* peers was empty. Never gossip
    // or persist a tracker as a Xite peer merely because it answered.
    seed: Option<PeerAddr>,
    waiting: Vec<Arc<Option<String>>>,
    running: Vec<Arc<Option<String>>>,
}

impl SyncProgress {
    pub(super) fn needs_check(&self) -> bool {
        matches!(self.last, None | Some(UpdateOutcome::Failed)) || !self.waiting.is_empty()
    }

    pub(super) fn status(&self, phase: Option<&str>) -> &'static str {
        match phase {
            Some(super::UPDATE_PHASE_CHECKING) => "checking",
            Some(super::UPDATE_PHASE_UPDATING) => "updating",
            _ if !self.waiting.is_empty() => "waiting",
            _ => match self.last {
                None => "waiting",
                Some(UpdateOutcome::Failed) => "failed",
                Some(_) => "checked",
            },
        }
    }
}

// The runtime holds this token, including while the shell holds startup.
// Standalone AppState users have no coordinator to service the queue.
const COORDINATOR: &str = "runtime.xite-updates";

impl AppState {
    // A peer restored from disk is already in the table. A real connection
    // can be the first new evidence even when a tracker or PEX adds no rows.
    pub(super) async fn pooled_peer_ready(&self, peer: PeerAddr) {
        let now = super::now_secs();
        self.forget_dial_failures([&peer]);
        let seed = self.tracker_seed_peers().await.contains(&peer);
        for (address, x) in self.xites.write().await.iter_mut() {
            if !x.settings.serving {
                continue;
            }
            let registered = x.peers.get(&peer).is_some_and(|p| !p.connected);
            if registered {
                x.peers.set_connected(&peer, true, now);
            }
            if (registered || seed) && x.sync.needs_check() {
                self.queue_registered_update(address, x.membership_generation);
            }
        }
    }

    pub(super) async fn announce_seed_ready(
        &self,
        address: &str,
        generation: u64,
        peer: &PeerAddr,
    ) {
        if !peer.is_wellformed()
            || peer.is_session()
            || !epix_peer::Peer::new(peer.clone(), 0).is_connectable()
            || self.is_own_peer(peer).await
        {
            return;
        }
        // It just answered an announce.
        self.forget_dial_failures([peer]);
        let mut xites = self.xites.write().await;
        let Some(x) = xites
            .get_mut(address)
            .filter(|x| x.membership_generation == generation && x.settings.serving)
        else {
            return;
        };
        // Retain one direct fallback per registration, independently of
        // whether the operator permits sharing the tracker list.
        let first = x.sync.seed.is_none();
        if first || x.sync.needs_check() {
            x.sync.seed = Some(peer.clone());
            // A profile pull can itself run discovery. Requeueing each of
            // those answers can make a failed check repeat indefinitely.
            if first || self.xite_update_phase(address).is_none() {
                self.queue_registered_update(address, generation);
            }
        }
    }

    pub(super) fn queue_registered_update(&self, address: &str, generation: u64) {
        self.xite_update_requests
            .lock()
            .unwrap()
            .insert(address.to_owned(), generation);
        self.update_requests_changed.notify_one();
    }

    pub(super) async fn request_unchecked_updates(&self) {
        for (address, x) in self.xites.read().await.iter() {
            if x.settings.serving && x.sync.needs_check() {
                self.queue_registered_update(address, x.membership_generation);
            }
        }
    }

    pub fn manual_probe_requested(&self) -> Arc<tokio::sync::Notify> {
        self.manual_probe_requested.clone()
    }

    pub fn register_update_coordinator(&self) -> Arc<()> {
        let owner = Arc::new(());
        self.install_capability(COORDINATOR, Arc::new(Arc::downgrade(&owner)));
        owner
    }

    /// Manual checks share the runtime's routing, concurrency and startup
    /// gates. Keep the caller token until an eligible pass actually starts.
    pub(crate) async fn queue_manual_update(
        self: &Arc<Self>,
        address: &str,
        token: Option<&str>,
    ) -> Result<bool, String> {
        if self.offline_by_policy() {
            return Err("Offline mode".into());
        }
        let Some(_owner) = self
            .capability::<Weak<()>>(COORDINATOR)
            .and_then(|w| w.upgrade())
        else {
            return Ok(false);
        };
        let mut xites = self.xites.write().await;
        let xite = xites.get_mut(address).ok_or("Unknown xite")?;
        if !xite.settings.serving {
            return Err("Xite is paused".into());
        }
        let generation = xite.membership_generation;
        self.manual_probe_requested.notify_one();
        {
            let pending = &mut xite.sync.waiting;
            if token.is_none() && pending.iter().any(|request| request.is_none()) {
                self.queue_registered_update(address, generation);
                return Ok(true);
            }
            if pending.len() >= 16 {
                return Err("Too many pending updates for this xite".into());
            }
            let token = Arc::new(token.map(str::to_owned));
            pending.push(token.clone());
            let state = Arc::downgrade(self);
            let address = address.to_owned();
            tokio::spawn(async move {
                // A peer may never appear. Expire only an unclaimed request,
                // never an ongoing download or the same ID on a new Xite.
                tokio::time::sleep(Duration::from_secs(90)).await;
                if let Some(state) = state.upgrade() {
                    state
                        .expire_manual_update(&address, generation, &token)
                        .await;
                }
            });
        }
        self.queue_registered_update(address, generation);
        drop(xites);
        self.push_xite_info(address).await;
        Ok(true)
    }

    async fn expire_manual_update(
        &self,
        address: &str,
        generation: u64,
        token: &Arc<Option<String>>,
    ) {
        let mut xites = self.xites.write().await;
        let Some(xite) = xites
            .get_mut(address)
            .filter(|x| x.membership_generation == generation)
        else {
            return;
        };
        let ids = &mut xite.sync.waiting;
        let Some(pos) = ids.iter().position(|id| Arc::ptr_eq(id, token)) else {
            return;
        };
        ids.swap_remove(pos);
        xite.sync.last = Some(UpdateOutcome::Failed);
        drop(xites);
        self.push_update_result_for_request(address, UpdateOutcome::Failed, token.as_deref())
            .await;
    }

    pub async fn claim_update_requests(&self, address: &str, generation: u64) {
        if let Some(x) = self
            .xites
            .write()
            .await
            .get_mut(address)
            .filter(|x| x.membership_generation == generation && x.settings.serving)
        {
            x.sync.running = std::mem::take(&mut x.sync.waiting);
        }
    }

    pub async fn finish_update_pass(&self, address: &str, generation: u64, outcome: UpdateOutcome) {
        self.complete_pass(address, generation, outcome, None).await;
    }

    pub(crate) async fn complete_pass(
        &self,
        address: &str,
        generation: u64,
        outcome: UpdateOutcome,
        standalone: Option<Arc<Option<String>>>,
    ) {
        let requests = {
            let mut xites = self.xites.write().await;
            let Some(x) = xites
                .get_mut(address)
                .filter(|x| x.membership_generation == generation && x.settings.serving)
            else {
                return;
            };
            x.sync.last = Some(outcome);
            x.sync.checked_once |= outcome != UpdateOutcome::Failed;
            match standalone {
                Some(id) => vec![id],
                None => std::mem::take(&mut x.sync.running),
            }
        };
        if requests.is_empty() {
            self.push_update_result(address, outcome).await;
        }
        for id in requests {
            self.push_update_result_for_request(address, outcome, id.as_deref())
                .await;
        }
    }

    /// Unlike general fetches, an update must never probe a fallback on an
    /// overlay that is still bootstrapping, or poison a peer's dial backoff.
    pub async fn update_candidate_peers(&self, address: &str, limit: usize) -> Vec<PeerAddr> {
        let peers = self.fetch_candidate_peers(address, limit).await;
        self.finish_update_candidates(address, peers, Some(limit), false).await
    }

    /// Use the same eligibility checks as the eventual root probes. Even
    /// when the top-ranked network is backed off, another can be ready.
    pub async fn has_update_candidate(&self, address: &str) -> bool {
        !self.root_update_candidate_peers(address, 1).await.is_empty()
    }

    /// Only a root probe needs to fill each network's allowance. Preserve
    /// the overall candidate caps of connection warming and merge sweeps.
    pub(super) async fn root_update_candidate_peers(
        &self, address: &str, per_network: usize,
    ) -> Vec<PeerAddr> {
        let nets = self.dialable_networks().await;
        let opener = self.link_opener().await;
        let table = {
            let xites = self.xites.read().await;
            let Some(xite) = xites.get(address) else { return Vec::new() };
            xite.peers.connectable_for_updates_with_live(
                per_network,
                nets,
                super::now_secs(),
                |peer| !opener.as_ref().is_some_and(|o| o.control_dial_deferred(peer)),
                |peer| opener.as_ref().is_some_and(|o| o.control_link_reusable(peer)),
            )
        };
        // A seed whose last dial failed waits its turn. When that leaves
        // nobody to dial it is asked after all: the failure may have been a
        // cold route. "Nobody" is judged on the finished list, because the
        // last step can still drop a seed that looked ready.
        let mut peers = Vec::new();
        for hold_failed in [true, false] {
            let seeded = self.append_fetch_seeds(address, table.clone(), hold_failed).await;
            peers = self.finish_update_candidates(address, seeded, None, hold_failed).await;
            if !peers.is_empty() {
                break;
            }
        }
        super::interleave_networks(&mut peers);
        peers
    }

    /// `hold_failed` is the root check's: see [`Self::append_fetch_seeds`].
    async fn finish_update_candidates(
        &self,
        address: &str,
        mut peers: Vec<PeerAddr>,
        shared_limit: Option<usize>,
        hold_failed: bool,
    ) -> Vec<PeerAddr> {
        let seed = self.xites.read().await.get(address).and_then(|x| x.sync.seed.clone());
        if let Some(seed) = seed {
            // A recent announce can outrank stale gossip, but keep the best
            // Xite peer first. Never resurrect a removed tracker or dial self.
            let bootstrap = self
                .bootstrap_trackers
                .read()
                .await
                .contains(&epix_xite::Tracker::Epix(seed.clone()));
            let known = peers.contains(&seed);
            peers.retain(|p| p != &seed);
            // A default tracker comes back even when the list left it out.
            // That must not undo the hold on one whose last dial failed.
            let held = hold_failed && !known && self.recently_unreachable(&seed);
            if (known || bootstrap) && !held && !self.is_own_peer(&seed).await {
                peers.insert(1.min(peers.len()), seed);
            }
        }
        let nets = self.dialable_networks().await;
        let opener = self.link_opener().await;
        let xites = self.xites.read().await;
        let Some(xite) = xites.get(address) else {
            return Vec::new();
        };
        let now = super::now_secs();
        // A full table of high-ranked incumbents can otherwise spend the
        // rotation on another old contact. Give one newly discovered route
        // a chance even if it missed the ranked sample. Preserve the first
        // proven peer and the announcing seed, and apply the same gates.
        if shared_limit.is_some_and(|limit| peers.len() >= limit && limit >= 3) {
            if let Some(newcomer) = xite.peers.peers()
                .filter(|p| p.time_response == 0 && p.connection_errors == 0
                    && !p.addr.is_session() && p.is_connectable() && nets.can_dial(&p.addr)
                    && p.retry_after <= now && now.saturating_sub(p.time_found) <= 300)
                .max_by_key(|p| p.time_found)
            {
                if !peers[..2].contains(&newcomer.addr) {
                    peers.retain(|p| *p != newcomer.addr);
                    peers.insert(2, newcomer.addr.clone());
                }
            }
        }
        peers.retain(|peer| {
            nets.can_dial(peer)
                && !opener
                    .as_ref()
                    .is_some_and(|opener| opener.control_dial_deferred(peer))
                && xite
                    .peers
                    .get(peer)
                    .is_none_or(|p| p.connected || p.retry_after <= now)
        });
        peers
    }

    // Only current native endpoints may be probed. BT trackers are not
    // content sources, and a seed need not be in any Xite peer registry.
    async fn configured_seeds(&self) -> Vec<PeerAddr> {
        let mut seeds = self.tracker_seed_peers().await;
        let nets = self.dialable_networks().await;
        let bootstrap = self.bootstrap_trackers.read().await.clone();
        for tracker in bootstrap {
            let epix_xite::Tracker::Epix(peer) = tracker else {
                continue;
            };
            if nets.can_dial(&peer)
                && !peer.is_session()
                && peer.is_wellformed()
                && epix_peer::Peer::new(peer.clone(), 0).is_connectable()
                && !seeds.contains(&peer)
                && !self.is_own_peer(&peer).await
            {
                seeds.push(peer);
            }
        }
        seeds
    }

    pub async fn note_early_probe_success(&self, peer: &PeerAddr) {
        self.note_probe_outcome(peer, true).await;
        if !self.configured_seeds().await.contains(peer) {
            return;
        }
        // The authenticated probe re-established the seed's control link.
        // Recheck blocked sites without persisting or gossiping a peer.
        let mut sites = self.xites.write().await;
        for (address, x) in sites.iter_mut() {
            if x.settings.serving && x.sync.needs_check() {
                x.sync.seed = Some(peer.clone());
                self.queue_registered_update(address, x.membership_generation);
            }
        }
    }

    /// At boot or on a queued manual request, recheck a serving Xite that
    /// still has no usable registry peer. The link pool must also confirm
    /// a real failed control dial in this process before we try it again.
    pub async fn early_probe_peers(&self, limit: usize, manual_only: bool) -> Vec<PeerAddr> {
        if self.offline_by_policy() || limit == 0 {
            return Vec::new();
        }
        let nets = self.dialable_networks().await;
        let open = self.live_view_keys().await;
        let opener = self.link_opener().await;
        let deferred = |peer: &PeerAddr| {
            opener
                .as_ref()
                .is_some_and(|opener| opener.control_dial_deferred(peer))
        };
        let missed_seeds: Vec<_> = self
            .configured_seeds()
            .await
            .into_iter()
            .filter(&deferred)
            .collect();
        let now = super::now_secs();
        let xites = self.xites.read().await;
        let mut sites: Vec<_> = xites
            .iter()
            .filter(|(_, x)| {
                x.settings.serving
                    && x.sync.needs_check()
                    && (!manual_only || !x.sync.waiting.is_empty())
            })
            .collect();
        sites.sort_by_key(|(addr, _)| !open.contains(*addr));
        let mut seen: std::collections::HashSet<_> = xites
            .values()
            .flat_map(|x| x.peers.peers())
            .filter(|p| p.connected)
            .map(|p| p.addr.clone())
            .collect();
        let mut candidates = Vec::new();
        for (_, x) in sites {
            if x.peers.peers().any(|p| {
                p.is_connectable()
                    && nets.can_dial(&p.addr)
                    && (p.connected || (p.retry_after <= now && !deferred(&p.addr)))
            }) {
                continue;
            }
            let first_miss = x
                .peers
                .peers()
                .filter(|p| {
                    p.connection_errors <= 1
                        && p.probe_failures == 0
                        && (deferred(&p.addr) || (p.connection_errors == 1 && p.retry_after > now))
                        && p.is_connectable()
                        && !p.addr.is_session()
                        && nets.can_dial(&p.addr)
                        && !seen.contains(&p.addr)
                })
                .max_by_key(|p| (deferred(&p.addr), p.time_response))
                .map(|p| &p.addr);
            let seed = || {
                missed_seeds
                    .iter()
                    .find(|peer| !seen.contains(*peer) && x.peers.get(peer).is_none())
            };
            if let Some(peer) = first_miss.or_else(seed) {
                seen.insert(peer.clone());
                candidates.push(peer.clone());
                if candidates.len() == limit {
                    break;
                }
            }
        }
        candidates
    }

    /// All checks use the same definition of "changed". A successful root
    /// probe alone says nothing about user files or merge records.
    pub async fn run_update_pass(
        self: &Arc<Self>,
        address: &str,
        generation: u64,
        users_first: bool,
    ) -> Option<UpdateOutcome> {
        if !self.xite_update_is_current(address, generation).await {
            return None;
        }
        // Aliases request files under the signed address on the wire.
        if !epix_crypt::is_xite_address(address) {
            let xites = self.xites.read().await;
            if let Some(x) = xites.get(address).filter(|x| x.membership_generation == generation) {
                if let Some(a) = self.xite_updates_in_flight.lock().unwrap().get_mut(address) {
                    a.wire = Some(super::canonical_address(x.content.as_ref(), address));
                }
            }
        }
        let mut changed = false;
        if users_first {
            changed = self.pull_user_content(address, generation).await.changed;
        }
        let root = self.resync_xite_for_registration(address, generation).await;
        if !self.xite_update_is_current(address, generation).await {
            return None;
        }
        // What follows only looks for new records. It is not "updating".
        self.end_xite_root_stage(address).await;
        if !users_first || matches!(root, Ok(true)) {
            changed |= self.pull_user_content(address, generation).await.changed;
        }
        // Merge records can change without advancing either manifest.
        let merge = self
            .resync_merge_files_for_registration(address, generation)
            .await;
        if !self.xite_update_is_current(address, generation).await {
            return None;
        }
        let outcome = match root {
            Err(error) => {
                self.log("INFO", format!("Update of {address} failed: {error}"))
                    .await;
                UpdateOutcome::Failed
            }
            _ if merge == UpdateOutcome::Failed => UpdateOutcome::Failed,
            Ok(true) => UpdateOutcome::Applied,
            Ok(false) if changed => UpdateOutcome::Applied,
            Ok(false) => merge,
        };
        Some(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{XiteEntry, DASHBOARD_XITE_ADDRESS as ADDRESS};
    use epix_xite::XiteStorage;
    use serde_json::{json, Value};

    async fn reader(dir: &tempfile::TempDir) -> Arc<AppState> {
        let state = AppState::new("cold-start");
        state
            .add_xite(
                ADDRESS,
                XiteEntry {
                    storage: XiteStorage::new(dir.path()),
                    content: Some(json!({"address": ADDRESS, "files": {}})),
                },
            )
            .await;
        state
    }

    #[tokio::test(start_paused = true)]
    async fn a_manual_request_without_a_route_expires_once_with_its_id() {
        let dir = tempfile::tempdir().unwrap();
        let state = reader(&dir).await;
        let _coordinator = state.register_update_coordinator();
        let mut events = state.subscribe_events();
        state
            .queue_manual_update(ADDRESS, Some("manual"))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(89)).await;
        assert_eq!(state.xite_info(ADDRESS).await["sync_status"], "waiting");
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(state.xite_info(ADDRESS).await["sync_status"], "failed");
        let mut results = Vec::new();
        while let Ok(event) = events.try_recv() {
            let event: Value = serde_json::from_str(&event.payload).unwrap();
            let info = &event["params"];
            if info["event"][0] == "updated" {
                results.push(json!([info["update_request_id"], info["content_updated"]]));
            }
        }
        assert_eq!(json!(results), json!([["manual", false]]));
    }

    #[tokio::test]
    async fn an_untagged_retry_wakes_the_pending_request_again() {
        let dir = tempfile::tempdir().unwrap();
        let state = reader(&dir).await;
        let _coordinator = state.register_update_coordinator();
        for _ in 0..2 {
            state.queue_manual_update(ADDRESS, None).await.unwrap();
            assert!(state.take_xite_update_requests().contains_key(ADDRESS));
        }
        assert_eq!(state.xites.read().await[ADDRESS].sync.waiting.len(), 1);
    }

    #[tokio::test]
    async fn root_checks_have_separate_windows_without_expanding_other_update_budgets() {
        let dir = tempfile::tempdir().unwrap();
        let state = reader(&dir).await;
        state.set_tor_status(true, "Always").await;
        state.set_i2p_transport(Arc::new(epix_transport::TcpTransport)).await;
        let onion = |i| PeerAddr::Onion { host: format!("onion{i}"), port: 26552 };
        let i2p = |i| PeerAddr::I2p { dest: format!("router{i}.b32"), port: 26552 };
        state.add_peers(ADDRESS, (0..8).map(onion).chain((0..8).map(i2p))).await;
        assert_eq!(state.root_update_candidate_peers(ADDRESS, 10).await.len(), 8);

        state.set_i2p_status(json!({"phase":"Ready"})).await;
        assert!(state.has_update_candidate(ADDRESS).await);
        let peers = state.root_update_candidate_peers(ADDRESS, 10).await;
        assert_eq!(peers.len(), 16);
        assert!(peers.chunks_exact(2).all(|pair| pair[0].peer_network() != pair[1].peer_network()));
        state.note_edx_dials(ADDRESS, peers.into_iter().map(|p| (p, true)).collect()).await;
        assert_eq!(state.update_candidate_peers(ADDRESS, 10).await.len(), 10);

        state.apply_peer_outcomes(
            ADDRESS, vec![(i2p(0), epix_worker::PeerOutcome::ConnectFail)],
        ).await;
        state.set_tor_status(false, "Recovering").await;
        let peers = state.root_update_candidate_peers(ADDRESS, 10).await;
        assert_eq!(peers.len(), 7);
        assert!(!peers.contains(&i2p(0)));
        assert!(peers.iter().all(|p| p.peer_network() == PeerNetwork::I2p));
    }

    #[tokio::test]
    async fn root_checks_reuse_filtered_links_without_displacing_the_announce_seed() {
        struct Links {
            live: PeerAddr,
            deferred: PeerAddr,
        }
        #[async_trait::async_trait]
        impl crate::conn_pool::LinkOpener for Links {
            fn control_link_reusable(&self, peer: &PeerAddr) -> bool {
                *peer == self.live || *peer == self.deferred
            }
            fn control_dial_deferred(&self, peer: &PeerAddr) -> bool {
                *peer == self.deferred
            }
            async fn open_link(
                &self, _: PeerAddr,
            ) -> Result<Arc<dyn crate::conn_pool::PeerLink>, String> {
                panic!("ordering candidates must never open a link")
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let state = reader(&dir).await;
        let peers = (41920..41925).map(|port| PeerAddr::parse(&format!("127.0.0.1:{port}")).unwrap());
        state.add_peers(ADDRESS, peers).await;
        let ranked = state.root_update_candidate_peers(ADDRESS, 10).await;
        assert_eq!(ranked.len(), 5);
        let seed = ranked[2].clone();
        let live = ranked[4].clone();
        state.xites.write().await.get_mut(ADDRESS).unwrap().sync.seed = Some(seed.clone());
        state.set_link_opener(Arc::new(Links {
            live: live.clone(), deferred: ranked[3].clone(),
        })).await;
        assert_eq!(
            state.root_update_candidate_peers(ADDRESS, 10).await,
            [live, seed, ranked[0].clone(), ranked[1].clone()]
        );
    }

    #[test]
    fn a_single_slot_per_network_allows_the_faster_network_to_keep_probing() {
        let tor = |i| PeerAddr::Onion { host: format!("onion{i}"), port: 26552 };
        let i2p = |i| PeerAddr::I2p { dest: format!("router{i}.b32"), port: 26552 };
        let peers = [tor(1), i2p(1), tor(2), i2p(2)];
        let mut queue = ProbeQueue::new(&peers, 1);
        assert_eq!(queue.start(), Some((PeerNetwork::Tor, &tor(1))));
        assert_eq!(queue.start(), Some((PeerNetwork::I2p, &i2p(1))));
        assert_eq!(queue.start(), None);
        queue.finish(PeerNetwork::I2p);
        assert_eq!(queue.start(), Some((PeerNetwork::I2p, &i2p(2))));
        queue.finish(PeerNetwork::I2p);
        assert_eq!(queue.start(), None);
        queue.finish(PeerNetwork::Tor);
        assert_eq!(queue.start(), Some((PeerNetwork::Tor, &tor(2))));
        queue.finish(PeerNetwork::Tor);
        assert_eq!(queue.start(), None);
    }

    #[tokio::test]
    async fn a_configured_announcer_can_seed_without_gossiping_or_looping() {
        let dir = tempfile::tempdir().unwrap();
        let state = reader(&dir).await;
        let seed = PeerAddr::parse("127.0.0.1:31337").unwrap();
        let generation = state.xite_membership_generation(ADDRESS).await.unwrap();
        let tracker = epix_xite::Tracker::Epix(seed.clone());
        state.set_bootstrap_trackers(vec![tracker.clone()]).await;
        state
            .announce_seed_ready(ADDRESS, generation + 1, &seed)
            .await;
        assert!(state.update_candidate_peers(ADDRESS, 10).await.is_empty());
        state.announce_seed_ready(ADDRESS, generation, &seed).await;
        assert!(state.take_xite_update_requests().contains_key(ADDRESS));
        assert_eq!(
            state.update_candidate_peers(ADDRESS, 10).await,
            [seed.clone()]
        );
        assert!(state.connectable_peers(ADDRESS, 10).await.is_empty());
        let stale = (1..=10).map(|i| PeerAddr::parse(&format!("198.18.0.{i}:26552")).unwrap());
        state.add_peers(ADDRESS, stale).await;
        assert!(state.update_candidate_peers(ADDRESS, 10).await[..2].contains(&seed));
        state.take_xite_update_requests();
        state.begin_xite_update(ADDRESS);
        state.announce_seed_ready(ADDRESS, generation, &seed).await;
        assert!(state.take_xite_update_requests().is_empty());
        state.end_xite_update(ADDRESS);
        state.set_bootstrap_trackers(vec![]).await;
        assert!(!state
            .update_candidate_peers(ADDRESS, 10)
            .await
            .contains(&seed));
        state.set_extra_trackers(vec![tracker]).await;
        state.announce_seed_ready(ADDRESS, generation, &seed).await;
        state.set_extra_trackers(vec![]).await;
        assert!(!state
            .update_candidate_peers(ADDRESS, 10)
            .await
            .contains(&seed));
    }

    #[tokio::test]
    async fn startup_probes_only_a_first_miss_without_another_route() {
        let dir = tempfile::tempdir().unwrap();
        let state = reader(&dir).await;
        let peer = PeerAddr::parse("127.0.0.1:41931").unwrap();
        let other = PeerAddr::parse("127.0.0.1:41932").unwrap();
        state
            .note_edx_dials(ADDRESS, vec![(peer.clone(), false)])
            .await;
        assert_eq!(state.early_probe_peers(2, false).await, [peer.clone()]);
        assert!(state.early_probe_peers(2, true).await.is_empty());
        let _coordinator = state.register_update_coordinator();
        state
            .queue_manual_update(ADDRESS, Some("waiting"))
            .await
            .unwrap();
        assert_eq!(state.early_probe_peers(2, true).await, [peer.clone()]);
        state.set_offline_by_policy(true);
        assert!(state.early_probe_peers(2, false).await.is_empty());
        state.set_offline_by_policy(false);
        state.add_peers(ADDRESS, [other.clone()]).await;
        assert!(state.early_probe_peers(2, false).await.is_empty());
        state
            .note_edx_dials(ADDRESS, vec![(peer, false), (other.clone(), false)])
            .await;
        assert_eq!(state.early_probe_peers(2, false).await, [other.clone()]);
        state.note_probe_outcome(&other, false).await;
        assert!(state.early_probe_peers(2, false).await.is_empty());
    }

    #[tokio::test]
    async fn first_working_connection_wakes_a_known_peer_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let state = reader(&dir).await;
        let peer = PeerAddr::parse("127.0.0.1:41931").unwrap();
        state.add_peers(ADDRESS, [peer.clone()]).await;
        let request = state.take_xite_update_requests();
        let generation = request[ADDRESS];
        state
            .finish_update_pass(ADDRESS, generation, UpdateOutcome::Failed)
            .await;
        assert_eq!(state.xite_info(ADDRESS).await["sync_status"], "failed");
        state.pooled_peer_ready(peer.clone()).await;
        assert_eq!(state.take_xite_update_requests(), request);
        state.pooled_peer_ready(peer.clone()).await;
        assert!(state.take_xite_update_requests().is_empty());
        state
            .finish_update_pass(ADDRESS, generation, UpdateOutcome::NoChange)
            .await;
        assert_eq!(state.xite_list().await[0]["sync_status"], "checked");
        state.set_peer_connected(ADDRESS, &peer, false).await;
        state.set_peer_connected(ADDRESS, &peer, true).await;
        assert!(state.take_xite_update_requests().is_empty());
    }

    #[tokio::test]
    async fn manual_request_during_an_active_pass_belongs_to_the_next_pass() {
        let dir = tempfile::tempdir().unwrap();
        let state = reader(&dir).await;
        let _coordinator = state.register_update_coordinator();
        let generation = state.xite_membership_generation(ADDRESS).await.unwrap();
        let mut events = state.subscribe_events();
        for id in ["first", "second"] {
            assert!(state.queue_manual_update(ADDRESS, Some(id)).await.unwrap());
        }
        state.claim_update_requests(ADDRESS, generation).await;
        assert!(state
            .queue_manual_update(ADDRESS, Some("later"))
            .await
            .unwrap());
        state
            .finish_update_pass(ADDRESS, generation, UpdateOutcome::NoChange)
            .await;
        assert_eq!(state.xite_info(ADDRESS).await["sync_status"], "waiting");
        state.claim_update_requests(ADDRESS, generation).await;
        state
            .finish_update_pass(ADDRESS, generation, UpdateOutcome::Applied)
            .await;
        let mut results = Vec::new();
        while let Ok(event) = events.try_recv() {
            let event: Value = serde_json::from_str(&event.payload).unwrap();
            let info = &event["params"];
            if info["event"][0] == "updated" {
                results.push(json!([info["update_request_id"], info["update_applied"]]));
            }
        }
        assert_eq!(
            json!(results),
            json!([["first", false], ["second", false], ["later", true]])
        );
    }
}
