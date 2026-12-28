//! Wrapper progress for a running update. No connection metadata leaves the node.
use super::{AppState, PeerAddr, UPDATE_PHASE_CHECKING, UPDATE_PHASE_UPDATING};
use serde_json::json;
use std::{collections::HashMap, sync::Arc};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Dial {
    #[default]
    Connecting,
    Verifying,
    Checking,
}

pub(super) struct Activity {
    pub phase: &'static str,
    pub wire: Option<String>,
    pass: Arc<()>,
    // A root request and a listing can be waiting on the very same dial.
    waiting: HashMap<PeerAddr, (usize, Dial)>,
    received: bool,
}

impl Activity {
    pub fn new(phase: &'static str) -> Self {
        Self {
            phase,
            wire: None,
            pass: Arc::new(()),
            waiting: HashMap::new(),
            received: false,
        }
    }

    /// The root stage is over, and the rest of the pass only looks for new
    /// records. Returns whether the pass had been updating. A newer root did
    /// arrive in that case, so the step stays at receiving. `None` means the
    /// phase is not an update pass's to change: a delete took the row over.
    pub fn end_root_stage(&mut self) -> Option<bool> {
        let lowered = match self.phase {
            UPDATE_PHASE_UPDATING => true,
            UPDATE_PHASE_CHECKING => false,
            _ => return None,
        };
        self.received |= lowered;
        self.phase = UPDATE_PHASE_CHECKING;
        Some(lowered)
    }

    pub fn step(&self) -> Option<&'static str> {
        match self.phase {
            UPDATE_PHASE_UPDATING => Some("receiving"),
            UPDATE_PHASE_CHECKING if self.received => Some("receiving"),
            UPDATE_PHASE_CHECKING if self.waiting.values().any(|v| v.1 == Dial::Checking) => {
                Some("checking")
            }
            UPDATE_PHASE_CHECKING if self.waiting.values().any(|v| v.1 == Dial::Verifying) => {
                Some("verifying")
            }
            UPDATE_PHASE_CHECKING => Some("connecting"),
            _ => None,
        }
    }
}

/// Scoped to one request and one update pass. A late response or cancelled
/// request cannot change a subsequent pass, even at the same address.
pub struct UpdateRequest<'a> {
    state: &'a AppState,
    peer: &'a PeerAddr,
    address: String,
    pass: Arc<()>,
}

impl UpdateRequest<'_> {
    fn change(&self, change: impl FnOnce(&mut Activity)) {
        let mut active = self.state.xite_updates_in_flight.lock().unwrap();
        if let Some(a) = active
            .get_mut(&self.address)
            .filter(|a| Arc::ptr_eq(&a.pass, &self.pass))
        {
            let before = a.step();
            change(a);
            if before != a.step() {
                self.state.push_sync_step(&self.address, a);
            }
        }
    }

    pub fn authenticated(&self) {
        self.change(|a| {
            if let Some((_, dial)) = a.waiting.get_mut(self.peer) {
                *dial = Dial::Checking;
            }
        });
    }

    pub fn received(&self) {
        self.change(|a| a.received = true);
    }
}

impl Drop for UpdateRequest<'_> {
    fn drop(&mut self) {
        self.change(|a| {
            if let Some((count, _)) = a.waiting.get_mut(self.peer) {
                *count -= 1;
                if *count == 0 {
                    a.waiting.remove(self.peer);
                }
            }
        });
    }
}

impl AppState {
    pub fn watch_update_request<'a>(
        &'a self,
        wire: &str,
        peer: &'a PeerAddr,
    ) -> Option<UpdateRequest<'a>> {
        let mut active = self.xite_updates_in_flight.lock().unwrap();
        // Prefer the exact registration, just like live_registration. With
        // multiple alias-only updates the wire address alone is ambiguous.
        let (address, a) = if active.contains_key(wire) {
            (wire.to_owned(), active.get_mut(wire)?)
        } else {
            let mut aliases = active
                .iter_mut()
                .filter(|(_, a)| a.wire.as_deref() == Some(wire));
            let (key, a) = aliases.next()?;
            if aliases.next().is_some() {
                return None;
            }
            (key.clone(), a)
        };
        if a.phase != UPDATE_PHASE_CHECKING || a.received {
            return None;
        }
        a.waiting.entry(peer.clone()).or_default().0 += 1;
        Some(UpdateRequest {
            state: self,
            peer,
            address,
            pass: a.pass.clone(),
        })
    }

    /// Called when an onion stream opens, before EDX identity verification.
    /// Only update Xites with an outstanding request to that exact endpoint.
    pub fn update_stream_opened(&self, peer: &PeerAddr) {
        for (address, activity) in self.xite_updates_in_flight.lock().unwrap().iter_mut() {
            let before = activity.step();
            if let Some((_, dial @ Dial::Connecting)) = activity.waiting.get_mut(peer) {
                *dial = Dial::Verifying;
                if before != activity.step() {
                    self.push_sync_step(address, activity);
                }
            }
        }
    }

    fn push_sync_step(&self, address: &str, activity: &Activity) {
        let mut event = self.routed_event(
            "setSyncStep",
            json!({"address": address, "step": activity.step()}),
            Some("siteChanged"),
            Some(address.to_owned()),
            None,
            None,
        );
        event.target_only = true;
        self.send_event(event);
    }
}

#[cfg(test)]
mod tests {
    use super::{Activity, AppState, PeerAddr};
    use crate::state::{
        UpdateOutcome, XiteEntry, DASHBOARD_XITE_ADDRESS as ADDRESS, UPDATE_PHASE_CHECKING,
        UPDATE_PHASE_DELETING,
    };
    use epix_xite::XiteStorage;
    use serde_json::{json, Value};

    fn onion(port: u16) -> PeerAddr {
        PeerAddr::Onion {
            host: "a".repeat(56),
            port,
        }
    }

    async fn register(state: &AppState, dir: &tempfile::TempDir) -> u64 {
        state
            .add_xite(
                ADDRESS,
                XiteEntry {
                    storage: XiteStorage::new(dir.path()),
                    content: Some(json!({"address": ADDRESS, "files": {}})),
                },
            )
            .await;
        state.xite_membership_generation(ADDRESS).await.unwrap()
    }

    #[tokio::test]
    async fn stream_events_are_private_to_the_waiting_xite_and_exact_endpoint() {
        let state = AppState::new("progress");
        let (first, other) = (onion(1), onion(2));
        assert!(state.watch_update_request(ADDRESS, &first).is_none());
        state.begin_xite_update(ADDRESS);
        state.begin_xite_update("other.epix");
        let _other = state.watch_update_request("other.epix", &other).unwrap();
        let request = state.watch_update_request(ADDRESS, &first).unwrap();
        let mut events = state.subscribe_events();
        state.update_stream_opened(&first);
        state.update_stream_opened(&first);
        request.authenticated();
        request.received();
        drop(request);
        for step in ["verifying", "checking", "receiving"] {
            let event = events.try_recv().unwrap();
            assert!(event.target_only);
            assert_eq!(event.target.as_deref(), Some(ADDRESS));
            assert_eq!(event.channel.as_deref(), Some("siteChanged"));
            let body: Value = serde_json::from_str(&event.payload).unwrap();
            assert_eq!(body["cmd"], "setSyncStep");
            assert_eq!(body["params"], json!({"address": ADDRESS, "step": step}));
        }
        assert!(events.try_recv().is_err());
        assert!(state.watch_update_request(ADDRESS, &other).is_none());
        state.update_stream_opened(&other);
        assert_eq!(
            events.try_recv().unwrap().target.as_deref(),
            Some("other.epix")
        );
    }

    #[tokio::test]
    async fn cancelling_a_shared_dial_retains_verification_until_the_last_waiter_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("progress");
        register(&state, &dir).await;
        state.begin_xite_update(ADDRESS);
        let (first, other) = (onion(1), onion(2));
        let root = state.watch_update_request(ADDRESS, &first).unwrap();
        let listing = state.watch_update_request(ADDRESS, &first).unwrap();
        let fallback = state.watch_update_request(ADDRESS, &other).unwrap();
        state.update_stream_opened(&first);
        drop(listing);
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "verifying");
        drop(root);
        state.update_stream_opened(&first);
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "connecting");
        state.update_stream_opened(&other);
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "verifying");
        fallback.authenticated();
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "checking");
        fallback.received();
        drop(fallback);
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "receiving");
        state.end_xite_update(ADDRESS);
        assert!(state.xite_info(ADDRESS).await["sync_step"].is_null());
    }

    #[tokio::test]
    async fn unanswered_authenticated_request_does_not_mask_a_second_dial() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("progress");
        register(&state, &dir).await;
        state.begin_xite_update(ADDRESS);
        let (first, other) = (onion(1), onion(2));
        let pending = state.watch_update_request(ADDRESS, &first).unwrap();
        let _other = state.watch_update_request(ADDRESS, &other).unwrap();
        pending.authenticated();
        state.update_stream_opened(&other);
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "checking");
        drop(pending);
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "verifying");
    }

    #[tokio::test]
    async fn late_requests_cannot_advance_or_cancel_a_retry_on_the_same_peer() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("progress");
        register(&state, &dir).await;
        let peer = onion(1);
        state.begin_xite_update(ADDRESS);
        let stale = state.watch_update_request(ADDRESS, &peer).unwrap();
        state.end_xite_update(ADDRESS);
        state.begin_xite_update(ADDRESS);
        let _current = state.watch_update_request(ADDRESS, &peer).unwrap();
        stale.authenticated();
        stale.received();
        drop(stale);
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "connecting");
        state.update_stream_opened(&peer);
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "verifying");
        assert!(state.mark_xite_update_applying(ADDRESS));
        assert_eq!(state.xite_info(ADDRESS).await["sync_step"], "receiving");
    }

    #[tokio::test]
    async fn the_root_stage_end_keeps_the_step_and_clears_the_peer_count() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("progress");
        register(&state, &dir).await;
        let peer = onion(1);

        // A check that found nothing newer: the phase does not move, so open
        // pages get a plain update that drops the peer count.
        state.begin_xite_update(ADDRESS);
        state.set_check_progress(ADDRESS, 2, 2).await;
        assert_eq!(state.xite_info(ADDRESS).await["progress"]["done"], 2);
        let mut events = state.subscribe_events();
        state.end_xite_root_stage(ADDRESS).await;
        let body: Value = serde_json::from_str(&events.try_recv().unwrap().payload).unwrap();
        assert_eq!(body["cmd"], "setSiteInfo");
        assert!(body["params"]["event"].is_null());
        assert!(body["params"]["progress"].is_null());
        assert_eq!(body["params"]["update_phase"], UPDATE_PHASE_CHECKING);
        assert!(events.try_recv().is_err());
        // Nothing to clear and no phase to lower: nothing to tell.
        state.end_xite_root_stage(ADDRESS).await;
        assert!(events.try_recv().is_err());
        state.end_xite_update(ADDRESS);

        // A pass that applied a newer root goes back to checking, and its
        // step stays at receiving: later requests do not restart the dial.
        state.begin_xite_update(ADDRESS);
        assert!(state.mark_xite_update_applying(ADDRESS));
        state.end_xite_root_stage(ADDRESS).await;
        let info = state.xite_info(ADDRESS).await;
        assert_eq!(info["update_phase"], UPDATE_PHASE_CHECKING);
        assert_eq!(info["sync_step"], "receiving");
        assert!(state.watch_update_request(ADDRESS, &peer).is_none());
    }

    #[tokio::test]
    async fn an_update_pass_leaves_the_phase_of_a_delete_alone() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("progress");
        register(&state, &dir).await;
        state.begin_xite_update(ADDRESS);
        state.set_check_progress(ADDRESS, 2, 2).await;
        // A delete takes the row over while the pass is still running.
        state
            .xite_updates_in_flight
            .lock()
            .unwrap()
            .insert(ADDRESS.to_string(), Activity::new(UPDATE_PHASE_DELETING));
        let mut events = state.subscribe_events();
        state.end_xite_root_stage(ADDRESS).await;
        assert!(!state.mark_xite_update_applying(ADDRESS));
        assert_eq!(state.xite_update_phase(ADDRESS), Some(UPDATE_PHASE_DELETING));
        assert!(events.try_recv().is_err(), "and open pages are told nothing");
        // Neither the end of that pass nor the start of another one moves it.
        state.end_xite_update(ADDRESS);
        state.begin_xite_update(ADDRESS);
        assert_eq!(state.xite_update_phase(ADDRESS), Some(UPDATE_PHASE_DELETING));
        state.end_xite_delete(ADDRESS);
        assert_eq!(state.xite_update_phase(ADDRESS), None);
    }

    #[tokio::test]
    async fn bootstrap_percent_is_scoped_to_one_bootstrap_and_never_signals_readiness() {
        let state = AppState::new("progress");
        state.set_tor_bootstrap_percent(38);
        assert!(state.server_info().await["tor_bootstrap_percent"].is_null());
        state.set_tor_status(false, "Bootstrapping").await;
        assert_eq!(state.server_info().await["tor_bootstrap_percent"], 0);
        let mut events = state.subscribe_events();
        for percent in [42, 42, 100] {
            state.set_tor_bootstrap_percent(percent);
        }
        for expected in [42, 99] {
            let event = events.try_recv().unwrap();
            assert_eq!(event.channel.as_deref(), Some("serverChanged"));
            let body: Value = serde_json::from_str(&event.payload).unwrap();
            assert_eq!(body["cmd"], "setTorProgress");
            assert_eq!(body["params"], expected);
        }
        assert!(events.try_recv().is_err());
        let info = state.server_info().await;
        assert_eq!(info["tor_bootstrap_percent"], 99);
        assert_eq!(info["tor_status"], "Bootstrapping");
        state.set_tor_status(true, "Always").await;
        state.set_tor_bootstrap_percent(54);
        assert!(state.server_info().await["tor_bootstrap_percent"].is_null());
        state.set_tor_status(false, "Bootstrapping").await;
        assert_eq!(state.server_info().await["tor_bootstrap_percent"], 0);
    }

    #[tokio::test]
    async fn initial_sync_requires_a_successful_check_on_the_current_registration() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("progress");
        let first = register(&state, &dir).await;
        state
            .finish_update_pass(ADDRESS, first, UpdateOutcome::Failed)
            .await;
        assert_eq!(state.xite_info(ADDRESS).await["initial_sync"], true);
        state
            .finish_update_pass(ADDRESS, first, UpdateOutcome::NoChange)
            .await;
        assert_eq!(state.xite_info(ADDRESS).await["initial_sync"], false);
        state
            .finish_update_pass(ADDRESS, first, UpdateOutcome::Failed)
            .await;
        let info = state.xite_info(ADDRESS).await;
        assert_eq!(info["sync_status"], "failed");
        assert_eq!(info["initial_sync"], false);
        let next = register(&state, &dir).await;
        assert_ne!(first, next);
        state
            .finish_update_pass(ADDRESS, first, UpdateOutcome::Applied)
            .await;
        assert_eq!(state.xite_info(ADDRESS).await["initial_sync"], true);
        state
            .finish_update_pass(ADDRESS, next, UpdateOutcome::Applied)
            .await;
        assert_eq!(state.xite_info(ADDRESS).await["initial_sync"], false);
    }
}
