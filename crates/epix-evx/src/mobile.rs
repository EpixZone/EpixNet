//! A mobile scheduler owns no timer while the app is asleep. The OS grants a
//! bounded opportunity, which ends only after the last owned occurrence has
//! finished its node effects and durable bookkeeping. Losing the opportunity
//! invalidates the lease even if another wake immediately follows it.

use crate::{service::now_unix, EvxService, PLUGIN_NAME};
use epix_ui::AppState;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, watch};

#[derive(Default)]
pub(crate) struct Window(Mutex<State>);

#[derive(Default)]
struct State {
    foreground: bool,
    epoch: u64,
    wake: Option<Wake>,
}

struct Wake {
    // A worker finishing can trigger several ticks in one OS opportunity.
    // Repeating an unsuccessful probe would consume the next xite's share.
    offline: HashSet<String>,
    cancelled: watch::Receiver<bool>,
    until: Instant,
    done: oneshot::Sender<bool>,
}

impl State {
    fn active(&self) -> bool {
        self.wake.as_ref().map_or(self.foreground, |w| {
            !*w.cancelled.borrow() && Instant::now() < w.until
        })
    }
}

impl Window {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.state().epoch
    }

    pub(crate) fn valid(&self, epoch: u64) -> bool {
        let state = self.state();
        epoch == state.epoch && state.active()
    }

    pub(crate) fn deadline(&self, limit: Instant) -> Instant {
        self.state()
            .wake
            .as_ref()
            .map_or(limit, |w| limit.min(w.until))
    }

    /// Share the remaining OS allowance between the eligible xites, reserving
    /// one share for execution. Recompute on each pass, including cold starts.
    /// Foreground sessions have no OS deadline.
    pub(crate) fn probe_budget(&self, candidates: usize) -> Duration {
        let max = Duration::from_secs(15);
        let shares = u32::try_from(candidates)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        self.state().wake.as_ref().map_or(max, |wake| {
            max.min(wake.until.saturating_duration_since(Instant::now()) / shares)
        })
    }

    pub(crate) fn active(&self) -> bool {
        self.state().active()
    }

    pub(crate) fn foreground(&self) -> bool {
        self.state().foreground
    }

    pub(crate) fn finish_tick(&self, epoch: u64, success: bool) {
        let mut state = self.state();
        if state.epoch == epoch {
            if let Some(wake) = state.wake.take() {
                state.epoch = state.epoch.wrapping_add(1);
                let _ = wake
                    .done
                    .send(success && !*wake.cancelled.borrow() && Instant::now() < wake.until);
            }
        }
    }
}

impl EvxService {
    /// The UI lifecycle never has to block on disk, a guest, or the network.
    pub fn set_foreground(&self, active: bool) {
        let mut state = self.mobile.state();
        if state.foreground != active {
            state.foreground = active;
            if state.wake.is_none() {
                state.epoch = state.epoch.wrapping_add(1);
            }
            self.wake();
        }
    }

    /// Relative delay from the durable schedule. No eligible jobs means the
    /// shell can cancel its outstanding request.
    pub async fn next_wake_ms(&self, app: &AppState) -> Option<u64> {
        if self.scheduler.stopped()
            || app.offline_by_policy()
            || !app.plugin_enabled(PLUGIN_NAME).await
        {
            return None;
        }
        let now = now_unix().ok()?;
        match self
            .state
            .next_background_wake(now, crate::BACKGROUND_RUNS_PER_DAY)
        {
            Ok(when) => when.map(|due| due.saturating_sub(now).saturating_mul(1000)),
            // A transient storage lock should never unregister all future wakes.
            Err(_) => Some(60_000),
        }
    }

    /// Enter a single, expiring OS opportunity. Only one driver may own it.
    pub async fn run_background(
        &self,
        mut cancelled: watch::Receiver<bool>,
        budget: Duration,
    ) -> bool {
        let (done, wait) = oneshot::channel();
        let until = Instant::now() + budget.min(Duration::from_secs(120));
        let epoch = {
            let mut state = self.mobile.state();
            if self.scheduler.stopped()
                || *cancelled.borrow()
                || state.wake.is_some()
                || budget.is_zero()
            {
                return false;
            }
            if state.foreground {
                return true;
            }
            state.epoch = state.epoch.wrapping_add(1);
            state.wake = Some(Wake {
                offline: HashSet::new(),
                cancelled: cancelled.clone(),
                until,
                done,
            });
            state.epoch
        };
        self.wake();
        let success = tokio::select! {
            result = wait => result.unwrap_or(false),
            _ = cancelled.changed() => false,
            _ = tokio::time::sleep_until(until.into()) => false,
        };
        self.mobile.finish_tick(epoch, false);
        self.wake();
        success
    }

    /// Probe through the same EDX transport and dial policy as publication.
    /// Cached peer flags and general network reachability are insufficient.
    pub(crate) async fn connected(
        &self,
        app: &Arc<AppState>,
        xite: &str,
        epoch: u64,
        budget: Duration,
    ) -> bool {
        if !self.mobile.valid(epoch) || app.offline_by_policy() || budget.is_zero() {
            return false;
        }
        {
            let state = self.mobile.state();
            if state
                .wake
                .as_ref()
                .is_some_and(|w| w.offline.contains(xite))
            {
                return false;
            }
        }
        let until = self.mobile.deadline(Instant::now() + budget);
        let connect = async {
            let mut announced = false;
            loop {
                let mut probes = tokio::task::JoinSet::new();
                for peer in app.connectable_peers(xite, 6).await {
                    let state = Arc::clone(app);
                    let address = xite.to_owned();
                    probes.spawn(async move {
                        if let Some(Ok(_)) =
                            state.edx_pex(peer.clone(), &address, 1, Vec::new()).await
                        {
                            state.set_peer_connected(&address, &peer, true).await;
                            return true;
                        }
                        false
                    });
                }
                let batch = async {
                    while let Some(result) = probes.join_next().await {
                        if matches!(result, Ok(true)) {
                            return true;
                        }
                    }
                    false
                };
                if tokio::time::timeout(Duration::from_secs(4), batch)
                    .await
                    .unwrap_or(false)
                {
                    return true;
                }
                drop(probes);
                if !announced {
                    announced = true;
                    let trackers = app.all_trackers(&[]).await;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(4),
                        app.announce_to_trackers(xite, &trackers),
                    )
                    .await;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        // Use an exact timer for short shares: rounding each probe up to
        // the cancellation polling interval would starve the tail again.
        let connect = tokio::time::timeout_at(until.into(), connect);
        tokio::pin!(connect);
        let mut changes = app.subscribe_plugin_changes();
        let mut check = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                result = &mut connect => {
                    if !self.mobile.valid(epoch) || self.scheduler.stopped() || app.offline_by_policy() {
                        return false;
                    }
                    if matches!(result, Ok(true)) {
                        return app.plugin_enabled(PLUGIN_NAME).await;
                    }
                    let mut state = self.mobile.state();
                    if state.epoch == epoch {
                        if let Some(wake) = &mut state.wake {
                            wake.offline.insert(xite.to_owned());
                        }
                    }
                    return false;
                }
                _ = changes.changed() => return false,
                _ = check.tick() => {
                    if !self.mobile.valid(epoch) || self.scheduler.stopped() || app.offline_by_policy() {
                        return false;
                    }
                }
            }
        }
    }
}
