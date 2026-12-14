//! Reserve an OS token before boot so stop/expiry during cold startup fences entry.
use super::EpixNode;
use epix_evx::{EvxService, CAPABILITY_KEY};
use epix_node::mobile_sync;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Default)]
pub(crate) struct Background {
    generation: u64,
    cancellation: Option<watch::Sender<bool>>,
    started: bool,
    leaving_foreground: bool,
    pending_alert: Option<mobile_sync::Outcome>,
}

#[derive(Default, uniffi::Record)]
pub struct MobileWakeResult {
    pub success: bool,
    pub new_mail: bool,
    pub new_activity: bool,
    pub notification_token: u64,
    pub next_sync_ms: Option<u64>,
}

#[uniffi::export]
impl EpixNode {
    /// Forward UI visibility changes. An unattended boot starts suspended.
    pub fn evx_set_foreground(&self, active: bool) {
        let mut inner = self.inner.lock().unwrap();
        if inner.foreground && !active {
            self.background.lock().unwrap().leaving_foreground = true;
        }
        if active {
            let mut background = self.background.lock().unwrap();
            if let Some(cancel) = background.cancellation.take() {
                cancel.send_replace(true);
            }
        }
        inner.foreground = active;
        if let Some(service) = inner
            .node
            .as_ref()
            .and_then(|node| node.capability::<EvxService>(CAPABILITY_KEY))
        {
            service.set_foreground(active);
        }
    }

    /// Query on a shell I/O queue. No active schedule means no OS request.
    pub fn evx_next_wake_ms(&self) -> Option<u64> {
        let node = self.inner.lock().ok()?.node.clone()?;
        let leaving = std::mem::take(&mut self.background.lock().ok()?.leaving_foreground);
        self.rt.block_on(async {
            if leaving {
                mobile_sync::leave_foreground(&node).await;
            }
            let sync = mobile_sync::next_ms(&node).await;
            let jobs = match node.capability::<EvxService>(CAPABILITY_KEY) {
                Some(service) => service.next_wake_ms(&node).await,
                None => None,
            };
            jobs.into_iter().chain(sync).min()
        })
    }

    /// Shells request the system permission only after the user opts in.
    pub fn mobile_notifications_enabled(&self) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        let node = inner.node.clone();
        drop(inner);
        node.is_some_and(|node| self.rt.block_on(mobile_sync::notifications_enabled(&node)))
    }

    /// Call only after the platform has accepted the local notification.
    pub fn acknowledge_mobile_notifications(&self, token: u64) {
        let alert = {
            let mut task = self.background.lock().unwrap();
            if task.generation != token {
                return;
            }
            task.pending_alert.take()
        };
        let node = self.inner.lock().unwrap().node.clone();
        if let (Some(node), Some(alert)) = (node, alert) {
            self.rt.block_on(alert.acknowledge(&node));
        }
    }

    /// Zero indicates an already outstanding opportunity.
    pub fn begin_evx_background(&self) -> u64 {
        let mut task = self.background.lock().unwrap();
        if task.cancellation.is_some() {
            return 0;
        }
        task.generation = task.generation.wrapping_add(1).max(1);
        task.pending_alert = None;
        task.cancellation = Some(watch::channel(false).0);
        task.started = false;
        task.generation
    }

    /// An expired task cannot invalidate a later wake.
    pub fn cancel_evx_background(&self, generation: u64) {
        let mut task = self.background.lock().unwrap();
        if generation == task.generation {
            if let Some(cancel) = task.cancellation.take() {
                cancel.send_replace(true);
            }
        }
    }

    /// Share the OS deadline and cancellation token. One slow/offline job
    /// must not prevent the independent xite and mail sweep from starting.
    pub fn run_mobile_background(&self, generation: u64, timeout_ms: u64) -> MobileWakeResult {
        let cancel = {
            let mut task = self.background.lock().unwrap();
            if generation != task.generation || task.started {
                return MobileWakeResult::default();
            }
            let Some(cancel) = task.cancellation.as_ref().map(watch::Sender::subscribe) else {
                return MobileWakeResult::default();
            };
            task.started = true;
            cancel
        };
        let node = {
            let inner = self.inner.lock().unwrap();
            if inner.foreground {
                None
            } else {
                inner.node.clone()
            }
        };
        let budget = Duration::from_millis(timeout_ms.min(120_000));
        let result = node
            .map(|node| {
                self.rt.block_on(async {
                    let evx = async {
                        match node.capability::<EvxService>(CAPABILITY_KEY) {
                            Some(service) => service.run_background(cancel.clone(), budget).await,
                            None => true,
                        }
                    };
                    let (jobs, sync) =
                        tokio::join!(evx, mobile_sync::run(&node, cancel.clone(), budget));
                    let next_sync_ms = mobile_sync::next_ms(&node).await;
                    let active = !*cancel.borrow();
                    let success = active && jobs && sync.is_some() && next_sync_ms != Some(0);
                    let new_mail =
                        active && sync.as_ref().is_some_and(|result| result.mail_through != 0);
                    let new_activity = active
                        && sync
                            .as_ref()
                            .is_some_and(mobile_sync::Outcome::new_activity);
                    if new_mail || new_activity {
                        let mut task = self.background.lock().unwrap();
                        if task.generation != generation || *cancel.borrow() {
                            return MobileWakeResult::default();
                        }
                        task.pending_alert = sync;
                    }
                    MobileWakeResult {
                        success,
                        new_mail,
                        new_activity,
                        notification_token: generation,
                        next_sync_ms,
                    }
                })
            })
            .unwrap_or_default();
        self.cancel_evx_background(generation);
        result
    }
}
