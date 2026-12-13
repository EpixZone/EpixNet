//! Reserve an OS token before boot so stop/expiry during cold startup fences entry.
use super::EpixNode;
use epix_evx::{EvxService, CAPABILITY_KEY};
use std::time::Duration;
use tokio::sync::watch;

#[derive(Default)]
pub(crate) struct Background {
    generation: u64,
    cancellation: Option<watch::Sender<bool>>,
    started: bool,
}

#[uniffi::export]
impl EpixNode {
    /// Forward UI visibility changes. An unattended boot starts suspended.
    pub fn evx_set_foreground(&self, active: bool) {
        let mut inner = self.inner.lock().unwrap();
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
        let service = node.capability::<EvxService>(CAPABILITY_KEY)?;
        self.rt.block_on(service.next_wake_ms(&node))
    }

    /// Zero indicates an already outstanding opportunity.
    pub fn begin_evx_background(&self) -> u64 {
        let mut task = self.background.lock().unwrap();
        if task.cancellation.is_some() {
            return 0;
        }
        task.generation = task.generation.wrapping_add(1).max(1);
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

    /// Called off the UI thread after boot. False requests an OS retry.
    pub fn run_evx_background(&self, generation: u64, timeout_ms: u64) -> bool {
        let cancel = {
            let mut task = self.background.lock().unwrap();
            if generation != task.generation || task.started {
                return false;
            }
            let Some(cancel) = task.cancellation.as_ref().map(watch::Sender::subscribe) else {
                return false;
            };
            task.started = true;
            cancel
        };
        let node = self.inner.lock().unwrap().node.clone();
        let success = node
            .and_then(|node| node.capability::<EvxService>(CAPABILITY_KEY))
            .is_some_and(|service| {
                self.rt
                    .block_on(service.run_background(cancel, Duration::from_millis(timeout_ms)))
            });
        self.cancel_evx_background(generation);
        success
    }
}
