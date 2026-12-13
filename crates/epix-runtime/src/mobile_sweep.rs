//! A bounded foreground-independent request to the existing update coordinator.
//! The caller owns the receiver. Dropping it (including on OS expiration) removes
//! queued work and aborts only tasks started for this request.
use super::{AppState, Arc, HashMap, HashSet, PendingUpdate, VecDeque};
use tokio::{sync::mpsc, task::AbortHandle};

const CAPABILITY: &str = "runtime.mobile-sweep";
type Inbox = mpsc::Sender<Sweep>;

pub(super) struct Sweep {
    pending: VecDeque<(String, u64)>,
    active: HashMap<String, Option<AbortHandle>>,
    done: mpsc::UnboundedSender<String>,
}

pub(super) fn register(state: &AppState) -> mpsc::Receiver<Sweep> {
    let (tx, rx) = mpsc::channel(1);
    state.install_capability(CAPABILITY, Arc::new(tx));
    rx
}

pub fn ready(state: &AppState) -> bool {
    state
        .capability::<Inbox>(CAPABILITY)
        .is_some_and(|tx| !tx.is_closed())
}

/// Updates are serialized with startup, routing changes and periodic scans.
/// Each receipt represents an attempted pass, including unreachable peers.
pub async fn request(
    state: &AppState,
    xites: VecDeque<(String, u64)>,
) -> Option<mpsc::UnboundedReceiver<String>> {
    let inbox = state.capability::<Inbox>(CAPABILITY)?;
    let (done, receipts) = mpsc::unbounded_channel();
    inbox
        .send(Sweep {
            pending: xites,
            active: HashMap::new(),
            done,
        })
        .await
        .ok()?;
    Some(receipts)
}

impl Sweep {
    pub(super) fn next(&mut self, busy: &HashSet<String>) -> Option<(String, PendingUpdate)> {
        let idx = self
            .pending
            .iter()
            .position(|(key, _)| !busy.contains(key))?;
        let (address, generation) = self.pending.remove(idx)?;
        Some((
            address,
            PendingUpdate {
                generation,
                periodic: true,
            },
        ))
    }

    pub(super) fn started(&mut self, address: String, handle: Option<AbortHandle>) {
        self.active.insert(address, handle);
    }

    pub(super) fn finished(&mut self, address: &str) {
        if self.active.remove(address).is_some() {
            self.skipped(address);
        }
    }

    pub(super) fn skipped(&self, address: &str) {
        let _ = self.done.send(address.to_owned());
    }

    pub(super) fn complete(&self) -> bool {
        self.done.is_closed() || (self.active.is_empty() && self.pending.is_empty())
    }
}

pub(super) async fn cancelled(sweep: &Option<Sweep>) {
    if let Some(sweep) = sweep {
        sweep.done.closed().await;
    } else {
        std::future::pending().await
    }
}

impl Drop for Sweep {
    fn drop(&mut self) {
        for handle in self.active.values().flatten() {
            handle.abort();
        }
    }
}
