//! Foreground network broker. No worker receives a socket descriptor.
//! Handles, replies and byte accounting belong to a single session.
use super::{Session, Terminals};
use base64::{engine::general_purpose::STANDARD, Engine};
use evx_api::{Capability, Request, Response};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

mod http;
mod peer;
mod route;
mod socket;

const CONNECTIONS: u32 = 32;
const LIVE: usize = 4;
const BYTES: usize = 1024 * 1024;
type Reply = Result<Response, String>;

pub(super) struct Network {
    scopes: BTreeMap<Capability, BTreeSet<String>>,
    budget: Mutex<Budget>,
    sockets: Mutex<HashMap<u32, socket::Connection>>,
    inbox: Mutex<peer::Inbox>,
    arrived: Notify,
}

#[derive(Default)]
struct Budget {
    opened: u32,
    sent_and_received: usize,
    next: Option<Instant>,
}

impl Network {
    pub(super) fn new(scopes: BTreeMap<Capability, BTreeSet<String>>) -> Self {
        Self {
            scopes,
            budget: Mutex::default(),
            sockets: Mutex::default(),
            inbox: Mutex::default(),
            arrived: Notify::new(),
        }
    }

    pub(super) fn close(&self) {
        self.sockets.lock().unwrap().clear();
        *self.inbox.lock().unwrap() = peer::Inbox::default();
    }

    pub(super) fn require(&self, cap: Capability, destination: &str) -> Result<(), String> {
        self.scopes
            .get(&cap)
            .filter(|scope| scope.contains("*") || scope.contains(destination))
            .map(|_| ())
            .ok_or_else(|| "destination not approved".into())
    }

    // Each attempt consumes a number, including failures. Never reuse one.
    fn reserve(&self) -> Result<u32, String> {
        let mut budget = self.budget.lock().unwrap();
        if budget.opened >= CONNECTIONS {
            return Err("connection budget exhausted".into());
        }
        budget.opened += 1;
        Ok(budget.opened)
    }

    fn charge(&self, bytes: usize) -> Result<(), String> {
        let mut budget = self.budget.lock().unwrap();
        if bytes > BYTES - budget.sent_and_received {
            return Err("network byte budget exhausted".into());
        }
        budget.sent_and_received += bytes;
        Ok(())
    }

    // Limit tiny sends and failed opens as well. Sixteen immediately, then
    // eight per second. Reads and closes must always be able to drain.
    fn pace(&self) -> Result<(), String> {
        let mut budget = self.budget.lock().unwrap();
        let now = Instant::now();
        let next = budget.next.unwrap_or(now).max(now);
        if next.duration_since(now) > Duration::from_millis(15 * 125) {
            return Err("network rate limit".into());
        }
        budget.next = Some(next + Duration::from_millis(125));
        Ok(())
    }

    fn check_capacity(&self) -> Result<(), String> {
        if self.sockets.lock().unwrap().len() >= LIVE {
            return Err("socket limit reached".into());
        }
        Ok(())
    }
}

impl Session {
    pub(super) async fn communicate(&self, request: Request) -> Reply {
        let cap = request.capability();
        if !self.authorized(cap) || self.app.upgrade().is_none_or(|app| app.offline_by_policy()) {
            return Err("network unavailable".into());
        }
        match request {
            Request::NetworkPing { host } => Ok(Response::Pong {
                ok: true,
                micros: self.ping(&host).await?.as_micros().max(1) as u64,
            }),
            Request::NetworkTcp(action) | Request::NetworkUdp(action) => {
                self.socket_call(cap, action).await
            }
            Request::NetworkHttp {
                method,
                url,
                data_b64,
            } => self.http(&method, &url, data_b64).await,
            Request::EpixConnect(action) => self.peer_call(action).await,
            _ => Err("unsupported request".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_budgets_and_handles_are_independent_per_session() {
        let net = Network::new(BTreeMap::from([
            (
                Capability::NetworkTcp,
                BTreeSet::from(["example.org:443".into()]),
            ),
            (Capability::NetworkUdp, BTreeSet::from(["*".into()])),
        ]));
        assert!(net
            .require(Capability::NetworkTcp, "example.org:443")
            .is_ok());
        assert!(net
            .require(Capability::NetworkTcp, "example.org:80")
            .is_err());
        assert!(net
            .require(Capability::NetworkTcp, "other.example.org:443")
            .is_err());
        assert!(net
            .require(Capability::NetworkHttp, "example.org:443")
            .is_err());
        assert!(net
            .require(Capability::NetworkUdp, "example.org:53")
            .is_ok());
        for i in 1..=CONNECTIONS {
            assert_eq!(net.reserve().unwrap(), i);
        }
        assert!(net.reserve().is_err());
        net.charge(BYTES).unwrap();
        assert!(net.charge(1).is_err());
        for _ in 0..16 {
            net.pace().unwrap();
        }
        assert!(net.pace().is_err());
        let other = Network::new(BTreeMap::new());
        assert_eq!(other.reserve().unwrap(), 1);
        assert!(other.charge(1).is_ok());
    }
}
