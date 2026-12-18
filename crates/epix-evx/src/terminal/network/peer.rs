use super::{
    BTreeMap, Capability, Duration, Engine, Instant, Reply, Response, Session, Terminals, LIVE,
    STANDARD,
};
use evx_api::network::PeerAction;
use tokio::sync::oneshot;

const PEER: Capability = Capability::EpixConnect;

#[derive(Default)]
pub(super) struct Inbox {
    listening: Option<Instant>,
    messages: BTreeMap<u32, Message>,
}

struct Message {
    request: Option<(String, Vec<u8>)>,
    reply: oneshot::Sender<Vec<u8>>,
}

impl Inbox {
    fn active(&self) -> bool {
        self.listening
            .is_some_and(|last| last.elapsed() < Duration::from_secs(4))
    }

    fn pop(&mut self) -> Option<Response> {
        self.messages
            .retain(|_, message| !message.reply.is_closed());
        self.messages.iter_mut().find_map(|(id, message)| {
            let (address, data) = message.request.take()?;
            Some(Response::Message {
                ok: true,
                id: *id,
                address,
                data_b64: STANDARD.encode(data),
            })
        })
    }
}

impl Terminals {
    pub(crate) fn accepts_peer(&self, target: &str, source: &str) -> bool {
        let session = self.0.lock().unwrap().get(target).cloned();
        session.is_some_and(|s| {
            s.authorized(PEER)
                && if source.is_empty() {
                    // Anonymous discovery can only probe a guest polling its inbox.
                    s.network.inbox.lock().unwrap().active()
                } else {
                    s.network.require(PEER, source).is_ok()
                }
        })
    }

    pub(crate) async fn deliver(
        &self,
        target: &str,
        source: String,
        data: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let session = self.0.lock().ok()?.get(target).cloned()?;
        if !session.authorized(PEER) || source.is_empty() {
            return None;
        }
        let net = &session.network;
        net.require(PEER, &source).ok()?;
        let (reply, rx) = oneshot::channel();
        {
            let mut inbox = net.inbox.lock().ok()?;
            inbox
                .messages
                .retain(|_, message| !message.reply.is_closed());
            if !inbox.active() || inbox.messages.len() >= LIVE {
                return None;
            }
            let id = net.reserve().ok()?;
            net.charge(data.len()).ok()?;
            inbox.messages.insert(
                id,
                Message {
                    request: Some((source, data)),
                    reply,
                },
            );
        }
        net.arrived.notify_one();
        // Keep the network notification for receive_peer. A mobile guest
        // may be sleeping between terminal polls instead of reading its inbox.
        #[cfg(mobile_evx)]
        session.writable.notify_waiters();
        rx.await.ok()
    }
}

impl Session {
    #[cfg(mobile_evx)]
    pub(in crate::terminal) fn has_pending_peer(&self) -> bool {
        self.network
            .inbox
            .lock()
            .unwrap()
            .messages
            .values()
            .any(|message| message.request.is_some() && !message.reply.is_closed())
    }

    async fn receive_peer(&self, wait_ms: u32) -> Reply {
        let net = &self.network;
        let until = tokio::time::Instant::now() + Duration::from_millis(wait_ms.into());
        loop {
            let ready = net.arrived.notified();
            {
                let mut inbox = net.inbox.lock().unwrap();
                inbox.listening = Some(Instant::now());
                if let Some(message) = inbox.pop() {
                    return Ok(message);
                }
            }
            tokio::time::timeout_at(until, ready)
                .await
                .map_err(|_| "no message")?;
        }
    }

    pub(super) async fn peer_call(&self, action: PeerAction) -> Reply {
        let net = &self.network;
        match action {
            PeerAction::Request { address, data_b64 } => {
                net.require(PEER, &address)?;
                net.pace()?;
                net.reserve()?;
                net.charge(data_b64.len())?;
                let app = self.app.upgrade().ok_or("node unavailable")?;
                let data = app.evx_connect(&self.xite, &address, data_b64).await?;
                net.charge(data.len())?;
                Ok(Response::Read {
                    ok: true,
                    bytes: data.len(),
                    data_b64: STANDARD.encode(data),
                })
            }
            PeerAction::Receive { wait_ms } => self.receive_peer(wait_ms).await,
            PeerAction::Reply { id, data_b64 } => {
                let mut inbox = net.inbox.lock().unwrap();
                if !inbox
                    .messages
                    .get(&id)
                    .is_some_and(|msg| msg.request.is_none())
                {
                    return Err("no pending request".into());
                }
                let message = inbox.messages.remove(&id).unwrap();
                let bytes = data_b64.len();
                net.charge(bytes)?;
                message.reply.send(data_b64).map_err(|_| "reply expired")?;
                Ok(Response::Write { ok: true, bytes })
            }
        }
    }
}
