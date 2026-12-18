//! Bind the in-process interpreter to the same per-session network and
//! snapshot broker as a worker. Only a live foreground activation may use it.
use super::{storage::Storage, Broker, EvxService, Session};
use base64::{engine::general_purpose::STANDARD, Engine};
use evx_activation::{BoundProgram, FrozenActivation, PendingActivation};
use evx_api::{Capability, Denied, Limits, Request, Response};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub(super) struct Authority {
    service: Weak<EvxService>,
    epoch: u64,
    active: Mutex<Option<BTreeSet<Capability>>>,
}

impl Authority {
    pub(super) fn new(service: &Arc<EvxService>, epoch: u64) -> Self {
        Self {
            service: Arc::downgrade(service),
            epoch,
            active: Mutex::new(None),
        }
    }

    pub(super) fn accepts(&self, cap: Capability) -> bool {
        self.service.upgrade().is_some_and(|service| {
            !service.scheduler.stopped()
                && service.mobile.valid(self.epoch)
                && service.mobile.foreground()
        }) && self
            .active
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|set| set.contains(&cap))
    }
}

pub(crate) struct MobileOptions {
    session: Arc<Session>,
    output_left: Cell<usize>,
}

impl Session {
    pub(crate) fn options(self: Arc<Self>, broker: &Arc<Broker>) -> MobileOptions {
        let _ = self.broker.set(Arc::downgrade(broker));
        MobileOptions {
            session: self,
            output_left: Cell::new(8 * 1024 * 1024),
        }
    }
}

impl Drop for MobileOptions {
    fn drop(&mut self) {
        // The session can still be polled for its last output after the
        // interpreter exits. Do not keep sockets or peer authority alive.
        self.session.authority.active.lock().unwrap().take();
        self.session.network.close();
    }
}

impl MobileOptions {
    pub(crate) fn cancelled(&self) -> bool {
        self.session.stopped.load(Ordering::Acquire)
            || self.session.started.elapsed().as_secs_f64() >= self.session.wall
    }

    pub(crate) fn check(&self, pending: &PendingActivation) -> Result<(), Denied> {
        let caps = pending.capabilities();
        if self.cancelled()
            || pending.xite() != self.session.xite
            || pending.program() != Some(self.session.program.as_str())
            || pending.declaration_digest() != Some(self.session.digest.as_str())
            || !caps.contains(&Capability::TerminalIo)
            || (self.session.persistent() && !caps.contains(&Capability::TerminalStorage))
            || !caps.iter().all(|cap| {
                matches!(
                    cap,
                    Capability::TerminalIo | Capability::ProgramRead | Capability::TerminalStorage
                ) || cap.is_network()
            })
        {
            return Err(Denied::new(
                "mobile terminal does not match the approved program",
            ));
        }
        Ok(())
    }

    /// The session handle can exist before a token is consumed. Open the
    /// snapshot and expose peer replies only on the admitted guest's first
    /// call, after verifying the program and its exact signed capabilities.
    fn start(&self, activation: &FrozenActivation, limits: &Limits) -> Result<(), Denied> {
        let session = &self.session;
        if session.authority.active.lock().unwrap().is_some() {
            return Ok(());
        }
        if let Some(quota) = session.storage_quota {
            let service = session
                .authority
                .service
                .upgrade()
                .ok_or_else(|| Denied::new("mobile EVX service unavailable"))?;
            let storage = Storage::open(
                &service.root,
                &session.xite,
                &session.program,
                quota.min(limits.storage_bytes),
            )
            .map_err(Denied::new)?;
            session
                .storage
                .set(storage)
                .map_err(|_| Denied::new("snapshot already open"))?;
        }
        *session.authority.active.lock().unwrap() = Some(activation.capabilities().clone());
        Ok(())
    }

    fn network_call(&self, request: Request, deadline: Instant) -> Response {
        // Loading a snapshot on the first call can exhaust its time budget.
        if Instant::now() >= deadline {
            return Response::error("network call timed out");
        }
        let cap = request.capability();
        // The interpreter uses a blocking thread. Poll the broker future in
        // place so a timeout or revocation drops any in-flight operation.
        tokio::runtime::Handle::current().block_on(async {
            let revoked = async {
                while self.session.authorized(cap) {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            };
            tokio::select! {
                biased;
                _ = revoked => Response::error("network permission expired"),
                _ = tokio::time::sleep_until(deadline.into()) => Response::error("network call timed out"),
                result = self.session.communicate(request) => result.unwrap_or_else(Response::error),
            }
        })
    }

    pub(crate) fn exchange(
        &self,
        request: Request,
        bound: &BoundProgram,
        activation: &FrozenActivation,
        limits: &Limits,
    ) -> Result<Response, Denied> {
        let host_time = Duration::from_secs_f64(limits.host_call_seconds)
            .saturating_sub(Duration::from_millis(30));
        let session_end = self.session.started + Duration::from_secs_f64(self.session.wall);
        let deadline = (Instant::now() + host_time).min(session_end);
        self.start(activation, limits)?;
        match request {
            Request::ProgramRead { offset } => image_chunk(bound, activation, offset as usize),
            Request::TerminalIo { output, wait_ms } => {
                let data = hex::decode(output).map_err(|_| Denied::new("invalid terminal text"))?;
                let remaining = self
                    .output_left
                    .get()
                    .checked_sub(data.len())
                    .ok_or_else(|| Denied::new("terminal output limit"))?;
                self.output_left.set(remaining);
                if self.session.output(data) && wait_ms > 0 && !self.cancelled() {
                    // The interpreter runs on a blocking thread. The verified
                    // ABI bounds this wait to 250 ms, even on an idle UART.
                    // Leave headroom for encoding the reply before the host deadline.
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let wait = Duration::from_millis(u64::from(wait_ms)).min(remaining);
                    tokio::runtime::Handle::current().block_on(async {
                        let _ = tokio::time::timeout(wait, self.session.writable.notified()).await;
                    });
                }
                Ok(self.session.take_input())
            }
            Request::TerminalStorage { operation } => Ok(self
                .session
                .storage_operation(operation, deadline)
                .unwrap_or_else(Response::error)),
            request if request.capability().is_network() => {
                Ok(self.network_call(request, deadline))
            }
            _ => Ok(Response::error("unsupported mobile terminal request")),
        }
    }
}

// Read directly from the frozen activation, never by reopening a path.
// Respect signed dependency order across file boundaries without duplicating
// the entire guest image. A short chunk signals EOF to the guest.
fn image_chunk(
    bound: &BoundProgram,
    activation: &FrozenActivation,
    mut offset: usize,
) -> Result<Response, Denied> {
    const CHUNK: usize = 3000;
    let mut data = Vec::with_capacity(CHUNK);
    for pin in &bound.dependencies {
        let bytes = activation
            .artifact_bytes(&pin.path)
            .map_err(|error| Denied::new(error.to_string()))?;
        if offset >= bytes.len() {
            offset -= bytes.len();
            continue;
        }
        let part = &bytes[offset..];
        data.extend_from_slice(&part[..part.len().min(CHUNK - data.len())]);
        if data.len() == CHUNK {
            break;
        }
        offset = 0;
    }
    Ok(Response::Read {
        ok: true,
        bytes: data.len(),
        data_b64: STANDARD.encode(data),
    })
}
