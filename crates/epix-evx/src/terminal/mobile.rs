//! The foreground interpreter may exchange terminal text and read its own
//! signed dependencies. No network transport or persistent snapshot is linked.
use super::{Broker, Session};
use base64::{engine::general_purpose::STANDARD, Engine};
use evx_activation::{BoundProgram, FrozenActivation, PendingActivation};
use evx_api::{Capability, Denied, Limits, Request, Response};
use std::cell::Cell;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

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
            || !caps.iter().all(|cap| {
                matches!(cap, Capability::TerminalIo | Capability::ProgramRead) || cap.is_network()
            })
        {
            return Err(Denied::new(
                "mobile terminal does not match the approved program",
            ));
        }
        Ok(())
    }

    pub(crate) fn exchange(
        &self,
        request: Request,
        bound: &BoundProgram,
        activation: &FrozenActivation,
        limits: &Limits,
    ) -> Result<Response, Denied> {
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
                    let remaining = Duration::from_secs_f64(limits.host_call_seconds)
                        .saturating_sub(Duration::from_millis(30));
                    let wait = Duration::from_millis(u64::from(wait_ms)).min(remaining);
                    tokio::runtime::Handle::current().block_on(async {
                        let _ = tokio::time::timeout(wait, self.session.writable.notified()).await;
                    });
                }
                Ok(self.session.take_input())
            }
            _ => Ok(Response::error(
                "mobile terminals support only text and signed program reads",
            )),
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
