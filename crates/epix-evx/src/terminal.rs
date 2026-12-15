//! One socket-bound terminal per xite. Only an approved foreground run
//! gets this channel. No input, output or session handles are persisted.
use crate::service::{EvxService, Run};
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_ui::AppState;
use evx_activation::BoundProgram;
use evx_api::{Capability, Request, Response};
use evx_supervisor::{Broker, RunOptions};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

mod network;
mod ping;
const DETACHED: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(crate) struct Terminals(Mutex<HashMap<String, Arc<Session>>>);

struct Buffers {
    input: VecDeque<u8>,
    output: Vec<u8>,
    last_poll: Instant,
    finished: Option<String>,
}

pub(crate) struct Session {
    id: String,
    socket: u64,
    xite: String,
    binary: bool,
    network: network::Network,
    digest: String,
    app: Weak<AppState>,
    broker: OnceLock<Weak<Broker>>,
    stopped: Arc<AtomicBool>,
    data: Mutex<Buffers>,
    readable: Notify,
    writable: Notify,
    finished: Notify,
    rate: Mutex<Option<Instant>>,
}

impl EvxService {
    pub(crate) async fn open_terminal(
        self: &Arc<Self>,
        app: &Arc<AppState>,
        socket: u64,
        xite: String,
        program: String,
        token: Option<String>,
        digest: String,
    ) -> Result<Value, String> {
        self.execution_ready()?;
        let inspection = self.inspect(app, &xite).await?;
        let declared = inspection
            .declaration
            .programs
            .get(&program)
            .filter(|p| {
                p.capabilities.iter().any(|cap| cap.is_channel())
                    && inspection.bound.contains_key(&program)
            })
            .ok_or("no usable terminal program")?;
        let wall = if token.is_some() {
            crate::limits::clamp_for(&declared.limits, &declared.capabilities)?.wall_seconds
        } else {
            let grant = inspection
                .live_grant(crate::service::now_unix()?)
                .ok_or("enable EVX first")?
                .0;
            if !declared.destinations.is_empty()
                && grant.network_digest.as_ref() != Some(&inspection.digest)
            {
                return Err("Network destinations need fresh consent".into());
            }
            grant.limits.wall_seconds
        };
        let mut bytes = [0; 24];
        getrandom::fill(&mut bytes).map_err(|_| "terminal id unavailable")?;
        let session = Arc::new(Session {
            id: hex::encode(bytes),
            socket,
            xite: xite.clone(),
            binary: declared.capabilities.contains(&Capability::SessionBinary),
            network: network::Network::new(declared.destinations.clone()),
            digest,
            app: Arc::downgrade(app),
            broker: OnceLock::new(),
            stopped: Arc::new(AtomicBool::new(false)),
            data: Mutex::new(Buffers {
                input: VecDeque::new(),
                output: Vec::new(),
                last_poll: Instant::now(),
                finished: None,
            }),
            readable: Notify::new(),
            writable: Notify::new(),
            finished: Notify::new(),
            rate: Mutex::default(),
        });
        session.check(&inspection.digest)?;
        {
            let mut sessions = self.terminals.0.lock().unwrap();
            // Keep unrelated finished sessions until their final poll.
            if sessions
                .get(&xite)
                .is_some_and(|s| s.data.lock().unwrap().finished.is_some())
            {
                sessions.remove(&xite);
            }
            if sessions
                .values()
                .filter(|s| s.data.lock().unwrap().finished.is_none())
                .count()
                >= 4
                || sessions.contains_key(&xite)
            {
                return Err("terminal already running or no free session".into());
            }
            sessions.insert(xite.clone(), session.clone());
        }
        let reply = json!({"terminal":session.id, "wall_seconds":wall, "binary":session.binary});
        let service = self.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let run = Run::Once {
                token,
                terminal: Some(session.clone()),
            };
            let result = service.execute(&app, &xite, &program, run);
            tokio::pin!(result);
            let outcome = loop {
                tokio::select! {
                    result = &mut result => break result,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        if session.data.lock().unwrap().last_poll.elapsed() >= DETACHED {
                            session.stop();
                        }
                    }
                }
            };
            let message = if session.stopped.load(Ordering::Acquire) {
                "Session stopped.".to_string()
            } else {
                match outcome {
                    Err(error) => error,
                    Ok(v) if v["status"] == "ok" && v["value"] == 0 => "Session ended.".into(),
                    Ok(v) => v["error"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("Guest exited with status {}.", v["value"])),
                }
            };
            session.network.close();
            session.data.lock().unwrap().finished = Some(message);
            session.readable.notify_waiters();
            session.finished.notify_waiters();
            // Leave the last output available briefly, even for a boot failure.
            tokio::time::sleep(DETACHED).await;
            service
                .terminals
                .0
                .lock()
                .unwrap()
                .retain(|_, s| !Arc::ptr_eq(s, &session));
        });
        Ok(reply)
    }
}

impl Terminals {
    pub(crate) fn can_answer(&self, xite: &str) -> bool {
        let session = self.0.lock().unwrap().get(xite).cloned();
        session.is_some_and(|s| s.authorized(Capability::NetworkPing))
    }

    pub(crate) async fn exchange(
        &self,
        socket: u64,
        xite: &str,
        id: &str,
        text: Option<String>,
        encoded: Option<String>,
        stop: bool,
    ) -> Result<Value, String> {
        let session = self
            .0
            .lock()
            .unwrap()
            .get(xite)
            .filter(|s| s.socket == socket && s.id == id)
            .cloned()
            .ok_or("terminal unavailable on this connection")?;
        let input = match (session.binary, text, encoded) {
            (_, None, None) => Vec::new(),
            (false, Some(s), None) => s.into_bytes(),
            (true, None, Some(s)) if s.len() <= 1368 => {
                STANDARD.decode(s).map_err(|_| "invalid binary input")?
            }
            _ => return Err("wrong session input encoding".into()),
        };
        let ready = if stop {
            session.finished.notified()
        } else {
            session.readable.notified()
        };
        let wait = {
            let mut data = session.data.lock().unwrap();
            if input.len() > 1024 || data.input.len() + input.len() > 8192 {
                return Err("terminal input limit".into());
            }
            data.last_poll = Instant::now();
            if stop {
                session.stop();
            } else if !input.is_empty() {
                data.input.extend(input);
                session.writable.notify_one();
            }
            data.finished.is_none() && (stop || data.output.is_empty())
        };
        if wait {
            let timeout = Duration::from_millis(if stop { 3000 } else { 100 });
            let _ = tokio::time::timeout(timeout, ready).await;
        }
        let mut data = session.data.lock().unwrap();
        if stop && data.finished.is_none() {
            return Err("shutdown requested, waiting for the worker to exit".into());
        }
        let done = data.finished.is_some();
        if session.binary {
            let output = STANDARD.encode(&data.output);
            data.output.clear();
            return Ok(json!({"output_b64":output, "done":done, "message":data.finished}));
        }
        // Hold an incomplete trailing UTF-8 sequence for the next UART frame.
        let mut n = data.output.len();
        if !done {
            if let Err(e) = std::str::from_utf8(&data.output) {
                if e.error_len().is_none() {
                    n = e.valid_up_to();
                }
            }
        }
        let output = String::from_utf8_lossy(&data.output[..n]).into_owned();
        data.output.drain(..n);
        Ok(json!({"output":output, "done":done, "message":data.finished}))
    }
}

impl Session {
    pub(crate) fn check(&self, digest: &str) -> Result<(), String> {
        if self.digest != digest || self.stopped.load(Ordering::Acquire) {
            return Err("terminal closed or declaration changed".into());
        }
        Ok(())
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.writable.notify_waiters();
        if let Some(broker) = self.broker.get().and_then(Weak::upgrade) {
            broker.revoke();
        }
    }

    fn authorized(&self, cap: Capability) -> bool {
        if self.stopped.load(Ordering::Acquire) {
            return false;
        }
        self.broker
            .get()
            .and_then(Weak::upgrade)
            .is_some_and(|broker| {
                let inner = broker.lock();
                inner.running
                    && inner.grant.enabled
                    && inner.grant.capabilities.contains(&cap)
                    && inner
                        .active_capabilities
                        .as_ref()
                        .is_some_and(|caps| caps.contains(&cap))
            })
    }

    fn take_input(&self) -> Response {
        let mut data = self.data.lock().unwrap();
        let n = data.input.len().min(1024);
        let bytes = data.input.drain(..n).collect::<Vec<_>>();
        if self.binary {
            Response::Binary {
                ok: true,
                input_b64: STANDARD.encode(bytes),
            }
        } else {
            Response::Terminal {
                ok: true,
                input: hex::encode(bytes),
            }
        }
    }

    fn output(&self, bytes: Vec<u8>) -> bool {
        let mut data = self.data.lock().unwrap();
        if !bytes.is_empty() {
            if data.output.len() + bytes.len() > 256 * 1024 {
                self.stop();
                return false;
            }
            data.output.extend(bytes);
            self.readable.notify_one();
        }
        data.input.is_empty()
    }

    fn channel(
        self: &Arc<Self>,
        bytes: Vec<u8>,
        wait_ms: u32,
        remaining: Duration,
        runtime: &tokio::runtime::Handle,
        tx: mpsc::Sender<Response>,
    ) {
        if self.output(bytes) && wait_ms > 0 {
            let session = self.clone();
            runtime.spawn(async move {
                let wait = Duration::from_millis(u64::from(wait_ms)).min(remaining);
                let _ = tokio::time::timeout(wait, session.writable.notified()).await;
                let _ = tx.send(session.take_input());
            });
        } else {
            let _ = tx.send(self.take_input());
        }
    }

    pub(crate) fn options(
        self: Arc<Self>,
        broker: &Arc<Broker>,
        bound: &BoundProgram,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> RunOptions {
        // These are the very bytes supplied to the activation verifier below.
        // No path is accepted from a guest. Concatenate in signed order.
        let image: Vec<u8> = bound
            .dependencies
            .iter()
            .flat_map(|pin| files[&pin.path].iter().copied())
            .collect();
        let _ = self.broker.set(Arc::downgrade(broker));
        let runtime = tokio::runtime::Handle::current();
        let cancelled = self.stopped.clone();
        let (cancel, _) = tokio::sync::watch::channel(());
        let interactive = move |request: Request, deadline: Instant| {
            let (tx, rx) = mpsc::channel();
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .saturating_sub(Duration::from_millis(30));
            match request {
                Request::ProgramRead { offset } => {
                    let data = image.get(offset as usize..).unwrap_or_default();
                    let bytes = data.len().min(3000);
                    let _ = tx.send(Response::Read {
                        ok: true,
                        data_b64: STANDARD.encode(&data[..bytes]),
                        bytes,
                    });
                }
                Request::TerminalIo { output, wait_ms } => {
                    self.channel(
                        hex::decode(output).expect("validated hex"),
                        wait_ms,
                        remaining,
                        &runtime,
                        tx,
                    );
                }
                Request::SessionBinary {
                    output_b64,
                    wait_ms,
                } => {
                    self.channel(output_b64, wait_ms, remaining, &runtime, tx);
                }
                request if request.capability().is_network() => {
                    let session = self.clone();
                    let mut cancelled = cancel.subscribe();
                    runtime.spawn(async move {
                        let result = tokio::select! {
                            _ = cancelled.changed() => return,
                            result = tokio::time::timeout(remaining, session.communicate(request)) => result,
                        };
                        let reply = match result {
                            Ok(Ok(response)) => response,
                            Ok(Err(reason)) => Response::error(reason),
                            Err(_) => Response::error("network call timed out"),
                        };
                        let _ = tx.send(reply);
                    });
                }
                _ => {
                    let _ = tx.send(Response::error("unsupported request"));
                }
            }
            rx
        };
        RunOptions {
            interactive: Some(Box::new(interactive)),
            revoke_event: Some(cancelled),
            ..RunOptions::default()
        }
    }
}
