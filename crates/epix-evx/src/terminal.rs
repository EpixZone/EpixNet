//! One terminal per Xite and one attached socket at a time. Only an approved
//! foreground run gets a channel. Its reconnect ticket and transcript stay in memory.
use crate::service::{EvxService, Run};
#[cfg(mobile_evx)]
use crate::mobile_host::Broker;
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_ui::AppState;
#[cfg(not(mobile_evx))]
use evx_activation::BoundProgram;
use evx_api::{Capability, Limits, Response};
#[cfg(not(mobile_evx))]
use evx_api::Request;
#[cfg(not(mobile_evx))]
use evx_supervisor::{Broker, RunOptions};
use serde_json::{json, Value};
#[cfg(not(mobile_evx))]
use std::collections::BTreeMap;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(mobile_evx))]
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

#[cfg(mobile_evx)]
mod mobile;
#[cfg(mobile_evx)]
pub(crate) use mobile::MobileOptions;
mod network;
mod ping;
mod storage;

pub(crate) struct TerminalRequest {
    pub(crate) xite: String,
    pub(crate) program: String,
    pub(crate) token: Option<String>,
    pub(crate) digest: String,
    pub(crate) source_digest: Option<String>,
    pub(crate) options: TerminalOptions,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TerminalOptions {
    #[serde(default)]
    unlimited_runtime: bool,
    #[serde(default)]
    persistent_storage: bool,
    resource_limits: Option<Limits>,
    guest_ram_bytes: Option<u32>,
}

impl TerminalOptions {
    fn validate(&self, approved: &Limits) -> Result<Limits, String> {
        #[cfg(mobile_evx)]
        if self.unlimited_runtime
            || self.resource_limits.is_some()
            || self.guest_ram_bytes.is_some()
        {
            return Err("Mobile terminals require a timed session with default limits.".into());
        }
        let selected = self.resource_limits.as_ref().unwrap_or(approved);
        selected.validate().map_err(|error| error.to_string())?;
        if selected.restricted_to(approved) != *selected {
            return Err("These session limits require a new EVX approval.".into());
        }
        if self.resource_limits.is_some() && self.persistent_storage != (selected.storage_bytes > 0) {
            return Err("Choose a storage quota only for a persistent session.".into());
        }
        if let Some(ram) = self.guest_ram_bytes {
            const MIB: u32 = 1024 * 1024;
            if self.resource_limits.is_none() || ram % MIB != 0
                || !(32..=128).contains(&(ram / MIB))
                || u64::from(ram + MIB) > selected.memory_bytes
            {
                return Err("Choose 32 to 128 MiB of guest RAM and allow at least 1 MiB more for Wasm.".into());
            }
        }
        Ok(selected.clone())
    }
}

const DETACHED: Duration = Duration::from_secs(30);
const TRANSCRIPT_LIMIT: usize = 64 * 1024;
const MAX_SESSIONS: usize = if cfg!(mobile_evx) { 1 } else { 4 };

#[derive(Default)]
pub(crate) struct Terminals(Mutex<HashMap<String, Arc<Session>>>);

struct Buffers {
    socket: u64,
    resume_key: String,
    input: VecDeque<u8>,
    output: Vec<u8>,
    transcript: VecDeque<u8>,
    last_poll: Instant,
    finished: Option<String>,
}

pub(crate) struct Session {
    id: String,
    started: Instant,
    wall: f64,
    xite: String,
    #[cfg(mobile_evx)]
    program: String,
    binary: bool,
    unlimited_runtime: bool,
    pub(crate) resource_limits: Option<Limits>,
    guest_ram_bytes: Option<u32>,
    storage_quota: Option<u64>,
    storage: OnceLock<storage::Storage>,
    #[cfg(mobile_evx)]
    authority: mobile::Authority,
    shutdown_requested: AtomicBool,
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
        request: TerminalRequest,
    ) -> Result<Value, String> {
        self.execution_ready()?;
        #[cfg(mobile_evx)]
        let epoch = self.mobile.epoch();
        #[cfg(mobile_evx)]
        if !self.mobile.foreground() {
            return Err("Mobile terminals require the foreground.".into());
        }
        let TerminalRequest { xite, program, token, digest, source_digest, options } = request;
        #[cfg(mobile_evx)]
        if token.as_deref().is_none_or(str::is_empty) {
            return Err("Mobile terminals require Allow once for every session.".into());
        }
        let inspection = self.inspect(app, &xite).await?;
        inspection.check_review(source_digest.as_deref())?;
        inspection.source_proof(app, &program).await?;
        let declared = inspection
            .declaration
            .programs
            .get(&program)
            .filter(|p| {
                p.capabilities.iter().any(|cap| cap.is_channel())
                    && inspection.bound.contains_key(&program)
            })
            .ok_or("no usable terminal program")?;
        let approved = if token.is_some() {
            // The one-shot token is bound to these exact limits at execution.
            let proposed = options.resource_limits.as_ref().unwrap_or(&declared.limits);
            crate::limits::approved_limits(proposed, &declared.capabilities)?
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
            crate::limits::approved_limits(&grant.limits, &declared.capabilities)?
        };
        let selected = options.validate(&approved)?;
        let wall = selected.wall_seconds;
        let storage_quota = options.persistent_storage.then_some(selected.storage_bytes);
        let storage = OnceLock::new();
        if let Some(quota) = storage_quota {
            if quota == 0 || !declared.capabilities.contains(&Capability::TerminalStorage) {
                return Err("this program does not support persistent storage".into());
            }
            // Mobile opens the snapshot on its interpreter thread only after
            // consuming a fresh token that explicitly approves persistence.
            #[cfg(not(mobile_evx))]
            let _ = storage.set(storage::Storage::open(&self.root, &xite, &program, quota)?);
        }
        let mut bytes = [0; 48];
        getrandom::fill(&mut bytes).map_err(|_| "terminal id unavailable")?;
        let resume_key = hex::encode(&bytes[24..]);
        let session = Arc::new(Session {
            id: hex::encode(&bytes[..24]),
            started: Instant::now(),
            wall,
            xite: xite.clone(),
            #[cfg(mobile_evx)]
            program: program.clone(),
            binary: declared.capabilities.contains(&Capability::SessionBinary),
            unlimited_runtime: options.unlimited_runtime,
            resource_limits: options.resource_limits,
            guest_ram_bytes: options.guest_ram_bytes,
            storage_quota,
            storage,
            #[cfg(mobile_evx)]
            authority: mobile::Authority::new(self, epoch),
            shutdown_requested: AtomicBool::new(false),
            network: network::Network::new(declared.destinations.clone()),
            digest,
            app: Arc::downgrade(app),
            broker: OnceLock::new(),
            stopped: Arc::new(AtomicBool::new(false)),
            data: Mutex::new(Buffers {
                socket,
                resume_key: resume_key.clone(),
                input: VecDeque::new(),
                output: Vec::new(),
                transcript: VecDeque::new(),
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
            if sessions.contains_key(&xite) {
                return Err("terminal already running".into());
            }
            if sessions
                .values()
                .filter(|s| s.data.lock().unwrap().finished.is_none())
                .count()
                >= MAX_SESSIONS
            {
                return Err("no free terminal sessions".into());
            }
            sessions.insert(xite.clone(), session.clone());
        }
        let mut reply = session.info();
        if !session.binary {
            reply["resume_key"] = json!(resume_key);
        }
        let service = self.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let run = Run::Once {
                source_digest,
                token,
                terminal: Some(session.clone()),
                #[cfg(mobile_evx)]
                epoch,
            };
            let result = service.execute(&app, &xite, &program, run);
            tokio::pin!(result);
            let outcome = loop {
                tokio::select! {
                    result = &mut result => break result,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        let idle = session.data.lock().unwrap().last_poll.elapsed();
                        if session.persistent() {
                            let near_deadline = !session.unlimited_runtime && wall >= 30.0
                                && session.started.elapsed().as_secs_f64() >= wall - 6.0;
                            if near_deadline || idle >= DETACHED {
                                session.request_shutdown();
                            }
                            if idle >= DETACHED + Duration::from_secs(8) {
                                session.stop();
                            }
                        } else if idle >= DETACHED {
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

    pub(crate) fn resume(
        &self, socket: u64, xite: &str, key: Option<&str>, recover: bool,
    ) -> Option<Value> {
        let sessions = self.0.lock().ok()?;
        let session = sessions.get(xite)?;
        if session.binary || session.stopped.load(Ordering::Acquire)
            || session.shutdown_requested.load(Ordering::Acquire)
        {
            return None;
        }
        let mut data = session.data.lock().ok()?;
        if data.finished.is_some() || data.last_poll.elapsed() >= DETACHED {
            return None;
        }
        if recover {
            // Chrome has confirmed the takeover. Invalidate any outstanding
            // tickets from browser windows that used the old connection.
            let mut bytes = [0; 24];
            getrandom::fill(&mut bytes).ok()?;
            data.resume_key = hex::encode(bytes);
        } else if key != Some(data.resume_key.as_str()) {
            return Some(json!({"running": true}));
        }
        data.socket = socket;
        data.last_poll = Instant::now();
        // The replay includes output pending delivery. The previous socket
        // can no longer drain it or enqueue keystrokes after reattachment.
        let output = String::from_utf8_lossy(data.transcript.make_contiguous()).into_owned();
        data.output.clear();
        let mut info = session.info();
        if recover {
            info["resume_key"] = json!(data.resume_key);
        }
        info["output"] = json!(output);
        Some(info)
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
            .filter(|s| s.id == id)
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
        let graceful = stop && session.persistent();
        let ready = if stop {
            session.finished.notified()
        } else {
            session.readable.notified()
        };
        let wait = {
            let mut data = session.data.lock().unwrap();
            if data.socket != socket {
                return Err("terminal unavailable on this connection".into());
            }
            if input.len() > 1024 || data.input.len() + input.len() > 8192 {
                return Err("terminal input limit".into());
            }
            data.last_poll = Instant::now();
            if graceful {
                session.request_shutdown();
            } else if stop {
                session.stop();
            } else if !input.is_empty() {
                data.input.extend(input);
                session.writable.notify_one();
            }
            data.finished.is_none() && (stop || data.output.is_empty())
        };
        if wait {
            let timeout = Duration::from_millis(if graceful { 8000 } else if stop { 3000 } else { 100 });
            if tokio::time::timeout(timeout, ready).await.is_err() && graceful {
                session.stop();
            }
        }
        let mut data = session.data.lock().unwrap();
        if data.socket != socket {
            return Err("terminal unavailable on this connection".into());
        }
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
    pub(crate) fn persistent(&self) -> bool {
        self.storage_quota.is_some()
    }

    fn info(&self) -> Value {
        json!({
            "terminal": self.id,
            "wall_seconds": (!self.unlimited_runtime)
                .then(|| (self.wall - self.started.elapsed().as_secs_f64()).max(0.0)),
            "binary": self.binary,
            "unlimited_runtime": self.unlimited_runtime,
            "persistent_storage": self.persistent(),
            "resource_limits": self.resource_limits,
            "guest_ram_bytes": self.guest_ram_bytes,
        })
    }

    pub(crate) fn check(&self, digest: &str) -> Result<(), String> {
        if self.digest != digest || self.stopped.load(Ordering::Acquire) {
            return Err("terminal closed or declaration changed".into());
        }
        Ok(())
    }

    fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::Release);
        self.writable.notify_waiters();
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.writable.notify_waiters();
        if let Some(broker) = self.broker.get().and_then(Weak::upgrade) {
            broker.revoke();
        }
    }

    /// Both the current grant and the active program must cover the call.
    /// Keep snapshot publication and its check under the same grant lock.
    /// Never hold that lock while waiting for the network.
    fn with_authority<T>(
        &self,
        cap: Capability,
        action: impl FnOnce(&Limits) -> Result<T, String>,
    ) -> Result<T, String> {
        let broker = self
            .broker
            .get()
            .and_then(Weak::upgrade)
            .ok_or("terminal permission expired")?;
        let state = broker.lock();
        #[cfg(mobile_evx)]
        let (grant, limits, active) = (&state.0, &state.1, self.authority.accepts(cap));
        #[cfg(not(mobile_evx))]
        let (grant, limits, active) = (
            &state.grant,
            &state.limits,
            state.running
                && state
                    .active_capabilities
                    .as_ref()
                    .is_some_and(|set| set.contains(&cap)),
        );
        if !active
            || !grant.enabled
            || !grant.capabilities.contains(&cap)
            || self.stopped.load(Ordering::Acquire)
            || (!self.unlimited_runtime && self.started.elapsed().as_secs_f64() >= self.wall)
        {
            return Err("terminal permission expired".into());
        }
        action(limits)
    }

    fn authorized(&self, cap: Capability) -> bool {
        self.with_authority(cap, |_| Ok(())).is_ok()
    }

    fn storage_operation(
        &self,
        operation: evx_api::broker::StorageOperation,
        deadline: Instant,
    ) -> Result<Response, String> {
        if matches!(operation, evx_api::broker::StorageOperation::Status {}) {
            return Ok(Response::StorageStatus {
                ok: true,
                enabled: self.persistent(),
                shutdown: self.shutdown_requested.load(Ordering::Acquire),
            });
        }
        let storage = self.storage.get().ok_or("persistent storage is disabled")?;
        storage.exchange(operation, deadline, self)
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
            if !self.binary {
                let overflow = (data.transcript.len() + bytes.len()).saturating_sub(TRANSCRIPT_LIMIT);
                data.transcript.drain(..overflow);
                data.transcript.extend(&bytes);
            }
            data.output.extend(bytes);
            self.readable.notify_one();
        }
        data.input.is_empty()
    }

    #[cfg(not(mobile_evx))]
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

    #[cfg(not(mobile_evx))]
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
        let unlimited_runtime = self.unlimited_runtime;
        let persistent_terminal_storage = self.persistent();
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
                    let data_b64 = STANDARD.encode(&data[..bytes]);
                    let reply = match (offset, self.guest_ram_bytes) {
                        (0, Some(guest_ram_bytes)) => Response::ProgramStart {
                            ok: true, data_b64, bytes, guest_ram_bytes,
                        },
                        _ => Response::Read { ok: true, data_b64, bytes },
                    };
                    let _ = tx.send(reply);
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
                Request::TerminalStorage { operation } => {
                    use evx_api::broker::StorageOperation;
                    if matches!(operation, StorageOperation::Commit { .. }) {
                        let session = self.clone();
                        runtime.spawn_blocking(move || {
                            let response = session.storage_operation(operation, deadline);
                            let _ = tx.send(response.unwrap_or_else(Response::error));
                        });
                    } else {
                        let response = self.storage_operation(operation, deadline);
                        let _ = tx.send(response.unwrap_or_else(Response::error));
                    }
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
            unlimited_runtime,
            persistent_terminal_storage,
            revoke_event: Some(cancelled),
            ..RunOptions::default()
        }
    }
}
