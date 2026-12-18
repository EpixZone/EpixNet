//! Mobile guest paths are keys in a private per-xite snapshot. The interpreter
//! has no native I/O. Ordinary workspace writes commit together after a clean
//! return. Foreground sessions use the separately authorized terminal broker.

use crate::terminal::MobileOptions;
use base64::{engine::general_purpose::STANDARD, Engine};
use evx_activation::{
    ActivationCheckpoint, ActivationLoader, AuthenticationError, BoundProgram, ContentReadFn,
    PendingActivation,
};
use evx_api::{Denied, Grant, Limits, Request, Response, RunResult, Status, MAX_ENTRIES, MAX_FILE};
use evx_workspace::{Dir, Kind, Lease};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(crate) const BINDING: &str = r#"{"version":1,"profile":"mobile-wasmi-v1"}"#;
const SNAPSHOT: &str = "workspace.json";
const STAGING: &str = ".pending-snapshot";
const MAX_SNAPSHOT: u64 = (MAX_ENTRIES * (MAX_FILE * 6 + 1024 + 8)) as u64;
type Files = BTreeMap<String, String>;

pub(crate) struct Broker(Mutex<(Grant, Limits)>);
pub(crate) struct Config {
    dir: Dir,
    _lease: Lease,
}

impl Broker {
    /// Keep revocation and committing an authorized snapshot mutually exclusive.
    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, (Grant, Limits)> {
        self.0.lock().unwrap()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.lock().1.clone()
    }
    pub(crate) fn grant(&self) -> Grant {
        self.lock().0.clone()
    }
    pub(crate) fn revoke(&self) {
        self.lock().0.enabled = false;
    }
    pub(crate) fn set_limits(&self, limits: Limits) -> Result<(), Denied> {
        limits.validate()?;
        let mut state = self.lock();
        // A fresh store must enforce a changed budget from the first instruction.
        if state.1 != limits {
            state.0.enabled = false;
        }
        Ok(())
    }
}

pub(crate) fn prepare(
    path: &Path,
    grant: Grant,
    limits: Limits,
    allocate: bool,
) -> Result<Option<(Arc<Broker>, Config)>, String> {
    let parent = Dir::open_root(path.parent().ok_or("missing workspace parent")?)
        .map_err(|e| e.to_string())?;
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or("missing workspace name")?;
    if allocate {
        parent.create_private_dir(name).map_err(|e| e.to_string())?;
    } else if parent.stat(name).map_err(|e| e.to_string())?.is_none() {
        return Ok(None);
    }
    let dir = parent.open_dir(name).map_err(|e| e.to_string())?;
    let lease = dir.lease().map_err(|e| e.to_string())?;
    Ok(Some((
        Arc::new(Broker(Mutex::new((grant, limits)))),
        Config { dir, _lease: lease },
    )))
}

fn load(dir: &Dir) -> Result<Files, Denied> {
    let Some((file, stat)) = dir.open_read(SNAPSHOT)? else {
        return Ok(Files::new());
    };
    let invalid = || Denied::new("invalid private EVX workspace");
    if stat.kind != Kind::Regular || stat.links != 1 || stat.size > MAX_SNAPSHOT {
        return Err(invalid());
    }
    let mut raw = Vec::new();
    file.take(MAX_SNAPSHOT + 1)
        .read_to_end(&mut raw)
        .map_err(|_| invalid())?;
    if raw.len() as u64 != stat.size {
        return Err(invalid());
    }
    let files: Files = serde_json::from_slice(&raw).map_err(|_| invalid())?;
    if files.len() > MAX_ENTRIES
        || files.iter().any(|(key, value)| {
            evx_api::validate_relative_path(key).is_err() || value.len() > MAX_FILE
        })
    {
        return Err(invalid());
    }
    Ok(files)
}

fn bytes(files: &Files) -> u64 {
    files.values().map(|s| s.len() as u64).sum()
}

fn write_file(
    files: &mut Files,
    path: String,
    text: String,
    committed_bytes: u64,
    storage_bytes: u64,
) -> Response {
    let size = text.len();
    let previous = files.get(&path);
    if (files.len() == MAX_ENTRIES && previous.is_none())
        || committed_bytes + bytes(files) - previous.map_or(0, |s| s.len() as u64) + size as u64
            > storage_bytes
    {
        return Response::error("workspace quota");
    }
    files.insert(path, text);
    Response::Write {
        ok: true,
        bytes: size,
    }
}

pub(crate) fn usage(dir: &Dir) -> Option<(u64, usize)> {
    let files = load(dir).ok()?;
    Some((bytes(&files), files.len()))
}

pub(crate) fn reconcile(
    config: &Config,
    _broker: &Broker,
    cancelled: &dyn Fn() -> bool,
) -> Result<usize, Denied> {
    if cancelled() {
        return Err(Denied::Cancelled("recovery cancelled".into()));
    }
    let files = load(&config.dir)?;
    if config.dir.stat(STAGING)?.is_some() {
        config.dir.unlink(STAGING)?;
    }
    config.dir.sync()?;
    Ok(files.len())
}

fn stage(dir: &Dir, files: &Files) -> Result<(), Denied> {
    if dir.stat(STAGING)?.is_some() {
        dir.unlink(STAGING)?;
    }
    let mut file = dir.create_new(STAGING)?;
    let raw = serde_json::to_vec(files).map_err(|_| Denied::new("workspace encoding"))?;
    if raw.len() as u64 > MAX_SNAPSHOT {
        return Err(Denied::new("workspace size"));
    }
    file.write_all(&raw)
        .and_then(|_| file.sync_all())
        .map_err(|_| Denied::new("workspace staging"))
}

#[derive(serde::Serialize)]
pub(crate) struct Report {
    pub(crate) artifact_sha256: String,
    xite: String,
    publisher: String,
    version: u64,
    grant_generation: u64,
    runtime_profile: String,
    manifest_digest: String,
    declaration_digest: Option<String>,
    program: Option<String>,
    artifact_format: &'static str,
    engine: &'static str,
}
pub(crate) struct ActivationOutcome {
    pub(crate) activation: Option<Report>,
    pub(crate) result: RunResult,
}

fn authority_expired() -> Denied {
    Denied::Cancelled("mobile execution authority expired".into())
}

fn prepare_guest(
    pending: &PendingActivation,
    terminal: Option<&MobileOptions>,
    limits: &Limits,
    dir: &Dir,
) -> Result<(evx_mobile::Prepared, Workspace), Denied> {
    if let Some(session) = terminal {
        session.check(pending)?;
        let guest = evx_mobile::prepare_terminal(pending.entry_bytes(), limits)?;
        return Ok((
            guest.with_deadline(session.deadline()),
            Workspace::default(),
        ));
    }
    if pending
        .capabilities()
        .iter()
        .any(|cap| cap.is_interactive())
    {
        return Err(Denied::new(
            "interactive EVX requires a foreground terminal",
        ));
    }
    let guest = evx_mobile::prepare(pending.entry_bytes(), limits)?;
    let files = load(dir)?;
    // The prior snapshot counts against the quota until the atomic rename.
    let committed_bytes = bytes(&files);
    Ok((
        guest,
        Workspace {
            files,
            committed_bytes,
            dirty: false,
        },
    ))
}

#[derive(Default)]
struct Workspace {
    files: Files,
    committed_bytes: u64,
    dirty: bool,
}

impl Workspace {
    fn respond(&mut self, request: Request, quota: u64) -> Response {
        match request {
            Request::TerminalIo { .. }
            | Request::SessionBinary { .. }
            | Request::ProgramRead { .. }
            | Request::TerminalStorage { .. }
            | Request::NetworkPing { .. }
            | Request::NetworkTcp(_)
            | Request::NetworkUdp(_)
            | Request::NetworkHttp { .. }
            | Request::EpixConnect(_) => {
                Response::error("interactive EVX requires a foreground terminal")
            }
            Request::GameScoreGet => Response::Score {
                ok: true,
                score: 42,
            },
            Request::TrackersRefresh => Response::Queued {
                ok: true,
                queued: true,
            },
            Request::WorkspaceRead { path } => match self.files.get(&path) {
                Some(text) => Response::Read {
                    ok: true,
                    bytes: text.len(),
                    data_b64: STANDARD.encode(text),
                },
                None => Response::error("file unavailable"),
            },
            Request::WorkspaceWrite { path, text } => {
                let response = write_file(&mut self.files, path, text, self.committed_bytes, quota);
                self.dirty |= response.is_ok();
                response
            }
        }
    }

    fn commit(
        &self,
        dir: &Dir,
        broker: &Broker,
        result: &mut RunResult,
        authorized: impl FnOnce(&Grant) -> bool,
    ) -> Result<(), Denied> {
        stage(dir, &self.files)?;
        // Keep revocation and the final rename ordered by the same lock.
        let state = broker.lock();
        if !authorized(&state.0) {
            let _ = dir.unlink(STAGING);
            return Err(authority_expired());
        }
        if dir
            .rename(STAGING, SNAPSHOT)
            .and_then(|_| dir.sync())
            .is_err()
        {
            result.status = Status::EffectUnknown;
            result.effect_outcome_unknown = true;
            result.tracker_refresh_requested = false;
            result.value = None;
            result.error = Some("workspace commit could not be confirmed".into());
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn activate(
    config: &Config,
    loader: &mut ActivationLoader,
    content: &serde_json::Value,
    bound: &BoundProgram,
    read: &mut ContentReadFn<'_>,
    broker: &Broker,
    terminal: Option<MobileOptions>,
    persist: &mut dyn FnMut(&ActivationCheckpoint) -> Result<(), AuthenticationError>,
    interrupted: impl Fn() -> bool,
) -> ActivationOutcome {
    let mut activation = None;
    let result = (|| -> Result<RunResult, Denied> {
        let started = Instant::now();
        let denied = |e: AuthenticationError| Denied::new(e.to_string());
        let pending = loader
            .verify_content(content, bound, read)
            .map_err(denied)?;
        let context = pending.grant_context(loader.grant());
        let expired = || interrupted() || terminal.as_ref().is_some_and(MobileOptions::cancelled);
        let cancelled = || expired() || !broker.lock().0.enabled;
        let policy = |grant: &Grant| grant.enabled && context.matches(grant) && !expired();
        let limits = {
            let state = broker.lock();
            if !policy(&state.0) {
                return Err(authority_expired());
            }
            state.1.clone()
        };
        let (prepared, mut workspace) =
            prepare_guest(&pending, terminal.as_ref(), &limits, &config.dir)?;
        let admitted = {
            let state = broker.lock();
            if !policy(&state.0) {
                return Err(authority_expired());
            }
            let admitted = loader.admit(pending).map_err(denied)?;
            persist(loader.checkpoint()).map_err(denied)?;
            admitted
        };
        activation = Some(Report {
            artifact_sha256: evx_activation::digest(admitted.entry_bytes()),
            xite: admitted.xite().into(),
            publisher: admitted.publisher().into(),
            version: admitted.version(),
            grant_generation: admitted.grant_generation(),
            runtime_profile: admitted.runtime_profile().into(),
            manifest_digest: admitted.manifest_digest().into(),
            declaration_digest: admitted.declaration_digest().map(str::to_owned),
            program: admitted.program().map(str::to_owned),
            artifact_format: admitted.artifact_format().name(),
            engine: "mobile-wasmi-v1",
        });
        let exchange = |request: Request| {
            if !policy(&broker.lock().0) {
                return Err(authority_expired());
            }
            if !context.capabilities.contains(&request.capability()) {
                return Ok(Response::error("capability denied"));
            }
            if let Some(session) = &terminal {
                // A stop or lifecycle transition can occur during a UART wait.
                // Never hold the grant lock while polling a session.
                let reply = session.exchange(request, bound, &admitted, &limits)?;
                if !policy(&broker.lock().0) {
                    return Err(authority_expired());
                }
                return Ok(reply);
            }
            Ok(workspace.respond(request, limits.storage_bytes))
        };
        let mut result = prepared.run_with_idle(cancelled, exchange, |delay| {
            if let Some(session) = &terminal {
                session.idle(delay);
            }
        });
        if workspace.dirty && result.status == Status::Ok {
            workspace.commit(&config.dir, broker, &mut result, |grant| {
                policy(grant) && started.elapsed().as_secs_f64() < limits.wall_seconds
            })?;
        }
        Ok(result)
    })()
    .unwrap_or_else(RunResult::from_denial);
    ActivationOutcome { activation, result }
}
