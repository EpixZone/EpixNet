//! The EVX service: everything the management commands do, with the
//! WebSocket shapes stripped away so the tests and the plugin share one
//! implementation.
//!
//! # What is trusted here
//!
//! Every method takes the node's [`AppState`] for the xite's stored files
//! and its signature status, and this service's own [`DurableState`] for
//! consent. Nothing a xite publishes is an instruction: its `content.json`
//! is a *request* that [`EvxService::inspect`] renders and that
//! [`EvxService::grant`] compares, by digest, with what the operator saw.
//! The commands that call [`EvxService::grant`], [`EvxService::revoke`],
//! [`EvxService::set_limits`], [`EvxService::run_once`],
//! [`EvxService::run_job`], [`EvxService::job_pause`] and
//! [`EvxService::job_resume`] are reachable only through the dispatcher gate
//! in `epix_ui::command` (`EVX_WRAPPER_COMMANDS`), and the handlers re-check
//! the session shape; the service itself does not know who is calling and
//! must never be handed a page's socket.
//!
//! # Reading the declaration
//!
//! The root `content.json` is read as BYTES through
//! [`AppState::read_xite_file_bounded`] and parsed with
//! `evx_declaration::parse_bytes`, never from the decoded `AppState::content`
//! value: a value has already collapsed a duplicated key, and a document
//! with two `evx` sections must be refused as malformed, not read as
//! whichever one survived. The signature is checked on the value decoded
//! from those same bytes with `epix_content::signers::verifies_publisher`, and
//! `AppState::xite_core_complete` must hold, because a xite whose declared
//! files are still downloading cannot be bound to what the manifest pins.
//!
//! # One run path
//!
//! A run-once, a scheduled occurrence and a manual job run all go through
//! [`EvxService::execute`]: the same lock, the same inspection, the same
//! file capture, the same authority re-check inside the blocking half, and
//! the same run record. What differs is the [`Run`] they are admitted as:
//! a run-once spends a token or the grant's `allow_run_once`, a job run
//! spends the grant's `allow_background` and carries the occurrence it was
//! reserved under, which `execute` finishes in the durable state whether the
//! run happened or was refused, so a reservation is never left open.
//!
//! # Paths
//!
//! The durable state, the workspaces and the checkpoints live under
//! `<data_root>/private/evx/`, beside the node's own private files and
//! outside every served root (`<data_root>/data/<address>`), so no xite file
//! request, listing or `/raw` route can ever reach them, and so a xite's
//! workspace is not part of what the node publishes or signs for it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use epix_ui::AppState;
use evx_activation::{ActivationLoader, AuthenticationError, BoundProgram};
use evx_api::{Capability, Grant, Limits, Status};
use evx_declaration::{Declaration, DeclarationError};
#[cfg(not(mobile_evx))]
use evx_host::{run_content_activation_with_admission, ActivationOutcome};
#[cfg(mobile_evx)]
use crate::mobile_host::{ActivationOutcome, Broker, Config};
use evx_state::{
    DurableState, Generations, Invocation, JobRow, JobSpec, RunRecord, Slot, XiteGrant,
    ALLOW_ONCE_TTL, MAX_MESSAGE,
};
#[cfg(not(mobile_evx))]
use evx_supervisor::{Broker, Config, RunOptions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

use crate::checkpoint;
use crate::limits::{approved_limits, ceiling, clamp, clamp_for, combine, BACKGROUND_RUNS_PER_DAY, BACKGROUND_WORKERS};
use crate::terminal::{Session, Terminals};
use crate::scheduler::{backoff, Scheduler};
use crate::PLUGIN_NAME;

#[path = "service_activity.rs"]
mod activity;

#[path = "service_source.rs"]
mod review;

#[path = "service_purchases.rs"]
mod purchases;

#[path = "service_recovery.rs"]
mod recovery;

/// The one runtime profile this milestone executes; the grant's profile
/// set is exactly this, so an activation declaring another profile is
/// refused by the loader as outside the grant.
pub const RUNTIME_PROFILE: &str = evx_declaration::RUNTIME_PROFILE;

/// The error every effectful path reports on a host that cannot execute:
/// a host without the required confinement or a node without the worker
/// binary. Inspect, grant and revoke still work there.
pub const UNSUPPORTED_HOST: &str = "unsupported host";

/// Name of the worker binary beside the node executable.
pub const WORKER_BINARY: &str = if cfg!(windows) { "evx-worker.exe" } else { "evx-worker" };

/// The run history `evxStatus` returns: the newest of the 50 the state keeps.
pub const STATUS_RUNS: usize = 10;

/// The label a grant gets when the wrapper does not name one.
pub const DEFAULT_LABEL: &str = "wrapper";

/// The refusal of an `enable` grant whose dialog showed a different bound
/// closure than the declaration has now (see [`GrantRequest::shown`]).
pub const SHOWN_CHANGED: &str = "declaration changed since it was shown; inspect again";

/// Why a job occurrence was closed without its result: its grant changed
/// while it ran.
pub const ABANDONED_REVOKED: &str = "grant revoked while the occurrence ran";

/// What the node established about a xite's root `content.json`, in the
/// closed vocabulary the inspect payload and the `/list` panel show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    /// Signed by the owner or an authorized delegate with every declared file present.
    Verified,
    /// The stored root does not carry a valid signature for the address.
    Unsigned,
    /// Signed, but declared files are still missing on this node.
    Incomplete,
}

impl Integrity {
    /// The payload spelling.
    pub fn name(self) -> &'static str {
        match self {
            Integrity::Verified => "verified",
            Integrity::Unsigned => "unsigned",
            Integrity::Incomplete => "incomplete",
        }
    }
}

/// What started a run, as the run record and the payload say it. Closed:
/// the state stores it as text and validates it as an identifier, and
/// status views and tests match on these three words only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// `evxRunOnce`: the operator's or the wrapper's one-off run.
    Once,
    /// The scheduler ran a job occurrence on its schedule.
    Job,
    /// `evxRunJob`: the operator ran the job's current occurrence by hand.
    ManualJob,
}

impl Trigger {
    /// The stored and reported spelling.
    pub fn name(self) -> &'static str {
        match self {
            Trigger::Once => "once",
            Trigger::Job => "job",
            Trigger::ManualJob => "manual_job",
        }
    }
}

/// Why a registered job is paused. Stored as text on the job row and read
/// back strictly: a reason this build did not write is left alone, neither
/// cleared nor rewritten, so a newer build's pause survives an older one.
///
/// The first two are set by people or by a run and cleared only by
/// `evxJobResume`; the others are set and cleared by registration, which
/// re-derives them from the declaration and the grant on every inspection:
/// the last two are set when the scheduler could not inspect the xite at
/// all, and the next verified inspection clears them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseReason {
    /// `evxJobPause`.
    User,
    /// A run ended `effect_unknown`: an effect may or may not have happened,
    /// and running again blindly could repeat it. A person resumes it.
    ReconcileRequired,
    /// The declaration was re-signed asking for more than the grant covers;
    /// the job waits for a new grant, as any broader authority does.
    DeclarationOutgrewGrant,
    /// The job's program can no longer be bound to the signed manifest on
    /// this node (a pinned file past the size bound, a missing entry).
    ProgramUnsupported,
    /// The local source requirement has no exact match for this version.
    SourceRequired,
    /// The scheduler could not read the declaration of a xite with due jobs:
    /// `content.json` unreadable or no longer valid, no `evx` section, or a
    /// signature that does not verify. The jobs wait for a content change
    /// (or the scheduler's own slow re-check) instead of being retried
    /// every tick.
    DeclarationUnavailable,
    /// The declaration verified but files it declares are still missing on
    /// this node; the jobs wait for them to arrive.
    ContentIncomplete,
}

impl PauseReason {
    /// The stored spelling.
    pub fn name(self) -> &'static str {
        match self {
            PauseReason::User => "user",
            PauseReason::ReconcileRequired => "reconcile_required",
            PauseReason::DeclarationOutgrewGrant => "declaration_outgrew_grant",
            PauseReason::ProgramUnsupported => "program_unsupported",
            PauseReason::SourceRequired => "source_required",
            PauseReason::DeclarationUnavailable => "declaration_unavailable",
            PauseReason::ContentIncomplete => "content_incomplete",
        }
    }

    /// The reason a stored text names, or `None` for text this build does
    /// not know.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "user" => Some(PauseReason::User),
            "reconcile_required" => Some(PauseReason::ReconcileRequired),
            "declaration_outgrew_grant" => Some(PauseReason::DeclarationOutgrewGrant),
            "program_unsupported" => Some(PauseReason::ProgramUnsupported),
            "source_required" => Some(PauseReason::SourceRequired),
            "declaration_unavailable" => Some(PauseReason::DeclarationUnavailable),
            "content_incomplete" => Some(PauseReason::ContentIncomplete),
            _ => None,
        }
    }

    /// Whether registration owns this reason: it is set and cleared from
    /// the declaration and the grant, never by a person.
    pub fn from_registration(self) -> bool {
        matches!(
            self,
            PauseReason::DeclarationOutgrewGrant
                | PauseReason::ProgramUnsupported
                | PauseReason::SourceRequired
                | PauseReason::DeclarationUnavailable
                | PauseReason::ContentIncomplete
        )
    }

    /// Whether the scheduler set this reason because it could not inspect
    /// the xite: the pauses it re-checks by itself.
    pub fn from_inspection(self) -> bool {
        matches!(self, PauseReason::DeclarationUnavailable | PauseReason::ContentIncomplete)
    }
}

/// Why a job is not being admitted right now, as `evxStatus` shows it on
/// each job (`waiting_reason`). Derived from the current state on every
/// status call rather than remembered from the last tick, so it is never
/// stale and never says a job waits for something that already passed.
/// `None` on the payload means nothing blocks the job: it runs at
/// `next_due_unix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitReason {
    /// The `Evx` plugin is switched off.
    PluginDisabled,
    /// This host cannot execute (not macOS, or no worker binary).
    UnsupportedHost,
    /// The xite was never granted.
    NoGrant,
    /// The grant is disabled.
    Revoked,
    /// The grant's expiry passed.
    Expired,
    /// The grant does not allow background work (it was given to a
    /// declaration without jobs).
    BackgroundNotAllowed,
    /// The grant no longer covers what the declaration asks for.
    DeclarationNotCovered,
    /// The job row's host switch is off.
    JobDisabled,
    /// The job is paused; `paused_reason` says why.
    Paused,
    /// The clock is before the last claimed slot's end.
    ClockRollback,
    /// The xite holds as many occurrence rows as the state retains, so no
    /// new occurrence can be reserved; the job moves to its next slot each
    /// time rather than retrying.
    OccurrenceLimit,
    /// The xite started [`BACKGROUND_RUNS_PER_DAY`] runs this UTC day.
    DailyBudget,
    /// [`BACKGROUND_WORKERS`] background runs are already in flight.
    WorkersBusy,
    /// Another run of this xite holds its run lock.
    XiteBusy,
}

impl WaitReason {
    /// The payload spelling.
    pub fn name(self) -> &'static str {
        match self {
            WaitReason::PluginDisabled => "plugin_disabled",
            WaitReason::UnsupportedHost => "unsupported_host",
            WaitReason::NoGrant => "no_grant",
            WaitReason::Revoked => "revoked",
            WaitReason::Expired => "expired",
            WaitReason::BackgroundNotAllowed => "background_not_allowed",
            WaitReason::DeclarationNotCovered => "declaration_not_covered",
            WaitReason::JobDisabled => "job_disabled",
            WaitReason::Paused => "paused",
            WaitReason::ClockRollback => "clock_rollback",
            WaitReason::OccurrenceLimit => "occurrence_limit",
            WaitReason::DailyBudget => "daily_budget",
            WaitReason::WorkersBusy => "workers_busy",
            WaitReason::XiteBusy => "xite_busy",
        }
    }
}

/// A signed feed and its ordered fallback candidates, as shown for consent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackerFeed {
    /// Canonical HTTPS URL the node tries first.
    pub url: String,
    /// Canonical alternatives in the order the node tries them.
    pub mirrors: Vec<String>,
}

/// Everything `evxInspect` reports and every effectful command re-derives
/// before acting: the parsed declaration, its digest, the programs bound to
/// the signed manifest, the integrity status and the stored grant. Built
/// fresh on every call so a command always acts on what is on disk now,
/// and compared by digest with what the operator was shown.
#[derive(Debug, Clone)]
pub struct Inspection {
    /// The xite's address; also its publisher under a root-address grant.
    pub xite: String,
    /// The signature and completeness status.
    pub integrity: Integrity,
    /// The decoded root `content.json`, from the bytes the strict parser
    /// accepted; what `bind` and the activation loader take.
    pub content: Value,
    /// Hash of the exact signed root bytes inspected by the node.
    pub content_sha256: String,
    /// The parsed declaration.
    pub declaration: Declaration,
    /// SHA-256 of the canonical `evx` object: the expected-version token.
    pub digest: String,
    /// Exact manifest, compiler and source requirement shown by the wrapper.
    pub source_digest: String,
    /// Local requirement and rebuild results, independent of capabilities.
    pub source_policy: evx_state::SourcePolicy,
    /// Usable programs pinned to the manifest, by id.
    pub bound: BTreeMap<String, BoundProgram>,
    /// Usable programs the manifest could not pin, with the reason. They are
    /// shown as unusable and never granted or run.
    pub unbound: BTreeMap<String, String>,
    /// The stored consent, if any, with its generations.
    pub grant: Option<(XiteGrant, Generations)>,
    /// Local signing identity for tracker publication shown at consent.
    pub tracker_signer: Option<String>,
    /// Absent for unrelated declarations; an invalid signed list carries
    /// its error only for tracker programs.
    pub tracker_feeds: Option<Result<Vec<TrackerFeed>, String>>,
}

impl Inspection {
    /// Mobile terminals remain bound for inspection and one-time approval.
    /// Their interactive capabilities and budgets never enter a saved grant.
    fn grant_program(&self, id: &str) -> Option<&evx_declaration::Program> {
        self.bound.get(id)?;
        self.declaration.programs.get(id).filter(|program| {
            !cfg!(mobile_evx) || !program.capabilities.iter().any(|cap| cap.is_interactive())
        })
    }

    fn grant_programs(&self) -> impl Iterator<Item = (&String, &evx_declaration::Program)> {
        self.bound.keys().filter_map(|id| self.grant_program(id).map(|program| (id, program)))
    }

    /// The capabilities requested together under an `enable` grant.
    pub fn requested_capabilities(&self) -> BTreeSet<Capability> {
        self.grant_programs()
            .flat_map(|(_, program)| program.capabilities.iter().copied())
            .collect()
    }

    /// The limits requested under an `enable` grant, before the ceiling.
    pub fn requested_limits(&self) -> Option<Limits> {
        combine(self.grant_programs().map(|(_, program)| &program.limits))
    }

    /// Whether a saved grant should permit running a program on demand.
    pub fn requests_run_once(&self) -> bool {
        self.grant_programs().any(|(_, program)| program.allow_run_once)
    }

    /// The declared jobs whose program is bound: the ones that can run in
    /// the background, by id. This is the one definition of "usable job"
    /// for consent and for admission alike: the dialog's background
    /// paragraph, `effective.allow_background`, the grant's
    /// `allow_background` and the scheduler's registration all derive from
    /// it, so the user is told about exactly the jobs that enabling lets run.
    pub fn usable_jobs(&self) -> BTreeMap<&str, &evx_declaration::Job> {
        self.declaration
            .jobs
            .iter()
            .filter(|(_, job)| self.grant_program(&job.program).is_some())
            .map(|(id, job)| (id.as_str(), job))
            .collect()
    }

    /// The stored grant, if it is enabled and unexpired at `now`.
    pub fn live_grant(&self, now: u64) -> Option<(&XiteGrant, &Generations)> {
        let (grant, generations) = self.grant.as_ref()?;
        if !grant.enabled || grant.expires_unix.is_some_and(|at| now >= at) {
            return None;
        }
        Some((grant, generations))
    }

    fn tracker_urls(&self) -> Result<BTreeSet<String>, String> {
        let groups = self.tracker_feeds.as_ref()
            .ok_or("Missing signed tracker feeds")?
            .as_ref()
            .map_err(Clone::clone)?;
        Ok(groups.iter()
            .flat_map(|group| std::iter::once(&group.url).chain(&group.mirrors))
            .cloned()
            .collect())
    }

    fn grant_authority(
        &self,
        grant: &XiteGrant,
        trigger: Trigger,
        program: &str,
        declared: &evx_declaration::Program,
        tracker_signer: Option<&str>,
        requested_urls: Option<&BTreeSet<String>>,
    ) -> Result<Authority, String> {
        let xite = &self.xite;
        let authority = match trigger {
            Trigger::Once => {
                if !grant.allow_run_once {
                    return Err(format!("the grant for {xite} does not allow run-once"));
                }
                Authority::Grant
            }
            Trigger::Job | Trigger::ManualJob => {
                if !grant.allow_background {
                    return Err(format!("the grant for {xite} does not allow background runs"));
                }
                Authority::Scheduled
            }
        };
        if tracker_signer.is_some() && tracker_signer != grant.tracker_signer.as_deref() {
            return Err("select the identity that granted tracker updates or grant again".into());
        }
        if let Some(requested) = requested_urls {
            if !grant.tracker_urls.as_ref().is_some_and(|approved| requested.is_subset(approved)) {
                return Err("Tracker feed URLs need fresh consent".into());
            }
        }
        if declared.capabilities.iter().any(|cap| cap.is_network())
            && grant.network_digest.as_ref() != Some(&self.digest) {
            return Err("Network destinations need fresh consent".into());
        }
        if !declared.capabilities.is_subset(&grant.capabilities) {
            return Err(format!("program {program} asks for capabilities beyond the grant"));
        }
        if !grant.runtime_profiles.contains(&declared.runtime_profile) {
            return Err(format!("program {program} asks for a runtime profile beyond the grant"));
        }
        Ok(authority)
    }

    fn tracker_consent_covers(&self, grant: &XiteGrant) -> bool {
        let (Some(Ok(groups)), Some(approved)) = (&self.tracker_feeds, &grant.tracker_urls) else {
            return false;
        };
        grant.capabilities.contains(&Capability::TrackersRefresh)
            && self.tracker_signer.is_some()
            && self.tracker_signer == grant.tracker_signer
            && groups.iter().all(|group| {
                approved.contains(&group.url) && group.mirrors.iter().all(|url| approved.contains(url))
            })
    }

    /// Keep existing capability and runtime-profile admission rules. A
    /// tracker's feed and signing identity consent applies to its own jobs.
    fn capabilities_covered(&self, now: u64) -> bool {
        self.live_grant(now).is_some_and(|(grant, _)| {
            grant.runtime_profiles.contains(RUNTIME_PROFILE)
                && self.requested_capabilities().iter().all(|capability| {
                    *capability == Capability::TrackersRefresh || (grant.capabilities.contains(capability)
                        && (!capability.is_network() || grant.network_digest.as_ref() == Some(&self.digest)))
                })
        })
    }

    pub(crate) fn covers_program(&self, now: u64, program: &str) -> bool {
        self.capabilities_covered(now)
            && self.grant_program(program).is_some_and(|declared| {
                !declared.capabilities.contains(&Capability::TrackersRefresh)
                    || self.live_grant(now).is_some_and(|(grant, _)| self.tracker_consent_covers(grant))
            })
    }

    /// Whether the saved grant covers the programs eligible for it.
    pub fn covers_declaration(&self, now: u64) -> bool {
        self.grant_programs().next().is_some() && self.capabilities_covered(now)
            && (!self.requested_capabilities().contains(&Capability::TrackersRefresh)
                || self.live_grant(now).is_some_and(|(grant, _)| self.tracker_consent_covers(grant)))
    }

    /// The inert inspect payload. Nothing in it is executable; the file
    /// hashes are the manifest's, re-checked by the loader only at run time.
    pub fn to_json(&self, now: u64, execution: Result<(), String>) -> Value {
        let mut summary = evx_declaration::summary(&self.declaration);
        let mut programs: Map<String, Value> = summary
            .get_mut("programs")
            .and_then(Value::as_object_mut)
            .map(std::mem::take)
            .unwrap_or_default();
        for (id, bound) in &self.bound {
            let Some(entry) = programs.get_mut(id).and_then(Value::as_object_mut) else {
                continue;
            };
            entry.insert(
                "files".into(),
                json!({
                    "entry": pinned(&bound.entry),
                    "dependencies": bound.dependencies.iter().map(pinned).collect::<Vec<_>>(),
                    "total_bytes": bound.total_bytes,
                }),
            );
            if let Some(program) = self.declaration.programs.get(id) {
                let effective = approved_limits(&program.limits, &program.capabilities).ok();
                entry.insert("effective_limits".into(), limits_json(effective.as_ref()));
                entry.insert("host_ceiling".into(), limits_json(Some(&ceiling(&program.capabilities))));
            }
        }
        let mut unsupported = summary
            .get("unsupported")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for (id, reason) in &self.unbound {
            let entry = programs
                .entry(id.clone())
                .or_insert_with(|| json!({ "usable": false, "reasons": [] }));
            if let Some(entry) = entry.as_object_mut() {
                entry.insert("usable".into(), Value::Bool(false));
                if let Some(Value::Array(reasons)) = entry.get_mut("reasons") {
                    reasons.push(Value::String(reason.clone()));
                }
            }
            unsupported.push(json!({ "path": format!("programs.{id}"), "reason": reason }));
        }
        // A job whose program the manifest could not pin is shown as
        // unusable like the program itself, so the dialog never lists a job
        // that enabling would not let run.
        let usable_jobs = self.usable_jobs();
        if let Some(jobs) = summary.get_mut("jobs").and_then(Value::as_object_mut) {
            for (id, entry) in jobs.iter_mut() {
                if usable_jobs.contains_key(id.as_str()) {
                    continue;
                }
                let Some(job) = self.declaration.jobs.get(id) else { continue };
                let Some(reason) = self.unbound.get(&job.program) else { continue };
                if let Some(entry) = entry.as_object_mut() {
                    entry.insert("usable".into(), Value::Bool(false));
                    if let Some(Value::Array(reasons)) = entry.get_mut("reasons") {
                        reasons.push(Value::String(format!("program {}: {reason}", job.program)));
                    }
                }
                unsupported.push(json!({ "path": format!("jobs.{id}"), "reason": format!("program {}: {reason}", job.program) }));
            }
        }
        if let Some(object) = summary.as_object_mut() {
            object.insert("programs".into(), Value::Object(programs));
            object.insert("unsupported".into(), Value::Array(unsupported.clone()));
        }
        let requested_capabilities = self.requested_capabilities();
        let requested_limits = self.requested_limits();
        let retained = retained_tracker_limits(
            self.grant.as_ref().map(|(grant, _)| grant), &requested_capabilities, now,
        );
        let effective_limits = requested_limits.as_ref().and_then(|limits| clamp_for(limits, &requested_capabilities).ok());
        let grant = self
            .grant
            .as_ref()
            .map(|(grant, generations)| grant_json(grant, generations, now, Some(self.covers_declaration(now))));
        let mut payload = json!({
            "xite": self.xite,
            "publisher": self.xite,
            "integrity": self.integrity.name(),
            "tracker_signer": self.tracker_signer,
            "declaration_digest": self.digest,
            "declaration": summary,
            "requested": {
                "capabilities": capability_names(&requested_capabilities),
                "limits": limits_json(requested_limits.as_ref()),
                "allow_run_once": self.requests_run_once(),
                "programs": self.grant_programs().map(|(id, _)| id).collect::<Vec<_>>(),
                "jobs": usable_jobs.keys().copied().collect::<Vec<_>>(),
            },
            "effective": {
                "capabilities": capability_names(&requested_capabilities),
                "limits": limits_json(effective_limits.as_ref()),
                "retains_tracker_limits": retained.is_some(),
                "runtime_profiles": [RUNTIME_PROFILE],
                "allow_run_once": self.requests_run_once(),
                // Exactly what an `enable` grant will record: consent to
                // background work is consent to these jobs, and the dialog
                // shows its background paragraph on this bit alone.
                "allow_background": !usable_jobs.is_empty(),
            },
            "unsupported": unsupported,
            "grant": grant,
            "host": host_json(execution, &requested_capabilities),
        });
        if let Some(feeds) = &self.tracker_feeds {
            payload["tracker_feeds"] = json!(feeds.as_ref().ok());
            if let Err(reason) = feeds {
                payload["tracker_feeds_error"] = json!(reason);
            }
        }
        payload
    }
}

/// How the wrapper asks for consent to be recorded (`evxGrant`). Decoded
/// strictly: an unknown field is refused, not ignored, because a field this
/// build does not know might have been meant to narrow the grant.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    /// The xite being granted; must be the session's or the operator's choice.
    pub xite: String,
    /// The digest the operator saw in the prompt; must still be current.
    pub declaration_digest: String,
    /// Optional expected signed file and compiler snapshot shown at consent.
    pub source_digest: Option<String>,
    /// Persistent consent or a single run.
    pub mode: GrantMode,
    /// The program an `once` grant covers; refused for `enable`.
    #[serde(default)]
    pub program: Option<String>,
    /// Proposed limits for a saved grant or one interactive invocation.
    /// Without an override the declaration supplies the request.
    #[serde(default)]
    pub limits: Option<Limits>,
    /// Confirm that the operator reviewed the signed network destinations.
    /// A missing flag preserves an older mobile wrapper's offline promise.
    #[cfg(mobile_evx)]
    #[serde(default)]
    pub allow_network: bool,
    /// Permit this launch to read and replace its per-program snapshot.
    #[cfg(mobile_evx)]
    #[serde(default)]
    pub persistent_storage: bool,
    /// Free-text label stored with an `enable` grant.
    #[serde(default)]
    pub label: Option<String>,
    /// What the dialog showed of the bound closure, for an `enable` grant
    /// (also required for a user-signed tracker program in `once` mode): the inspect payload's
    /// `requested.programs`, `requested.jobs`, `effective.allow_run_once`
    /// and `effective.allow_background`, plus the selected signing identity
    /// and exact grouped URLs for tracker programs. The digest covers the `evx` object
    /// only, and which programs bind (and so which jobs are usable, whether
    /// any run-once is requested, and whether background work is granted)
    /// also depends on the signed `files` manifest, which a re-sign can
    /// change without changing the digest. The grant compares these with
    /// what it would record and refuses on any difference, so consent is
    /// never wider than the text the user read.
    #[serde(default)]
    pub shown: Option<Shown>,
}

impl GrantRequest {
    fn check_enable(&self, inspection: &Inspection) -> Result<(), String> {
        #[cfg(mobile_evx)]
        if self.allow_network || self.persistent_storage {
            return Err("mobile terminal permissions require Allow once".into());
        }
        if self.program.is_some() {
            return Err("program applies to mode once only".into());
        }
        let shown = self
            .shown
            .clone()
            .ok_or_else(|| "shown is required for mode enable: what the consent dialog showed".to_string())?;
        if shown.sorted() != Shown::of(inspection) {
            return Err(SHOWN_CHANGED.into());
        }
        Ok(())
    }
}

/// The bound closure the consent dialog rendered (see
/// [`GrantRequest::shown`]). Decoded strictly like the request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shown {
    /// The programs eligible for a saved grant, by id (`requested.programs`).
    pub programs: Vec<String>,
    /// The usable jobs, by id (`requested.jobs`).
    pub jobs: Vec<String>,
    /// `effective.allow_run_once`.
    pub allow_run_once: bool,
    /// `effective.allow_background`.
    pub allow_background: bool,
    /// Signing address shown for this xite when it requests tracker updates.
    #[serde(default)]
    pub tracker_signer: Option<String>,
    /// The exact grouped URL list the trusted prompt rendered.
    #[serde(default)]
    pub tracker_feeds: Option<Vec<TrackerFeed>>,
}

impl Shown {
    /// What an `enable` grant of `inspection` records, in the same terms.
    pub fn of(inspection: &Inspection) -> Shown {
        let usable_jobs = inspection.usable_jobs();
        Shown {
            programs: inspection.grant_programs().map(|(id, _)| id.clone()).collect(),
            jobs: usable_jobs.keys().map(|id| (*id).to_string()).collect(),
            allow_run_once: inspection.requests_run_once(),
            allow_background: !usable_jobs.is_empty(),
            tracker_signer: inspection.tracker_signer.clone(),
            tracker_feeds: inspection.tracker_feeds.as_ref()
                .and_then(|feeds| feeds.as_ref().ok()).cloned(),
        }
    }

    /// The same shape with the lists in a canonical order, so the order a
    /// client happened to send them in never matters.
    fn sorted(mut self) -> Shown {
        self.programs.sort();
        self.programs.dedup();
        self.jobs.sort();
        self.jobs.dedup();
        self
    }
}

/// The two consent shapes the dialog offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantMode {
    /// Persist a `XiteGrant` covering the declaration.
    Enable,
    /// Mint one allow-once token for one program.
    Once,
}

impl GrantMode {
    fn name(self) -> &'static str {
        match self {
            GrantMode::Enable => "enable",
            GrantMode::Once => "once",
        }
    }
}

/// What a run was admitted under, as the payload reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authority {
    /// The enabled, persistent grant's `allow_run_once`.
    Grant,
    /// A spent allow-once token.
    Once,
    /// The enabled, persistent grant's `allow_background`: a job occurrence,
    /// whether the scheduler or the operator pulled the trigger. Carries
    /// the generation like [`Authority::Grant`] and is fenced the same way.
    Scheduled,
}

impl Authority {
    fn name(self) -> &'static str {
        match self {
            Authority::Grant => "grant",
            Authority::Once => "once",
            Authority::Scheduled => "scheduled",
        }
    }
}

/// A reserved job occurrence handed to [`EvxService::execute`]: the
/// invocation [`DurableState::claim_occurrence`] (or `recover`) returned,
/// the job row it was claimed from and the slot it stands for.
#[derive(Debug, Clone)]
pub(crate) struct Occurrence {
    pub invocation: Invocation,
    pub row: JobRow,
    pub slot: Slot,
}

/// How a run asks to be admitted.
pub(crate) enum Run {
    /// `evxRunOnce`: under the grant's `allow_run_once`, or by spending the
    /// token.
    Once {
        source_digest: Option<String>,
        token: Option<String>,
        terminal: Option<Arc<Session>>,
        #[cfg(mobile_evx)] epoch: u64,
    },
    /// A job occurrence under the grant's `allow_background`. Boxed: the
    /// occurrence carries the job row and the invocation, many times the
    /// size of a token, and the enum travels into a spawned task.
    Job {
        source_digest: Option<String>,
        occurrence: Box<Occurrence>,
        trigger: Trigger,
        #[cfg(mobile_evx)] epoch: u64,
    },
}

/// The authority [`EvxService::execute`] established for one run, handed
/// to the blocking half so it can re-derive it once the broker is in
/// `running`: the generation and the revocation count it was admitted at,
/// and the capabilities, profiles and limits the broker enforces.
#[derive(Clone)]
struct Admitted {
    source_proof: Option<String>,
    #[cfg(mobile_evx)]
    epoch: u64,
    authority: Authority,
    generation: u64,
    revocations: u64,
    capabilities: BTreeSet<Capability>,
    profiles: BTreeSet<String>,
    limits: Limits,
}

struct ExecutionContext<'a> {
    source_digest: Option<String>,
    terminal: Option<Arc<Session>>,
    #[cfg(mobile_evx)] epoch: u64,
    occurrence: Option<&'a Occurrence>,
    plugin_interrupted: Arc<AtomicBool>,
    plugin_changes: tokio::sync::watch::Receiver<()>,
    lease: Arc<tokio::sync::OwnedMutexGuard<()>>,
}

struct BlockingPolicy<'a> {
    terminal: Option<Arc<Session>>,
    admitted: Admitted,
    invocation: Option<&'a Invocation>,
    plugin_changes: &'a tokio::sync::watch::Receiver<()>,
    plugin_interrupted: &'a AtomicBool,
}

/// What the run half of [`EvxService::execute`] produced: the payload the
/// command returns and the parts the occurrence commit needs.
struct Executed {
    payload: Value,
    status: Status,
    value: Option<i32>,
    error: Option<String>,
    elapsed_ms: u64,
    effect_outcome_unknown: bool,
    host_cancellation: Option<evx_api::HostCancellation>,
}

/// The node's EVX service. One per node, created by the plugin at start and
/// shared with its commands through `AppState::install_capability`.
pub struct EvxService {
    pub(crate) state: DurableState,
    pub(crate) terminals: Terminals,
    pub(crate) root: PathBuf,
    /// Keeps an in-memory node's throwaway state directory alive.
    _scratch: Option<tempfile::TempDir>,
    /// The worker binary, when one was found at start.
    #[cfg(not(mobile_evx))]
    worker: Option<PathBuf>,
    #[cfg(not(mobile_evx))]
    direct_lifecycle: Option<Arc<evx_supervisor::direct_lifecycle::DirectLifecycle>>,
    #[cfg(not(mobile_evx))]
    direct_unavailable: Option<String>,
    /// The pinned and staged worker image under `<root>/windows`, or why
    /// there is none. Built once with the service so the pinned image stays
    /// pinned for its whole life (docs/evx-windows-backend.md).
    #[cfg(windows)]
    windows_backend: Option<Arc<evx_supervisor::windows::WindowsBackend>>,
    #[cfg(windows)]
    windows_unavailable: Option<String>,
    #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
    apple: Option<Arc<crate::apple_backend::AppleBackend>>,
    /// Operator-visible run lifetime, including time spent waiting for the xite lock.
    activity: activity::LiveActivity,
    /// Brokers of runs in flight, by xite, so a revocation reaches the
    /// supervisor's grant check and stops the run.
    pub(crate) running: Mutex<HashMap<String, Arc<Broker>>>,
    /// Orders durable policy changes with broker registration and propagation.
    /// Never held across an await or guest execution.
    policy_lock: Mutex<()>,
    // Admission runs under a broker lock. Keep this separate from
    // policy_lock, whose holders can themselves need the broker.
    source_lock: Mutex<()>,
    /// One run at a time per xite. The cross-process workspace lease also
    /// protects the final checkpoint comparison and admission write.
    run_locks: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// How often each xite has been revoked since start. A run notes the
    /// count when its authority is checked and refuses to proceed if it
    /// moved by the time its broker is registered; the durable grant
    /// carries the same fact for a xite that has a grant row, this covers
    /// the token-only xite that has none.
    revocations: Mutex<HashMap<String, u64>>,
    /// When each xite's page last asked (`evxRequest`), for status views.
    asked: Mutex<HashMap<String, u64>>,
    /// The scheduler's wake handle and counters; the task itself is spawned
    /// by the plugin.
    pub(crate) scheduler: Scheduler,
    #[cfg(mobile_evx)]
    pub(crate) mobile: crate::mobile::Window,
    #[cfg(mobile_evx)]
    interpreter: Mutex<()>,
    #[cfg(test)]
    before_limits_write: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    pub(crate) before_run_classification: Mutex<Option<BeforeRunClassification>>,
    #[cfg(test)]
    before_recovery: Mutex<Option<BeforeRecovery>>,
    #[cfg(test)]
    pub(crate) before_occurrence_finish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    pub(crate) before_execution_wait: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[cfg(test)]
type BeforeRunClassification = Box<dyn FnOnce(&Broker, &evx_api::RunResult) + Send>;
#[cfg(test)]
type BeforeRecovery = Box<dyn FnOnce(&Broker) + Send>;

impl EvxService {
    /// Open the service rooted at `root` (`<data_root>/private/evx`),
    /// creating the directory tree and the SQLite state. `worker` is the
    /// worker binary to use, or `None` to resolve it with
    /// [`default_worker_binary`].
    pub fn open(root: PathBuf, worker: Option<PathBuf>) -> Result<Self, String> {
        Self::build(root, worker, None, None)
    }

    /// Open the service for `app`: under its data root when it has one, in
    /// a temporary directory that disappears with the service otherwise.
    pub fn for_node(app: &AppState, worker: Option<PathBuf>) -> Result<Self, String> {
        match app.data_root_path() {
            Some(data_root) => Self::build(data_root.join("private").join("evx"), worker, None, None),
            None => {
                let scratch = tempfile::Builder::new()
                    .prefix("epix-evx-")
                    .tempdir()
                    .map_err(|error| format!("EVX scratch directory: {error}"))?;
                // The mobile backend must create its own marked state directory.
                // Keep rejecting existing unmarked roots, including empty ones.
                #[cfg(mobile_evx)]
                let root = scratch.path().join("evx");
                #[cfg(not(mobile_evx))]
                let root = scratch.path().to_path_buf();
                Self::build(root, worker, Some(scratch), None)
            }
        }
    }

    /// Explicit trusted development selection. Production plugin assembly
    /// never selects this constructor. Existing direct state is not migrated.
    #[cfg(all(target_os = "macos", feature = "apple-xpc", any(test, feature = "apple-xpc-development")))]
    pub fn for_node_apple_development(app: &AppState, backend: Arc<crate::apple_backend::AppleBackend>) -> Result<Self, String> {
        Self::for_node_apple(app, backend)
    }

    #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
    pub(crate) fn for_node_apple(app: &AppState, backend: Arc<crate::apple_backend::AppleBackend>) -> Result<Self, String> {
        let root = if let Some(root) = backend.state_root() { root.to_path_buf() } else {
        let data_root = app.data_root_path().ok_or("Apple development execution requires a persistent data root")?;
        data_root.join("private").join("evx-apple-development") };
        let mut service = Self::build(root, None, None, Some(backend.binding()))?;
        service.apple = Some(backend);
        Ok(service)
    }

    fn build(root: PathBuf, worker: Option<PathBuf>, scratch: Option<tempfile::TempDir>, apple_binding: Option<&str>) -> Result<Self, String> {
        if apple_binding.is_none() && root.file_name().is_some_and(|name| name == "evx-apple-development") {
            return Err("reserved Apple development state root cannot use direct execution".into());
        }
        #[cfg(not(mobile_evx))]
        let (direct_lifecycle, direct_unavailable) = if apple_binding.is_none() {
            crate::backend_binding::direct_lifecycle(&root)
        } else { (None, None) };
        #[cfg(not(mobile_evx))]
        crate::backend_binding::bind(&root, apple_binding.unwrap_or(crate::backend_binding::DIRECT), apple_binding.is_none())?;
        #[cfg(mobile_evx)]
        {
            if worker.is_some() || apple_binding.is_some() {
                return Err("mobile EVX cannot select a desktop worker".into());
            }
            crate::backend_binding::bind(&root, crate::mobile_host::BINDING, false)?;
        }
        for dir in [root.clone(), root.join("workspaces"), root.join("checkpoints")] {
            std::fs::create_dir_all(&dir).map_err(|error| format!("EVX directory {}: {error}", dir.display()))?;
        }
        let state = DurableState::open(root.join("state.sqlite"))
            .map_err(|error| format!("EVX state: {error}"))?;
        // A pinned path that is not a regular file is no worker either, and
        // it never falls back to the default: the caller pinned it so that
        // nothing else would run.
        #[cfg(not(mobile_evx))]
        let worker = if apple_binding.is_some() { None } else { match worker {
            Some(path) => path.is_file().then_some(path),
            None => default_worker_binary(),
        }};
        #[cfg(windows)]
        let (windows_backend, windows_unavailable) = match &worker {
            Some(path) => match evx_supervisor::windows::WindowsBackend::new(path, &root.join("windows")) {
                Ok(backend) => (Some(backend), None),
                Err(error) => (None, Some(error.to_string())),
            },
            None => (None, None),
        };
        Ok(EvxService {
            state,
            terminals: Terminals::default(),
            root,
            _scratch: scratch,
            #[cfg(not(mobile_evx))]
            worker,
            #[cfg(not(mobile_evx))]
            direct_lifecycle,
            #[cfg(not(mobile_evx))]
            direct_unavailable,
            #[cfg(windows)]
            windows_backend,
            #[cfg(windows)]
            windows_unavailable,
            #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
            apple: None,
            activity: activity::LiveActivity::default(),
            running: Mutex::new(HashMap::new()),
            policy_lock: Mutex::new(()),
            source_lock: Mutex::new(()),
            run_locks: tokio::sync::Mutex::new(HashMap::new()),
            revocations: Mutex::new(HashMap::new()),
            asked: Mutex::new(HashMap::new()),
            scheduler: Scheduler::default(),
            #[cfg(mobile_evx)]
            mobile: crate::mobile::Window::default(),
            #[cfg(mobile_evx)]
            interpreter: Mutex::new(()),
            #[cfg(test)]
            before_limits_write: Mutex::new(None),
            #[cfg(test)]
            before_run_classification: Mutex::new(None),
            #[cfg(test)]
            before_recovery: Mutex::new(None),
            #[cfg(test)]
            before_occurrence_finish: Mutex::new(None),
            #[cfg(test)]
            before_execution_wait: Mutex::new(None),
        })
    }

    /// The service's private root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The SQLite file holding grants, tokens and run history.
    pub fn state_path(&self) -> PathBuf {
        self.root.join("state.sqlite")
    }

    /// Where `xite`'s programs read and write: created on first run.
    pub fn workspace_dir(&self, xite: &str) -> PathBuf {
        self.root.join("workspaces").join(xite)
    }

    /// Where `xite`'s activation checkpoint is persisted.
    pub fn checkpoint_path(&self, xite: &str) -> PathBuf {
        checkpoint::path(&self.root.join("checkpoints"), xite)
    }

    /// The durable state, for tests and status views.
    pub fn durable(&self) -> &DurableState {
        &self.state
    }

    /// Wake the scheduler: something that decides what is due changed.
    pub fn wake(&self) {
        self.scheduler.wake();
    }

    /// Ticks the scheduler completed since start, so a caller can tell
    /// whether an event woke it.
    pub fn scheduler_ticks(&self) -> u64 {
        self.scheduler.ticks()
    }

    /// Stop admission and the scheduler, and revoke every registered worker.
    /// Completion remains asynchronous so supervisors can reap children and
    /// finish their durable records. The node has no graceful shutdown hook;
    /// callers reopening this root must first wait for its active work to end.
    pub fn shutdown(&self) {
        // Order shutdown with broker registration. Detached completion tasks
        // retain bookkeeping ownership, never permission to outlive this stop.
        let _policy = self.policy_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.scheduler.stop();
        let running = self.running.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for broker in running.values() {
            broker.revoke();
        }
    }

    /// The worker binary when this host can execute, or why it cannot.
    /// The capability probe is read-only. Every child must still install its
    /// sandbox before it reads input; this is never an unconfined fallback.
    #[cfg(not(mobile_evx))]
    pub fn execution(&self) -> Result<&Path, String> {
        self.direct_context()?.validate().map_err(|error| error.to_string())?;
        evx_supervisor::confinement_available().map_err(|_| UNSUPPORTED_HOST.to_string())?;
        #[cfg(windows)]
        if self.windows_backend.is_none() {
            return Err(self.windows_unavailable.clone().unwrap_or_else(|| UNSUPPORTED_HOST.to_string()));
        }
        self.worker.as_deref().ok_or_else(|| UNSUPPORTED_HOST.to_string())
    }

    #[cfg(not(mobile_evx))]
    fn direct_context(&self) -> Result<&Arc<evx_supervisor::direct_lifecycle::DirectLifecycle>, String> {
        self.direct_lifecycle.as_ref().ok_or_else(|| self.direct_unavailable.clone()
            .unwrap_or_else(|| "direct execution is not configured".into()))
    }

    /// Whether the explicitly selected backend can accept execution. This
    /// read-only check never allocates a slot or opens a workspace session.
    #[cfg(not(mobile_evx))]
    pub fn execution_ready(&self) -> Result<(), String> {
        #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
        if self.apple.is_some() {
            return evx_supervisor::process::child_admission_status().map_err(|error| error.to_string());
        }
        self.execution().map(|_| ())
    }

    #[cfg(not(mobile_evx))]
    fn prepare_backend(&self, xite: &str, grant: Grant, limits: Limits, allocate: bool) -> Result<Option<(Arc<Broker>, Config)>, String> {
        #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
        if let Some(apple) = &self.apple { return apple.prepare(xite, grant, limits, allocate); }
        let direct_scope = self.direct_context()?.scope(xite).map_err(|error| error.to_string())?;
        let workspace = self.workspace_dir(xite);
        if !allocate {
            match std::fs::symlink_metadata(&workspace) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {},
                Ok(_) => return Err("workspace recovery requires a real directory".into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(format!("workspace recovery: {error}")),
            }
        } else {
            std::fs::create_dir_all(&workspace).map_err(|error| format!("workspace: {error}"))?;
        }
        // Readiness is checked before dispatch. An empty pinned executable
        // still permits metadata-only recovery and can never select a file.
        let worker = self.worker.clone().unwrap_or_default();
        let broker = Arc::new(Broker::new(&workspace, grant, limits).map_err(|error| format!("workspace: {error}"))?);
        #[cfg(windows)]
        let mut config = match (&self.windows_backend, self.worker.is_some()) {
            (Some(backend), _) => Config::with_windows_backend(backend.clone()),
            // No pinned image: metadata-only work with an empty path, which
            // can never stage or launch anything.
            (None, false) => Config::new(worker),
            (None, true) => {
                return Err(self.windows_unavailable.clone().unwrap_or_else(|| UNSUPPORTED_HOST.to_string()));
            }
        };
        #[cfg(not(windows))]
        let mut config = Config::new(worker);
        config.direct_lifecycle = Some(direct_scope);
        broker.check_backend(&config).map_err(|error| error.to_string())?;
        Ok(Some((broker, config)))
    }

    /// The mobile backend is built in. The signed declaration and operator
    /// grant are checked separately at each admission.
    #[cfg(mobile_evx)]
    pub fn execution_ready(&self) -> Result<(), String> {
        Ok(())
    }

    #[cfg(mobile_evx)]
    fn prepare_backend(&self, xite: &str, grant: Grant, limits: Limits, allocate: bool) -> Result<Option<(Arc<Broker>, Config)>, String> {
        crate::mobile_host::prepare(&self.workspace_dir(xite), grant, limits, allocate)
    }

    /// The stored grant as the `/list` panel reads it (`enabled`,
    /// `generation`, `expires_unix`), or `None` when the xite was never
    /// granted. Synchronous and bounded: one indexed SQLite read.
    pub fn grant_summary(&self, xite: &str) -> Option<Value> {
        let (grant, generations) = self.state.xite_grant(xite).ok()??;
        Some(grant_json(&grant, &generations, now_unix().ok()?, None))
    }

    /// This is separate from the lifetime of the grant. Replacing a cached
    /// root or revoking and re-enabling a program must not lose the pin.
    fn check_publisher(&self, xite: &str, content: &Value) -> Result<(), String> {
        let digest = epix_content::publisher::public_key(content)?
            .map(|key| epix_crypt::hybrid::fingerprint(key).ok_or("Invalid ML-DSA-65 publisher key"))
            .transpose()?;
        self.state.check_xite_publisher(xite, digest.as_deref())
            .map_err(|error| format!("EVX state: {error}"))
    }

    /// Read, verify, parse, digest and bind `xite`'s declaration. Inert for
    /// the xite: nothing is compiled, instantiated or spawned, and no
    /// program file is opened; the hashes reported are the signed
    /// manifest's. The service pins authenticated hybrid publishers. When a
    /// Xite holds a live grant with `allow_background`, the declaration's
    /// jobs are registered with the scheduler from what was just verified
    /// (see [`EvxService::register_jobs`]), so a re-signed declaration is
    /// picked up by whoever looks at it first, a page, the dialog or the
    /// scheduler itself.
    pub async fn inspect(&self, app: &AppState, xite: &str) -> Result<Inspection, String> {
        xite_id(xite)?;
        // The root is bounded by the xite's own size limit, the guard it was
        // stored under.
        let limit = u64::try_from(app.size_limit_bytes(xite).await).unwrap_or(0);
        let raw = app.read_xite_file_bounded(xite, "content.json", limit).await?;
        let content: Value =
            serde_json::from_slice(&raw).map_err(|_| "content.json is not valid JSON".to_string())?;
        let active = app.content(xite).await;
        let integrity = if !epix_content::signers::verifies_publisher(xite, &content, active.as_ref()) {
            Integrity::Unsigned
        } else if app.xite_core_complete(xite).await {
            Integrity::Verified
        } else {
            Integrity::Incomplete
        };
        let declaration = evx_declaration::parse_bytes(&raw)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "content.json declares no evx section".to_string())?;
        let digest = evx_declaration::declaration_digest_bytes(&raw)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "content.json declares no evx section".to_string())?;
        let mut bound = BTreeMap::new();
        let mut unbound = BTreeMap::new();
        for id in declaration.programs.keys() {
            match evx_declaration::bind(&declaration, id, &content) {
                #[cfg(mobile_evx)]
                Ok(program) if program.entry.size > evx_mobile::MAX_BINARY as u64 => {
                    unbound.insert(id.clone(), "mobile Wasm binary exceeds 64 KiB".into());
                }
                Ok(program) => {
                    bound.insert(id.clone(), program);
                }
                Err(DeclarationError::Manifest(reason)) => {
                    unbound.insert(id.clone(), reason);
                }
                Err(error) => {
                    unbound.insert(id.clone(), error.to_string());
                }
            }
        }
        // Interactive I/O and network calls must never become background
        // effects. A terminal cannot also request file helpers.
        for (id, program) in &declaration.programs {
            let caps = &program.capabilities;
            if !caps.iter().any(|cap| cap.is_interactive()) {
                continue;
            }
            let reason = if cfg!(mobile_evx) && caps.contains(&Capability::SessionBinary) {
                Some("mobile EVX requires a text terminal")
            } else if caps.iter().filter(|cap| cap.is_channel()).count() != 1 || !program.allow_run_once
                || declaration.jobs.values().any(|job| &job.program == id)
                || caps.iter().any(|cap| !cap.is_interactive()) {
                Some("interactive capabilities require a foreground terminal program")
            } else {
                None
            };
            if let Some(reason) = reason {
                bound.remove(id);
                unbound.insert(id.clone(), reason.into());
            }
        }
        let grant = self
            .state
            .xite_grant(xite)
            .map_err(|error| format!("EVX state: {error}"))?;
        let needs_tracker = |id: &String| declaration.programs[id].capabilities.contains(&Capability::TrackersRefresh);
        let tracker_feeds = if bound.keys().any(needs_tracker) {
            Some(crate::trackers::signed_feeds(app, xite, &content).await)
        } else {
            None
        };
        let tracker_signer = match &tracker_feeds {
            Some(Ok(_)) => app.user_auth_address(xite).await.ok(),
            Some(Err(reason)) => {
                bound.retain(|id, _| {
                    if needs_tracker(id) {
                        unbound.insert(id.clone(), reason.clone());
                        return false;
                    }
                    true
                });
                None
            }
            None => None,
        };
        let source_policy = self.source_policy(xite)?;
        let inspection = Inspection {
            tracker_signer,
            tracker_feeds,
            content_sha256: hex::encode(Sha256::digest(&raw)),
            source_digest: review::digest(&raw, source_policy.required),
            source_policy,
            xite: xite.to_string(),
            integrity,
            content,
            declaration,
            digest,
            bound,
            unbound,
            grant,
        };
        if inspection.integrity == Integrity::Verified {
            self.check_publisher(xite, &inspection.content)?;
            // Bookkeeping that fails (a declaration past the state's job
            // bound, say) is the operator's to see in the log; it does not
            // hide the declaration from the dialog that would let them act.
            if let Err(error) = self.register_jobs(&inspection, now_unix()?) {
                app.log("ERROR", format!("EVX: jobs of {xite} not registered: {error}")).await;
            }
        }
        Ok(inspection)
    }

    /// Register the declaration's jobs with the scheduler from a verified
    /// inspection, when the xite holds a live grant that allows background
    /// work; without one nothing is written, since there is no consent to
    /// schedule under. Every declared job is registered under the current
    /// digest (a vanished one is removed by `set_jobs`), then paused or
    /// resumed by what registration owns: a job whose program the manifest
    /// could not pin is paused `program_unsupported`, and when the grant no
    /// longer covers the required capabilities every job is paused
    /// `declaration_outgrew_grant` until a new grant does. Missing tracker URL
    /// or identity consent only pauses jobs that request tracker refresh. A pause a person
    /// set, or one a run set (`reconcile_required`), is left for a person
    /// to lift; text this build does not know is left alone.
    fn register_jobs(&self, inspection: &Inspection, now: u64) -> Result<(), String> {
        if !inspection.live_grant(now).is_some_and(|(grant, _)| grant.allow_background) {
            return Ok(());
        }
        let xite = inspection.xite.as_str();
        let specs: Vec<JobSpec> = inspection
            .declaration
            .jobs
            .iter()
            .map(|(id, job)| JobSpec {
                job: id.clone(),
                program: job.program.clone(),
                schedule: job.schedule.clone(),
                max_concurrency: job.max_concurrency,
            })
            .collect();
        let mut rows = self
            .state
            .jobs(xite)
            .map_err(|error| format!("EVX state: {error}"))?;
        // The scheduler inspects a xite on every content change and every
        // due tick, so an unchanged registration is not written again.
        if !registered_as(&rows, &inspection.digest, &specs) {
            self.state
                .set_jobs(xite, &inspection.digest, &specs, now)
                .map_err(|error| format!("EVX state: {error}"))?;
            rows = self
                .state
                .jobs(xite)
                .map_err(|error| format!("EVX state: {error}"))?;
        }
        for row in rows {
            let Some(job) = inspection.declaration.jobs.get(&row.job) else { continue };
            let wanted = if !inspection.bound.contains_key(&job.program) {
                Some(PauseReason::ProgramUnsupported)
            } else if inspection.source_blocks(&job.program) {
                Some(PauseReason::SourceRequired)
            } else if !inspection.covers_program(now, &job.program) {
                Some(PauseReason::DeclarationOutgrewGrant)
            } else {
                None
            };
            let current = row.paused_reason.as_deref();
            let owned = match current {
                None => true,
                Some(text) => PauseReason::parse(text).is_some_and(PauseReason::from_registration),
            };
            if !owned || current == wanted.map(PauseReason::name) {
                continue;
            }
            self.state
                .set_job_paused(xite, &row.job, wanted.map(PauseReason::name))
                .map_err(|error| format!("EVX state: {error}"))?;
        }
        Ok(())
    }

    /// Pause every job of `xite` with `reason`, one the scheduler sets when
    /// it cannot inspect the xite ([`PauseReason::from_inspection`]). A pause
    /// a person or a run set is left alone, as registration leaves it.
    /// Returns whether any job changed, so the caller logs a pause once
    /// rather than on every re-check.
    pub(crate) fn pause_for_inspection(&self, xite: &str, reason: PauseReason) -> Result<bool, String> {
        let rows = self
            .state
            .jobs(xite)
            .map_err(|error| format!("EVX state: {error}"))?;
        let mut changed = false;
        for row in rows {
            let current = row.paused_reason.as_deref();
            let owned = match current {
                None => true,
                Some(text) => PauseReason::parse(text).is_some_and(PauseReason::from_registration),
            };
            if !owned || current == Some(reason.name()) {
                continue;
            }
            self.state
                .set_job_paused(xite, &row.job, Some(reason.name()))
                .map_err(|error| format!("EVX state: {error}"))?;
            changed = true;
        }
        Ok(changed)
    }

    /// The inspect payload for `xite`.
    pub async fn inspect_json(&self, app: &AppState, xite: &str) -> Result<Value, String> {
        let inspection = self.inspect(app, xite).await?;
        let mut result = inspection.to_json(now_unix()?, self.execution_ready());
        // Allow readers to bind verification to their own copy of content.json.
        if inspection.integrity == Integrity::Verified {
            result["content_sha256"] = json!(inspection.content_sha256);
        }
        result["source_digest"] = json!(inspection.source_digest);
        result["require_verified_source"] = json!(inspection.source_policy.required);
        for id in inspection.bound.keys() {
            result["declaration"]["programs"][id]["source"] = inspection.checked_summary(app, id).await;
        }
        Ok(result)
    }

    /// Record that `xite`'s page asked for consent and return what the
    /// wrapper's prompt shows. Grants nothing: the page learns the digest
    /// it cannot use, since `evxGrant` is not reachable from a page.
    pub async fn request(&self, app: &AppState, xite: &str) -> Result<Value, String> {
        let now = now_unix()?;
        let mut payload = self.inspect_json(app, xite).await?;
        if let Ok(mut asked) = self.asked.lock() {
            asked.insert(xite.to_string(), now);
        }
        app.log("INFO", format!("EVX: {xite} asked for execution consent")).await;
        if let Some(object) = payload.as_object_mut() {
            object.insert("asked_unix".into(), json!(now));
        }
        Ok(payload)
    }

    /// Grant status, generations, recent runs, the registered jobs with why
    /// each is or is not being admitted, the scheduler's state and the
    /// reasons the xite cannot run right now, from the durable state and
    /// the plugin switch alone. Works for a xite without a declaration, so
    /// a page can poll it cheaply.
    pub async fn status(&self, app: &AppState, xite: &str) -> Result<Value, String> {
        xite_id(xite)?;
        let now = now_unix()?;
        let stored = self
            .state
            .xite_grant(xite)
            .map_err(|error| format!("EVX state: {error}"))?;
        let runs = self
            .state
            .runs(xite)
            .map_err(|error| format!("EVX state: {error}"))?;
        let jobs = self
            .state
            .jobs(xite)
            .map_err(|error| format!("EVX state: {error}"))?;
        let runs_today = self
            .state
            .daily_runs(xite, now)
            .map_err(|error| format!("EVX state: {error}"))?;
        let occurrences_full = self
            .state
            .retained_occurrences(xite)
            .map_err(|error| format!("EVX state: {error}"))?
            >= evx_state::MAX_ROWS;
        let plugin_enabled = app.plugin_enabled(PLUGIN_NAME).await;
        let execution = self.execution_ready();
        let grant_wait = match &stored {
            None => Some(WaitReason::NoGrant),
            Some((grant, _)) if !grant.enabled => Some(WaitReason::Revoked),
            Some((grant, _)) if grant.expires_unix.is_some_and(|at| now >= at) => Some(WaitReason::Expired),
            Some((grant, _)) if !grant.allow_background => Some(WaitReason::BackgroundNotAllowed),
            Some(_) => None,
        };
        let mut reasons: Vec<&str> = Vec::new();
        match grant_wait {
            Some(WaitReason::NoGrant) => reasons.push("no_grant"),
            Some(WaitReason::Revoked) => reasons.push("revoked"),
            Some(WaitReason::Expired) => reasons.push("expired"),
            _ => {}
        }
        if let Some((grant, _)) = &stored {
            if grant.enabled && grant.expires_unix.is_none_or(|at| now < at) && !grant.allow_run_once {
                reasons.push("run_once_not_allowed");
            }
        }
        if grant_wait == Some(WaitReason::BackgroundNotAllowed) && !jobs.is_empty() {
            reasons.push("background_not_allowed");
        }
        if execution.is_err() {
            reasons.push("unsupported_host");
        }
        if !plugin_enabled {
            reasons.push("plugin_disabled");
        }
        let asked_unix = self.asked.lock().ok().and_then(|asked| asked.get(xite).copied());
        let running = !self.run_lock_free(xite).await;
        // The saved grant can be larger than this boot's actual budget.
        let active_limits = self.running.lock().ok()
            .and_then(|brokers| brokers.get(xite).cloned())
            .map(|broker| broker.limits());
        let busy_workers = self.scheduler.busy();
        let jobs_json: Vec<Value> = jobs
            .iter()
            .map(|row| {
                let slot = DurableState::slot_at(&row.schedule, now).ok();
                // The admission checks in their order, then the host: a
                // host that cannot execute admits nothing, but the reason
                // a job would wait for anyway is the more useful one to
                // show, and the host is already in `host` and `scheduler`.
                let waiting = if !plugin_enabled {
                    Some(WaitReason::PluginDisabled)
                } else if let Some(reason) = grant_wait {
                    Some(reason)
                } else if !row.enabled {
                    Some(WaitReason::JobDisabled)
                } else if row.paused_reason.is_some() {
                    Some(WaitReason::Paused)
                } else if slot.is_some_and(|slot| row.last_slot.is_some_and(|last| slot.index < last)) {
                    Some(WaitReason::ClockRollback)
                } else if occurrences_full {
                    Some(WaitReason::OccurrenceLimit)
                } else if runs_today >= BACKGROUND_RUNS_PER_DAY {
                    Some(WaitReason::DailyBudget)
                } else if busy_workers >= BACKGROUND_WORKERS {
                    Some(WaitReason::WorkersBusy)
                } else if running {
                    Some(WaitReason::XiteBusy)
                } else if execution.is_err() {
                    Some(WaitReason::UnsupportedHost)
                } else {
                    None
                };
                json!({
                    "job": row.job,
                    "program": row.program,
                    "schedule": row.schedule,
                    "enabled": row.enabled,
                    "paused_reason": row.paused_reason,
                    "next_due_unix": row.next_due_unix,
                    "last_slot": row.last_slot,
                    "last_occurrence": row.last_occurrence,
                    "failures": row.failures,
                    "runs_today": runs_today,
                    "daily_limit": BACKGROUND_RUNS_PER_DAY,
                    "declaration_digest": row.declaration_digest,
                    "current_slot": slot.map(|slot| slot.index),
                    "waiting_reason": waiting.map(WaitReason::name),
                })
            })
            .collect();
        Ok(json!({
            "xite": xite,
            "grant": stored.as_ref().map(|(grant, generations)| grant_json(grant, generations, now, None)),
            "generations": stored.as_ref().map(|(_, generations)| generations_json(generations)),
            "runs": runs.iter().take(STATUS_RUNS).map(run_json).collect::<Vec<_>>(),
            "run_count": runs.len(),
            "running": running,
            "active_limits": active_limits,
            "reasons": reasons,
            "asked_unix": asked_unix,
            "host": host_json(execution.clone(), &stored.as_ref().map(|(grant, _)| grant.capabilities.clone()).unwrap_or_default()),
            "jobs": jobs_json,
            "scheduler": {
                "enabled": plugin_enabled,
                "busy_workers": busy_workers,
                "next_wake_unix": self.scheduler.next_wake(),
                "host": if execution.is_ok() { std::env::consts::OS } else { "unsupported" },
            },
        }))
    }

    /// Record the operator's consent (`evxGrant`). Refused unless the
    /// declaration is verified and complete and `request.declaration_digest`
    /// is its current digest: the operator consented to what they were
    /// shown, and a root re-signed since then is a different request.
    pub async fn grant(&self, app: &AppState, request: GrantRequest) -> Result<Value, String> {
        let xite = request.xite.as_str();
        let inspection = self.inspect(app, xite).await?;
        if inspection.integrity != Integrity::Verified {
            return Err(format!(
                "declaration is {}; only a verified, complete xite can be granted",
                inspection.integrity.name()
            ));
        }
        inspection.check_review(request.source_digest.as_deref())?;
        if request.declaration_digest != inspection.digest {
            return Err("declaration_digest does not match the current declaration; inspect again".into());
        }
        let now = now_unix()?;
        match request.mode {
            GrantMode::Enable => {
                request.check_enable(&inspection)?;
                let requested = inspection.requested_limits().ok_or_else(|| {
                    if cfg!(mobile_evx) && !inspection.bound.is_empty() {
                        "Mobile terminals require Allow once for every session.".to_string()
                    } else {
                        "no usable program to grant".to_string()
                    }
                })?;
                let limits = clamp_for(request.limits.as_ref().unwrap_or(&requested), &inspection.requested_capabilities())?;
                let label = request.label.unwrap_or_else(|| DEFAULT_LABEL.to_string());
                let usable_jobs: Vec<&str> = inspection.usable_jobs().keys().copied().collect();
                let capabilities = inspection.requested_capabilities();
                let tracker_signer = tracker_signer_for(&capabilities, &inspection)?;
                let tracker_urls = tracker_signer.as_ref().map(|_| inspection.tracker_urls()).transpose()?;
                let mut grant = XiteGrant {
                    xite: xite.to_string(),
                    tracker_signer,
                    tracker_urls,
                    network_digest: capabilities.iter().any(|cap| cap.is_network()).then(|| inspection.digest.clone()),
                    publisher: xite.to_string(),
                    enabled: true,
                    capabilities,
                    runtime_profiles: [RUNTIME_PROFILE.to_string()].into_iter().collect(),
                    limits,
                    allow_run_once: inspection.requests_run_once(),
                    // The same bit the inspect payload showed as
                    // `effective.allow_background`, on which the dialog said
                    // what enabling lets run in the background: consent and
                    // authority are derived from the one definition of a
                    // usable job, so neither can say more than the other.
                    allow_background: !usable_jobs.is_empty(),
                    created_unix: now,
                    expires_unix: None,
                    label,
                };
                let generations = {
                    let _policy = self.policy_lock.lock().map_err(|_| "EVX policy unavailable")?;
                    // Read under the same lock as the quota editor. A tracker
                    // reapproval must preserve even a limit edited after inspect.
                    if request.limits.is_none() && grant.tracker_urls.is_some() {
                        let current = self.state.xite_grant(xite)
                            .map_err(|error| format!("EVX state: {error}"))?;
                        if let Some(saved) = retained_tracker_limits(
                            current.as_ref().map(|(grant, _)| grant), &grant.capabilities, now_unix()?,
                        ) {
                            grant.limits = saved.clone();
                        }
                    }
                    let generations = self.state.set_xite_grant(&grant)
                        .map_err(|error| format!("EVX state: {error}"))?;
                    self.refresh_running_policy(xite)?;
                    generations
                };
                // Register the jobs under the grant just stored, then wake
                // the scheduler so the first occurrence is not left to the
                // next timer.
                let registered = self.inspect(app, xite).await?;
                self.wake();
                app.log(
                    "INFO",
                    format!(
                        "EVX: enabled {xite} (declaration {}, generation {}, capabilities {:?}, jobs {:?})",
                        short(&inspection.digest),
                        generations.generation,
                        capability_names(&grant.capabilities),
                        usable_jobs
                    ),
                )
                .await;
                Ok(json!({
                    "granted": true,
                    "mode": GrantMode::Enable.name(),
                    "xite": xite,
                    "declaration_digest": inspection.digest,
                    "grant": grant_json(&grant, &generations, now, Some(registered.covers_declaration(now))),
                    "jobs": usable_jobs,
                }))
            }
            GrantMode::Once => {
                if request.label.is_some() {
                    return Err("label applies to mode enable only".into());
                }
                let program = request
                    .program
                    .as_deref()
                    .ok_or_else(|| "program required for mode once".to_string())?;
                let declared = usable_program(&inspection, program)?;
                if !declared.allow_run_once {
                    return Err(format!("program {program} does not allow run-once"));
                }
                let signer = tracker_signer_for(&declared.capabilities, &inspection)?;
                if signer.is_some() {
                    if request.shown.map(Shown::sorted) != Some(Shown::of(&inspection)) {
                        return Err(SHOWN_CHANGED.into());
                    }
                } else if request.shown.is_some() {
                    return Err("shown applies to mode enable only for this program".into());
                }
                let scope = signer.as_ref().map(|_| inspection.tracker_urls()).transpose()?;
                if let Some(selected) = &request.limits {
                    crate::limits::validate_once_limits(selected, &declared.capabilities)?;
                }
                let key = crate::source::fingerprint(&inspection, program);
                let binding = token_binding(key.as_deref().unwrap_or(&inspection.digest), signer.as_deref().zip(scope.as_ref()), request.limits.as_ref());
                #[cfg(mobile_evx)]
                let binding = mobile_once_binding(
                    binding, &inspection.source_digest, &declared.capabilities,
                    request.allow_network, request.persistent_storage,
                )?;
                let token = self
                    .state
                    .allow_once(xite, &binding, program)
                    .map_err(|error| format!("EVX state: {error}"))?;
                app.log(
                    "INFO",
                    format!(
                        "EVX: allowed {xite} program {program} once (declaration {})",
                        short(&inspection.digest)
                    ),
                )
                .await;
                Ok(json!({
                    "granted": true,
                    "mode": GrantMode::Once.name(),
                    "xite": xite,
                    "program": program,
                    "declaration_digest": inspection.digest,
                    "token": token,
                    "expires_in": ALLOW_ONCE_TTL,
                }))
            }
        }
    }

    /// Disable `xite`'s grant (`evxRevoke`): the authority generation
    /// advances, outstanding allow-once tokens are discarded, and a run in
    /// flight is told to stop through its broker. Nothing published is
    /// recalled and the run history is kept; registered jobs stay
    /// registered and simply stop being due, so a later grant resumes them
    /// on the slot current then.
    ///
    /// The order is the mirror of the run's: the durable grant and the
    /// revocation count first, the broker lookup last, so a run that
    /// registered its broker before the lookup is stopped through it and
    /// one that registers after it sees the revocation when it re-derives
    /// its authority. A run queued behind the one in flight takes the run
    /// lock only afterwards and reads the disabled grant then; a scheduled
    /// occurrence the scheduler already reserved is finished as denied by
    /// the same re-check.
    pub async fn revoke(&self, app: &AppState, xite: &str) -> Result<Value, String> {
        xite_id(xite)?;
        let (had_grant, stopped) = {
        let _policy = self.policy_lock.lock().map_err(|_| "EVX policy unavailable")?;
        let had_grant = self
            .state
            .xite_grant(xite)
            .map_err(|error| format!("EVX state: {error}"))?
            .is_some();
        self.state
            .revoke_xite(xite)
            .map_err(|error| format!("EVX state: {error}"))?;
        if let Ok(mut revocations) = self.revocations.lock() {
            *revocations.entry(xite.to_string()).or_default() += 1;
        }
        let running = self
            .running
            .lock()
            .ok()
            .and_then(|running| running.get(xite).cloned());
        let stopped = running.is_some();
        if let Some(broker) = running {
            broker.revoke();
        }
        (had_grant, stopped)
        };
        self.wake();
        app.log("INFO", format!("EVX: revoked {xite} (run in flight stopped: {stopped})")).await;
        Ok(json!({ "revoked": true, "xite": xite, "had_grant": had_grant, "stopped_run": stopped }))
    }

    /// Replace the stored limits of `xite`'s grant (`evxSetLimits`) with
    /// `limits` clamped to the host ceiling. The limits generation advances
    /// when they change; usage is never reset, and a run in flight gets the
    /// new values at its next broker check.
    pub async fn set_limits(&self, app: &AppState, xite: &str, limits: &Limits) -> Result<Value, String> {
        self.set_limits_if_current(app, xite, limits, None).await
    }

    /// Apply an editor's replacement only if its grant and limits are current.
    pub(crate) async fn set_limits_if_current(&self, app: &AppState, xite: &str, limits: &Limits, expected: Option<(u64, u64)>) -> Result<Value, String> {
        xite_id(xite)?;
        limits.validate().map_err(|error| error.to_string())?;
        #[cfg(test)]
        if let Some(hook) = self.before_limits_write.lock().unwrap().take() {
            hook();
        }
        let (generations, limits) = {
            let _policy = self.policy_lock.lock().map_err(|_| "EVX policy unavailable")?;
            let stored = self.state.xite_grant(xite).map_err(|error| format!("EVX state: {error}"))?;
            let caps = stored.map(|(grant, _)| grant.capabilities).unwrap_or_default();
            let limits = clamp_for(limits, &caps)?;
            let generations = self.state.set_xite_limits_if_current(xite, &limits, expected)
                .map_err(|error| format!("EVX state: {error}"))?;
            self.refresh_running_policy(xite)?;
            (generations, limits)
        };
        self.wake();
        app.log(
            "INFO",
            format!("EVX: limits of {xite} set (limits generation {})", generations.limits_generation),
        )
        .await;
        Ok(json!({
            "xite": xite,
            "limits": limits_json(Some(&limits)),
            "generations": generations_json(&generations),
        }))
    }

    /// Pause a registered job (`evxJobPause`): it stops being due at once
    /// and an occurrence already reserved finishes as it will. The reason
    /// stored is `user`, which only [`EvxService::job_resume`] clears.
    pub async fn job_pause(&self, app: &AppState, xite: &str, job: &str) -> Result<Value, String> {
        xite_id(xite)?;
        job_id(job)?;
        self.state
            .set_job_paused(xite, job, Some(PauseReason::User.name()))
            .map_err(|error| format!("EVX state: {error}"))?;
        self.wake();
        app.log("INFO", format!("EVX: paused job {job} of {xite}")).await;
        self.job_status(app, xite, job).await
    }

    /// Reconcile uncertain workspace writes before resuming a paused job.
    /// A failed recovery leaves the pause unchanged. The job's
    /// `next_due_unix` is untouched, so it resumes on the slot it is due in
    /// now, never on one it missed.
    pub async fn job_resume(self: &Arc<Self>, app: &AppState, xite: &str, job: &str) -> Result<Value, String> {
        xite_id(xite)?;
        job_id(job)?;
        self.recover_workspace_inner(app, xite, Some(job)).await?;
        self.wake();
        app.log("INFO", format!("EVX: resumed job {job} of {xite}")).await;
        self.job_status(app, xite, job).await
    }

    /// One job's entry of the status payload.
    async fn job_status(&self, app: &AppState, xite: &str, job: &str) -> Result<Value, String> {
        let status = self.status(app, xite).await?;
        status["jobs"]
            .as_array()
            .and_then(|jobs| jobs.iter().find(|entry| entry["job"] == job))
            .cloned()
            .ok_or_else(|| format!("job {job} is not registered for {xite}"))
    }

    /// Run `program` of `xite` now (`evxRunOnce`), under the enabled grant
    /// or by spending `token`. See [`EvxService::execute`] for the path
    /// and its order; a run-once has no occurrence and touches no job's
    /// slot.
    pub async fn run_once(
        self: &Arc<Self>,
        app: &Arc<AppState>,
        xite: &str,
        program: &str,
        token: Option<&str>,
    ) -> Result<Value, String> {
        self.run_once_reviewed(app, xite, program, token, None).await
    }

    pub(crate) async fn run_once_reviewed(
        self: &Arc<Self>, app: &Arc<AppState>, xite: &str, program: &str, token: Option<&str>, source_digest: Option<String>,
    ) -> Result<Value, String> {
        #[cfg(mobile_evx)]
        let epoch = self.mobile.epoch();
        #[cfg(mobile_evx)]
        if !self.mobile.foreground() {
            return Err("manual EVX execution requires the foreground".into());
        }
        self.execute(app, xite, program, Run::Once { source_digest, token: token.map(str::to_string), terminal: None, #[cfg(mobile_evx)] epoch }).await
    }

    /// Run `job` of `xite` now (`evxRunJob`) as the occurrence of its
    /// current slot, so the scheduled run of that slot and this one cannot
    /// both execute: the claim is the same one the scheduler makes, and a
    /// slot already claimed comes back with its stored result (`stored:
    /// true`) or, while it is still running, as a refusal. The job must be
    /// registered, which it is for every xite with a background grant that
    /// was inspected since; a paused or disabled job is refused by the
    /// claim rather than run behind the pause. The daily budget is not
    /// spent: it bounds what the node starts by itself.
    pub async fn run_job(self: &Arc<Self>, app: &Arc<AppState>, xite: &str, job: &str) -> Result<Value, String> {
        self.run_job_reviewed(app, xite, job, None).await
    }

    pub(crate) async fn run_job_reviewed(
        self: &Arc<Self>, app: &Arc<AppState>, xite: &str, job: &str, source_digest: Option<String>,
    ) -> Result<Value, String> {
        xite_id(xite)?;
        #[cfg(mobile_evx)]
        let epoch = self.mobile.epoch();
        #[cfg(mobile_evx)]
        if !self.mobile.foreground() {
            return Err("manual EVX execution requires the foreground".into());
        }
        job_id(job)?;
        // Registration first, so a job of a freshly re-signed declaration
        // is claimed under its current digest.
        let inspection = self.inspect(app, xite).await?;
        inspection.check_review(source_digest.as_deref())?;
        if inspection.integrity != Integrity::Verified {
            return Err(format!(
                "declaration is {}; only a verified, complete xite can run",
                inspection.integrity.name()
            ));
        }
        let now = now_unix()?;
        let row = self
            .state
            .jobs(xite)
            .map_err(|error| format!("EVX state: {error}"))?
            .into_iter()
            .find(|row| row.job == job)
            .ok_or_else(|| format!("job {job} is not registered for {xite}; it needs an enabled grant that allows background runs"))?;
        let slot = DurableState::slot_at(&row.schedule, now).map_err(|error| format!("EVX state: {error}"))?;
        // Held before the claim commits, so the scheduler's recovery can
        // never see this fresh reservation unheld and run it a second time
        // as a crash's leftover; released again unless the claim is ours.
        let occurrence_id = DurableState::occurrence_id(&row.job, &slot);
        self.scheduler.hold(xite, &occurrence_id);
        let invocation = match self
            .state
            .claim_occurrence(xite, &row, &slot, &occurrence_request(&row, &slot), now)
        {
            Ok(invocation) if invocation.fresh => invocation,
            Ok(invocation) => {
                self.scheduler.release(xite, &occurrence_id);
                if invocation.completed {
                    return Ok(json!({
                        "stored": true,
                        "occurrence": invocation.occurrence,
                        "job": job,
                        "result": invocation.response,
                    }));
                }
                return Err(format!("occurrence {} is already running", invocation.occurrence));
            }
            Err(error) => {
                self.scheduler.release(xite, &occurrence_id);
                return Err(format!("EVX state: {error}"));
            }
        };
        let program = row.program.clone();
        let occurrence = Box::new(Occurrence { invocation, row, slot });
        let result = self
            .execute(app, xite, &program, Run::Job { source_digest, occurrence, trigger: Trigger::ManualJob, #[cfg(mobile_evx)] epoch })
            .await;
        self.wake();
        let mut payload = result?;
        if let Some(object) = payload.as_object_mut() {
            object.insert("stored".into(), Value::Bool(false));
            object.insert("job".into(), json!(job));
        }
        Ok(payload)
    }

    /// The one run path. Verifies, captures, compiles, admits and runs
    /// through `evx_host::run_content_activation_with_admission`, persists
    /// the checkpoint before execution and a run record afterward, and
    /// returns the `RunResult` with the activation
    /// report. On a host that cannot execute it returns
    /// [`UNSUPPORTED_HOST`] before reading anything, so neither the grant
    /// nor a token is touched. A job occurrence is finished in the durable
    /// state on every exit, with the result when the run happened and with
    /// the refusal when it did not. Persistence failures leave a recoverable
    /// reservation; admitted work is never assumed effect-free on recovery.
    ///
    /// The order inside matters. The xite's run lock is taken first, so a
    /// run queued behind another sees the grant as it is when its turn
    /// comes, not as it was when it was queued: a revocation that lands
    /// while it waits is seen. The program files are read before any
    /// authority is spent, so a file that cannot be read (a local edit past
    /// its signed size, a file gone missing) costs no token. The authority
    /// is checked last, and checked once more inside the blocking run after
    /// its broker is registered in `running`, where a revocation can reach
    /// it (see [`EvxService::authority_stands`]).
    pub(crate) async fn execute(
        self: &Arc<Self>,
        app: &Arc<AppState>,
        xite: &str,
        program: &str,
        run: Run,
    ) -> Result<Value, String> {
        // Request cancellation cannot cancel a blocking supervisor. Keep its
        // completion, history and occurrence ownership in the same owned task.
        // Explicit revocation, plugin disable and shutdown still reach it.
        let service = Arc::clone(self);
        let app = Arc::clone(app);
        let xite = xite.to_string();
        let program = program.to_string();
        // Capture before task dispatch and before the xite lease queue. A
        // disable/re-enable invalidates already queued requests as well.
        let plugin_changes = app.subscribe_plugin_changes();
        tokio::spawn(async move { service.execute_owned(&app, &xite, &program, run, plugin_changes).await })
            .await
            .map_err(|error| format!("EVX completion task failed: {error}"))?
    }

    async fn execute_owned(
        self: &Arc<Self>,
        app: &Arc<AppState>,
        xite: &str,
        program: &str,
        run: Run,
        plugin_changes: tokio::sync::watch::Receiver<()>,
    ) -> Result<Value, String> {
        xite_id(xite)?;
        let lock = {
            let mut locks = self.run_locks.lock().await;
            locks.entry(xite.to_string()).or_default().clone()
        };
        // The completion task retains this lease through history and durable
        // occurrence completion, including errors after guest admission. Its
        // blocking worker holds another reference until native cleanup ends.
        #[cfg(test)]
        if let Some(hook) = self.before_execution_wait.lock().unwrap().take() {
            hook();
        }
        let operation = self.activity.queued(xite, program, &run, now_unix()?);
        let lease = Arc::new(lock.lock_owned().await);
        operation.start(now_unix()?);
        // Set only by host policy checks that actually interrupt this run,
        // not by a worker result or an unrelated plugin notification.
        let plugin_interrupted = Arc::new(AtomicBool::new(false));
        match run {
            Run::Once { source_digest, token, terminal, #[cfg(mobile_evx)] epoch } => {
                let executed = self
                    .execute_inner(app, xite, program, Trigger::Once, token.as_deref(), ExecutionContext {
                        source_digest,
                        #[cfg(mobile_evx)] epoch,
                        terminal,
                        occurrence: None, plugin_interrupted: Arc::clone(&plugin_interrupted), plugin_changes, lease: Arc::clone(&lease),
                    })
                    .await?;
                Ok(executed.payload)
            }
            Run::Job { source_digest, occurrence, trigger, #[cfg(mobile_evx)] epoch } => {
                let executed = self
                    .execute_inner(app, xite, program, trigger, None, ExecutionContext {
                        source_digest,
                        #[cfg(mobile_evx)] epoch,
                        terminal: None,
                        occurrence: Some(&occurrence), plugin_interrupted: Arc::clone(&plugin_interrupted), plugin_changes, lease: Arc::clone(&lease),
                    })
                    .await;
                #[cfg(test)]
                if let Some(hook) = self.before_occurrence_finish.lock().unwrap().take() {
                    hook();
                }
                let finished = now_unix();
                match finished {
                    Ok(now) => self.finish_job_run(app, &occurrence, &executed, now, plugin_interrupted.load(Ordering::Acquire)).await,
                    Err(ref error) => {
                        app.log("ERROR", format!("EVX: occurrence {} of {xite} not finished: {error}", occurrence.invocation.occurrence)).await;
                    }
                }
                self.scheduler.release(xite, &occurrence.invocation.occurrence);
                finished?;
                executed.map(|executed| executed.payload)
            }
        }
    }

    fn validate_occurrence(&self, xite: &str, program: &str, inspection: &Inspection, occurrence: &Occurrence) -> Result<(), String> {
            // The occurrence was reserved for a job of one declaration; a
            // root re-signed since then is a different request, and its jobs
            // were re-registered under the new digest at the inspection
            // just made. This reservation is finished as refused and the
            // scheduler claims the slot it is due in under the new digest.
            if occurrence.row.declaration_digest != inspection.digest {
                return Err("declaration changed since the occurrence was reserved".into());
            }
            if occurrence.row.program != program {
                return Err("occurrence does not belong to this program".into());
            }
            // The job as it is now, after the inspection re-registered it: a
            // job paused or disabled since the slot was reserved (by a person,
            // or by registration) does not run behind its pause, whether the
            // reservation is the scheduler's, a manual run's or a recovered
            // one.
            let current = self
                .state
                .jobs(xite)
                .map_err(|error| format!("EVX state: {error}"))?
                .into_iter()
                .find(|row| row.job == occurrence.row.job)
                .ok_or_else(|| format!("job {} is no longer registered", occurrence.row.job))?;
            if !current.enabled {
                return Err(format!("job {} is disabled", current.job));
            }
            if let Some(reason) = &current.paused_reason {
                return Err(format!("job {} is paused: {reason}", current.job));
            }
        Ok(())
    }

    // Recheck live authority before each network or publication step. The
    // worker can finish well before the last host request does.
    fn check_host_action(
        &self,
        xite: &str,
        admitted: &Admitted,
        limits_generation: Option<u64>,
        plugin_changes: &tokio::sync::watch::Receiver<()>,
        plugin_interrupted: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<(), String> {
        #[cfg(mobile_evx)]
        if !self.mobile.valid(admitted.epoch) {
            plugin_interrupted.store(true, Ordering::Release);
            return Err("EVX background allowance expired".into());
        }
        let _policy = self.policy_lock.lock().map_err(|_| "EVX policy unavailable")?;
        if self.scheduler.stopped() || plugin_changes.has_changed().unwrap_or(true) {
            plugin_interrupted.store(true, Ordering::Release);
            return Err("plugin configuration changed during host action".into());
        }
        let stored = self.authority_stands(xite, admitted)?;
        if stored.as_ref().map(|(_, g)| g.limits_generation) != limits_generation {
            return Err("limits changed during host action".into());
        }
        if let Some((grant, _)) = stored {
            let allowed = match admitted.authority {
                Authority::Once => true,
                Authority::Grant => grant.allow_run_once,
                Authority::Scheduled => grant.allow_background,
            };
            if !allowed { return Err("EVX permission changed".into()); }
        }
        if std::time::Instant::now() >= deadline {
            return Err("EVX deadline exceeded".into());
        }
        Ok(())
    }

    async fn execute_inner(
        self: &Arc<Self>,
        app: &Arc<AppState>,
        xite: &str,
        program: &str,
        trigger: Trigger,
        token: Option<&str>,
        context: ExecutionContext<'_>,
    ) -> Result<Executed, String> {
        let ExecutionContext { source_digest, terminal, occurrence, plugin_interrupted, plugin_changes, lease, #[cfg(mobile_evx)] epoch } = context;
        // A new opportunity cannot authorize a run queued in an expired one.
        #[cfg(mobile_evx)]
        if !self.mobile.valid(epoch) || (trigger != Trigger::Job && !self.mobile.foreground()) {
            plugin_interrupted.store(true, Ordering::Release);
            return Err("mobile EVX execution window expired".into());
        }
        self.execution_ready()?;
        xite_id(xite)?;
        evx_api::validate_identifier(program).map_err(|denied| format!("invalid program: {denied}"))?;

        if self.scheduler.stopped() {
            plugin_interrupted.store(true, Ordering::Release);
            return Err("EVX service is stopped".into());
        }
        if !app.plugin_enabled(PLUGIN_NAME).await {
            plugin_interrupted.store(true, Ordering::Release);
            return Err("EVX plugin is disabled".into());
        }

        let inspection = self.inspect(app, xite).await?;
        inspection.check_review(source_digest.as_deref())?;
        if inspection.integrity != Integrity::Verified {
            return Err(format!(
                "declaration is {}; only a verified, complete xite can run",
                inspection.integrity.name()
            ));
        }
        if let Some(occurrence) = occurrence {
            self.validate_occurrence(xite, program, &inspection, occurrence)?;
        }
        let declared = usable_program(&inspection, program)?.clone();
        let source_proof = inspection.source_proof(app, program).await?;
        {
            if declared.capabilities.iter().any(|cap| cap.is_channel()) != terminal.is_some() {
                return Err("open this program from the xite's terminal".into());
            }
            if let Some(session) = &terminal {
                session.check(&inspection.digest)?;
            }
        }
        let bound = inspection
            .bound
            .get(program)
            .cloned()
            .ok_or_else(|| format!("program {program} is not usable"))?;
        if trigger == Trigger::Once && !declared.allow_run_once {
            return Err(format!("program {program} does not allow run-once"));
        }

        // The closure's bytes, read now so the blocking run needs no node
        // state. Each read is bounded by the size the manifest signed; the
        // loader re-hashes every byte against the pin.
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for pin in std::iter::once(&bound.entry).chain(bound.dependencies.iter()) {
            let data = app.read_xite_file_bounded(xite, &pin.path, pin.size).await?;
            files.insert(pin.path.clone(), data);
        }
        let entry_sha256 = hex::encode(Sha256::digest(files.get(&bound.entry.path).map(Vec::as_slice).unwrap_or_default()));
        let now = now_unix()?;

        // Authority: a spent token covers exactly this program at exactly
        // this digest with its own declared request; an enabled grant must
        // already cover the program's request, through `allow_run_once` for
        // a run-once and `allow_background` for a job occurrence. The
        // revocation count is read before either is spent, so a revocation
        // from here on is seen by the re-check in the blocking run.
        let revocations = self.revocations_of(xite);
        let tracker_signer = tracker_signer_for(&declared.capabilities, &inspection)?;
        let requested_urls = tracker_signer.as_ref().map(|_| inspection.tracker_urls()).transpose()?;
        let selected = terminal.as_ref().and_then(|session| session.resource_limits.as_ref());
        let (capabilities, limits, generation, authority, approved_urls) = match (trigger, token) {
            (Trigger::Once, Some(token)) => {
                let key = crate::source::fingerprint(&inspection, program);
                let binding = token_binding(key.as_deref().unwrap_or(&inspection.digest), tracker_signer.as_deref().zip(requested_urls.as_ref()), selected);
                #[cfg(mobile_evx)]
                let binding = mobile_once_binding(
                    binding,
                    &inspection.source_digest,
                    &declared.capabilities,
                    declared.capabilities.iter().any(|cap| cap.is_network()),
                    terminal.as_ref().is_some_and(|session| session.persistent()),
                )?;
                let spent = self.state.consume_allow_once(xite, token, &binding, program)
                    .map_err(|error| format!("EVX state: {error}"))?;
                if !spent {
                    return Err("allow-once token refused: inspect again if the program, tracker identity or feed URLs changed".into());
                }
                let generation = inspection
                    .grant
                    .as_ref()
                    .map(|(_, generations)| generations.generation)
                    .unwrap_or(1);
                let budget = approved_limits(selected.unwrap_or(&declared.limits), &declared.capabilities)?;
                (declared.capabilities.clone(), budget, generation, Authority::Once, requested_urls)
            }
            (trigger, _) => {
                let (grant, generations) = inspection
                    .live_grant(now)
                    .ok_or_else(|| format!("no enabled EVX grant for {xite}"))?;
                let authority = inspection.grant_authority(
                    grant,
                    trigger,
                    program,
                    &declared,
                    tracker_signer.as_deref(),
                    requested_urls.as_ref(),
                )?;
                // A grant covers a Xite. Each worker receives only its own
                // capabilities, so a sibling can't inherit terminal budgets.
                let limits = approved_limits(&grant.limits, &declared.capabilities)?;
                (declared.capabilities.clone(), limits, generations.generation, authority, grant.tracker_urls.clone())
            }
        };

        // Recheck the selection after the asynchronous file reads. A grant
        // may have been reduced since the wrapper opened this terminal.
        let limits = match selected {
            Some(request) if request.restricted_to(&limits) != *request => {
                return Err("EVX limits changed. Review the resource settings and boot again.".into());
            }
            Some(request) => request.clone(),
            None => limits,
        };
        let service = Arc::clone(self);
        let xite_owned = xite.to_string();
        let content = inspection.content.clone();
        let digest = inspection.digest.clone();
        let profiles: BTreeSet<String> = [RUNTIME_PROFILE.to_string()].into_iter().collect();
        let invocation = occurrence.map(|occurrence| occurrence.invocation.clone());
        let started = now;
        let started_instant = std::time::Instant::now();
        let admitted = Admitted {
            #[cfg(mobile_evx)] epoch,
            source_proof, authority, generation, revocations, capabilities, profiles, limits,
        };
        let guest_authority = admitted.clone();
        let guest_changes = plugin_changes.clone();
        let guest_interrupted = Arc::clone(&plugin_interrupted);
        let run = tokio::task::spawn_blocking(move || {
            let _lease = lease;
            service.run_blocking(&xite_owned, content, bound, files, BlockingPolicy {
                terminal,
                admitted: guest_authority, invocation: invocation.as_ref(), plugin_changes: &guest_changes, plugin_interrupted: &guest_interrupted,
            })
        })
        .await
        .map_err(|error| format!("EVX run task failed: {error}"))?;
        let (mut outcome, checkpoint_result) = run?;
        let limits_generation = inspection.grant.as_ref().map(|(_, g)| g.limits_generation);
        // Post-run effects share the invocation's deadline and live authority.
        let wall = admitted.limits.wall_seconds.min(declared.limits.wall_seconds);
        let deadline = started_instant + std::time::Duration::from_secs_f64(wall);
        #[cfg(mobile_evx)]
        let deadline = self.mobile.deadline(deadline);
        let authorized = || {
            self.check_host_action(
                xite,
                &admitted,
                limits_generation,
                &plugin_changes,
                &plugin_interrupted,
                deadline,
            )
        };
        purchases::fulfill(
            app, xite, &admitted, &mut outcome.result, checkpoint_result.is_ok(), deadline, &authorized,
        ).await;
        let mut tracker_message = None;
        if outcome.result.tracker_refresh_requested {
            let signer = tracker_signer.as_deref().ok_or("tracker refresh without a signing identity")?;
            let urls = approved_urls.as_ref().ok_or("tracker refresh without approved URLs")?;
            let scope = crate::trackers::RefreshScope {
                xite,
                auth_address: signer,
                declaration_digest: &digest,
                approved_urls: urls,
                require_exact_scope: admitted.authority == Authority::Once,
            };
            let refreshed = match authorized() {
                Ok(()) => crate::trackers::refresh(app, scope, deadline, authorized).await,
                Err(error) => Err(crate::trackers::RefreshError::Denied(error)),
            };
            match refreshed {
                Ok(message) => tracker_message = Some(bounded_message(&message)),
                Err(failure) => {
                    use crate::trackers::RefreshError;
                    let (status, error) = match failure {
                        RefreshError::Denied(error) => (Status::Denied, error),
                        RefreshError::Failed(error) => (Status::Error, error),
                        RefreshError::EffectUnknown(error) => (Status::EffectUnknown, error),
                    };
                    outcome.result.effect_outcome_unknown = status == Status::EffectUnknown;
                    outcome.result.status = status;
                    outcome.result.error = Some(bounded_message(&error));
                    outcome.result.value = None;
                }
            }
        }
        let finished = now_unix()?;
        let elapsed_ms = u64::try_from(started_instant.elapsed().as_millis()).unwrap_or(u64::MAX);

        let result_json = serde_json::to_value(&outcome.result).map_err(|error| error.to_string())?;
        let status = result_json
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| "run result without a status".to_string())?
            .to_string();
        let occurrence_id = occurrence.map(|occurrence| occurrence.invocation.occurrence.clone());
        let record = RunRecord {
            started_unix: started,
            finished_unix: finished.max(started),
            program: program.to_string(),
            declaration_digest: digest.clone(),
            artifact_sha256: outcome
                .activation
                .as_ref()
                .map(|report| report.artifact_sha256.clone())
                .unwrap_or(entry_sha256),
            input_digest: input_digest()?,
            status: status.clone(),
            message: outcome.result.error.as_deref().map(bounded_message).or_else(|| tracker_message.clone()),
            cpu_seconds: outcome
                .result
                .trusted_observations
                .as_ref()
                .map(|observations| observations.cpu_seconds)
                .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
                .unwrap_or(0.0),
            peak_rss: outcome
                .result
                .trusted_observations
                .as_ref()
                .map(|observations| observations.peak_aggregate_rss_bytes)
                .unwrap_or(0),
            occurrence: occurrence_id.clone(),
            trigger: trigger.name().to_string(),
        };
        self.state
            .record_run(xite, &record)
            .map_err(|error| format!("EVX state: {error}"))?;
        app.log(
            "INFO",
            format!(
                "EVX: ran {xite} program {program} under {} ({}{}): {status}{}",
                authority.name(),
                trigger.name(),
                occurrence_id.as_deref().map(|id| format!(" {id}")).unwrap_or_default(),
                outcome.result.error.as_deref().map(|error| format!(" ({error})")).unwrap_or_default()
            ),
        )
        .await;
        // Persistence failures deny admission before the guest starts.
        let checkpoint_error = checkpoint_result.err();
        let mut payload = result_json;
        if let Some(object) = payload.as_object_mut() {
            if let Some(message) = tracker_message { object.insert("tracker_refresh".into(), json!(message)); }
            object.insert("activation".into(), serde_json::to_value(&outcome.activation).unwrap_or(Value::Null));
            object.insert("run".into(), run_json(&record));
            object.insert("authority".into(), json!(authority.name()));
            object.insert("trigger".into(), json!(trigger.name()));
            object.insert("occurrence".into(), json!(occurrence_id));
            object.insert("checkpoint_error".into(), json!(checkpoint_error));
        }
        Ok(Executed {
            payload,
            status: outcome.result.status,
            value: outcome.result.value,
            error: outcome.result.error,
            elapsed_ms,
            effect_outcome_unknown: outcome.result.effect_outcome_unknown,
            host_cancellation: outcome.result.host_cancellation,
        })
    }

    /// Complete a job occurrence after [`EvxService::execute_inner`]
    /// returned, with the run's result or with the refusal. The committed
    /// response is a float-free summary (status, value, error, elapsed
    /// milliseconds, occurrence) rather than the raw `RunResult`, whose
    /// float fields canonical JSON refuses; the full result is in the run
    /// record. A success moves `next_due` to the slot's end; a task failure
    /// counts and backs off (`max(next slot, now + min(2^failures * 30 s,
    /// 6 h))`). A proven plugin-policy cancellation closes the occurrence
    /// without changing prior failure backoff or refunding its reservation.
    /// Unknown effects and quarantine always pause the job for
    /// reconciliation, since running again could repeat an effect
    /// whose outcome nobody knows. A finish the state refuses (a grant
    /// revoked mid-run fences the commit) is logged, never swallowed: the
    /// reservation stays visible to recovery and the slot stays claimed.
    async fn finish_job_run(
        &self,
        app: &AppState,
        occurrence: &Occurrence,
        executed: &Result<Executed, String>,
        now: u64,
        plugin_interrupted: bool,
    ) {
        let id = occurrence.invocation.occurrence.as_str();
        let (summary, failed, reconcile) = match executed {
            Ok(executed) => {
                let mut summary = json!({
                    "status": status_name(executed.status),
                    "value": executed.value,
                    "error": executed.error,
                    "elapsed_ms": executed.elapsed_ms,
                    "occurrence": id,
                });
                if executed.effect_outcome_unknown {
                    summary["effect_outcome_unknown"] = json!(true);
                }
                let reconcile = executed.effect_outcome_unknown
                    || matches!(executed.status, Status::EffectUnknown | Status::Quarantined);
                (summary, executed.status != Status::Ok || reconcile, reconcile)
            },
            Err(refusal) => {
                // An error in post-run bookkeeping cannot prove that the
                // guest had no effects. A failed phase read is uncertain too.
                let started = self.state.incomplete_occurrences(Some(&occurrence.row.xite))
                    .map(|rows| rows.iter().any(|row| row.occurrence == id && row.execution_started))
                    .unwrap_or(true);
                (
                    json!({
                        "status": status_name(if started { Status::EffectUnknown } else { Status::Denied }),
                        "value": null,
                        "error": bounded_message(refusal),
                        "elapsed_ms": 0,
                        "occurrence": id,
                    }),
                    true,
                    started,
                )
            },
        };
        let cancelled_by_host = matches!(executed, Ok(result)
            if matches!(result.status, Status::Denied | Status::Error)
                && result.host_cancellation == Some(evx_api::HostCancellation::AuthorityChanged));
        if plugin_interrupted && !reconcile && (summary["status"] == "denied" || cancelled_by_host) {
            // A host stop is not a task failure. Abandon keeps this slot and
            // spent budgets reserved and preserves any earlier real failure
            // backoff. Re-enabling may admit the next eligible occurrence.
            if let Err(error) = self.state.abandon(&occurrence.invocation, "plugin policy interrupted execution") {
                app.log("ERROR", format!("EVX: interrupted occurrence {id} of {} not abandoned: {error}", occurrence.row.xite)).await;
            }
            return;
        }
        let next_due = if failed {
            occurrence
                .slot
                .end_unix
                .max(now.saturating_add(backoff(occurrence.row.failures.saturating_add(1))))
        } else {
            occurrence.slot.end_unix
        };
        match self
            .state
            .finish_occurrence(&occurrence.invocation, &summary, Some(next_due), failed)
        {
            Ok(()) => {}
            // The grant was revoked (or revoked and given again) while the
            // occurrence ran: its generation fences the commit, and would
            // fence every later attempt too. The host closes its own
            // reservation without the fence instead, so it is neither left
            // open for every later start to trip over nor counted against
            // the retained rows forever.
            Err(evx_state::Error::Denied(denied)) => {
                let message = format!("{ABANDONED_REVOKED} ({denied})");
                let closed = if reconcile {
                    self.state.abandon_uncertain(&occurrence.invocation, &bounded_message(&message))
                } else {
                    self.state.abandon(&occurrence.invocation, &bounded_message(&message))
                };
                match closed {
                    Ok(()) => {
                        app.log("WARN", format!("EVX: occurrence {id} of {} abandoned: {message}", occurrence.row.xite)).await;
                    }
                    Err(error) => {
                        app.log("ERROR", format!("EVX: occurrence {id} of {} not abandoned: {error}", occurrence.row.xite)).await;
                    }
                }
            }
            Err(error) => {
                app.log("ERROR", format!("EVX: occurrence {id} of {} not finished: {error}", occurrence.row.xite)).await;
            }
        }
        if reconcile {
            // Both completion paths persist the pause in the same transaction
            // as the response. A crash cannot leave a completed unknown effect
            // eligible for the next slot before the pause reaches disk.
            app.log("WARN", format!(
                "EVX: job {} of {} requires reconciliation: occurrence {id} ended with an unknown effect",
                occurrence.row.job, occurrence.row.xite
            )).await;
        }
    }

    /// Whether `xite`'s run lock is free right now: the scheduler's
    /// admission check, advisory only, since the run takes the lock itself.
    pub(crate) async fn run_lock_free(&self, xite: &str) -> bool {
        let lock = self.run_locks.lock().await.get(xite).cloned();
        lock.is_none_or(|lock| lock.try_lock_owned().is_ok())
    }

    /// How many times `xite` has been revoked since the service started.
    fn revocations_of(&self, xite: &str) -> u64 {
        self.revocations
            .lock()
            .ok()
            .and_then(|revocations| revocations.get(xite).copied())
            .unwrap_or(0)
    }

    /// Caller holds `policy_lock`, so a registering broker cannot miss the
    /// durable change or overwrite it with an earlier limits snapshot.
    fn refresh_running_policy(&self, xite: &str) -> Result<(), String> {
        let stored = self.state.xite_grant(xite).map_err(|error| format!("EVX state: {error}"))?;
        let running = self.running.lock().map_err(|_| "EVX running state unavailable")?
            .get(xite).cloned();
        if let Some(broker) = running {
            let active = broker.grant();
            match stored {
                Some((grant, generations)) if grant.enabled
                    && active.generation == generations.generation
                    && active.capabilities.is_subset(&grant.capabilities)
                    && active.runtime_profiles.is_subset(&grant.runtime_profiles) => {
                        let limits = approved_limits(&grant.limits, &active.capabilities)?;
                        broker.set_limits(limits).map_err(|error| format!("EVX broker: {error}"))?;
                    }
                _ => broker.revoke(),
            }
        }
        Ok(())
    }

    /// Whether the authority a run was admitted under still stands. Called
    /// in the blocking run once its broker is in `running`, so that from
    /// here on a revocation reaches the run through the broker; a
    /// revocation that landed before this point is visible in two places,
    /// and either one disqualifies the run: the durable grant (disabled, or
    /// at a newer generation than the one admitted) and the service's
    /// revocation count for the xite, which also covers a token run on a
    /// xite that never had a grant row for `revoke_xite` to mark. A
    /// scheduled run is fenced exactly like a grant run: it has no token
    /// to fall back on.
    fn authority_stands(&self, xite: &str, admitted: &Admitted) -> Result<Option<(XiteGrant, Generations)>, String> {
        if self.revocations_of(xite) != admitted.revocations {
            return Err("execution grant revoked".into());
        }
        let stored = self
            .state
            .xite_grant(xite)
            .map_err(|error| format!("EVX state: {error}"))?;
        match (admitted.authority, &stored) {
            (Authority::Grant | Authority::Scheduled, Some((grant, generations))) => {
                let now = now_unix()?;
                let live = grant.enabled && grant.expires_unix.is_none_or(|at| now < at);
                if !live || generations.generation != admitted.generation {
                    return Err("execution grant revoked".into());
                }
            }
            (Authority::Grant | Authority::Scheduled, None) => return Err("execution grant revoked".into()),
            (Authority::Once, Some((_, generations))) if generations.generation != admitted.generation => {
                return Err("execution grant revoked".into());
            }
            (Authority::Once, _) => {}
        }
        Ok(stored)
    }

    /// The blocking half of [`EvxService::execute`]: the loader with the
    /// persisted floor, a broker on the xite's private workspace, the run,
    /// and the floor persisted again if it moved. Runs on a blocking thread
    /// because the supervisor spawns and waits on processes.
    ///
    /// The broker is registered in `running` before anything that depends
    /// on the grant, and the authority is re-derived right after: a
    /// revocation ordered before the registration is seen by the re-check,
    /// one ordered after it finds the broker and revokes it, so no window
    /// is left in which a run proceeds under a grant that is already gone.
    fn run_blocking(
        &self,
        xite: &str,
        content: Value,
        bound: BoundProgram,
        files: BTreeMap<String, Vec<u8>>,
        policy: BlockingPolicy<'_>,
    ) -> Result<(ActivationOutcome, Result<(), String>), String> {
        let BlockingPolicy { terminal, admitted, invocation, plugin_changes, plugin_interrupted } = policy;
        #[cfg(mobile_evx)]
        let _interpreter = self.interpreter.try_lock().map_err(|_| "mobile EVX is busy")?;
        let checkpoints = self.root.join("checkpoints");
        let floor = checkpoint::load(&checkpoints, xite)?;
        let loader_grant = evx_activation::XiteGrant::for_root_address(
            xite.to_string(),
            xite.to_string(),
            admitted.capabilities.clone(),
            admitted.profiles.clone(),
        )
        .and_then(|grant| grant.with_generation(admitted.generation))
        .map_err(|error| format!("activation grant: {error}"))?;
        let mut loader = ActivationLoader::with_checkpoint(loader_grant, floor.clone());
        let broker_grant = Grant {
            xite: xite.to_string(),
            enabled: true,
            generation: admitted.generation,
            capabilities: admitted.capabilities.clone(),
            publisher: Some(xite.to_string()),
            publisher_public_key: None,
            runtime_profiles: admitted.profiles.clone(),
        };
        let (broker, config) = self.prepare_backend(xite, broker_grant, admitted.limits.clone(), true)?
            .ok_or("execution workspace unavailable")?;
        #[cfg(not(mobile_evx))]
        if terminal.as_ref().is_some_and(|session| session.resource_limits.is_some()) {
            broker.cap_at_initial_limits();
        }
        let _policy = self.policy_lock.lock().map_err(|_| "EVX policy unavailable")?;
        {
            let mut running = self.running.lock().map_err(|_| "EVX running state unavailable")?;
            if running.contains_key(xite) {
                return Err("EVX execution is busy".into());
            }
            running.insert(xite.to_string(), Arc::clone(&broker));
        }
        let _registered = RunningRegistration { service: self, xite, broker: Some(&broker) };
        // A revocation that landed between the check in `execute` and the
        // registration above disables the broker's grant here, and the
        // activation's binding check below then denies the run before any
        // worker is spawned; the denial is recorded like any other.
        if self.scheduler.stopped() || plugin_changes.has_changed().unwrap_or(true) {
            plugin_interrupted.store(true, Ordering::Release);
            broker.revoke();
        } else if self.authority_stands(xite, &admitted).is_err() {
            broker.revoke();
        } else if !matches!(admitted.authority, Authority::Once) {
            self.refresh_running_policy(xite)?;
        }
        drop(_policy);
        let mut read = |path: &str| -> Result<Vec<u8>, AuthenticationError> {
            files
                .get(path)
                .cloned()
                .ok_or_else(|| AuthenticationError::new("file unavailable"))
        };
        let mut persisted = Ok(());
        let mut persist = |candidate: &evx_activation::ActivationCheckpoint| {
            // A toggle while queued, capturing or compiling invalidates this
            // admission, even if the scheduler already examined its running
            // brokers before this one registered. A fresh request can retry.
            if self.scheduler.stopped() || plugin_changes.has_changed().unwrap_or(true) {
                plugin_interrupted.store(true, Ordering::Release);
                return Err(AuthenticationError::new("plugin configuration changed before admission"));
            }
            #[cfg(mobile_evx)]
            if !self.mobile.valid(admitted.epoch) {
                plugin_interrupted.store(true, Ordering::Release);
                return Err(AuthenticationError::new("mobile execution expired before admission"));
            }
            let _source = self.source_lock.lock().map_err(|_| AuthenticationError::new("EVX source policy unavailable"))?;
            self.check_source_admission(xite, &bound.program, admitted.source_proof.as_deref())
                .map_err(AuthenticationError::new)?;
            // A concurrent inspection may have enrolled the publisher
            // while a previous classical activation waited or compiled.
            self.check_publisher(xite, &content).map_err(AuthenticationError::new)?;
            persisted = checkpoint::admit(&checkpoints, xite, &floor, candidate);
            persisted.clone().map_err(AuthenticationError::new)?;
            if let Some(invocation) = invocation {
                self.state.mark_execution_started(invocation)
                    .map_err(|error| AuthenticationError::new(format!("execution admission not persisted: {error}")))?;
            }
            Ok(())
        };
        #[cfg(not(mobile_evx))]
        let options = match terminal {
            Some(session) => session.options(&broker, &bound, &files),
            None => RunOptions { accepts_tracker_refresh: true, ..RunOptions::default() },
        };
        #[cfg(not(mobile_evx))]
        let outcome = run_content_activation_with_admission(
            &config,
            &mut loader,
            &content,
            &bound,
            &mut read,
            &broker,
            options,
            &mut persist,
        );
        #[cfg(mobile_evx)]
        let outcome = {
            let interactive = terminal.is_some();
            let options = terminal.map(|session| session.options(&broker));
            crate::mobile_host::activate(
                &config, &mut loader, &content, &bound, &mut read, &broker, options, &mut persist,
                || self.scheduler.stopped() || plugin_changes.has_changed().unwrap_or(true)
                    || !self.mobile.valid(admitted.epoch)
                    || (interactive && !self.mobile.foreground()),
            )
        };
        #[cfg(test)]
        if let Some(hook) = self.before_run_classification.lock().unwrap().take() {
            hook(&broker, &outcome.result);
        }
        // Only the supervisor's exact cancellation branch supplies this
        // cause. Reading a revoked broker after an unrelated refusal would
        // confuse a later policy change with the cause of that refusal.
        if outcome.result.host_cancellation == Some(evx_api::HostCancellation::AuthorityChanged)
            && (self.scheduler.stopped() || plugin_changes.has_changed().unwrap_or(true))
            && self.authority_stands(xite, &admitted).is_ok()
        {
            plugin_interrupted.store(true, Ordering::Release);
        }
        Ok((outcome, persisted))
    }
}

/// Remove only this operation's broker, including on an early error or panic.
struct RunningRegistration<'a> {
    service: &'a EvxService,
    xite: &'a str,
    broker: Option<&'a Arc<Broker>>,
}

impl Drop for RunningRegistration<'_> {
    fn drop(&mut self) {
        if let Some(broker) = self.broker {
            let mut running = self.service.running.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if running.get(self.xite).is_some_and(|current| Arc::ptr_eq(current, broker)) {
                running.remove(self.xite);
            }
        }
    }
}

/// Resolve the worker binary the way the `evx-host` CLI does:
/// [`WORKER_BINARY`] beside the running executable, or `EVX_WORKER` when
/// set on Unix. Windows never honours the override: the worker there is
/// trusted exactly as far as the node executable beside it, and tests pin
/// one through `EvxPlugin::with_worker`. A path that is not a regular file
/// is `None`, which [`EvxService::execution`] reports as an unsupported
/// host rather than failing at the first run.
pub fn default_worker_binary() -> Option<PathBuf> {
    let path = match std::env::var_os("EVX_WORKER") {
        Some(path) if !cfg!(windows) => PathBuf::from(path),
        _ => std::env::current_exe().ok()?.with_file_name(WORKER_BINARY),
    };
    path.is_file().then_some(path)
}

/// The request a job occurrence is reserved with: exactly the four fields
/// [`DurableState::claim_occurrence`] requires, so the scheduler's claim and
/// a manual run's claim of the same slot digest identically.
pub(crate) fn occurrence_request(row: &JobRow, slot: &Slot) -> Value {
    json!({
        "job": row.job,
        "slot": slot.index,
        "program": row.program,
        "declaration_digest": row.declaration_digest,
    })
}

/// Whether `rows` already hold the registration `specs` under `digest`:
/// the same jobs with the same programs, schedules and concurrency.
fn registered_as(rows: &[JobRow], digest: &str, specs: &[JobSpec]) -> bool {
    rows.len() == specs.len()
        && specs.iter().all(|spec| {
            rows.iter().any(|row| {
                row.job == spec.job
                    && row.program == spec.program
                    && row.max_concurrency == spec.max_concurrency
                    && row.declaration_digest == digest
                    && serde_json::to_value(&spec.schedule).is_ok_and(|schedule| schedule == row.schedule)
            })
        })
}

/// Identifier check for an address used as a grant key and a path
/// component. A bech32 address passes; anything with a separator does not.
fn xite_id(xite: &str) -> Result<(), String> {
    evx_api::validate_identifier(xite).map_err(|denied| format!("invalid xite: {denied}"))
}

fn job_id(job: &str) -> Result<(), String> {
    evx_api::validate_identifier(job).map_err(|denied| format!("invalid job: {denied}"))
}

fn usable_program<'a>(inspection: &'a Inspection, program: &str) -> Result<&'a evx_declaration::Program, String> {
    if !inspection.bound.contains_key(program) {
        return Err(format!("program {program} is not usable in the current declaration"));
    }
    inspection
        .declaration
        .programs
        .get(program)
        .ok_or_else(|| format!("program {program} is not usable in the current declaration"))
}

/// Current Unix seconds; a clock before the epoch fails closed, as the
/// durable state's own clock does.
pub(crate) fn now_unix() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| "clock before the Unix epoch".to_string())
}

/// The digest of the canonical input a run-once program receives: there is
/// none, so it is the digest of canonical JSON `null`.
fn input_digest() -> Result<String, String> {
    let canonical = evx_state::canonical(&Value::Null).map_err(|error| error.to_string())?;
    Ok(evx_state::digest(&canonical))
}

/// A run message cut to what the state stores, on a character boundary.
pub(crate) fn bounded_message(message: &str) -> String {
    let mut out = String::new();
    for c in message.chars() {
        if out.len() + c.len_utf8() > MAX_MESSAGE {
            break;
        }
        out.push(c);
    }
    out
}

/// The wire spelling of a run status (`snake_case`), as the run record
/// stores it and the occurrence summary commits it.
pub(crate) fn status_name(status: Status) -> &'static str {
    match status {
        Status::Ok => "ok",
        Status::Error => "error",
        Status::Denied => "denied",
        Status::Timeout => "timeout",
        Status::ResourceLimit => "resource_limit",
        Status::EffectUnknown => "effect_unknown",
        Status::Quarantined => "quarantined",
    }
}

fn short(digest: &str) -> &str {
    digest.get(..16).unwrap_or(digest)
}

fn pinned(file: &evx_activation::PinnedFile) -> Value {
    json!({ "path": file.path, "size": file.size, "sha512": file.sha512 })
}

fn capability_names(capabilities: &BTreeSet<Capability>) -> Vec<&'static str> {
    capabilities.iter().map(|capability| capability.name()).collect()
}

fn limits_json(limits: Option<&Limits>) -> Value {
    limits
        .and_then(|limits| serde_json::to_value(limits).ok())
        .unwrap_or(Value::Null)
}

fn generations_json(generations: &Generations) -> Value {
    json!({
        "generation": generations.generation,
        "limits_generation": generations.limits_generation,
        "schema_generation": generations.schema_generation,
    })
}

/// Reapproving tracker access does not reset the operator's resource
/// choices. Fresh consent and an explicitly supplied limit retain their
/// ordinary grant behavior.
fn retained_tracker_limits<'a>(
    current: Option<&'a XiteGrant>, requested: &BTreeSet<Capability>, now: u64,
) -> Option<&'a Limits> {
    let grant = current?;
    let live = grant.enabled && grant.expires_unix.is_none_or(|expires| expires > now);
    let reapproving = grant.capabilities.contains(&Capability::TrackersRefresh)
        && requested.contains(&Capability::TrackersRefresh);
    (live && reapproving).then_some(&grant.limits)
}

fn tracker_signer_for(capabilities: &BTreeSet<Capability>, inspection: &Inspection) -> Result<Option<String>, String> {
    if capabilities.contains(&Capability::TrackersRefresh) {
        inspection.tracker_signer.clone().map(Some)
            .ok_or_else(|| "link and select a signing identity for tracker updates".into())
    } else {
        Ok(None)
    }
}

/// Bind the approved effects to the one-use token. A page cannot turn on a
/// snapshot after approval, and an old offline token cannot authorize egress.
/// The declaration covers destinations. The review digest also covers file
/// replacements at the same signed path, even without a source recipe.
#[cfg(mobile_evx)]
fn mobile_once_binding(
    binding: String,
    review_digest: &str,
    capabilities: &BTreeSet<Capability>,
    network: bool,
    persistent: bool,
) -> Result<String, String> {
    if network != capabilities.iter().any(|cap| cap.is_network()) {
        return Err("Review the network destinations and allow this session once".into());
    }
    if persistent && !capabilities.contains(&Capability::TerminalStorage) {
        return Err("This program does not declare terminal storage".into());
    }
    if !network && !persistent {
        return Ok(binding);
    }
    let mut hash = Sha256::new();
    hash.update(b"evx-mobile-interactive-v1");
    hash.update(review_digest.as_bytes());
    hash.update([u8::from(network), u8::from(persistent)]);
    hash.update(binding.as_bytes());
    Ok(hex::encode(hash.finalize()))
}

fn token_binding(digest: &str, tracker: Option<(&str, &BTreeSet<String>)>, selected: Option<&Limits>) -> String {
    // Interactive programs cannot request tracker capabilities. Bind the
    // exact one-time budget so its token cannot authorize a larger run.
    if let Some(limits) = selected {
        let mut hash = Sha256::new();
        hash.update(b"evx-terminal-limits-v1");
        hash.update(digest.as_bytes());
        hash.update(serde_json::to_vec(limits).expect("validated EVX limits"));
        return hex::encode(hash.finalize());
    }
    let Some((signer, urls)) = tracker else { return digest.to_owned() };
    // A sorted, length-delimited scope binds exact canonical destinations
    // independent of source order and never matches a legacy tracker token.
    let mut hash = Sha256::new();
    hash.update(b"evx-trackers-v2");
    for part in [digest, signer].into_iter().chain(urls.iter().map(String::as_str)) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hex::encode(hash.finalize())
}

/// The stored grant for status views. `covers` is whether it covers the
/// declaration inspected alongside it, when one was.
fn grant_json(grant: &XiteGrant, generations: &Generations, now: u64, covers: Option<bool>) -> Value {
    json!({
        "xite": grant.xite,
        "publisher": grant.publisher,
        "tracker_signer": grant.tracker_signer,
        "tracker_urls": grant.tracker_urls,
        "enabled": grant.enabled,
        "expired": grant.expires_unix.is_some_and(|at| now >= at),
        "generation": generations.generation,
        "limits_generation": generations.limits_generation,
        "capabilities": capability_names(&grant.capabilities),
        "runtime_profiles": grant.runtime_profiles,
        "limits": limits_json(Some(&grant.limits)),
        "allow_run_once": grant.allow_run_once,
        "allow_background": grant.allow_background,
        "created_unix": grant.created_unix,
        "expires_unix": grant.expires_unix,
        "label": grant.label,
        "covers_declaration": covers,
    })
}

pub(crate) fn run_json(run: &RunRecord) -> Value {
    serde_json::to_value(run).unwrap_or(Value::Null)
}

fn host_json(execution: Result<(), String>, caps: &BTreeSet<Capability>) -> Value {
    json!({
        "execution": execution.is_ok(),
        "mobile_interpreter": cfg!(mobile_evx),
        "terminal_options": true,
        "mobile_interactive": cfg!(mobile_evx),
        "terminal_resources": !cfg!(mobile_evx),
        "reason": execution.err(),
        "ceiling": limits_json(Some(&ceiling(caps))),
        "background": {
            "runs_per_day": BACKGROUND_RUNS_PER_DAY,
            "workers": BACKGROUND_WORKERS,
        },
    })
}

#[cfg(all(test, not(mobile_evx)))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn limits_change_does_not_restore_a_concurrently_revoked_grant() {
        let (service, app, row) = service_with_job().await;
        let xite = row.xite.clone();
        let durable = DurableState::open(service.state_path()).unwrap();
        *service.before_limits_write.lock().unwrap() = Some(Box::new(move || {
            durable.revoke_xite(&xite).unwrap();
        }));
        let mut limits = Limits::default();
        limits.storage_bytes /= 2;
        service.set_limits(&app, &row.xite, &limits).await.unwrap();
        let (stored, _) = service.state.xite_grant(&row.xite).unwrap().unwrap();
        assert!(!stored.enabled, "a limits-only update restored revoked execution authority");
        assert_eq!(stored.limits, limits);
    }

    #[tokio::test]
    async fn replacing_consent_stops_a_registered_broker_with_old_authority() {
        let app = AppState::new("test");
        let service = Arc::new(EvxService::for_node(&app, None).unwrap());
        let key = epix_crypt::new_seed();
        let xite = epix_crypt::privatekey_to_address(&key).unwrap();
        let served = service.root().join("fixture");
        std::fs::create_dir_all(&served).unwrap();
        let storage = epix_xite::XiteStorage::new(&served);
        let wasm = evx_runtime::text_to_binary(
            "(module (memory (export \"memory\") 1) (func (export \"run\") (result i32) i32.const 42))"
        ).unwrap();
        storage.write("main.wasm", &wasm).unwrap();
        let mut content = json!({
            "address": xite, "modified": 1_700_000_000,
            "files": { "main.wasm": { "size": wasm.len(), "sha512": epix_xite::XiteStorage::hash_bytes(&wasm) } },
            "evx": { "version": 1, "programs": { "calc": {
                "runtime_profile": RUNTIME_PROFILE, "entry": "main.wasm", "allow_run_once": true,
                "capabilities": [{ "api": "workspace.write" }]
            } } }
        });
        epix_content::sign(&mut content, &key).unwrap();
        storage.write("content.json", epix_content::dumps_content(&content).as_bytes()).unwrap();
        app.add_xite(&xite, epix_ui::XiteEntry { storage: storage.clone(), content: Some(content.clone()) }).await;
        let first = service.inspect(&app, &xite).await.unwrap();
        let request = |inspection: &Inspection| GrantRequest {
            source_digest: None,
            xite: xite.clone(), declaration_digest: inspection.digest.clone(), mode: GrantMode::Enable,
            program: None, limits: None, label: None, shown: Some(Shown::of(inspection)),
        };
        service.grant(&app, request(&first)).await.unwrap();
        let (stored, generations) = service.state.xite_grant(&xite).unwrap().unwrap();
        let workspace = service.workspace_dir(&xite);
        std::fs::create_dir_all(&workspace).unwrap();
        let broker = Arc::new(Broker::new(&workspace, Grant {
            xite: xite.clone(), enabled: true, generation: generations.generation,
            capabilities: stored.capabilities, publisher: Some(xite.clone()),
            publisher_public_key: None, runtime_profiles: stored.runtime_profiles,
        }, stored.limits).unwrap());
        service.running.lock().unwrap().insert(xite.clone(), broker.clone());
        content["modified"] = json!(1_700_000_001);
        content["evx"]["programs"]["calc"]["capabilities"] = json!([]);
        epix_content::sign(&mut content, &key).unwrap();
        storage.write("content.json", epix_content::dumps_content(&content).as_bytes()).unwrap();
        let updated = service.inspect(&app, &xite).await.unwrap();
        service.grant(&app, request(&updated)).await.unwrap();
        assert!(!broker.grant().enabled, "old broker retained workspace.write after replacement consent removed it");
    }

    #[test]
    fn stored_pause_reasons_round_trip_and_unknown_text_is_not_a_reason() {
        for reason in [
            PauseReason::User,
            PauseReason::ReconcileRequired,
            PauseReason::DeclarationOutgrewGrant,
            PauseReason::ProgramUnsupported,
            PauseReason::SourceRequired,
            PauseReason::DeclarationUnavailable,
            PauseReason::ContentIncomplete,
        ] {
            assert_eq!(PauseReason::parse(reason.name()), Some(reason));
        }
        assert_eq!(PauseReason::parse("USER"), None);
        assert_eq!(PauseReason::parse(""), None);
        assert!(PauseReason::DeclarationOutgrewGrant.from_registration());
        assert!(PauseReason::ProgramUnsupported.from_registration());
        assert!(!PauseReason::User.from_registration());
        assert!(!PauseReason::ReconcileRequired.from_registration());
        assert!(PauseReason::DeclarationUnavailable.from_registration());
        assert!(PauseReason::ContentIncomplete.from_registration());
        assert!(PauseReason::DeclarationUnavailable.from_inspection());
        assert!(PauseReason::ContentIncomplete.from_inspection());
        assert!(!PauseReason::DeclarationOutgrewGrant.from_inspection());
        assert!(!PauseReason::User.from_inspection());
    }

    #[test]
    fn status_names_are_the_wire_spelling_of_every_status() {
        for status in [
            Status::Ok,
            Status::Error,
            Status::Denied,
            Status::Timeout,
            Status::ResourceLimit,
            Status::EffectUnknown,
            Status::Quarantined,
        ] {
            assert_eq!(json!(status_name(status)), serde_json::to_value(status).unwrap());
        }
    }

    /// A service over a throwaway root with one granted xite and one
    /// registered hourly job, for exercising the occurrence bookkeeping
    /// without a worker.
    async fn service_with_job() -> (Arc<EvxService>, Arc<AppState>, JobRow) {
        let app = AppState::new("test");
        let service = Arc::new(EvxService::for_node(&app, None).unwrap());
        let xite = "1EvxFinishTest";
        let grant = XiteGrant {
            xite: xite.into(),
            tracker_signer: None,
            network_digest: None,
            tracker_urls: None,
            publisher: xite.into(),
            enabled: true,
            capabilities: BTreeSet::new(),
            runtime_profiles: [RUNTIME_PROFILE.to_string()].into_iter().collect(),
            limits: Limits::default(),
            allow_run_once: true,
            allow_background: true,
            created_unix: 1_700_000_000,
            expires_unix: None,
            label: "test".into(),
        };
        service.state.set_xite_grant(&grant).unwrap();
        let spec = JobSpec {
            job: "sync".into(),
            program: "calc".into(),
            schedule: evx_declaration::Schedule::Interval {
                seconds: 3600,
                anchor: evx_declaration::Anchor::UnixEpoch,
                missed: evx_declaration::Missed::Skip,
            },
            max_concurrency: 1,
        };
        service.state.set_jobs(xite, &"a".repeat(64), &[spec], 1_700_000_000).unwrap();
        let row = service.state.jobs(xite).unwrap().remove(0);
        (service, app, row)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_recovery_request_keeps_the_xite_lock_and_revocation_prevents_resume() {
        let (service, app, row) = service_with_job().await;
        std::fs::create_dir_all(service.workspace_dir(&row.xite)).unwrap();
        service.state.set_job_paused(&row.xite, &row.job, Some("reconcile_required")).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *service.before_recovery.lock().unwrap() = Some(Box::new(move |_| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        }));
        let s = service.clone();
        let a = app.clone();
        let xite = row.xite.clone();
        let job = row.job.clone();
        let task = tokio::spawn(async move { s.job_resume(&a, &xite, &job).await });
        entered_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!service.run_lock_free(&row.xite).await, "aborting the request released a live recovery lease");
        service.revoke(&app, &row.xite).await.unwrap();
        release_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !service.run_lock_free(&row.xite).await {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        assert!(service.running.lock().unwrap().is_empty());
        assert_eq!(service.state.jobs(&row.xite).unwrap()[0].paused_reason.as_deref(), Some("reconcile_required"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recovery_observes_policy_limits_and_replacement_consent() {
        let (service, app, row) = service_with_job().await;
        std::fs::create_dir_all(service.workspace_dir(&row.xite)).unwrap();
        service.state.set_job_paused(&row.xite, &row.job, Some("user")).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *service.before_recovery.lock().unwrap() = Some(Box::new(move |_| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        }));
        let s = service.clone();
        let a = app.clone();
        let xite = row.xite.clone();
        let job = row.job.clone();
        let task = tokio::spawn(async move { s.job_resume(&a, &xite, &job).await });
        entered_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let mut limits = Limits::default();
        limits.storage_bytes /= 2;
        service.set_limits(&app, &row.xite, &limits).await.unwrap();
        assert_eq!(service.running.lock().unwrap()[&row.xite].limits(), limits);
        // Replace consent under the same ordering lock used by the production
        // grant path. This advances authority without calling revoke().
        {
            let _policy = service.policy_lock.lock().unwrap();
            let (mut grant, _) = service.state.xite_grant(&row.xite).unwrap().unwrap();
            grant.capabilities.insert(Capability::WorkspaceRead);
            service.state.set_xite_grant(&grant).unwrap();
            service.refresh_running_policy(&row.xite).unwrap();
        }
        release_tx.send(()).unwrap();
        assert!(task.await.unwrap().is_err());
        assert!(service.running.lock().unwrap().is_empty());
        assert_eq!(service.state.jobs(&row.xite).unwrap()[0].paused_reason.as_deref(), Some("user"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_pause_wins_over_recovery_even_when_the_reason_is_unchanged() {
        for reason in ["user", "reconcile_required"] {
            let (service, app, row) = service_with_job().await;
            std::fs::create_dir_all(service.workspace_dir(&row.xite)).unwrap();
            service.state.set_job_paused(&row.xite, &row.job, Some(reason)).unwrap();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *service.before_recovery.lock().unwrap() = Some(Box::new(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            }));
            let s = service.clone();
            let a = app.clone();
            let xite = row.xite.clone();
            let job = row.job.clone();
            let task = tokio::spawn(async move { s.job_resume(&a, &xite, &job).await });
            entered_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            service.job_pause(&app, &row.xite, &row.job).await.unwrap();
            release_tx.send(()).unwrap();
            let result = task.await.unwrap();
            assert!(result.is_err(), "an earlier resume overrode a later pause: {result:?}");
            assert_eq!(service.state.jobs(&row.xite).unwrap()[0].paused_reason.as_deref(), Some(reason));
        }
    }

    fn claim(service: &EvxService, row: &JobRow, now: u64) -> Occurrence {
        let slot = DurableState::slot_at(&row.schedule, now).unwrap();
        let invocation = service
            .state
            .claim_occurrence(&row.xite, row, &slot, &occurrence_request(row, &slot), now)
            .unwrap();
        assert!(invocation.fresh);
        Occurrence { invocation, row: row.clone(), slot }
    }

    fn executed(status: Status) -> Executed {
        Executed {
            payload: Value::Null,
            status,
            value: (status == Status::Ok).then_some(42),
            error: (status != Status::Ok).then(|| "boom".to_string()),
            elapsed_ms: 12,
            effect_outcome_unknown: status == Status::EffectUnknown,
            host_cancellation: None,
        }
    }

    #[tokio::test]
    async fn a_plugin_change_after_an_independent_denial_is_not_its_cause() {
        let (service, _app, row) = service_with_job().await;
        let xite = epix_crypt::privatekey_to_address(&epix_crypt::private_to_wif(&[7; 32])).unwrap();
        let (mut grant, _) = service.state.xite_grant(&row.xite).unwrap().unwrap();
        grant.xite = xite.clone();
        grant.publisher = xite.clone();
        let generations = service.state.set_xite_grant(&grant).unwrap();
        let (changes, receiver) = tokio::sync::watch::channel(());
        *service.before_run_classification.lock().unwrap() = Some(Box::new(move |broker, result| {
            assert_eq!(result.status, Status::Denied);
            assert_eq!(result.error.as_deref(), Some("content.json is not an object"));
            // The unrelated refusal already exists. Only now does the host
            // stop the broker and publish the policy-change notification.
            broker.revoke();
            changes.send_replace(());
        }));
        let interrupted = AtomicBool::new(false);
        let admitted = Admitted {
            #[cfg(mobile_evx)] epoch: 0,
            source_proof: None,
            authority: Authority::Scheduled,
            generation: generations.generation,
            revocations: 0,
            capabilities: grant.capabilities,
            profiles: grant.runtime_profiles,
            limits: grant.limits,
        };
        let bound = BoundProgram {
            program: "calc".into(),
            entry: evx_activation::PinnedFile { path: "main.wasm".into(), size: 8, sha512: "a".repeat(64) },
            dependencies: vec![],
            total_bytes: 8,
        };
        let (outcome, _) = service.run_blocking(
            &xite, Value::Null, bound,
            BTreeMap::new(), BlockingPolicy { terminal: None, admitted, invocation: None, plugin_changes: &receiver, plugin_interrupted: &interrupted },
        ).unwrap();
        assert_eq!(outcome.result.status, Status::Denied);
        assert!(!interrupted.load(Ordering::Acquire), "a later policy stop must not replace the earlier refusal's cause");
    }

    #[tokio::test]
    async fn a_plugin_interruption_does_not_add_failure_backoff_or_reset_prior_failures() {
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        let first = claim(&service, &row, now);
        service.finish_job_run(&app, &first, &Ok(executed(Status::Error)), now, false).await;
        let row = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!(row.failures, 1);
        let occurrence = claim(&service, &row, first.slot.end_unix);
        app.set_plugin_enabled(PLUGIN_NAME, false).await;
        service.finish_job_run(&app, &occurrence, &Ok(executed(Status::Denied)), occurrence.slot.start_unix, true).await;
        let after = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!(after.failures, 1, "host interruption is not another task failure");
        assert_eq!(after.next_due_unix, row.next_due_unix, "host interruption must not add a backoff");
        assert_eq!(after.paused_reason, None);
        app.set_plugin_enabled(PLUGIN_NAME, true).await;
        assert_eq!(service.state.due_jobs(occurrence.slot.end_unix).unwrap().len(), 1);
        assert!(service.state.incomplete_occurrences(Some(&row.xite)).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_plugin_interruption_does_not_hide_task_errors_or_uncertain_effects() {
        for (status, unknown, reconcile) in [
            (Status::Error, false, false),
            (Status::Denied, true, true),
            (Status::Quarantined, false, true),
        ] {
            let (service, app, row) = service_with_job().await;
            let now = 1_700_000_000;
            let occurrence = claim(&service, &row, now);
            let mut outcome = executed(status);
            outcome.effect_outcome_unknown = unknown;
            if reconcile {
                outcome.host_cancellation = Some(evx_api::HostCancellation::AuthorityChanged);
            }
            service.finish_job_run(&app, &occurrence, &Ok(outcome), now, true).await;
            let after = service.state.jobs(&row.xite).unwrap().remove(0);
            assert_eq!(after.failures, 1);
            assert_eq!(after.paused_reason.as_deref(), reconcile.then_some("reconcile_required"));
            assert_eq!(service.state.snapshot(&row.xite).unwrap().invocations[0].response.as_ref().unwrap()["status"], status_name(status));
        }
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        let occurrence = claim(&service, &row, now);
        service.state.mark_execution_started(&occurrence.invocation).unwrap();
        service.finish_job_run(&app, &occurrence, &Err("post-run persistence failed".into()), now, true).await;
        assert_eq!(service.state.jobs(&row.xite).unwrap()[0].paused_reason.as_deref(), Some("reconcile_required"));
    }

    #[tokio::test]
    async fn an_active_guest_policy_cancellation_is_not_a_task_failure() {
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        let occurrence = claim(&service, &row, now);
        service.state.mark_execution_started(&occurrence.invocation).unwrap();
        let mut result = executed(Status::Error);
        result.host_cancellation = Some(evx_api::HostCancellation::AuthorityChanged);
        service.finish_job_run(&app, &occurrence, &Ok(result), now, true).await;
        let after = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!(after.failures, 0);
        assert_eq!(after.paused_reason, None);
        let snapshot = service.state.snapshot(&row.xite).unwrap();
        assert!(snapshot.invocations[0].execution_started);
        assert_eq!(snapshot.invocations[0].response.as_ref().unwrap()["status"], "abandoned");
    }

    #[tokio::test]
    async fn a_plugin_interruption_before_admission_closes_without_spending_a_second_reservation() {
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        let occurrence = claim(&service, &row, now);
        let before = service.state.snapshot(&row.xite).unwrap().grant.unwrap().used;
        service.finish_job_run(&app, &occurrence, &Err("EVX plugin is disabled".into()), now, true).await;
        let snapshot = service.state.snapshot(&row.xite).unwrap();
        assert_eq!(snapshot.grant.unwrap().used, before);
        assert_eq!(snapshot.invocations[0].response.as_ref().unwrap()["status"], "abandoned");
        assert!(!snapshot.invocations[0].execution_started);
        assert_eq!(service.state.jobs(&row.xite).unwrap()[0].failures, 0);
        let retry = service.state.claim_occurrence(&row.xite, &row, &occurrence.slot, &occurrence_request(&row, &occurrence.slot), now).unwrap();
        assert!(!retry.fresh);
        assert!(retry.completed);
    }

    #[tokio::test]
    async fn quarantined_completion_pauses_the_job_even_when_status_masks_uncertain_effects() {
        for revoked in [false, true] {
            let (service, app, row) = service_with_job().await;
            let now = 1_700_000_000;
            let occurrence = claim(&service, &row, now);
            if revoked {
                service.state.revoke_xite(&row.xite).unwrap();
            }
            service.finish_job_run(&app, &occurrence, &Ok(executed(Status::Quarantined)), now, false).await;
            let after = service.state.jobs(&row.xite).unwrap().remove(0);
            assert_eq!(after.paused_reason.as_deref(), Some("reconcile_required"), "revoked={revoked}");
            assert_eq!(service.state.snapshot(&row.xite).unwrap().invocations[0].response.as_ref().unwrap()["status"],
                if revoked { "effect_unknown" } else { "quarantined" });
        }
    }

    #[tokio::test]
    async fn an_unknown_effect_flag_is_preserved_even_with_a_different_status() {
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        let occurrence = claim(&service, &row, now);
        let mut result = executed(Status::Error);
        result.effect_outcome_unknown = true;
        service.finish_job_run(&app, &occurrence, &Ok(result), now, false).await;
        let stored = service.state.snapshot(&row.xite).unwrap().invocations.remove(0);
        assert_eq!(stored.response.unwrap()["effect_outcome_unknown"], true);
        assert_eq!(service.state.jobs(&row.xite).unwrap()[0].paused_reason.as_deref(), Some("reconcile_required"));
    }

    #[tokio::test]
    async fn an_internal_error_after_guest_admission_requires_reconciliation() {
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        let occurrence = claim(&service, &row, now);
        service.state.mark_execution_started(&occurrence.invocation).unwrap();
        service.finish_job_run(&app, &occurrence, &Err("history could not be persisted".into()), now, false).await;
        let stored = service.state.snapshot(&row.xite).unwrap().invocations.remove(0);
        assert_eq!(stored.response.unwrap()["status"], "effect_unknown");
        assert_eq!(service.state.jobs(&row.xite).unwrap()[0].paused_reason.as_deref(), Some("reconcile_required"));
    }

    #[tokio::test]
    async fn a_successful_occurrence_moves_the_job_to_the_next_slot_with_a_float_free_summary() {
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        let occurrence = claim(&service, &row, now);
        service.finish_job_run(&app, &occurrence, &Ok(executed(Status::Ok)), now + 5, false).await;
        let after = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!(after.failures, 0);
        assert_eq!(after.next_due_unix, Some(occurrence.slot.end_unix));
        assert_eq!(after.paused_reason, None);
        let stored = service.state.snapshot(&row.xite).unwrap().invocations.remove(0);
        assert_eq!(
            stored.response,
            Some(json!({ "status": "ok", "value": 42, "error": null, "elapsed_ms": 12, "occurrence": occurrence.invocation.occurrence }))
        );
    }

    #[tokio::test]
    async fn a_failed_or_refused_occurrence_counts_and_backs_off_and_an_unknown_effect_pauses() {
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        // Refused before any run: finished as denied with the refusal.
        let occurrence = claim(&service, &row, now);
        service.finish_job_run(&app, &occurrence, &Err("unsupported host".into()), now, false).await;
        let after = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!(after.failures, 1);
        assert_eq!(after.next_due_unix, Some(occurrence.slot.end_unix.max(now + backoff(1))));
        let stored = service.state.snapshot(&row.xite).unwrap().invocations.remove(0);
        assert_eq!(stored.response.as_ref().unwrap()["status"], "denied");
        assert_eq!(stored.response.as_ref().unwrap()["error"], "unsupported host");
        // The next slot fails for real: the backoff grows past the slot end
        // once it is longer than the period.
        let later = occurrence.slot.end_unix;
        let occurrence = claim(&service, &after, later);
        service.finish_job_run(&app, &occurrence, &Ok(executed(Status::Error)), later, false).await;
        let after = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!(after.failures, 2);
        assert_eq!(after.next_due_unix, Some(occurrence.slot.end_unix.max(later + backoff(2))));
        assert_eq!(after.paused_reason, None, "an error does not pause");
        // An unknown effect pauses the job until a person resumes it.
        let occurrence = claim(&service, &after, occurrence.slot.end_unix);
        service.finish_job_run(&app, &occurrence, &Ok(executed(Status::EffectUnknown)), occurrence.slot.start_unix, false).await;
        let after = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!(after.failures, 3);
        assert_eq!(after.paused_reason.as_deref(), Some(PauseReason::ReconcileRequired.name()));
        // Resuming clears it and a success resets the count.
        service.job_resume(&app, &row.xite, &row.job).await.unwrap();
        let occurrence = claim(&service, &after, occurrence.slot.end_unix);
        service.finish_job_run(&app, &occurrence, &Ok(executed(Status::Ok)), occurrence.slot.start_unix, false).await;
        let after = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!((after.failures, after.paused_reason), (0, None));
        assert_eq!(after.next_due_unix, Some(occurrence.slot.end_unix));
    }

    #[tokio::test]
    async fn a_finish_fenced_by_a_revocation_during_the_run_closes_the_reservation_as_abandoned() {
        let (service, app, row) = service_with_job().await;
        let now = 1_700_000_000;
        let occurrence = claim(&service, &row, now);
        // Revoked while the occurrence ran, then granted again: the
        // generation it was reserved under is gone for good.
        service.state.revoke_xite(&row.xite).unwrap();
        let (mut grant, _) = service.state.xite_grant(&row.xite).unwrap().unwrap();
        grant.enabled = true;
        service.state.set_xite_grant(&grant).unwrap();
        service.finish_job_run(&app, &occurrence, &Ok(executed(Status::Ok)), now + 5, false).await;
        assert!(service.state.incomplete_occurrences(None).unwrap().is_empty(), "the reservation is not left open");
        let stored = service.state.snapshot(&row.xite).unwrap().invocations.remove(0);
        let response = stored.response.unwrap();
        assert_eq!(response["status"], evx_state::ABANDONED);
        assert!(response["error"].as_str().unwrap().starts_with(ABANDONED_REVOKED), "{response}");
        // The job keeps its schedule: the slot current when it is next due
        // is claimed under the new generation.
        let after = service.state.jobs(&row.xite).unwrap().remove(0);
        assert_eq!(after.failures, row.failures);
        let next = claim(&service, &after, occurrence.slot.end_unix);
        assert!(next.invocation.fresh);
    }

    #[test]
    fn trigger_and_authority_names_are_identifiers() {
        for name in [
            Trigger::Once.name(),
            Trigger::Job.name(),
            Trigger::ManualJob.name(),
            Authority::Grant.name(),
            Authority::Once.name(),
            Authority::Scheduled.name(),
        ] {
            evx_api::validate_identifier(name).unwrap();
        }
    }
}
