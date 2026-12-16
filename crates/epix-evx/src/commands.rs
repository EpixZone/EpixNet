//! The `evx*` WebSocket commands: thin shells over [`EvxService`] that
//! decode parameters strictly and re-check the session before acting.
//!
//! Two kinds of command exist and the difference is enforced twice. The
//! inert ones (`evxInspect`, `evxStatus`, `evxRequest`) are answerable to
//! the bound xite's page and to the wrapper, and they act on the bound xite
//! only. The effectful ones (`evxGrant`, `evxRevoke`, `evxSetLimits`,
//! `evxRunOnce`, `evxJobPause`, `evxJobResume`, `evxRunJob`) are listed in
//! `epix_ui::command::EVX_WRAPPER_COMMANDS`, so
//! the dispatcher refuses them for every request that is not the wrapper's
//! own elevated-id command or the operator socket; each handler here
//! re-checks that the session is a wrapper or operator session, so a direct
//! call on a page session (a future dispatcher regression, a test that
//! bypasses dispatch) is refused too. Neither check replaces the other: the
//! dispatcher sees the request id, the handler sees the session.
//!
//! On a public gateway (`AppState::ui_restrict`) the inert commands answer
//! a visitor with no consent detail (the grant, each job and the scheduler
//! are reduced to their `enabled` bits and the run history is left out, as
//! the `/list` panel does there), and `evxRequest` is refused: no dialog is
//! shown to a visitor and none may enable execution. The operator socket
//! sees everything.
//!
//! Parameters are JSON objects decoded with `deny_unknown_fields`; `null`
//! stands for the empty object so a page that sends no parameters still
//! works, and an array or a bare string is refused.

use std::sync::Arc;

use async_trait::async_trait;
use epix_ui::{AppState, WsCommand, WsSession};
use evx_api::Limits;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::service::{EvxService, GrantRequest};
use crate::CAPABILITY_KEY;

/// The service, installed by `EvxPlugin::start`; absent on a node whose
/// state could not be opened, which every command reports rather than
/// pretending to have no grant.
fn service(state: &AppState) -> Result<Arc<EvxService>, String> {
    state
        .capability::<EvxService>(CAPABILITY_KEY)
        .ok_or_else(|| "EVX service unavailable on this node".to_string())
}

/// Decode `params` as `T`: an object, or `null` for `{}`.
fn object_params<T: DeserializeOwned>(params: &Value) -> Result<T, String> {
    let value = match params {
        Value::Null => json!({}),
        Value::Object(_) => params.clone(),
        _ => return Err("params must be a JSON object".into()),
    };
    serde_json::from_value(value).map_err(|error| format!("invalid params: {error}"))
}

/// The xite a command acts on. A page or wrapper session acts on its bound
/// xite only: an absent `xite` means it, a different one is refused. The
/// operator socket may name any xite, and must name one when unbound.
fn target_xite(session: &WsSession, requested: Option<&str>) -> Result<String, String> {
    match (session.xite.as_deref(), requested) {
        (Some(bound), None) => Ok(bound.to_string()),
        (Some(bound), Some(requested)) if requested == bound => Ok(bound.to_string()),
        (_, Some(requested)) if session.trusted => Ok(requested.to_string()),
        (Some(_), Some(_)) => Err("this connection is bound to another xite".into()),
        (None, _) => Err("no xite bound to this connection".into()),
    }
}

/// The session shape the effectful commands require, re-checked here
/// although the dispatcher already refused everything else: a wrapper
/// socket (one that presented the xite's `wrapper_key`) or the operator's.
fn require_wrapper_or_operator(session: &WsSession, cmd: &str) -> Result<(), String> {
    if session.wrapper || session.trusted {
        Ok(())
    } else {
        Err(format!("{cmd} requires the wrapper's EVX consent prompt"))
    }
}

/// Whether the session is a visitor of a public gateway (`ui_restrict`):
/// anyone may bind a socket to any xite the gateway serves, so the inert
/// commands tell such a session no more than the `/list` panel does there.
/// The operator socket is never a visitor.
async fn gateway_visitor(session: &WsSession) -> bool {
    !session.trusted && session.state.ui_restrict().await
}

/// The consent detail a gateway visitor does not get: the operator's grant
/// (label, limits, when it was given, its generations), the run history,
/// and the schedule's state (what is due when, why a job waits, how busy
/// the node is) are the operator's own. Only the enabled bits survive: the
/// grant as a bare `{"enabled": bool}`, which is what the `/list` panel's
/// rule leaves as well, each job as `{"job", "enabled"}` and the scheduler
/// as `{"enabled"}`; the other keys are removed rather than zeroed so that
/// nothing reads as a fact.
pub fn redact_for_gateway(mut payload: Value) -> Value {
    if let Some(object) = payload.as_object_mut() {
        let enabled = object
            .get("grant")
            .and_then(|grant| grant.get("enabled"))
            .and_then(Value::as_bool);
        object.insert(
            "grant".into(),
            enabled.map(|enabled| json!({ "enabled": enabled })).unwrap_or(Value::Null),
        );
        if let Some(effective) = object.get_mut("effective").and_then(Value::as_object_mut) {
            effective.remove("retains_tracker_limits");
        }
        if let Some(jobs) = object.get("jobs").and_then(Value::as_array) {
            let jobs: Vec<Value> = jobs
                .iter()
                .map(|job| json!({ "job": job.get("job").cloned().unwrap_or(Value::Null), "enabled": job.get("enabled").and_then(Value::as_bool) }))
                .collect();
            object.insert("jobs".into(), Value::Array(jobs));
        }
        if let Some(scheduler) = object.get("scheduler") {
            let enabled = scheduler.get("enabled").and_then(Value::as_bool);
            object.insert("scheduler".into(), json!({ "enabled": enabled }));
        }
        // The reasons are rebuilt from the facts that survive: whether a
        // grant exists is the `grant` key itself, and the host and the
        // plugin switch are the node's, not the consent's. Every reason
        // drawn from the grant record (revoked or expired, background or
        // run-once not allowed) is dropped, since the bare enabled bit is
        // all a visitor is told of it.
        if let Some(reasons) = object.get("reasons").and_then(Value::as_array) {
            let kept: Vec<Value> = reasons
                .iter()
                .filter(|reason| reason.as_str().is_some_and(|reason| GATEWAY_REASONS.contains(&reason)))
                .cloned()
                .collect();
            object.insert("reasons".into(), Value::Array(kept));
        }
        if let Some(programs) = object.get_mut("declaration")
            .and_then(|v| v.get_mut("programs")).and_then(Value::as_object_mut) {
            for program in programs.values_mut().filter_map(Value::as_object_mut) {
                program.remove("source");
            }
        }
        for key in ["active_limits", "require_verified_source", "source_digest", "generations", "runs", "run_count", "asked_unix", "tracker_signer"] {
            object.remove(key);
        }
    }
    payload
}

/// The status reasons a gateway visitor may see: none of them says
/// anything about the grant beyond whether one exists.
pub const GATEWAY_REASONS: [&str; 3] = ["no_grant", "unsupported_host", "plugin_disabled"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XiteParams {
    #[serde(default)]
    xite: Option<String>,
}

/// `evxInspect {xite?}`: the inert inspect payload for the bound xite.
pub struct EvxInspect;
#[async_trait]
impl WsCommand for EvxInspect {
    fn name(&self) -> &'static str {
        "evxInspect"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let params: XiteParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        let payload = service(&s.state)?.inspect_json(&s.state, &xite).await?;
        Ok(if gateway_visitor(s).await { redact_for_gateway(payload) } else { payload })
    }
}

/// `evxStatus {xite?}`: grant status, generations, recent runs, reasons.
pub struct EvxStatus;
#[async_trait]
impl WsCommand for EvxStatus {
    fn name(&self) -> &'static str {
        "evxStatus"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let params: XiteParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        let payload = service(&s.state)?.status(&s.state, &xite).await?;
        Ok(if gateway_visitor(s).await { redact_for_gateway(payload) } else { payload })
    }
}

async fn require_local_management(s: &WsSession, cmd: &str) -> Result<(), String> {
    require_wrapper_or_operator(s, cmd)?;
    if gateway_visitor(s).await {
        return Err(format!("{cmd} is unavailable to gateway visitors"));
    }
    Ok(())
}

/// Read only the signed source files belonging to this program.
pub struct EvxSource;
#[async_trait]
impl WsCommand for EvxSource {
    fn name(&self) -> &'static str { "evxSource" }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_local_management(s, self.name()).await?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            xite: Option<String>,
            program: String,
            fingerprint: Option<String>,
        }
        let params: Params = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        service(&s.state)?.read_source(&s.state, &xite, &params.program, params.fingerprint.as_deref()).await
    }
}

/// Private wrapper transport. A caller supplying an arbitrary existing
/// binary must never be able to present it as a trusted compilation.
pub struct EvxCheckBuild;
#[async_trait]
impl WsCommand for EvxCheckBuild {
    fn name(&self) -> &'static str { "evxCheckBuild" }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        require_local_management(s, self.name()).await?;
        if !s.wrapper || s.trusted {
            return Err("Only the local compiler wrapper can report a build".into());
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            xite: Option<String>,
            program: Option<String>,
            fingerprint: Option<String>,
            compiler_sha256: String,
            wasm_b64: String,
        }
        let params: Params = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        if params.compiler_sha256 != epix_ui::evx_compiler_hash() {
            return Err("The EVX compiler changed. Reload EpixNet.".into());
        }
        let target = match (params.program.as_deref(), params.fingerprint.as_deref()) {
            (None, None) => None,
            (Some(program), Some(key)) => Some((program, key)),
            _ => return Err("Expected both program and source fingerprint".into()),
        };
        const MAX_BYTES: usize = 512 * 1024;
        if params.wasm_b64.len() > MAX_BYTES.div_ceil(3) * 4 {
            return Err("Compiled Wasm exceeds 512 KiB".into());
        }
        let bytes = STANDARD.decode(params.wasm_b64).map_err(|_| "Invalid base64 Wasm")?;
        if bytes.len() > MAX_BYTES { return Err("Compiled Wasm exceeds 512 KiB".into()); }
        service(&s.state)?.check_build(&s.state, &xite, target, bytes).await
    }
}

/// Local per-Xite requirement. Only the wrapper's settings or the operator can change it.
pub struct EvxSetSourcePolicy;
#[async_trait]
impl WsCommand for EvxSetSourcePolicy {
    fn name(&self) -> &'static str { "evxSetSourcePolicy" }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_local_management(s, self.name()).await?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            xite: Option<String>,
            required: bool,
        }
        let params: Params = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        service(&s.state)?.set_source_policy(&s.state, &xite, params.required).await
    }
}

/// Node-wide activity is private to the local operator.
pub struct EvxActivity;
#[async_trait]
impl WsCommand for EvxActivity {
    fn name(&self) -> &'static str { "evxActivity" }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_local_management(s, self.name()).await?;
        let params: XiteParams = object_params(p)?;
        let xite = params.xite.as_deref().map(|xite| target_xite(s, Some(xite))).transpose()?;
        service(&s.state)?.activity(&s.state, xite.as_deref()).await
    }
}

/// Inspect the bound xite's private workspace without executing code or
/// giving a page access to sizes from another xite.
pub struct EvxWorkspaceUsage;
#[async_trait]
impl WsCommand for EvxWorkspaceUsage {
    fn name(&self) -> &'static str { "evxWorkspaceUsage" }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_local_management(s, self.name()).await?;
        let params: XiteParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        let service = service(&s.state)?;
        tokio::task::spawn_blocking(move || service.workspace_usage(&xite))
            .await.map_err(|error| format!("EVX workspace inspection failed: {error}"))?
    }
}

/// `evxRequest {xite?}`: the page asks for consent; the wrapper shows the
/// dialog from the returned payload. Grants nothing. On a public gateway no
/// dialog is ever shown and no visitor may enable execution, so the ask is
/// refused outright rather than recorded.
pub struct EvxRequest;
#[async_trait]
impl WsCommand for EvxRequest {
    fn name(&self) -> &'static str {
        "evxRequest"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        if gateway_visitor(s).await {
            return Err(format!("{} is disabled on this gateway", self.name()));
        }
        let params: XiteParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        service(&s.state)?.request(&s.state, &xite).await
    }
}

/// `evxGrant {xite, declaration_digest, mode, program?, limits?, label?}`.
pub struct EvxGrant;
#[async_trait]
impl WsCommand for EvxGrant {
    fn name(&self) -> &'static str {
        "evxGrant"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_wrapper_or_operator(s, self.name())?;
        let mut request: GrantRequest = object_params(p)?;
        request.xite = target_xite(s, Some(&request.xite))?;
        service(&s.state)?.grant(&s.state, request).await
    }
}

/// `evxRevoke {xite?}`.
pub struct EvxRevoke;
#[async_trait]
impl WsCommand for EvxRevoke {
    fn name(&self) -> &'static str {
        "evxRevoke"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_wrapper_or_operator(s, self.name())?;
        let params: XiteParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        service(&s.state)?.revoke(&s.state, &xite).await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetLimitsParams {
    #[serde(default)]
    xite: Option<String>,
    limits: Limits,
    expected_generation: Option<u64>,
    expected_limits_generation: Option<u64>,
}

/// `evxSetLimits {xite?, limits}`.
pub struct EvxSetLimits;
#[async_trait]
impl WsCommand for EvxSetLimits {
    fn name(&self) -> &'static str {
        "evxSetLimits"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_wrapper_or_operator(s, self.name())?;
        let params: SetLimitsParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        let expected = match (params.expected_generation, params.expected_limits_generation) {
            (None, None) => None,
            (Some(authority), Some(limits)) => Some((authority, limits)),
            _ => return Err("expected_generation and expected_limits_generation must be supplied together".into()),
        };
        service(&s.state)?.set_limits_if_current(&s.state, &xite, &params.limits, expected).await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunOnceParams {
    #[serde(default)]
    xite: Option<String>,
    program: String,
    #[serde(default)]
    token: Option<String>,
    source_digest: Option<String>,
    #[cfg(not(mobile_evx))]
    terminal_digest: Option<String>,
    #[cfg(not(mobile_evx))]
    terminal_options: Option<crate::terminal::TerminalOptions>,
}

/// `evxRunOnce {xite?, program, token?, terminal_digest?}`.
pub struct EvxRunOnce;
#[async_trait]
impl WsCommand for EvxRunOnce {
    fn name(&self) -> &'static str {
        "evxRunOnce"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_wrapper_or_operator(s, self.name())?;
        let params: RunOnceParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        #[cfg(not(mobile_evx))]
        if let Some(digest) = params.terminal_digest {
            require_local_management(s, self.name()).await?;
            let request = crate::terminal::TerminalRequest {
                xite,
                program: params.program,
                token: params.token,
                digest,
                source_digest: params.source_digest,
                options: params.terminal_options.unwrap_or_default(),
            };
            return service(&s.state)?.open_terminal(&s.state, s.id, request).await;
        }
        service(&s.state)?
            .run_once_reviewed(&s.state, &xite, &params.program, params.token.as_deref(), params.source_digest)
            .await
    }
}

/// Only the socket that opened the terminal may exchange bytes with it.
/// No page-level command can create a session or start a program.
pub struct EvxTerminal;
#[async_trait]
impl WsCommand for EvxTerminal {
    fn name(&self) -> &'static str { "evxTerminal" }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_local_management(s, self.name()).await?;
        #[cfg(mobile_evx)]
        {
            let _ = p;
            Err("interactive EVX requires a desktop worker".into())
        }
        #[cfg(not(mobile_evx))]
        {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Exchange {
                terminal: String,
                input: Option<String>,
                input_b64: Option<String>,
                #[serde(default)]
                stop: bool,
            }
            let params: Exchange = object_params(p)?;
            let xite = target_xite(s, None)?;
            service(&s.state)?.terminals.exchange(s.id, &xite, &params.terminal, params.input, params.input_b64, params.stop).await
        }
    }
}

/// Reattach a local wrapper to a running text terminal using its private ticket.
pub struct EvxResumeTerminal;
#[async_trait]
impl WsCommand for EvxResumeTerminal {
    fn name(&self) -> &'static str { "evxResumeTerminal" }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_local_management(s, self.name()).await?;
        #[cfg(mobile_evx)]
        {
            let _ = p;
            Ok(Value::Null)
        }
        #[cfg(not(mobile_evx))]
        {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Resume {
                resume_key: Option<String>,
                #[serde(default)]
                recover: bool,
            }
            let Resume { resume_key, recover } = object_params(p)?;
            let xite = target_xite(s, None)?;
            let result = service(&s.state)?.terminals.resume(s.id, &xite, resume_key.as_deref(), recover);
            Ok(result.unwrap_or(Value::Null))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobParams {
    #[serde(default)]
    xite: Option<String>,
    job: String,
}

/// `evxJobPause {xite?, job}`: pause a registered job until resumed.
pub struct EvxJobPause;
#[async_trait]
impl WsCommand for EvxJobPause {
    fn name(&self) -> &'static str {
        "evxJobPause"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_wrapper_or_operator(s, self.name())?;
        let params: JobParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        service(&s.state)?.job_pause(&s.state, &xite, &params.job).await
    }
}

/// `evxJobResume {xite?, job}`: lift a job's pause, whoever set it.
pub struct EvxJobResume;
#[async_trait]
impl WsCommand for EvxJobResume {
    fn name(&self) -> &'static str {
        "evxJobResume"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_wrapper_or_operator(s, self.name())?;
        let params: JobParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        service(&s.state)?.job_resume(&s.state, &xite, &params.job).await
    }
}

/// `evxRunJob {xite?, job}`: run the job's current occurrence now, or
/// return the stored result when that occurrence already ran.
pub struct EvxRunJob;
#[async_trait]
impl WsCommand for EvxRunJob {
    fn name(&self) -> &'static str {
        "evxRunJob"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_wrapper_or_operator(s, self.name())?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            xite: Option<String>,
            job: String,
            source_digest: Option<String>,
        }
        let params: Params = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        service(&s.state)?.run_job_reviewed(&s.state, &xite, &params.job, params.source_digest).await
    }
}

/// `evxRecoverWorkspace {xite?}`: explicitly reconcile interrupted manual
/// writes. Requires the wrapper's explicit host management choice or operator
/// authority, never the publisher xite's global permissions.
pub struct EvxRecoverWorkspace;
#[async_trait]
impl WsCommand for EvxRecoverWorkspace {
    fn name(&self) -> &'static str { "evxRecoverWorkspace" }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        require_wrapper_or_operator(s, self.name())?;
        let params: XiteParams = object_params(p)?;
        let xite = target_xite(s, params.xite.as_deref())?;
        service(&s.state)?.recover_workspace(&s.state, &xite).await
    }
}

/// Every command the plugin registers.
pub fn all() -> Vec<Arc<dyn WsCommand>> {
    vec![
        Arc::new(EvxInspect),
        Arc::new(EvxStatus),
        Arc::new(EvxActivity),
        Arc::new(EvxWorkspaceUsage),
        Arc::new(EvxSource),
        Arc::new(EvxCheckBuild),
        Arc::new(EvxSetSourcePolicy),
        Arc::new(EvxRequest),
        Arc::new(EvxGrant),
        Arc::new(EvxRevoke),
        Arc::new(EvxSetLimits),
        Arc::new(EvxRunOnce),
        Arc::new(EvxTerminal),
        Arc::new(EvxResumeTerminal),
        Arc::new(EvxJobPause),
        Arc::new(EvxJobResume),
        Arc::new(EvxRunJob),
        Arc::new(EvxRecoverWorkspace),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn activity_accounting_keeps_operator_scope_and_gateway_privacy_with_evx_off() {
        use epix_ui::command::WRAPPER_ID_BASE;
        use epix_ui::CommandRegistry;

        let temp = tempfile::tempdir().unwrap();
        let app = AppState::new("test");
        let service = Arc::new(EvxService::open(temp.path().join("evx"), None).unwrap());
        app.install_capability(CAPABILITY_KEY, service);
        app.set_plugin_enabled(crate::PLUGIN_NAME, false).await;
        let mut registry = CommandRegistry::empty();
        registry.register_for_plugin(crate::PLUGIN_NAME, Arc::new(EvxActivity));
        registry.register_for_plugin(crate::PLUGIN_NAME, Arc::new(EvxWorkspaceUsage));
        let wrapper = WsSession::new_wrapper(app.clone(), Some("site".into()));
        let page = WsSession::new(app.clone(), Some("site".into()));
        let operator = WsSession::new_trusted(app.clone(), None);
        let elevated = WRAPPER_ID_BASE + 1;
        for cmd in ["evxActivity", "evxWorkspaceUsage"] {
            assert!(registry.dispatch(&page, cmd, &json!({}), elevated).await.is_err());
            assert!(registry.dispatch(&wrapper, cmd, &json!({}), 1).await.is_err());
            assert!(registry.dispatch(&wrapper, cmd, &json!({"xite":"other"}), elevated).await.is_err());
            assert!(registry.dispatch(&wrapper, cmd, &json!({"secret":1}), elevated).await.is_err());
            let payload = registry.dispatch(&wrapper, cmd, &json!({}), elevated).await.unwrap();
            assert!(payload.is_object(), "{cmd} must remain available with execution disabled");
        }
        app.config_set("ui_restrict", json!(true)).await;
        for cmd in ["evxActivity", "evxWorkspaceUsage"] {
            assert!(registry.dispatch(&wrapper, cmd, &json!({}), elevated).await.is_err());
            let payload = registry.dispatch(&operator, cmd, &json!({"xite":"other"}), 1).await.unwrap();
            assert!(payload.is_object());
        }
    }

    #[test]
    fn a_gateway_visitor_sees_no_status_reason_drawn_from_the_grant_record() {
        let payload = json!({
            "grant": { "enabled": true, "label": "operator laptop", "allow_background": false },
            "reasons": [
                "no_grant",
                "revoked",
                "expired",
                "run_once_not_allowed",
                "background_not_allowed",
                "unsupported_host",
                "plugin_disabled",
                7,
            ],
            "runs": [],
        });
        let redacted = redact_for_gateway(payload);
        assert_eq!(redacted["grant"], json!({ "enabled": true }));
        assert_eq!(redacted["reasons"], json!(["no_grant", "unsupported_host", "plugin_disabled"]));
        assert!(redacted.get("runs").is_none());
        // A payload without reasons (the inspect payload) gets none added.
        assert!(redact_for_gateway(json!({ "grant": null })).get("reasons").is_none());
    }

    #[test]
    fn null_params_are_the_empty_object_and_other_shapes_are_refused() {
        let empty: XiteParams = object_params(&Value::Null).unwrap();
        assert!(empty.xite.is_none());
        let named: XiteParams = object_params(&json!({ "xite": "1A" })).unwrap();
        assert_eq!(named.xite.as_deref(), Some("1A"));
        assert!(object_params::<XiteParams>(&json!(["1A"])).is_err());
        assert!(object_params::<XiteParams>(&json!("1A")).is_err());
        assert!(object_params::<XiteParams>(&json!({ "xite": "1A", "extra": 1 })).is_err());
    }

    #[test]
    fn a_bound_session_acts_on_its_own_xite_and_the_operator_on_any() {
        let state = AppState::new("test");
        let page = WsSession::new(state.clone(), Some("1A".into()));
        assert_eq!(target_xite(&page, None).unwrap(), "1A");
        assert_eq!(target_xite(&page, Some("1A")).unwrap(), "1A");
        assert!(target_xite(&page, Some("1B")).is_err());
        let unbound = WsSession::new(state.clone(), None);
        assert!(target_xite(&unbound, None).is_err());
        assert!(target_xite(&unbound, Some("1A")).is_err());
        let wrapper = WsSession::new_wrapper(state.clone(), Some("1A".into()));
        assert!(target_xite(&wrapper, Some("1B")).is_err());
        let operator = WsSession::new_trusted(state.clone(), Some("1A".into()));
        assert_eq!(target_xite(&operator, Some("1B")).unwrap(), "1B");
        assert_eq!(target_xite(&operator, None).unwrap(), "1A");
        let operator_unbound = WsSession::new_trusted(state, None);
        assert_eq!(target_xite(&operator_unbound, Some("1B")).unwrap(), "1B");
        assert!(target_xite(&operator_unbound, None).is_err());
    }

    #[test]
    fn a_gateway_visitor_learns_only_whether_execution_is_enabled() {
        let status = json!({
            "xite": "1A",
            "grant": { "enabled": true, "label": "laptop", "limits": { "fuel": 1 }, "created_unix": 7, "generation": 3, "tracker_urls": ["https://feed.example/old"] },
            "tracker_signer": "local-user",
            "effective": { "retains_tracker_limits": true },
            "tracker_feeds": [{"url":"https://feed.example/current","mirrors":[]}],
            "generations": { "generation": 3 },
            "runs": [{ "status": "ok" }],
            "run_count": 1,
            "running": false,
            "reasons": [],
            "asked_unix": 9,
            "host": { "execution": true },
            "jobs": [{ "job": "sync", "enabled": true, "next_due_unix": 1800, "waiting_reason": "daily_budget", "failures": 2 }],
            "scheduler": { "enabled": true, "busy_workers": 1, "next_wake_unix": 1800, "host": "macos" },
        });
        let redacted = redact_for_gateway(status);
        assert_eq!(redacted["grant"], json!({ "enabled": true }));
        assert_eq!(redacted["xite"], "1A");
        assert_eq!(redacted["running"], false);
        assert_eq!(redacted["tracker_feeds"][0]["url"], "https://feed.example/current");
        assert_eq!(redacted["host"]["execution"], true);
        assert_eq!(redacted["jobs"], json!([{ "job": "sync", "enabled": true }]));
        assert_eq!(redacted["scheduler"], json!({ "enabled": true }));
        for gone in ["generations", "runs", "run_count", "asked_unix", "tracker_signer"] {
            assert!(redacted.get(gone).is_none(), "{gone} survived");
        }
        let text = redacted.to_string();
        for secret in ["laptop", "local-user", "feed.example/old", "retains_tracker_limits", "created_unix", "limits", "generation", "next_due", "waiting_reason", "failures", "busy_workers", "next_wake", "macos"] {
            assert!(!text.contains(secret), "gateway response contains a private field");
        }
        // No grant stays no grant; a non-object payload is left alone.
        assert!(redact_for_gateway(json!({ "grant": null }))["grant"].is_null());
        assert_eq!(redact_for_gateway(json!("x")), json!("x"));
    }

    #[test]
    fn the_effectful_commands_refuse_a_page_session_even_when_called_directly() {
        let state = AppState::new("test");
        let page = WsSession::new(state.clone(), Some("1A".into()));
        for cmd in epix_ui::command::EVX_WRAPPER_COMMANDS {
            assert!(require_wrapper_or_operator(&page, cmd).is_err(), "{cmd}");
        }
        assert!(require_wrapper_or_operator(&page, "evxGrant").is_err());
        let wrapper = WsSession::new_wrapper(state.clone(), Some("1A".into()));
        assert!(require_wrapper_or_operator(&wrapper, "evxGrant").is_ok());
        let operator = WsSession::new_trusted(state, None);
        assert!(require_wrapper_or_operator(&operator, "evxGrant").is_ok());
    }
}
