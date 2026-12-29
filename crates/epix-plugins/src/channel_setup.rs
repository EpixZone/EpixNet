//! Per-identity channel setup.
//!
//! Every linked identity gets its own channel key material (an identity key
//! derived from the node seed and the identity's linked address, and prekey
//! generations made on this device) and its own published key bundle in the
//! directory's `data/users/<name>.epix/`. This module owns the job that gets
//! each identity there and keeps it there:
//!
//! - a worker that reconciles `identity.db` against the node's linked
//!   identities (rows created for new ones, dropped for removed ones),
//!   publishes the bundle of every enabled identity that has none committed in
//!   the directory, and retries with backoff while the directory is not synced
//!   or the chain is not reachable;
//! - the [`IdentityStatusProvider`] the Config page's Identities section shows
//!   ("channels: published / pending / failed / off") with its retry and on/off
//!   actions;
//! - the `channelIdentitySetup`, `channelIdentitySetEnabled` and
//!   `channelIdentityStatus` commands.
//!
//! Publishing is node-side: the bundle is written into the directory, the
//! identity's `content.json` is signed as that identity (not as the xite's
//! effective identity), and the directory is published. The multi-device slot
//! rule: the primary `data.json` when it is free or already this device's,
//! else the per-device `data-<auth>.json`.
//!
//! Linking an identity therefore implies a published channel bundle unless the
//! identity's channels are turned off first: "has a channel account" is public
//! for every linked identity by default. A bundle names no xite: one copy
//! serves every channel.

use crate::channel::prekeys::{self, OwnSlot, HOLD_OTHER_COMPUTER, HOLD_RETIRED};
use crate::channel::{recipient, siblings};
use crate::channel::{
    channels_enabled, deliver_identity_event, device_bundle_file, ensure_identity_bundle,
    ensure_identity_row, identity_ctx_for, norm_xid, now_ms, own_committed_bundle,
    wait_for_channel_change, ChannelState,
};
use async_trait::async_trait;
use epix_channel::{IdentityRow, IdentitySetup};
use epix_ui::state::{AppState, IdentityEvent, IdentityStatusProvider};
use epix_ui::{WsCommand, WsSession};
use serde_json::{json, Value};
use std::sync::Arc;

/// Setup states, as persisted in `identity.setup_state`.
pub const STATE_KEYS: &str = "keys";
pub const STATE_PENDING: &str = "pending";
pub const STATE_PUBLISHED: &str = "published";
pub const STATE_FAILED: &str = "failed";
pub const STATE_OFF: &str = "off";
/// Reported, never stored: this device has stopped publishing for the
/// identity (see `identity.publish_hold`).
pub const STATE_HOLD: &str = "hold";

/// The worker wakes at least this often; every trigger (identity events, the
/// directory landing, an explicit retry) wakes it sooner.
const TICK: std::time::Duration = std::time::Duration::from_secs(30);
/// Publish retry backoff cap.
const MAX_BACKOFF_SECS: u64 = 600;

/// How a publish attempt failed.
enum SetupError {
    /// The operator paused channels. Resume without charging a failed attempt.
    Disabled,
    /// Retry later: the directory is not synced, no peer took the update, the chain
    /// could not be reached.
    Transient(String),
    /// Retrying will not help until something changes (a key mismatch, a
    /// revoked name); the user retries explicitly.
    Definite(String),
}

fn classify(error: String) -> SetupError {
    const DEFINITE: &[&str] = &[
        "does not match",
        "failed authenticated verification",
        "revoked",
        "Invalid xID",
        "xID required",
        "unknown identity",
    ];
    if DEFINITE.iter().any(|needle| error.contains(needle)) {
        SetupError::Definite(error)
    } else {
        SetupError::Transient(error)
    }
}

fn backoff_secs(attempts: i64) -> u64 {
    (1u64 << attempts.clamp(0, 10)).min(MAX_BACKOFF_SECS)
}

/// The state a row is effectively in: `off` when channels are disabled for it,
/// `hold` when this device has stopped publishing for it, else its persisted
/// setup state.
pub(crate) fn effective_state<'a>(row: &'a IdentityRow, hold: Option<&str>) -> &'a str {
    if !row.enabled {
        STATE_OFF
    } else if hold.is_some() {
        STATE_HOLD
    } else {
        row.setup.state.as_str()
    }
}

/// Why this device has stopped publishing for an identity, if it has.
pub(crate) fn hold_of(ms: &ChannelState, identity_id: i64) -> Option<String> {
    ms.identity_db.publish_hold(identity_id).ok().flatten()
}

/// [`setup_json`] with the identity's publish hold read from `identity.db`.
pub(crate) fn setup_json_for(ms: &ChannelState, row: &IdentityRow) -> Value {
    setup_json(row, hold_of(ms, row.identity_id).as_deref())
}

/// What the user is told while a publish hold is set.
fn hold_text(hold: &str) -> &'static str {
    if hold == HOLD_RETIRED {
        "This computer is retired for this identity. It reads messages it can still open and publishes no keys."
    } else {
        "another computer is using this identity: channel keys this computer never made are published for it. \
         This computer keeps reading with the keys it has and publishes none until you choose"
    }
}

/// The setup object `channelSessionInfo` and `channelIdentityStatus` report.
pub(crate) fn setup_json(row: &IdentityRow, hold: Option<&str>) -> Value {
    json!({
        "state": effective_state(row, hold),
        "hold": hold,
        "error": row.setup.error,
        "attempts": row.setup.attempts,
        "next_retry_ms": row.setup.next_ms,
        "published_path": row.setup.published_path,
        "published_ms": row.setup.published_ms,
        "published_peers": row.setup.published_peers,
    })
}

fn published_fingerprint(row: &IdentityRow) -> Option<String> {
    let bundle: Value = serde_json::from_str(row.bundle_json.as_deref()?).ok()?;
    if bundle["auth"] != row.auth_address || bundle["xid"] != row.xid
        || !epix_pairwise_engine::bundle::verify_bundle(&bundle)
    {
        return None;
    }
    epix_crypt::hybrid::fingerprint(bundle["dsa_pk"].as_str()?)
}

/// The Config page column for one identity: summary, detail, and the actions
/// (WS commands run as the node) that make sense in its state.
pub(crate) fn status_value(row: &IdentityRow, hold: Option<&str>) -> Value {
    let state = effective_state(row, hold);
    let detail = match state {
        STATE_HOLD => hold_text(hold.unwrap_or_default()).to_string(),
        STATE_PUBLISHED => format!(
            "{}, {} peer{}",
            row.setup.published_path.as_deref().unwrap_or("published"),
            row.setup.published_peers,
            if row.setup.published_peers == 1 { "" } else { "s" }
        ),
        STATE_PENDING => row
            .setup
            .error
            .clone()
            .unwrap_or_else(|| "waiting for the xID xite to sync".to_string()),
        STATE_FAILED => row.setup.error.clone().unwrap_or_else(|| "setup failed".to_string()),
        STATE_OFF => "channels are off for this identity".to_string(),
        _ => "keys derived; publish pending".to_string(),
    };
    let fingerprint = (state == STATE_PUBLISHED).then(|| published_fingerprint(row)).flatten();
    let detail = match &fingerprint {
        Some(hex) => format!("{detail}. ML-DSA-65 fingerprint {hex}"),
        None => detail,
    };
    let mut actions = Vec::new();
    if matches!(state, STATE_FAILED | STATE_PENDING | STATE_KEYS) {
        actions.push(json!({
            "cmd": "channelIdentitySetup",
            "params": [{ "auth_address": row.auth_address }],
            "label": "Retry setup",
        }));
    }
    if state == STATE_HOLD {
        actions.push(json!({
            "cmd": "channelIdentityUseThisComputer",
            "params": [{ "auth_address": row.auth_address }],
            "label": "Use this computer",
        }));
        if hold != Some(HOLD_RETIRED) {
            actions.push(json!({
                "cmd": "channelIdentityRetire",
                "params": [{ "auth_address": row.auth_address }],
                "label": "Retire this computer",
            }));
        }
    }
    actions.push(json!({
        "cmd": "channelIdentitySetEnabled",
        "params": [row.auth_address, !row.enabled],
        "label": if row.enabled { "Turn channels off" } else { "Turn channels on" },
    }));
    json!({
        "provider": "channels",
        "state": state,
        "summary": format!("channels: {state}"),
        "detail": detail,
        "signing_fingerprint": fingerprint,
        "actions": actions,
    })
}

/// Ask the worker to (re)publish one identity now: a failed or pending row goes
/// back to `keys`, a published one is re-checked against the directory.
pub(crate) fn request_setup(ms: &ChannelState, identity_id: i64) -> Result<(), String> {
    let row = ms
        .identity_db
        .identity_by_id(identity_id)
        .map_err(|e| e.to_string())?
        .ok_or("unknown channel identity")?;
    if row.setup.state != STATE_PUBLISHED {
        let setup = IdentitySetup {
            state: STATE_KEYS.to_string(),
            error: None,
            attempts: 0,
            next_ms: 0,
            ..row.setup
        };
        ms.identity_db.set_identity_setup(identity_id, &setup).map_err(|e| e.to_string())?;
    }
    ms.setup_wake.notify_one();
    Ok(())
}

/// The Config page's per-identity "Channels" column.
pub struct ChannelIdentityStatusProvider {
    pub ms: Arc<ChannelState>,
    /// The node, for what is true of the channel and not of one identity.
    /// Weak, because the node holds this provider.
    pub state: std::sync::Weak<AppState>,
}

/// A pool refused by the local policy never gets a channel worker. The
/// operator still needs to see why a previously granted Xite stopped working.
async fn refused_channel_notes(state: &AppState) -> Option<String> {
    let mut notes = Vec::new();
    for (address, reason) in state.refused_private_channels().await {
        if crate::channel::channel_granted(state, &address).await {
            notes.push(format!(
                "This node cannot carry the pool of {address} because {reason}"
            ));
        }
    }
    (!notes.is_empty()).then(|| notes.join(". "))
}

#[async_trait]
impl IdentityStatusProvider for ChannelIdentityStatusProvider {
    fn name(&self) -> &'static str {
        "Channels"
    }
    async fn status(&self, auth_address: &str) -> Option<Value> {
        let row = self.ms.identity_db.identity_by_auth(auth_address).ok()??;
        let mut status = status_value(&row, hold_of(&self.ms, row.identity_id).as_deref());
        if let Some(state) = self.state.upgrade() {
            if row.enabled && channels_enabled(&state).await {
                crate::channel::append_pending_actions(&state, &row, &mut status).await;
            }
            let refusal = refused_channel_notes(&state).await;
            let set_aside = crate::channel::unclaimed::set_aside(&state).await;
            crate::channel::unclaimed::add_node_notes(&mut status, refusal.as_deref(), &set_aside);
        }
        Some(status)
    }
}

/// The setup worker: reconcile now, then on every trigger.
pub(crate) async fn run_setup_worker(state: Arc<AppState>, ms: Arc<ChannelState>) {
    let mut events = state.subscribe_identity_events();
    loop {
        let enabled = channels_enabled(&state).await;
        reconcile_identities(&state, &ms).await;
        let wait = siblings::next_repair(&ms, now_ms()).unwrap_or(TICK).min(TICK);
        tokio::select! {
            _ = wait_for_channel_change(&state, enabled) => {}
            _ = ms.setup_wake.notified(), if enabled => {}
            _ = ms.directory_ready_notify.notified(), if enabled => {}
            _ = tokio::time::sleep(wait), if enabled => {}
            event = events.recv() => {
                if let Ok(IdentityEvent::Removed(auth)) = event {
                    forget_identity(&state, &ms, &auth);
                }
            }
        }
    }
}

fn forget_identity(state: &AppState, ms: &ChannelState, auth: &str) {
    crate::channel::unclaimed::forget_identity(state, auth);
    if let Ok(Some(row)) = ms.identity_db.identity_by_auth(auth) {
        let _ = crate::channel::delete_identity(ms, row.identity_id);
    }
}

/// One reconcile pass over the node's linked identities.
pub(crate) async fn reconcile_identities(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
) {
    let linked = state.identities().await;
    // Removing an identity must still forget its private messages while
    // channels are off. Enrollment and publishing stay paused.
    drop_unlinked_rows(state, ms, &linked);
    for identity in &linked {
        if !channels_enabled(state).await {
            break;
        }
        reconcile_identity(state, ms, identity).await;
    }
}

/// Rows for identities this node no longer holds are dropped (the removal
/// event may have been missed while the worker was busy).
fn drop_unlinked_rows(state: &AppState, ms: &ChannelState, linked: &[epix_user::Identity]) {
    let Ok(rows) = ms.identity_db.identities() else { return };
    for row in rows {
        if !linked.iter().any(|i| i.auth_address == row.auth_address) {
            crate::channel::unclaimed::forget_identity(state, &row.auth_address);
            let _ = crate::channel::delete_identity(ms, row.identity_id);
        }
    }
}

/// Bring one identity's setup up to date: mark it off, leave it alone, or
/// attempt a publish and record the outcome.
async fn reconcile_identity(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    identity: &epix_user::Identity,
) {
    let Ok(identity_id) = ensure_identity_row(ms, identity) else { return };
    let Ok(Some(row)) = ms.identity_db.identity_by_id(identity_id) else { return };
    let now = now_ms();

    if !row.enabled {
        if row.setup.state != STATE_OFF {
            let _ = ms.identity_db.set_identity_setup(
                identity_id,
                &IdentitySetup { state: STATE_OFF.to_string(), ..row.setup.clone() },
            );
        }
        return;
    }
    // A device on hold publishes nothing until its user chooses.
    if hold_of(ms, identity_id).is_some() {
        return;
    }
    if !needs_publish(state, ms, identity, &row, now).await {
        return;
    }
    if !ms.directory_ready.load(std::sync::atomic::Ordering::Acquire) {
        let _ = ms.identity_db.set_identity_setup(
            identity_id,
            &IdentitySetup {
                state: STATE_PENDING.to_string(),
                error: Some("waiting for the xID xite to sync".to_string()),
                // The directory's arrival wakes the worker; no extra delay.
                next_ms: now,
                ..row.setup.clone()
            },
        );
        return;
    }
    let outcome = publish_identity_bundle(state, ms, identity).await;
    record_publish_outcome(state, ms, identity, identity_id, &row, now, outcome).await;
}

/// What the directory carries for this device, set against the generations
/// it holds.
async fn own_slot(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    identity: &epix_user::Identity,
    identity_id: i64,
) -> OwnSlot {
    // A selective replica may not have seen another device's publication.
    // Refresh before choosing a generation, writing a slot or lifting a hold.
    let name = norm_xid(&identity.xid());
    if ms.directory_ready.load(std::sync::atomic::Ordering::Acquire) {
        let _ = state.sync_xid_names(&ms.directory, std::slice::from_ref(&name)).await;
    }
    let committed = own_committed_bundle(
        state,
        &ms.directory,
        ms.engine.as_ref(),
        &identity.auth_address,
        &name,
    )
    .await;
    prekeys::classify_own_slot(ms, identity_id, committed.as_ref()).unwrap_or(OwnSlot::Missing)
}

/// Stop publishing for an identity because another computer is using it, and
/// say so.
async fn hold_for_other_computer(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    identity: &epix_user::Identity,
    identity_id: i64,
) {
    if ms.identity_db.set_publish_hold(identity_id, Some(HOLD_OTHER_COMPUTER)).is_err() {
        return;
    }
    state
        .log(
            "WARNING",
            format!(
                "channels: another computer is using {}: channel keys this computer never made are published for it. \
                 This computer keeps reading and publishes no keys until you choose \"Use this computer\" or \"Retire this computer\" on the Config page",
                identity.xid()
            ),
        )
        .await;
    deliver_identity_event(
        state,
        json!({
            "type": "setup",
            "identity_id": identity_id,
            "xid": identity.xid(),
            "auth": identity.auth_address,
            "state": STATE_HOLD,
            "hold": HOLD_OTHER_COMPUTER,
        }),
    )
    .await;
}

/// Whether to sign the name's folder again although this device's own bundle
/// is current in it: a sibling's bundle in it is one no sender can use, which
/// is what a device sees when two of them signed the folder in the same second
/// and the network holds the other one's version (see
/// [`crate::channel::siblings`]).
async fn sibling_nudge(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    identity: &epix_user::Identity,
    identity_id: i64,
    now: i64,
) -> bool {
    let xid = identity.xid();
    let Some(attempt) =
        siblings::nudge_due(state, ms, identity_id, &identity.auth_address, &norm_xid(&xid), now)
            .await
    else {
        return false;
    };
    state
        .log(
            "INFO",
            format!(
                "channels: this node's copy of {xid}'s folder holds a key bundle of another device that no sender can use; \
                 signing the folder again so that device can repair it ({attempt} of {})",
                siblings::NUDGES
            ),
        )
        .await;
    true
}

/// Whether the stored setup state calls for a publish attempt now. A published
/// identity is left alone while the directory carries the bundle of its
/// newest generation and usable bundles of its siblings. It is republished,
/// quietly, when the directory carries
/// nothing for it (a resync from a peer that never got it, a pruned folder)
/// or one of its own older bundles (a sibling signed the folder over a stale
/// copy, or a new generation was just made). Keys this computer never made
/// mean another computer is using the identity: nothing is published and the
/// user is told.
async fn needs_publish(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    identity: &epix_user::Identity,
    row: &epix_channel::IdentityRow,
    now: i64,
) -> bool {
    match row.setup.state.as_str() {
        STATE_FAILED => false,
        STATE_PENDING if row.setup.next_ms > now => false,
        STATE_PUBLISHED => match own_slot(state, ms, identity, row.identity_id).await {
            OwnSlot::Newest => {
                !recipient::current(state, ms, identity, row).await
                    || sibling_nudge(state, ms, identity, row.identity_id, now).await
            }
            OwnSlot::Missing | OwnSlot::Older | OwnSlot::Outranked(_) => true,
            OwnSlot::OtherComputer(_) => {
                hold_for_other_computer(state, ms, identity, row.identity_id).await;
                false
            }
        },
        _ => true,
    }
}

/// Persist a publish attempt's result: published (announce it), pending with
/// backoff, or failed.
async fn record_publish_outcome(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    identity: &epix_user::Identity,
    identity_id: i64,
    row: &epix_channel::IdentityRow,
    now: i64,
    outcome: Result<IdentitySetup, SetupError>,
) {
    match outcome {
        Err(SetupError::Disabled) => {}
        Ok(setup) => {
            let _ = ms.identity_db.set_identity_setup(identity_id, &setup);
            state
                .log(
                    "INFO",
                    format!(
                        "channels: published {}'s key bundle to the directory ({})",
                        identity.xid(),
                        setup.published_path.as_deref().unwrap_or("")
                    ),
                )
                .await;
            deliver_identity_event(
                state,
                json!({
                    "type": "setup",
                    "identity_id": identity_id,
                    "xid": identity.xid(),
                    "auth": identity.auth_address,
                    // An identity's keys serve every channel.
                    "state": STATE_PUBLISHED,
                }),
            )
            .await;
        }
        Err(SetupError::Transient(error)) => {
            let attempts = row.setup.attempts + 1;
            let _ = ms.identity_db.set_identity_setup(
                identity_id,
                &IdentitySetup {
                    state: STATE_PENDING.to_string(),
                    error: Some(error),
                    attempts,
                    next_ms: now + (backoff_secs(attempts) * 1000) as i64,
                    ..row.setup.clone()
                },
            );
        }
        Err(SetupError::Definite(error)) => {
            state
                .log(
                    "WARNING",
                    format!("channels: setup for {} failed: {error}", identity.xid()),
                )
                .await;
            let _ = ms.identity_db.set_identity_setup(
                identity_id,
                &IdentitySetup {
                    state: STATE_FAILED.to_string(),
                    error: Some(error),
                    attempts: row.setup.attempts + 1,
                    ..row.setup.clone()
                },
            );
        }
    }
}

/// Publish one identity's key bundle into the directory: build it, pick the
/// slot, write, sign the identity's user content as that identity, publish,
/// and record the bundle in `identity.db`.
async fn publish_identity_bundle(
    state: &Arc<AppState>,
    ms: &Arc<ChannelState>,
    identity: &epix_user::Identity,
) -> Result<IdentitySetup, SetupError> {
    let ctx = identity_ctx_for(state, ms, identity).await.map_err(SetupError::Definite)?;
    let identity_id = ctx.identity_id;
    // A generation made now must outrank whatever is published for this
    // device, or senders would keep following the other bundle.
    let at_least = match own_slot(state, ms, identity, identity_id).await {
        OwnSlot::OtherComputer(pk_idx) | OwnSlot::Outranked(pk_idx) => {
            prekeys::next_generation(pk_idx).map_err(SetupError::Definite)?
        }
        _ => 0,
    };
    if !channels_enabled(state).await {
        return Err(SetupError::Disabled);
    }
    // The network refresh above may have overlapped a pause or hold.
    let row = ms.identity_db.identity_by_id(identity_id)
        .map_err(|error| SetupError::Transient(error.to_string()))?;
    if !row.is_some_and(|row| row.enabled) || hold_of(ms, identity_id).is_some() {
        return Err(SetupError::Disabled);
    }
    let bundle = ensure_identity_bundle(ms, &ctx, &identity.auth_privatekey, at_least, now_ms())
        .map_err(SetupError::Definite)?;
    let auth = ctx.auth.as_str();
    let xid = ctx.xid;

    // Slot: the primary data.json when it is free or already ours, else this
    // device's own file - two devices of one name never clobber each other.
    let dir = format!("data/users/{xid}");
    let primary = state
        .read_xite_file_bounded(&ms.directory, &format!("{dir}/data.json"), epix_content::xid::DIRECTORY_BYTES)
        .await.ok();
    let held_by_other = primary.as_deref()
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
        .is_some_and(|existing| existing.get("auth").and_then(Value::as_str) != Some(auth));
    let (filename, expected) = if held_by_other {
        let filename = device_bundle_file(auth);
        let previous = state
            .read_xite_file_bounded(&ms.directory, &format!("{dir}/{filename}"), epix_content::xid::DIRECTORY_BYTES)
            .await.ok();
        (filename, previous)
    } else {
        ("data.json".to_owned(), primary)
    };
    let path = format!("{dir}/{filename}");

    if !channels_enabled(state).await {
        return Err(SetupError::Disabled);
    }
    let bytes = serde_json::to_vec(&bundle).map_err(|e| SetupError::Definite(e.to_string()))?;
    // The limit covers the signed manifest and all devices of this name.
    // Stage the larger bundle and validate the exact candidate before replacing
    // either file. A sibling update racing slot selection must also retry.
    state
        .write_identity_file_signed(&ms.directory, identity, &filename, &bytes, expected)
        .await
        .map_err(classify)?;
    if !channels_enabled(state).await {
        return Err(SetupError::Disabled);
    }
    recipient::publish(state, ms, identity, &ctx.secret.seed, &bundle)
        .await
        .map_err(classify)?;
    drop(ctx.secret);
    let content_path = format!("{dir}/content.json");
    ms.identity_db
        .set_identity_bundle(identity_id, Some(&bundle.to_string()))
        .map_err(|e| SetupError::Transient(e.to_string()))?;
    // Signing is the commitment; a publish that reaches no peer yet is retried
    // by the periodic sweep, not a setup failure.
    let peers = if channels_enabled(state).await {
        state
            .publish(&ms.directory, &content_path, None, false)
            .await
            .unwrap_or(0)
    } else {
        0
    };
    Ok(IdentitySetup {
        state: STATE_PUBLISHED.to_string(),
        error: None,
        attempts: 0,
        next_ms: 0,
        published_path: Some(path),
        published_ms: now_ms(),
        published_peers: peers as i64,
    })
}

/// `channelIdentitySetup([{auth_address?|xid?}])` - (re)run the setup job for
/// the identity in scope now; returns its setup object.
pub struct ChannelIdentitySetup;
#[async_trait]
impl WsCommand for ChannelIdentitySetup {
    fn name(&self) -> &'static str {
        "channelIdentitySetup"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = crate::channel::identity_channel_state(s).await?;
        let ctx = crate::channel::require_identity(s, &ms, p).await?;
        request_setup(&ms, ctx.identity_id)?;
        let row = ms
            .identity_db
            .identity_by_id(ctx.identity_id)
            .map_err(|e| e.to_string())?
            .ok_or("unknown channel identity")?;
        Ok(setup_json_for(&ms, &row))
    }
}

/// The identity a hold command names, with its row id.
async fn held_identity(
    s: &WsSession,
    ms: &ChannelState,
    p: &Value,
) -> Result<(epix_user::Identity, i64), String> {
    let ctx = crate::channel::require_identity(s, ms, p).await?;
    let identity = s
        .state
        .identities()
        .await
        .into_iter()
        .find(|i| i.auth_address == ctx.auth)
        .ok_or_else(|| epix_user::XID_REQUIRED.to_string())?;
    Ok((identity, ctx.identity_id))
}

/// `channelIdentityUseThisComputer([{auth_address?|xid?}])` - end a publish
/// hold in favour of this computer: it makes a new generation that outranks
/// every bundle it has seen for the device, and publishes it. The other
/// computer then sees keys it never made and stops in turn.
pub struct ChannelIdentityUseThisComputer;
#[async_trait]
impl WsCommand for ChannelIdentityUseThisComputer {
    fn name(&self) -> &'static str {
        "channelIdentityUseThisComputer"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = crate::channel::identity_channel_state(s).await?;
        let (identity, identity_id) = held_identity(s, &ms, p).await?;
        if hold_of(&ms, identity_id).is_none() {
            return Err("this computer is not on hold for that identity".into());
        }
        let seen = match own_slot(&s.state, &ms, &identity, identity_id).await {
            OwnSlot::OtherComputer(pk_idx) | OwnSlot::Outranked(pk_idx) => pk_idx,
            _ => 0,
        };
        let seed = s.state.derive_consumer_seed("channel", &identity.auth_address).await;
        prekeys::add_generation(
            &ms,
            identity_id,
            &epix_envelope::IdentitySecret::new(seed),
            prekeys::next_generation(seen)?,
            now_ms(),
        )?;
        ms.identity_db.set_publish_hold(identity_id, None).map_err(|e| e.to_string())?;
        request_setup(&ms, identity_id)?;
        let row = ms
            .identity_db
            .identity_by_id(identity_id)
            .map_err(|e| e.to_string())?
            .ok_or("unknown channel identity")?;
        Ok(setup_json_for(&ms, &row))
    }
}

/// `channelIdentityRetire([{auth_address?|xid?}])` - settle a publish hold
/// in favour of the other computer: this one publishes nothing for the
/// identity from now on, and keeps reading with the keys it has.
pub struct ChannelIdentityRetire;
#[async_trait]
impl WsCommand for ChannelIdentityRetire {
    fn name(&self) -> &'static str {
        "channelIdentityRetire"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = crate::channel::identity_channel_state(s).await?;
        let (_, identity_id) = held_identity(s, &ms, p).await?;
        if hold_of(&ms, identity_id).is_none() {
            return Err("this computer is not on hold for that identity".into());
        }
        ms.identity_db
            .set_publish_hold(identity_id, Some(HOLD_RETIRED))
            .map_err(|e| e.to_string())?;
        let row = ms
            .identity_db
            .identity_by_id(identity_id)
            .map_err(|e| e.to_string())?
            .ok_or("unknown channel identity")?;
        Ok(setup_json_for(&ms, &row))
    }
}

/// `channelIdentitySetEnabled([auth_address, enabled])` - turn channels on or
/// off for one held identity. Off: not indexed, not badged, not published
/// again (a bundle already in the directory stays until overwritten).
pub struct ChannelIdentitySetEnabled;
#[async_trait]
impl WsCommand for ChannelIdentitySetEnabled {
    fn name(&self) -> &'static str {
        "channelIdentitySetEnabled"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = crate::channel::identity_channel_state(s).await?;
        let (auth, enabled) = match p {
            Value::Array(a) => (
                a.first().and_then(Value::as_str).map(str::to_string),
                a.get(1).and_then(Value::as_bool),
            ),
            Value::Object(o) => (
                o.get("auth_address").and_then(Value::as_str).map(str::to_string),
                o.get("enabled").and_then(Value::as_bool),
            ),
            _ => (None, None),
        };
        let auth = auth.ok_or("channelIdentitySetEnabled: auth_address required")?;
        let enabled = enabled.ok_or("channelIdentitySetEnabled: enabled (bool) required")?;
        let identity = s
            .state
            .identities()
            .await
            .into_iter()
            .find(|i| i.auth_address == auth)
            .ok_or_else(|| format!("unknown identity {auth}"))?;
        let identity_id = ensure_identity_row(&ms, &identity)?;
        crate::channel::set_identity_enabled(&ms, identity_id, enabled)?;
        let row = ms
            .identity_db
            .identity_by_id(identity_id)
            .map_err(|e| e.to_string())?
            .ok_or("unknown channel identity")?;
        let state = if enabled { STATE_KEYS } else { STATE_OFF };
        ms.identity_db
            .set_identity_setup(
                identity_id,
                &IdentitySetup { state: state.to_string(), error: None, attempts: 0, next_ms: 0, ..row.setup },
            )
            .map_err(|e| e.to_string())?;
        ms.setup_wake.notify_one();
        let row = ms
            .identity_db
            .identity_by_id(identity_id)
            .map_err(|e| e.to_string())?
            .ok_or("unknown channel identity")?;
        Ok(setup_json_for(&ms, &row))
    }
}

/// `channelIdentityStatus([{auth_address?|xid?}])` - the Config page's status
/// object for the identity in scope, or null when the xite is anonymous.
pub struct ChannelIdentityStatus;
#[async_trait]
impl WsCommand for ChannelIdentityStatus {
    fn name(&self) -> &'static str {
        "channelIdentityStatus"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = crate::channel::identity_channel_state(s).await?;
        let Some(ctx) = crate::channel::resolve_identity(s, &ms, p).await? else {
            return Ok(Value::Null);
        };
        let row = ms
            .identity_db
            .identity_by_id(ctx.identity_id)
            .map_err(|e| e.to_string())?
            .ok_or("unknown channel identity")?;
        Ok(status_value(&row, hold_of(&ms, row.identity_id).as_deref()))
    }
}

#[cfg(test)]
pub(crate) mod publication_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn row(state: &str, enabled: bool) -> IdentityRow {
        IdentityRow {
            identity_id: 7,
            xid: "alice.epix".into(),
            auth_address: "epix1alice".into(),
            derive_index: 0,
            bundle_json: None,
            enabled,
            setup: IdentitySetup {
                state: state.into(),
                error: Some("boom".into()),
                attempts: 3,
                next_ms: 0,
                published_path: Some("data/users/alice.epix/data.json".into()),
                published_ms: 5,
                published_peers: 1,
            },
        }
    }

    #[test]
    fn an_identity_the_node_no_longer_holds_leaves_nothing_set_aside() {
        let home = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("forget", home.path());
        let folder = home.path().join("private").join("channels");
        std::fs::create_dir_all(&folder).unwrap();
        // What an earlier release kept for two identities, as the move to
        // one file per xite sets it aside.
        let set_aside = epix_channel::ChannelDb::open(folder.join("unclaimed.db")).unwrap();
        let ms = ChannelState::for_test(
            Arc::new(epix_channel::ChannelDb::memory().unwrap()),
            Arc::new(epix_pairwise_engine::PairwiseEngine),
            "epix1xite".into(),
        );
        for (xid, auth) in [("gone.epix", "epix1gone"), ("kept.epix", "epix1kept")] {
            let id = ms.identity_db.upsert_identity(xid, auth, 0, None).unwrap();
            ms.db.mirror_identity(id, xid, auth, true).unwrap();
            set_aside.mirror_identity(id, xid, auth, true).unwrap();
            set_aside
                .store_own_message(&epix_envelope::OutboundMessage {
                    source_id: None,
                    identity_id: id,
                    conv_id: format!("talk-{id}"),
                    peer_xid: None,
                    members: vec![xid.to_string(), "bob.epix".to_string()],
                    sender_xid: xid.to_string(),
                    subject: "dm".into(),
                    body: "set aside".into(),
                    sent_ms: 1,
                })
                .unwrap();
        }
        drop(set_aside);
        let private = home.path().join("private");
        let messages = || -> i64 {
            let apps = epix_channel::unclaimed_apps(&private).unwrap();
            apps.iter().map(|app| app.messages).sum()
        };
        assert_eq!(messages(), 2);

        // The removal event names the address.
        forget_identity(&state, &ms, "epix1gone");
        assert!(ms.identity_db.identity_by_auth("epix1gone").unwrap().is_none());
        assert_eq!(messages(), 1);
        // A removal the worker missed is caught by the next pass.
        drop_unlinked_rows(&state, &ms, &[]);
        assert!(ms.identity_db.identities().unwrap().is_empty());
        assert_eq!(messages(), 0);
    }

    #[tokio::test]
    async fn setup_waits_for_both_toggles_and_still_forgets_removed_identities() {
        let home = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("setup-toggle", home.path());
        let ms = Arc::new(ChannelState::for_test(
            Arc::new(epix_channel::ChannelDb::memory().unwrap()),
            Arc::new(epix_pairwise_engine::PairwiseEngine),
            "epix1xite".into(),
        ));
        let auth = state.test_support_link_identity("setuptoggle").await;
        state.config_set("channel_enabled", json!(false)).await;
        reconcile_identities(&state, &ms).await;
        assert!(ms.identity_db.identity_by_auth(&auth).unwrap().is_none());
        state.set_plugin_enabled("Channel", false).await;
        state.config_set("channel_enabled", json!(true)).await;
        reconcile_identities(&state, &ms).await;
        assert!(ms.identity_db.identity_by_auth(&auth).unwrap().is_none());

        let task = tokio::spawn(run_setup_worker(state.clone(), ms.clone()));
        tokio::task::yield_now().await;
        state.set_plugin_enabled("Channel", true).await;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while ms.identity_db.identity_by_auth(&auth).unwrap().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("setup should wake before its next scheduled check");
        state.config_set("channel_enabled", json!(false)).await;
        assert!(state.identity_remove(&auth).await);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while ms.identity_db.identity_by_auth(&auth).unwrap().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("removal must not wait for channels to be re-enabled");
        task.abort();
    }

    #[tokio::test]
    async fn status_explains_a_pool_refusal_only_while_the_xite_has_a_grant() {
        use epix_content::pool::PoolFloors;
        use epix_ui::state::{XiteEntry, PRIVATE_CHANNELS};
        use epix_xite::XiteStorage;

        let home = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("status", home.path());
        let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        let root = json!({
            "address": address, "pool": { "channels": {
                "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16,
                "pow_bits": 4, "pad_buckets": [20480, 40960, 131072],
                "max_record_bytes": 200000, "max_shard_bytes": 6000000
            }}
        });
        state.set_pool_floors(None).await;
        state
            .add_xite(
                &address,
                XiteEntry {
                    storage: XiteStorage::new(home.path().join(&address)),
                    content: Some(root),
                },
            )
            .await;
        state.add_permission(&address, PRIVATE_CHANNELS).await;
        assert!(refused_channel_notes(&state).await.is_none());
        state.set_pool_floors(Some(PoolFloors::NODE)).await;
        let note = refused_channel_notes(&state).await.unwrap();
        assert!(note.contains(&address) && note.contains("pow_bits"));
        state.remove_permission(&address, PRIVATE_CHANNELS).await;
        assert!(refused_channel_notes(&state).await.is_none());
    }

    #[test]
    fn only_matching_published_bundles_display_a_fingerprint() {
        let mut local = row(STATE_PUBLISHED, true);
        let mut bundle = crate::channel::test_support::signed_bundle(
            crate::channel::test_support::device_seed(),
            &local.xid,
        );
        local.auth_address = bundle["auth"].as_str().unwrap().to_owned();
        local.bundle_json = Some(bundle.to_string());
        let pin = epix_crypt::hybrid::fingerprint(bundle["dsa_pk"].as_str().unwrap()).unwrap();
        let status = status_value(&local, None);
        assert_eq!(status["signing_fingerprint"], pin);
        assert!(status["detail"].as_str().unwrap().contains(&pin));
        bundle["dsa_sig"] = Value::Null;
        local.bundle_json = Some(bundle.to_string());
        assert!(status_value(&local, None)["signing_fingerprint"].is_null());
    }

    #[test]
    fn status_reflects_state_and_offers_the_right_actions() {
        let published = status_value(&row(STATE_PUBLISHED, true), None);
        assert_eq!(published["state"], "published");
        assert_eq!(published["summary"], "channels: published");
        assert_eq!(published["detail"], "data/users/alice.epix/data.json, 1 peer");
        let actions = published["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1, "a published identity only offers on/off");
        assert_eq!(actions[0]["cmd"], "channelIdentitySetEnabled");
        assert_eq!(actions[0]["params"], json!(["epix1alice", false]));

        let failed = status_value(&row(STATE_FAILED, true), None);
        assert_eq!(failed["detail"], "boom");
        assert_eq!(failed["actions"][0]["cmd"], "channelIdentitySetup");
        assert_eq!(failed["actions"][0]["params"], json!([{ "auth_address": "epix1alice" }]));

        let off = status_value(&row(STATE_PUBLISHED, false), None);
        assert_eq!(off["state"], "off");
        assert_eq!(off["actions"][0]["label"], "Turn channels on");
        assert_eq!(setup_json(&row(STATE_PENDING, false), None)["state"], "off");
    }

    #[test]
    fn a_device_on_hold_says_why_and_offers_both_choices() {
        let held = status_value(&row(STATE_PUBLISHED, true), Some(HOLD_OTHER_COMPUTER));
        assert_eq!(held["state"], "hold");
        assert!(held["detail"].as_str().unwrap().starts_with("another computer is using this identity"));
        let commands: Vec<&str> = held["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|action| action["cmd"].as_str().unwrap())
            .collect();
        assert_eq!(
            commands,
            ["channelIdentityUseThisComputer", "channelIdentityRetire", "channelIdentitySetEnabled"]
        );
        assert_eq!(setup_json(&row(STATE_PUBLISHED, true), Some(HOLD_OTHER_COMPUTER))["hold"], "other_computer");

        // A retired computer can still be chosen later.
        let retired = status_value(&row(STATE_PUBLISHED, true), Some(HOLD_RETIRED));
        assert_eq!(retired["state"], "hold");
        assert_eq!(retired["actions"][0]["cmd"], "channelIdentityUseThisComputer");
        assert_eq!(retired["actions"].as_array().unwrap().len(), 2);

        // Channels that are off stay "off", hold or not.
        assert_eq!(status_value(&row(STATE_PUBLISHED, false), Some(HOLD_RETIRED))["state"], "off");
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff_secs(0), 1);
        assert_eq!(backoff_secs(3), 8);
        assert_eq!(backoff_secs(20), MAX_BACKOFF_SECS);
        assert!(matches!(classify("no peers".into()), SetupError::Transient(_)));
        assert!(matches!(
            classify("channel auth key does not match the linked address".into()),
            SetupError::Definite(_)
        ));
    }
}
