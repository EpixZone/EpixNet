//! One revocable grant per wrapper connection, for one signer on one Xite.
//! The shared recipient seed never leaves the native client. Only the local
//! key derived independently for this Xite is disclosed at unlock.
use super::{html_escape, merger_setting::Approval, IdentityEvent};
use crate::command::{WsCommand, WsSession};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_crypt::sealed::{self, xid};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast::{error::TryRecvError, Receiver};
use zeroize::Zeroizing;

pub(crate) const COMMANDS: &[&str] = &["xidBoxUnlock", "xidBoxLock", "xidBoxOpen", "xidBoxSeal"];
const INVALID: &str = "Invalid xID box parameters";
const DENIED: &str = "Unlock this xID on this Xite first";
const SETTING: &str = "fileKey";
const LOCAL_DOMAIN: &str = "epix/xid/local-scope/v1";
const MAX_BATCH: usize = 32;

pub(crate) enum XidBox {
    Unlock,
    Lock,
    Open,
    Seal,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unlock<'a> {
    address: &'a str,
    signer: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal<'a> {
    address: &'a str,
    signer: &'a str,
    encryption_key: &'a str,
    context: &'a str,
    value: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open<'a> {
    address: &'a str,
    signer: &'a str,
    #[serde(borrow)]
    boxes: Vec<Packet<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet<'a> {
    context: &'a str,
    #[serde(rename = "box")]
    encoded: &'a str,
}

fn decode(text: &str, overhead: usize) -> Result<Vec<u8>, String> {
    let limit = overhead + xid::MAX_PLAINTEXT;
    if text.len() > limit.div_ceil(3) * 4 {
        return Err(INVALID.into());
    }
    let bytes = STANDARD.decode(text).map_err(|_| INVALID)?;
    if !(overhead + 1..=limit).contains(&bytes.len()) {
        return Err(INVALID.into());
    }
    Ok(bytes)
}

fn packets(values: &[Packet<'_>]) -> Result<Vec<(String, Vec<u8>)>, String> {
    values
        .iter()
        .map(|packet| {
            if packet.context.len() > xid::MAX_CONTEXT {
                return Err(INVALID.into());
            }
            Ok((
                packet.context.to_owned(),
                decode(packet.encoded, xid::OVERHEAD)?,
            ))
        })
        .collect()
}

// Identity events also catch switching away and back between two calls.
// Overflow fails closed. No background task or retained private key is needed.
struct Grant {
    approval: Approval,
    changes: Receiver<IdentityEvent>,
}

impl Grant {
    fn current(&mut self, caller: &str) -> bool {
        loop {
            match self.changes.try_recv() {
                Ok(IdentityEvent::Selected { xite, .. }) if xite == caller => return false,
                Ok(IdentityEvent::Removed(signer)) if signer == self.approval.signer => {
                    return false
                }
                Ok(IdentityEvent::DefaultChanged(_)) => return false,
                Ok(_) => continue,
                Err(TryRecvError::Empty) => return true,
                Err(_) => return false,
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct BoxSession {
    generation: u64,
    grant: Option<Grant>,
}

impl BoxSession {
    fn check(&mut self, caller: &str, scope: &Approval) -> Result<(), String> {
        if self
            .grant
            .as_mut()
            .is_some_and(|g| g.approval.same_box_scope(scope) && g.current(caller))
        {
            return Ok(());
        }
        self.grant = None;
        Err(DENIED.into())
    }
}

// Lock can cancel an outstanding prompt or batch without waiting for it.
pub(crate) fn clear(session: &WsSession) -> Result<u64, String> {
    let mut slot = session.xid_box.lock().map_err(|_| DENIED)?;
    slot.grant = None;
    slot.generation = slot.generation.wrapping_add(1);
    Ok(slot.generation)
}

async fn scope(session: &WsSession, address: &str) -> Result<Approval, String> {
    let caller = session.address()?;
    let state = &session.state;
    let approval = Approval::snapshot(state, session.id, caller, address, SETTING).await?;
    if state.xite_has_admin(address).await {
        return Err(DENIED.into());
    }
    Ok(approval)
}

// Re-read the live grant and both verified roots after an interactive or CPU
// step. Never hold the user or metadata guard across the blocking work.
async fn recheck(session: &WsSession, address: &str, before: &Approval) -> Result<(), String> {
    let after = scope(session, address).await?;
    if !before.same_box_scope(&after) {
        return Err(DENIED.into());
    }
    let state = &session.state;
    let _metadata = state.metadata_persistence_lock.lock().await;
    let user = state.user.read().await;
    if !after.current(state) || state.conn_xite(session.id).as_deref() != Some(session.address()?) {
        return Err(DENIED.into());
    }
    before.check_user(&user)?;
    Ok(())
}

async fn seed(session: &WsSession, signer: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(
        session
            .state
            .derive_consumer_seed(sealed::XID_RECIPIENT_DOMAIN, signer)
            .await,
    )
}

async fn unlock(
    session: &WsSession,
    params: &Unlock<'_>,
    mut grant: Grant,
    generation: u64,
) -> Result<Value, String> {
    let caller = session.address()?;
    let label = format!(
        concat!(
            "<strong>Unlock encrypted data for this session?</strong><br>",
            "<bdi>{}</bdi> can decrypt messages for <bdi>{}</bdi> on <bdi>{}</bdi> ",
            "and will receive a local key for that Xite only. ",
            "The Xite can keep this local key and any decrypted data.<br>",
            "Signing address <bdi>{}</bdi>"
        ),
        html_escape(caller),
        html_escape(&grant.approval.xid),
        html_escape(params.address),
        html_escape(params.signer),
    );
    if !session
        .state
        .confirm_to(Some(session.id), caller, &label, "Unlock")
        .await
    {
        return Err(DENIED.into());
    }
    let seed = seed(session, params.signer).await;
    let encryption_key = tokio::task::spawn_blocking(move || sealed::public_key(&seed))
        .await
        .map_err(|_| DENIED)?;
    let key = format!("{}/{}", params.address, params.signer);
    let local = Zeroizing::new(session.state.derive_consumer_seed(LOCAL_DOMAIN, &key).await);
    recheck(session, params.address, &grant.approval).await?;
    let mut slot = session.xid_box.lock().map_err(|_| DENIED)?;
    if generation != slot.generation || !grant.current(caller) {
        return Err(DENIED.into());
    }
    slot.grant = Some(grant);
    Ok(json!({"encryption_key":encryption_key,"scope_key":STANDARD.encode(&*local)}))
}

async fn seal(session: &WsSession, p: &Seal<'_>, mut grant: Grant) -> Result<Value, String> {
    // The signer here identifies the *recipient*, not the local sender.
    if !epix_crypt::is_valid_address(p.signer)
        || p.context.len() > xid::MAX_CONTEXT
        || !sealed::valid_public_key(p.encryption_key)
    {
        return Err(INVALID.into());
    }
    let msg = Zeroizing::new(decode(p.value, 0)?);
    let address = p.address.to_owned();
    let signer = p.signer.to_owned();
    let public = p.encryption_key.to_owned();
    let context = p.context.to_owned();
    let packet =
        tokio::task::spawn_blocking(move || xid::seal(&address, &signer, &public, &context, &msg))
            .await
            .map_err(|_| INVALID)??;
    recheck(session, p.address, &grant.approval).await?;
    if !grant.current(session.address()?) {
        return Err(DENIED.into());
    }
    Ok(Value::String(STANDARD.encode(packet)))
}

async fn open(session: &WsSession, p: &Open<'_>, scope: &Approval) -> Result<Value, String> {
    let caller = session.address()?;
    let check = || {
        session
            .xid_box
            .lock()
            .map_err(|_| DENIED)?
            .check(caller, scope)
    };
    check()?;
    let boxes = packets(&p.boxes)?;
    let address = p.address.to_owned();
    let signer = p.signer.to_owned();
    let seed = seed(session, &signer).await;
    let messages = tokio::task::spawn_blocking(move || {
        let recipient = xid::Recipient::new(&seed);
        boxes
            .into_iter()
            .map(|(context, packet)| {
                // Sales identify the recipient by the selected X-Wing key.
                // The public order does not need to carry an xID name.
                let target = if context.starts_with(super::purchases::BOX_DOMAIN) {
                    super::purchases::BOX_TARGET
                } else { &signer };
                recipient.open(&address, target, &context, &packet)
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|_| DENIED)?;
    recheck(session, p.address, scope).await?;
    check()?;
    Ok(Value::Array(
        messages
            .into_iter()
            .map(|message| {
                message.map_or(Value::Null, |bytes| Value::String(STANDARD.encode(&*bytes)))
            })
            .collect(),
    ))
}

#[async_trait]
impl WsCommand for XidBox {
    fn name(&self) -> &'static str {
        match self {
            Self::Unlock => COMMANDS[0],
            Self::Lock => COMMANDS[1],
            Self::Open => COMMANDS[2],
            Self::Seal => COMMANDS[3],
        }
    }

    async fn handle(&self, session: &WsSession, params: &Value) -> Result<Value, String> {
        if !session.wrapper || session.admin || session.trusted || !params.is_object() {
            return Err(DENIED.into());
        }
        if matches!(self, Self::Lock) {
            let caller = session.address()?;
            if params != &json!({})
                || session.state.conn_xite(session.id).as_deref() != Some(caller)
                || session.state.xite_has_admin(caller).await
                || !session.state.ui_is_loopback().await
            {
                return Err(INVALID.into());
            }
            clear(session)?;
            return Ok(json!("ok"));
        }
        let address = params["address"].as_str().ok_or(INVALID)?;
        let signer = params["signer"].as_str().ok_or(INVALID)?;
        // Pin the manager's exact approval for this operation. The lock is
        // per connection and does not block another page or permission edits.
        let slot = session.merger_setting.lock().await;
        let changes = session.state.subscribe_identity_events();
        let approval = scope(session, address).await?;
        if (address != session.address()? && slot.as_ref() != Some(&approval))
            || (!matches!(self, Self::Seal) && signer != approval.signer)
        {
            return Err(DENIED.into());
        }
        let grant = Grant { approval, changes };
        match self {
            Self::Unlock => {
                let request = Unlock::deserialize(params).map_err(|_| INVALID)?;
                unlock(session, &request, grant, clear(session)?).await
            }
            Self::Open => {
                let boxes = params["boxes"].as_array().ok_or(INVALID)?;
                if !(1..=MAX_BATCH).contains(&boxes.len()) || !boxes.iter().all(Value::is_object) {
                    return Err(INVALID.into());
                }
                let request = Open::deserialize(params).map_err(|_| INVALID)?;
                open(session, &request, &grant.approval).await
            }
            Self::Seal => {
                seal(
                    session,
                    &Seal::deserialize(params).map_err(|_| INVALID)?,
                    grant,
                )
                .await
            }
            Self::Lock => unreachable!(),
        }
    }
}
