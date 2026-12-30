use super::{store::Authority, *};
use crate::command::{WsCommand, WsSession};
use async_trait::async_trait;

pub(crate) enum Command {
    List,
    Put,
    Vote,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Put {
    address: String,
    slot: String,
    value: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vote {
    address: String,
    reason: String,
}

const DENIED: &str = "This Xite cannot use that directory";
const CHANGED: &str = "The selected xID or directory changed";
const BLOCKED: &str = "This address is no longer listed";

async fn scope(session: &WsSession, path: &str) -> Result<Authority, String> {
    let caller = session.address()?;
    let index = if path == "content.json" {
        caller.to_owned()
    } else {
        let Some((target, inner)) = session.state.resolve_merged(caller, path).await? else {
            return Err(DENIED.into());
        };
        if inner != "content.json" || path.split('/').nth(1) != Some(target.as_str()) {
            return Err(DENIED.into());
        }
        target
    };
    let a = session.state.authority_for_index(&index).await?;
    if caller != index && a.policy.manager.as_deref() != Some(caller) {
        return Err(DENIED.into());
    }
    Ok(a)
}

fn allowed(local: &Snapshot, policy: &Policy, key: &str) -> Result<(), String> {
    if local.blocked(policy).contains(key) {
        return Err(BLOCKED.into());
    }
    Ok(())
}

fn can_vote(local: &Snapshot, policy: &Policy, key: &str, xid: &str) -> Result<(), String> {
    allowed(local, policy, key)?;
    if !local.listed(key) {
        return Err(BLOCKED.into());
    }
    if local.votes.iter().any(|v| v.key == key && v.xid == xid) {
        return Err("This xID already voted on this listing".into());
    }
    Ok(())
}

async fn vote(
    session: &WsSession,
    a: &Authority,
    local: &Snapshot,
    request: Vote,
    xid: &str,
) -> Result<Snapshot, String> {
    let key = target_key(&request.address)?;
    can_vote(local, &a.policy, &key, xid)?;
    let ballot = ballots::sign(
        &session.state,
        session.address()?,
        &a.index,
        &key,
        &request.reason,
    )
    .await?;
    if ballot.xid != xid {
        return Err(CHANGED.into());
    }
    let mut delta = Snapshot::empty(&a.index);
    delta.votes.push(ballot);
    Ok(delta)
}

async fn put(
    session: &WsSession,
    a: &Authority,
    local: &Snapshot,
    request: Put,
    xid: &str,
) -> Result<Snapshot, String> {
    let key = target_key(&request.address)?;
    allowed(local, &a.policy, &key)?;
    let previous = local
        .entries
        .iter()
        .find(|e| e.xid == xid && e.record.key == key && e.record.slot == request.slot);
    if request.value.is_null() && previous.is_none() {
        return Err("Missing directory entry".into());
    }
    if request.slot != "listing" && !local.listed(&key) && !request.value.is_null() {
        return Err(BLOCKED.into());
    }
    let record = Record {
        key,
        slot: request.slot,
        clock: now_ms().max(previous.map_or(0, |e| e.record.clock + 1)),
        address: (!request.value.is_null()).then_some(request.address),
        value: request.value,
    };
    let data = record.encoded()?;
    let (name, auth, signature) =
        ballots::sign_entry(&session.state, session.address()?, &a.index, &data).await?;
    if name != xid {
        return Err(CHANGED.into());
    }
    let mut delta = Snapshot::empty(&a.index);
    delta.entries.push(Entry {
        xid: name,
        auth,
        signature,
        record,
    });
    Ok(delta)
}

#[async_trait]
impl WsCommand for Command {
    fn name(&self) -> &'static str {
        match self {
            Self::List => "communityIndexList",
            Self::Vote => "communityIndexVote",
            Self::Put => "communityIndexPut",
        }
    }

    async fn handle(&self, s: &WsSession, params: &Value) -> Result<Value, String> {
        let mut args = params.as_object().ok_or(INVALID)?.clone();
        let path = args
            .remove("inner_path")
            .unwrap_or_else(|| json!("content.json"));
        let path = path.as_str().ok_or(INVALID)?;
        let a = scope(s, path).await?;
        let state = &s.state;
        let caller = s.address()?;
        if matches!(self, Self::List) {
            if !args.is_empty() {
                return Err(INVALID.into());
            }
            // Serve the last committed snapshot offline. A successful pull
            // updates open tabs through setSiteInfo, even with the same root.
            state.community_sync(&a.index).await?;
            if scope(s, path).await? != a {
                return Err(CHANGED.into());
            }
            let own = state.identity_for(caller).await.map(|id| id.xid());
            return Ok(state
                .index_snapshot(&a)
                .await?
                .view(&a.policy, own.as_deref()));
        }
        if !s.trusted && state.ui_restrict().await {
            return Err(DENIED.into());
        }
        let identity = state
            .identity_for(caller)
            .await
            .ok_or(epix_user::XID_REQUIRED)?;
        let xid = identity.xid();
        let local = state.index_snapshot(&a).await?;
        let args = Value::Object(args);
        let delta = match self {
            Self::Vote => {
                vote(
                    s,
                    &a,
                    &local,
                    serde_json::from_value(args).map_err(|_| INVALID)?,
                    &xid,
                )
                .await?
            }
            Self::Put => {
                put(
                    s,
                    &a,
                    &local,
                    serde_json::from_value(args).map_err(|_| INVALID)?,
                    &xid,
                )
                .await?
            }
            Self::List => unreachable!(),
        };
        if scope(s, path).await? != a
            || state.identity_for(caller).await.as_ref() != Some(&identity)
        {
            return Err(CHANGED.into());
        }
        let (_, changed) = state
            .index_transaction(&a, |current| {
                if let Some(v) = delta.votes.first() {
                    can_vote(current, &a.policy, &v.key, &xid)?;
                }
                if let Some(e) = delta.entries.first() {
                    allowed(current, &a.policy, &e.record.key)?;
                    if e.record.references_block(&current.blocked(&a.policy)) {
                        return Err(BLOCKED.into());
                    }
                    if current
                        .entries
                        .iter()
                        .any(|v| v.id() == e.id() && v.rank() >= e.rank())
                    {
                        return Err(CHANGED.into());
                    }
                }
                Ok(Some(delta))
            })
            .await?;
        if changed {
            state
                .push_xite_info_event_excluding(&a.index, "community_index", Some(s.id))
                .await;
            state.community_publish(&a.index).await;
        }
        Ok(json!("ok"))
    }
}
