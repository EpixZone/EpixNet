use super::{
    ballots, item_id, item_key, moderation, now_ms, record_key, store::Authority, target_key, Ballot,
    Entry, Policy, Record, Snapshot, INVALID,
};
use crate::command::{WsCommand, WsSession};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(crate) enum Command {
    List,
    Put,
    Vote,
    SetModeration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Put {
    address: String,
    #[serde(default, rename = "itemId", deserialize_with = "item_id")]
    item_id: Option<String>,
    slot: String,
    value: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vote {
    address: String,
    reason: String,
    #[serde(default, rename = "itemId", deserialize_with = "item_id")]
    item_id: Option<String>,
}

// Retain the source digest across signing, including for withdrawals
// whose public records intentionally contain no address or item ID.
pub(super) enum Change {
    Vote { listing: String, ballot: Ballot },
    Put { source: String, entry: Entry },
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

fn allowed(blocked: &BTreeSet<String>, source: &str, key: &str) -> Result<(), String> {
    if blocked.contains(source) {
        return Err(BLOCKED.into());
    }
    if blocked.contains(key) {
        return Err("This item was removed from the directory".into());
    }
    Ok(())
}

fn can_put(
    policy: &Policy,
    blocked: &BTreeSet<String>,
    source: &str,
    key: &str,
) -> Result<(), String> {
    if key != source && !policy.item_listings {
        return Err("This directory does not allow item listings".into());
    }
    allowed(blocked, source, key)
}

fn can_vote(
    local: &Snapshot,
    policy: &Policy,
    listing: &str,
    key: &str,
    xid: &str,
) -> Result<(), String> {
    if !policy.moderation {
        return Err("Community voting is off for this directory".into());
    }
    allowed(&local.blocked(policy), listing, key)?;
    if !local.listed_for_vote(listing, key) {
        return Err(BLOCKED.into());
    }
    if local.votes.iter().any(|v| v.key == key && v.xid == xid) {
        let subject = if key == listing { "listing" } else { "item" };
        return Err(format!("This xID already voted on this {subject}"));
    }
    Ok(())
}

async fn vote(
    session: &WsSession,
    a: &Authority,
    local: &Snapshot,
    request: Vote,
    xid: &str,
) -> Result<Change, String> {
    let listing = target_key(&request.address)?;
    let key = match request.item_id {
        Some(id) => item_key(&request.address, &id)?,
        None => listing.clone(),
    };
    can_vote(local, &a.policy, &listing, &key, xid)?;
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
    Ok(Change::Vote { listing, ballot })
}

async fn put(
    session: &WsSession,
    a: &Authority,
    local: &Snapshot,
    request: Put,
    xid: &str,
) -> Result<Change, String> {
    let key = record_key(&request.address, &request.slot, request.item_id.as_deref())?;
    let source = if request.item_id.is_some() {
        target_key(&request.address)?
    } else {
        key.clone()
    };
    let blocked = local.blocked(&a.policy);
    can_put(&a.policy, &blocked, &source, &key)?;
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
        item_id: request.item_id.filter(|_| !request.value.is_null()),
        value: request.value,
    };
    let data = record.encoded()?;
    if record.references_block(&blocked) {
        return Err(BLOCKED.into());
    }
    let (name, auth, signature) =
        ballots::sign_entry(&session.state, session.address()?, &a.index, &data).await?;
    if name != xid {
        return Err(CHANGED.into());
    }
    Ok(Change::Put {
        source,
        entry: Entry {
            xid: name,
            auth,
            signature,
            record,
        },
    })
}

impl Change {
    // Signing can await an xID lookup. Recheck authorization against the
    // current snapshot while holding the directory mutation lock.
    pub(super) fn commit(
        self,
        current: &Snapshot,
        policy: &Policy,
    ) -> Result<Option<Snapshot>, String> {
        let mut delta = Snapshot::empty(&current.index);
        match self {
            Change::Vote { listing, ballot } => {
                can_vote(current, policy, &listing, &ballot.key, &ballot.xid)?;
                delta.votes.push(ballot);
            }
            Change::Put { source, entry: e } => {
                let blocked = current.blocked(policy);
                can_put(policy, &blocked, &source, &e.record.key)?;
                if e.record.references_block(&blocked) {
                    return Err(BLOCKED.into());
                }
                if current
                    .entries
                    .iter()
                    .any(|v| v.id() == e.id() && v.rank() >= e.rank())
                {
                    return Err(CHANGED.into());
                }
                delta.entries.push(e);
            }
        }
        Ok(Some(delta))
    }
}

#[async_trait]
impl WsCommand for Command {
    fn name(&self) -> &'static str {
        match self {
            Self::List => "communityIndexList",
            Self::Vote => "communityIndexVote",
            Self::SetModeration => "communityIndexSetModeration",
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
            let mut view = state
                .index_snapshot(&a)
                .await?
                .view(&a.policy, own.as_deref());
            view["canSetModeration"] = json!(moderation::can_change(s, &a).await);
            return Ok(view);
        }
        if !s.trusted && state.ui_restrict().await {
            return Err(DENIED.into());
        }
        if matches!(self, Self::SetModeration) {
            return moderation::change(s, path, a, Value::Object(args)).await;
        }
        let identity = state
            .identity_for(caller)
            .await
            .ok_or(epix_user::XID_REQUIRED)?;
        let xid = identity.xid();
        let local = state.index_snapshot(&a).await?;
        let args = Value::Object(args);
        let change = match self {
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
            Self::List | Self::SetModeration => unreachable!(),
        };
        if scope(s, path).await? != a
            || state.identity_for(caller).await.as_ref() != Some(&identity)
        {
            return Err(CHANGED.into());
        }
        let (_, changed) = state
            .index_transaction(&a, |current| change.commit(current, &a.policy))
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
