//! Public directory entries and ballots use separate signatures. Only a target
//! commitment and a fixed choice are present in a moderation ballot.

use super::{valid_address, valid_key, MAX_ENTRIES, MAX_VOTERS, MAX_VOTES};
use crate::AppState;
use epix_chain::{XidIdentitySnapshot, XidIdentityStatus};
use futures_util::future::try_join_all;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ENTRY_BYTES: usize = 32 * 1024;
const LOOKUPS: usize = 8;
const INVALID: &str = "Invalid signed directory record";
const NOT_ACTIVE: &str = "This signer is not an active linked xID identity";
const UNAVAILABLE: &str = "Cannot verify directory signers against the chain";
const TOO_MANY: &str = "Directory verification limit exceeded";

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ballot {
    pub xid: String,
    pub auth: String,
    pub key: String,
    pub reason: String,
    pub signature: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub(super) struct Count {
    pub remove: usize,
    pub total: usize,
    pub own: Option<String>,
    pub removed: bool,
}

#[derive(Clone, Copy)]
enum Statement<'a> {
    Vote(&'a str, &'a str),
    Listing(&'a str),
}

fn canonical_xid(xid: &str) -> bool {
    xid.strip_suffix(".epix").is_some_and(|name| {
        name.len() <= 64
            && AppState::valid_xid_label(name)
            && !name.ends_with('-')
            && epix_core::classify_label(name) == epix_core::LabelClass::Name
    })
}

fn valid_vote(key: &str, reason: &str) -> bool {
    valid_key(key) && matches!(reason, "malware" | "abuse" | "scam" | "keep")
}

// ecdsaSign refuses JSON objects. recordSign reserves ctx for a node-selected
// file path and cannot issue either of these structured contexts.
fn payload(index: &str, xid: &str, auth: &str, statement: Statement<'_>) -> Result<String, String> {
    if !canonical_xid(xid)
        || auth.len() != 43
        || !epix_crypt::is_valid_address(auth)
        || !valid_address(index)
    {
        return Err(INVALID.into());
    }
    let message = match statement {
        Statement::Vote(key, reason) if valid_vote(key, reason) => {
            serde_json::json!({"ctx": ["epix-directory-vote-v1", index, xid, auth, key, reason]})
        }
        Statement::Listing(data) if !data.is_empty() && data.len() <= MAX_ENTRY_BYTES => {
            serde_json::json!({"ctx": ["epix-directory-entry-v1", index, xid, auth, data]})
        }
        _ => return Err(INVALID.into()),
    };
    Ok(message.to_string())
}

fn active(snapshot: &XidIdentitySnapshot, xid: &str, auth: &str) -> bool {
    snapshot.canonical_name == xid
        && snapshot.status_for(auth) == Some(XidIdentityStatus::Active)
        && snapshot
            .identities
            .iter()
            .filter(|i| i.auth_address == auth)
            .all(|i| i.revoked_at == 0 && i.revoked_at_time == 0)
}

async fn linked(state: &AppState, xid: &str, signers: &BTreeSet<&str>) -> Result<bool, String> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(links) = crate::state::xid_test::lookup(xid) {
        return Ok(signers.iter().all(|auth| {
            links.iter().any(|link| {
                link.address == *auth
                    && link.active
                    && link.revoked_at == 0
                    && link.revoked_at_time == 0
            })
        }));
    }
    // A failed proof or RPC cannot be silently dropped from a vote denominator.
    let snapshot = state
        .xid_identity_snapshot(xid)
        .await
        .map_err(|_| UNAVAILABLE)?;
    Ok(snapshot.is_some_and(|s| signers.iter().all(|auth| active(&s, xid, auth))))
}

async fn sign_statement(
    state: &AppState,
    caller: &str,
    index: &str,
    statement: Statement<'_>,
) -> Result<(String, String, String), String> {
    let (xid, auth) = {
        let user = state.user.read().await;
        let identity = user.identity_for(caller).ok_or(epix_user::XID_REQUIRED)?;
        (identity.xid(), identity.auth_address.clone())
    };
    let message = payload(index, &xid, &auth, statement)?;
    if !linked(state, &xid, &BTreeSet::from([auth.as_str()])).await? {
        return Err(NOT_ACTIVE.into());
    }

    // Check the exact same selection after the RPC, holding it through signing.
    let user = state.user.read().await;
    let identity = user
        .identity_for(caller)
        .filter(|selected| selected.auth_address == auth && selected.xid() == xid)
        .ok_or("The selected directory identity changed")?;
    let signature = epix_crypt::sign(&message, &identity.auth_privatekey).map_err(|_| INVALID)?;
    if !epix_crypt::verify(&message, &auth, &signature) {
        return Err(INVALID.into());
    }
    Ok((xid, auth, signature))
}

pub(super) async fn sign(
    state: &AppState,
    caller: &str,
    index: &str,
    key: &str,
    reason: &str,
) -> Result<Ballot, String> {
    let (xid, auth, signature) =
        sign_statement(state, caller, index, Statement::Vote(key, reason)).await?;
    Ok(Ballot {
        xid,
        auth,
        key: key.into(),
        reason: reason.into(),
        signature,
    })
}

pub(super) async fn sign_entry(
    state: &AppState,
    caller: &str,
    index: &str,
    data: &str,
) -> Result<(String, String, String), String> {
    sign_statement(state, caller, index, Statement::Listing(data)).await
}

type Signers<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

fn verify_signature<'a>(
    names: &mut Signers<'a>,
    index: &str,
    xid: &'a str,
    auth: &'a str,
    signature: &str,
    statement: Statement<'_>,
) -> Result<(), String> {
    if signature.len() != 88
        || !epix_crypt::is_canonical_recoverable_signature(signature)
        || !epix_crypt::verify(&payload(index, xid, auth, statement)?, auth, signature)
    {
        return Err(INVALID.into());
    }
    names.entry(xid).or_default().insert(auth);
    Ok(())
}

// Verify signatures before any name lookups. Multiple linked devices of one
// voter must be checked against the same fresh chain snapshot.
async fn inactive_signers(
    state: &AppState,
    names: Signers<'_>,
) -> Result<BTreeSet<String>, String> {
    let names: Vec<_> = names.into_iter().collect();
    let mut inactive = BTreeSet::new();
    for batch in names.chunks(LOOKUPS) {
        let active = try_join_all(
            batch
                .iter()
                .map(|(xid, signers)| linked(state, xid, signers)),
        )
        .await?;
        for ((xid, _), ok) in batch.iter().zip(active) {
            if !ok {
                inactive.insert((*xid).to_owned());
            }
        }
    }
    Ok(inactive)
}

fn check_ballots<'a>(
    names: &mut Signers<'a>,
    index: &str,
    votes: &'a [Ballot],
) -> Result<(), String> {
    for v in votes {
        verify_signature(
            names,
            index,
            &v.xid,
            &v.auth,
            &v.signature,
            Statement::Vote(&v.key, &v.reason),
        )?;
        if names.len() > MAX_VOTERS {
            return Err(TOO_MANY.into());
        }
    }
    Ok(())
}

type SignedEntry = (String, String, String, String);

fn check_entries<'a>(
    names: &mut Signers<'a>,
    index: &str,
    entries: &'a [SignedEntry],
) -> Result<(), String> {
    for (xid, auth, signature, data) in entries {
        verify_signature(names, index, xid, auth, signature, Statement::Listing(data))?;
    }
    Ok(())
}

/// An offline integrity check only for records already admitted locally.
/// Untrusted inputs always need fresh signer authorization as well.
pub(super) fn check_signatures(
    index: &str,
    votes: &[Ballot],
    entries: &[SignedEntry],
) -> Result<(), String> {
    if votes.len() > MAX_VOTES || entries.len() > MAX_ENTRIES {
        return Err(TOO_MANY.into());
    }
    check_ballots(&mut Signers::new(), index, votes)?;
    check_entries(&mut Signers::new(), index, entries)
}

/// Verify every signature before requesting chain data. Return names that
/// no longer have the required active links. A chain error fails the scan.
pub(super) async fn verify(
    state: &AppState,
    index: &str,
    votes: &[Ballot],
    entries: &[SignedEntry],
) -> Result<BTreeSet<String>, String> {
    if votes.len() > MAX_VOTES || entries.len() > MAX_ENTRIES {
        return Err(TOO_MANY.into());
    }
    let mut names = Signers::new();
    for batch in votes.chunks(32) {
        check_ballots(&mut names, index, batch)?;
        tokio::task::yield_now().await;
    }
    for batch in entries.chunks(32) {
        check_entries(&mut names, index, batch)?;
        tokio::task::yield_now().await;
    }
    inactive_signers(state, names).await
}

/// Count verified ballots once per (address commitment, xID). A conflicting
/// keep ballot wins. Two removal reasons are ordered lexically, so peers see
/// the same choice regardless of dissemination order.
pub(super) fn tally(
    votes: &[Ballot],
    own: Option<&str>,
    minimum: usize,
    percent: usize,
) -> BTreeMap<String, Count> {
    let mut choices = BTreeMap::new();
    for vote in votes {
        let reason = vote.reason.as_str();
        if !valid_vote(&vote.key, reason) {
            continue;
        }
        let rank = (reason != "keep", reason);
        let prior = choices
            .entry((&vote.key, vote.xid.as_str()))
            .or_insert(rank);
        *prior = rank.min(*prior);
    }
    let mut counts = BTreeMap::<String, Count>::new();
    for ((key, xid), (remove, reason)) in choices {
        let count = counts.entry(key.clone()).or_default();
        count.total += 1;
        count.remove += usize::from(remove);
        if Some(xid) == own {
            count.own = Some(reason.into());
        }
    }
    for count in counts.values_mut() {
        count.removed = minimum > 0
            && (1..=100).contains(&percent)
            && count.remove >= minimum
            && 100 * count.remove >= percent * count.total;
    }
    counts
}

#[cfg(test)]
mod tests;
