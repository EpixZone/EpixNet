//! Read-only projection for explicitly linked edits. The stored OR-set and
//! the records sent to peers must retain the originals and all signatures.

use super::{
    author_of, clock_of, content_author, frontier_winner, is_deleted, post_id_of, sign_of,
    supersedes_of,
};
use crate::{RecordContext, XidIdentity};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const EDIT_OF: &str = "xid_edit_of";

/// Only call on the result of `merge_orset` with this file's exact context.
/// `devices` comes from the certified directory's forward xID lookup, never
/// from the broader list of writers (which also includes moderators).
pub fn project_xid_edits(
    verified: Value,
    context: &RecordContext,
    devices: &[XidIdentity],
) -> Value {
    project(verified, context, devices, None)
}

/// A new local edit, including a deletion, must match a current anchor and
/// survive the fold. Existing signed deletions remain effective independently.
pub fn accepts_xid_edit(
    verified: Value,
    context: &RecordContext,
    devices: &[XidIdentity],
    draft: &Value,
) -> bool {
    draft.get(EDIT_OF).is_some()
        && project(verified, context, devices, Some(draft))["post"]
            .as_array()
            .is_some_and(|rows| rows.contains(draft))
}

fn project(
    mut verified: Value,
    context: &RecordContext,
    devices: &[XidIdentity],
    draft: Option<&Value>,
) -> Value {
    let Some(records) = verified.get_mut("post").and_then(Value::as_array_mut) else {
        return verified;
    };
    if !records.iter().any(|r| r.get(EDIT_OF).is_some()) {
        return verified;
    }
    let active: BTreeSet<_> = devices
        .iter()
        .filter(|key| key.active && key.revoked_at_time == 0)
        .map(|key| key.address.as_str())
        .collect();
    let mut groups: BTreeMap<i64, Vec<&Value>> = BTreeMap::new();
    for r in records.iter() {
        if let Some(id) = post_id_of(r) {
            groups.entry(id).or_default().push(r);
        }
    }

    let mut keep = BTreeSet::new();
    for versions in groups.values() {
        let (ordinary, edits): (Vec<_>, Vec<_>) = versions
            .iter()
            .copied()
            .partition(|r| r.get(EDIT_OF).is_none());
        let owner = content_author(&ordinary);
        let anchors: BTreeMap<_, _> = ordinary
            .iter()
            .copied()
            .filter(|r| {
                !is_deleted(r) && Some(author_of(r)) == owner && active.contains(author_of(r))
            })
            .map(|r| (sign_of(r), r))
            .collect();
        // Historical tombstones use the normal moderation rules, even
        // after a key is unlinked. Never treat the proposed deletion as
        // historical before its anchor and both devices have been checked.
        let linked: Vec<_> = edits
            .into_iter()
            .filter(|edit| {
                if is_deleted(edit) && Some(*edit) != draft {
                    return true;
                }
                let Some(anchor) = edit[EDIT_OF].as_str().and_then(|sig| anchors.get(sig)) else {
                    return false;
                };
                active.contains(author_of(edit))
                    && author_of(edit) != author_of(anchor)
                    && matches_anchor(edit, anchor, context)
            })
            .collect();

        // Preserve normal deletion and moderation semantics. A second device
        // cannot resurrect a tombstoned post by choosing a higher clock.
        if linked.is_empty()
            || ordinary.iter().chain(&linked).any(|r| {
                is_deleted(r)
                    && r["target_author"]
                        .as_str()
                        .is_none_or(|target| Some(target) == owner)
            })
        {
            keep.extend(ordinary.iter().map(|r| sign_of(r)));
            keep.extend(linked.iter().filter(|r| is_deleted(r)).map(|r| sign_of(r)));
            continue;
        }
        let candidates: Vec<_> = ordinary
            .into_iter()
            .filter(|r| !is_deleted(r) && Some(author_of(r)) == owner)
            .chain(linked)
            .collect();
        // Give the existing DB and feed folds the same unmodified signed
        // version. The signature still identifies the actual editing device.
        if let Some(winner) = frontier_winner(&candidates) {
            keep.insert(sign_of(winner));
        }
    }
    let keep: BTreeSet<String> = keep.into_iter().map(str::to_owned).collect();
    records.retain(|r| keep.contains(sign_of(r)));
    verified
}

fn matches_anchor(edit: &Value, original: &Value, context: &RecordContext) -> bool {
    !context.expected.is_empty()
        && edit["ctx"].as_str() == Some(context.expected.as_str())
        && original["nonce"]
            .as_str()
            .is_some_and(|nonce| !nonce.is_empty())
        && original.get("key").is_none()
        && edit.get("key").is_none()
        && edit.get("moderated").is_none()
        && edit.get("target_author").is_none()
        && supersedes_of(edit) >= clock_of(original)
        && clock_of(edit) > supersedes_of(edit)
        && ["nonce", "date_added", "comment_id", "post_uri", "reply_to"]
            .iter()
            .all(|k| edit.get(*k) == original.get(*k))
        && (is_deleted(edit) || edit.get("meta") == original.get("meta"))
}
