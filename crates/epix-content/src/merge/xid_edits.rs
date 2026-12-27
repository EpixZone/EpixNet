//! Read-only projection for explicitly linked edits. The stored OR-set and
//! the records sent to peers must retain the originals and all signatures.

use super::{
    author_of, clock_of, content_author, display_winner, frontier_winner, is_deleted, post_id_of,
    sign_of, supersedes_of,
};
use crate::{derive_post_id_keyed, record::hybrid, RecordContext, XidIdentity};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const EDIT_OF: &str = "xid_edit_of";

/// Only call on the result of `merge_orset` with this file's exact context.
/// `devices` comes from the certified directory's forward xID lookup, never
/// from the broader list of writers (which also includes moderators).
/// `editable` comes from the verified owner policy for this collection.
/// None permits ordinary text edits. An explicit list replaces those defaults.
pub fn project_xid_edits(
    verified: Value,
    context: &RecordContext,
    devices: &[XidIdentity],
    editable: Option<&[String]>,
) -> Value {
    project(verified, context, devices, None, editable)
}

/// A new local edit, including a deletion, must match a current anchor and
/// survive the fold. Existing signed deletions remain effective independently.
pub fn accepts_xid_edit(
    verified: Value,
    context: &RecordContext,
    devices: &[XidIdentity],
    draft: &Value,
    editable: Option<&[String]>,
) -> bool {
    if draft.get(EDIT_OF).is_none() {
        return false;
    }
    let view = project(verified, context, devices, Some(draft), editable);
    let Some(records) = view["post"].as_array() else {
        return false;
    };
    // The projection preserves historical tombstones. A deletion can
    // survive in that history even after a later version supersedes it.
    let versions: Vec<_> = records
        .iter()
        .filter(|r| post_id_of(r) == post_id_of(draft))
        .collect();
    display_winner(&versions) == Some(draft)
}

fn project(
    mut verified: Value,
    context: &RecordContext,
    devices: &[XidIdentity],
    draft: Option<&Value>,
    editable: Option<&[String]>,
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
                    && matches_anchor(edit, anchor, context, editable)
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

fn matches_anchor(
    edit: &Value,
    original: &Value,
    context: &RecordContext,
    editable: Option<&[String]>,
) -> bool {
    if context.expected.is_empty()
        || edit["ctx"].as_str() != Some(context.expected.as_str())
        || supersedes_of(edit) < clock_of(original)
        || clock_of(edit) <= supersedes_of(edit)
        || editable.is_some_and(|fields| fields.is_empty())
        || edit.get("deleted").is_some_and(|flag| !flag.is_boolean())
        || ["moderated", "target_author"]
            .iter()
            .any(|k| edit.get(*k).is_some() || original.get(*k).is_some())
    {
        return false;
    }

    eligible_original(original, editable.is_some())
        && (editable.is_some() || is_deleted(edit) || has_text(edit))
        && preserves_fields(edit, original, editable)
}

fn eligible_original(original: &Value, custom: bool) -> bool {
    // Keyed identities belong to a particular author. Never use a keyed
    // record's optional nonce as an alternative proof of its origin.
    match original.get("key") {
        Some(Value::String(key)) if custom && !key.is_empty() => {
            post_id_of(original) == Some(derive_post_id_keyed(author_of(original), key))
        }
        Some(_) => false,
        // Even votes can have a nonce. Require text on the signed original
        // by default, regardless of what an edit adds.
        None => {
            original["nonce"]
                .as_str()
                .is_some_and(|nonce| !nonce.is_empty())
                && (custom || has_text(original))
        }
    }
}

fn has_text(record: &Value) -> bool {
    record["body"].is_string() || record["title"].is_string()
}

fn preserves_fields(edit: &Value, original: &Value, editable: Option<&[String]>) -> bool {
    let deleted = is_deleted(edit);
    let (Some(before), Some(after)) = (original.as_object(), edit.as_object()) else {
        return false;
    };
    // Compare both directions. A missing field differs from a null field.
    // New application identifiers stay immutable without a schema update.
    before.keys().chain(after.keys()).all(|name| {
        if before.get(name) == after.get(name) {
            return true;
        }
        let field = name.as_str();
        match field {
            // Signatures, authors, context and version order are verified
            // separately. They must never be copied from the creator.
            "sign"
            | "author"
            | "ctx"
            | hybrid::PROOF
            | EDIT_OF
            | "clock"
            | "supersedes"
            | "deleted" => true,
            "post_id" | "nonce" | "key" | "date_added" => false,
            _ => {
                let allowed = match editable {
                    None => matches!(field, "body" | "title" | "modified" | "date_edited"),
                    Some(fields) => fields.iter().any(|f| f == field),
                };
                if deleted {
                    // Allow dropping payloads such as attachments. Never
                    // change a target or introduce data in a tombstone.
                    (field == "body" && edit["body"] == "")
                        || (!after.contains_key(name)
                            && (allowed || matches!(field, "body" | "meta")))
                } else {
                    allowed
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{accepts_xid_edit, matches_anchor, project_xid_edits};
    use crate::{
        derive_post_id, derive_post_id_keyed, live_records, make_container, merge_orset,
        record_signed_data, RecordContext, XidIdentity,
    };
    use serde_json::{json, Value};

    fn topic() -> (RecordContext, Value, Value) {
        let ctx = RecordContext::of("forum", "data/users/alice.epix/topics.json", None);
        let nonce = epix_crypt::new_seed();
        let original = json!({
            "author": "first", "nonce":nonce, "date_added": 10,
            "post_id":derive_post_id("first", &nonce, 10), "clock": 1,
            "topic_id":23, "type":"group", "parent_topic_uri":"17_bob.epix", "added":10,
            "title":"Topic", "body":"Text", "meta":{"attachment":"a"}, "custom_id":null
        });
        let mut edit = original.clone();
        edit["author"] = json!("second");
        edit["ctx"] = json!(ctx.expected);
        edit["clock"] = json!(2);
        edit["supersedes"] = json!(1);
        (ctx, original, edit)
    }

    #[test]
    fn topic_text_can_change_but_all_other_application_fields_are_bound() {
        let (ctx, original, mut edit) = topic();
        edit["title"] = json!("New topic");
        edit["body"] = json!("Updated");
        edit["modified"] = json!(20);
        assert!(matches_anchor(&edit, &original, &ctx, None));
        for field in [
            "topic_id",
            "type",
            "parent_topic_uri",
            "added",
            "meta",
            "custom_id",
        ] {
            let mut changed = edit.clone();
            changed[field] = json!("different");
            assert!(!matches_anchor(&changed, &original, &ctx, None), "{field}");
            changed.as_object_mut().unwrap().remove(field);
            assert!(!matches_anchor(&changed, &original, &ctx, None), "{field}");
        }
        edit["unknown"] = Value::Null;
        assert!(!matches_anchor(&edit, &original, &ctx, None));
    }

    #[test]
    fn nonce_based_votes_cannot_opt_themselves_into_text_edits() {
        let (ctx, mut original, mut edit) = topic();
        for row in [&mut original, &mut edit] {
            row.as_object_mut().unwrap().remove("body");
        }
        assert!(matches_anchor(&edit, &original, &ctx, None)); // title only
        for row in [&mut original, &mut edit] {
            row.as_object_mut().unwrap().remove("title");
            row["vote"] = json!(1);
        }
        assert!(!matches_anchor(&edit, &original, &ctx, None));
        edit["body"] = json!("added by the editor");
        assert!(!matches_anchor(&edit, &original, &ctx, None));
        edit["body"] = json!("");
        edit["deleted"] = json!(true);
        assert!(!matches_anchor(&edit, &original, &ctx, None));
    }

    #[test]
    fn custom_fields_replace_defaults_without_loosening_protocol_checks() {
        let (ctx, original, mut edit) = topic();
        let fields = ["score".to_owned()];
        edit["score"] = json!(8);
        assert!(!matches_anchor(&edit, &original, &ctx, None));
        assert!(!matches_anchor(&edit, &original, &ctx, Some(&[])));
        assert!(matches_anchor(&edit, &original, &ctx, Some(&fields)));
        for field in ["body", "modified", "date_edited", "title"] {
            let mut other = edit.clone();
            other[field] = json!("outside the custom list");
            assert!(!matches_anchor(&other, &original, &ctx, Some(&fields)));
        }
        for field in [
            "post_id",
            "nonce",
            "date_added",
            "key",
            "ctx",
            "moderated",
            "target_author",
        ] {
            let mut other = edit.clone();
            other[field] = json!("other");
            let policy = ["score".to_owned(), field.to_owned()];
            assert!(
                !matches_anchor(&other, &original, &ctx, Some(&policy)),
                "{field}"
            );
        }
    }

    #[test]
    fn keyed_records_require_policy_and_the_exact_creator_derived_key() {
        let (ctx, mut original, mut edit) = topic();
        let fields = ["body".to_owned(), "key".to_owned()];
        let id = derive_post_id_keyed("first", "entry");
        for row in [&mut original, &mut edit] {
            row["key"] = json!("entry");
        }
        // A valid nonce-derived id does not authenticate the natural key.
        assert!(!matches_anchor(&edit, &original, &ctx, Some(&fields)));
        for row in [&mut original, &mut edit] {
            row["post_id"] = json!(id);
            row.as_object_mut().unwrap().remove("nonce");
        }
        edit["body"] = json!("Updated");
        assert!(!matches_anchor(&edit, &original, &ctx, None));
        assert!(matches_anchor(&edit, &original, &ctx, Some(&fields)));
        edit["key"] = json!("other");
        assert!(!matches_anchor(&edit, &original, &ctx, Some(&fields)));
    }

    #[test]
    fn tombstone_can_omit_payload_but_cannot_retarget_a_thread() {
        let (ctx, original, mut edit) = topic();
        edit["deleted"] = json!(true);
        edit["body"] = json!("");
        edit.as_object_mut().unwrap().remove("meta");
        assert!(matches_anchor(&edit, &original, &ctx, None));
        edit["parent_topic_uri"] = json!("other");
        assert!(!matches_anchor(&edit, &original, &ctx, None));
        edit.as_object_mut().unwrap().remove("parent_topic_uri");
        assert!(!matches_anchor(&edit, &original, &ctx, None));
    }

    #[test]
    fn custom_policy_is_applied_to_both_writes_and_reads() {
        let ctx = RecordContext::of("app", "data/users/alice.epix/cards.json", None);
        let keys = [epix_crypt::new_seed(), epix_crypt::new_seed()];
        let signers = keys
            .each_ref()
            .map(|k| epix_crypt::privatekey_to_address(k).unwrap());
        let devices = signers.each_ref().map(|s| XidIdentity {
            address: s.clone(),
            active: true,
            revoked_at_time: 0,
        });
        let mut card = json!({
            "author":signers[0], "key":"card", "post_id":derive_post_id_keyed(&signers[0], "card"),
            "date_added":1, "clock":1, "ctx":ctx.expected, "status":"open"
        });
        card["sign"] = json!(epix_crypt::sign(&record_signed_data(&card), &keys[0]).unwrap());
        let mut edit = card.clone();
        edit["xid_edit_of"] = card["sign"].clone();
        edit["author"] = json!(signers[1]);
        edit["clock"] = json!(2);
        edit["supersedes"] = json!(1);
        edit["status"] = json!("closed");
        edit["sign"] = json!(epix_crypt::sign(&record_signed_data(&edit), &keys[1]).unwrap());
        let raw = make_container(vec![card.clone(), edit.clone()]);
        let verified = merge_orset(&Value::Null, &raw, &signers, 100, &ctx);
        let fields = ["status".to_owned()];
        for policy in [None, Some(fields.as_slice())] {
            assert_eq!(
                accepts_xid_edit(verified.clone(), &ctx, &devices, &edit, policy),
                policy.is_some()
            );
            let projected = project_xid_edits(verified.clone(), &ctx, &devices, policy);
            let expected = if policy.is_some() { &edit } else { &card };
            assert_eq!(live_records(&projected), vec![expected.clone()]);
        }
    }
}
