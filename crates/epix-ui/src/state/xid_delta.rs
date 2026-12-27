//! A peer can receive a linked edit before the creator's version. Carry
//! the exact signed record it refers to, even when a relay already has it.

use epix_content::RecordContext;
use serde_json::Value;
use std::collections::HashSet;

fn records(container: &Value) -> &[Value] {
    container["post"].as_array().map_or(&[], Vec::as_slice)
}

/// Both inputs must be independently verified OR-sets for this file. Compute
/// novelty first. Replaying a complete delta must not cause another relay.
pub(super) fn additions(
    previous: &Value,
    current: &Value,
    context: &RecordContext,
    is_authorized: impl FnOnce() -> bool,
) -> Vec<Value> {
    let old: HashSet<_> = records(previous)
        .iter()
        .filter_map(|r| r["sign"].as_str())
        .collect();
    let rows = records(current);
    let novel = |r: &Value| r["sign"].as_str().is_some_and(|sign| !old.contains(sign));
    let mut needed = HashSet::new();
    // An original that is itself new already travels as a normal addition.
    // Resolve the effective rules only when an old proof may need resending.
    if !old.is_empty() && !context.expected.is_empty() {
        for edit in rows {
            let Some(sig) = edit["xid_edit_of"].as_str() else {
                continue;
            };
            if edit["deleted"] != true
                && edit["ctx"] == context.expected
                && novel(edit)
                && old.contains(sig)
            {
                needed.insert((edit["post_id"].as_i64(), sig));
            }
        }
    }
    let carry_anchors = !needed.is_empty() && is_authorized();
    // A tombstone is independently verifiable. Never reattach deleted
    // content, even when the deletion and a delayed edit arrive together.
    let mut deleted = HashSet::new();
    if carry_anchors {
        for r in rows.iter().filter(|r| r["deleted"] == true) {
            deleted.insert((r["post_id"].as_i64(), r["target_author"].as_str()));
        }
    }
    // Select from the verified union once, retaining deterministic order,
    // all proof fields, and just one copy of each shared anchor.
    rows.iter()
        .filter(|r| {
            if novel(r) {
                return true;
            }
            if !carry_anchors || r.get("xid_edit_of").is_some() || r["deleted"] == true {
                return false;
            }
            let id = r["post_id"].as_i64();
            r["sign"]
                .as_str()
                .is_some_and(|sig| needed.contains(&(id, sig)))
                && !deleted.contains(&(id, None))
                && !deleted.contains(&(id, r["author"].as_str()))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{additions, records, RecordContext};
    use epix_content::{live_records, make_container, merge::project_xid_edits, merge_orset};
    use serde_json::{json, Value};

    const TOPICS: &str = "data/users/alice.epix/topics.json";
    const RECIPES: &str = "data/users/alice.epix/recipes.json";

    #[test]
    fn a_relay_with_the_original_forwards_both_proofs_to_an_empty_peer() {
        use epix_content::record::hybrid;

        let keys = [epix_crypt::new_seed(), epix_crypt::new_seed()];
        let signers = keys
            .each_ref()
            .map(|key| epix_crypt::privatekey_to_address(key).unwrap());
        let devices = signers.each_ref().map(|address| epix_content::XidIdentity {
            address: address.clone(),
            active: true,
            revoked_at_time: 0,
        });
        let mut seeds = [[0u8; 32]; 2];
        let mut root = json!({});
        for (seed, address) in seeds.iter_mut().zip(&signers) {
            getrandom::fill(seed).unwrap();
            let enrollment = hybrid::enrollment(address, seed).unwrap();
            root[hybrid::KEYS][address] = enrollment["fingerprint"].clone();
        }
        for path in [TOPICS, RECIPES] {
            let ctx = RecordContext::of("hub", path, Some(&root));
            let nonce = epix_crypt::new_seed();
            let mut original = json!({
                "post_id": epix_content::derive_post_id(&signers[0], &nonce, 1),
                "author":signers[0], "nonce":nonce, "date_added":1, "clock":1,
                "ctx":ctx.expected, "body":"original", "supersedes":0
            });
            if path == TOPICS {
                original["topic_id"] = json!(11);
            } else {
                original["ingredients"] = json!(["flour", "water"]);
            }
            let mut edit = original.clone();
            hybrid::sign(&mut original, &keys[0], &seeds[0], &ctx).unwrap();
            edit["author"] = json!(signers[1]);
            edit["xid_edit_of"] = original["sign"].clone();
            edit["clock"] = json!(2);
            edit["supersedes"] = json!(1);
            edit["body"] = json!("from the phone");
            hybrid::sign(&mut edit, &keys[1], &seeds[1], &ctx).unwrap();

            let merge = |prior: &Value, records| {
                merge_orset(prior, &make_container(records), &signers, 100, &ctx)
            };
            let baseline = merge(&Value::Null, vec![original.clone()]);
            let updated = merge(&baseline, vec![edit.clone()]);
            let sent = additions(&baseline, &updated, &ctx, || true);
            assert_eq!(sent, [original, edit.clone()]);
            let relay = merge(&baseline, sent);
            let forwarded = additions(&baseline, &relay, &ctx, || true);
            let empty_peer = merge(&Value::Null, forwarded);
            assert_eq!(empty_peer, updated);
            assert_eq!(
                live_records(&project_xid_edits(empty_peer, &ctx, &devices, None)),
                vec![edit]
            );
            assert!(additions(&relay, &updated, &ctx, || panic!("replayed edit")).is_empty());
        }
    }

    #[test]
    fn only_authorized_exact_references_add_an_anchor_once() {
        let ctx = RecordContext::of("hub", TOPICS, None);
        let original = json!({"post_id":1,"sign":"a","author":"laptop"});
        let unrelated = json!({"post_id":2,"sign":"b"});
        let first = json!({"post_id":1,"sign":"c","xid_edit_of":"a","ctx":ctx.expected});
        let second = json!({"post_id":1,"sign":"d","xid_edit_of":"a","ctx":ctx.expected});
        let previous = make_container(vec![original.clone(), unrelated.clone()]);
        let current = make_container(vec![
            original.clone(),
            unrelated,
            first.clone(),
            second.clone(),
        ]);
        assert_eq!(
            additions(&previous, &current, &ctx, || true),
            [original.clone(), first.clone(), second.clone()]
        );
        assert_eq!(
            additions(&previous, &current, &ctx, || false),
            [first.clone(), second]
        );
        let wrong_id = json!({"post_id":2,"sign":"e","xid_edit_of":"a","ctx":ctx.expected});
        let current = make_container(vec![original.clone(), wrong_id.clone()]);
        assert_eq!(additions(&previous, &current, &ctx, || true), [wrong_id]);
        let deleted = json!({"post_id":1,"sign":"f","deleted":true});
        let previous = make_container(vec![original.clone(), deleted.clone()]);
        let current = make_container(vec![original, deleted, first.clone()]);
        assert_eq!(additions(&previous, &current, &ctx, || true), [first]);
    }

    #[test]
    fn deletion_deltas_do_not_reattach_removed_content() {
        let ctx = RecordContext::of("hub", TOPICS, None);
        let original = json!({"post_id":1,"sign":"a","author":"laptop","body":"removed"});
        let edit = json!({"post_id":1,"sign":"b","xid_edit_of":"a","ctx":ctx.expected});
        let delete =
            json!({"post_id":1,"sign":"c","xid_edit_of":"a","ctx":ctx.expected,"deleted":true});
        let previous = make_container(vec![original.clone()]);
        let current = make_container(vec![original.clone(), delete.clone()]);
        assert_eq!(
            additions(&previous, &current, &ctx, || panic!("no proof needed")),
            [delete.clone()]
        );
        let current = make_container(vec![original, edit.clone(), delete.clone()]);
        assert_eq!(
            additions(&previous, &current, &ctx, || true),
            [edit, delete]
        );
    }

    #[test]
    fn ordinary_additions_and_new_proof_pairs_skip_the_rule_lookup() {
        let ctx = RecordContext::of("hub", RECIPES, None);
        let previous = make_container(vec![json!({"post_id":1,"sign":"a"})]);
        let original = json!({"post_id":2,"sign":"b","ctx":ctx.expected});
        let edit = json!({"post_id":2,"sign":"c","xid_edit_of":"b","ctx":ctx.expected});
        for additions_only in [vec![original.clone()], vec![original, edit]] {
            let mut rows = records(&previous).to_vec();
            rows.extend_from_slice(&additions_only);
            assert_eq!(
                additions(&previous, &make_container(rows), &ctx, || panic!(
                    "no old proof needed"
                )),
                additions_only
            );
        }
    }
}
