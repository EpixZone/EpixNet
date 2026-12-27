//! An Epix Post peer can receive an edit before the creator's version. Carry
//! the exact signed record it refers to, even when a relay already has it.

use epix_content::RecordContext;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub(super) fn post_hub(contents: &HashMap<String, Value>) -> bool {
    contents
        .get("content.json")
        .is_some_and(|root| root["merged_type"] == "EpixPost")
}

fn edit_file(path: &str) -> bool {
    path.strip_prefix("data/users/")
        .and_then(|tail| tail.split_once('/'))
        .is_some_and(|(name, file)| {
            epix_content::xid::valid_name(name) && matches!(file, "posts.json" | "comments.json")
        })
}

fn records(container: &Value) -> &[Value] {
    container["post"].as_array().map_or(&[], Vec::as_slice)
}

/// Both inputs must be independently verified OR-sets for this file. Compute
/// novelty first. Replaying a complete delta must not cause another relay.
pub(super) fn additions(
    previous: &Value,
    current: &Value,
    epix_post: bool,
    path: &str,
    context: &RecordContext,
) -> Vec<Value> {
    let old: HashSet<_> = records(previous)
        .iter()
        .filter_map(|r| r["sign"].as_str())
        .collect();
    let rows = records(current);
    let novel = |r: &Value| r["sign"].as_str().is_some_and(|sign| !old.contains(sign));
    let linked = epix_post && edit_file(path) && !context.expected.is_empty();
    let mut needed = HashSet::new();
    if linked {
        for edit in rows.iter().filter(|r| novel(r)) {
            if let Some(sig) = edit["xid_edit_of"].as_str() {
                if edit["ctx"] == context.expected {
                    needed.insert((edit["post_id"].as_i64(), sig));
                }
            }
        }
    }
    // A delayed edit must not resend the creator's body when the receiver
    // would miss an older deletion. Newly added tombstones travel in-band.
    let mut deleted = HashSet::new();
    if !needed.is_empty() {
        for r in rows.iter().filter(|r| r["deleted"] == true && !novel(r)) {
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
            if needed.is_empty() || r.get("xid_edit_of").is_some() || r["deleted"] == true {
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
    use super::*;
    use epix_content::{live_records, make_container, merge::project_xid_edits, merge_orset};
    use serde_json::json;

    const POSTS: &str = "data/users/alice.epix/posts.json";
    const COMMENTS: &str = "data/users/alice.epix/comments.json";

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
        let mut root = json!({"merged_type": "EpixPost"});
        for (seed, address) in seeds.iter_mut().zip(&signers) {
            getrandom::fill(seed).unwrap();
            let enrollment = hybrid::enrollment(address, seed).unwrap();
            root[hybrid::KEYS][address] = enrollment["fingerprint"].clone();
        }
        let hub = post_hub(&HashMap::from([("content.json".into(), root.clone())]));
        assert!(hub);
        for path in [POSTS, COMMENTS] {
            let ctx = RecordContext::of("hub", path, Some(&root));
            let nonce = epix_crypt::new_seed();
            let mut original = json!({
                "post_id": epix_content::derive_post_id(&signers[0], &nonce, 1),
                "author":signers[0], "nonce":nonce, "date_added":1, "clock":1,
                "ctx":ctx.expected, "body":"original", "supersedes":0
            });
            if path == COMMENTS {
                original["comment_id"] = json!(11);
                original["post_uri"] = json!("bob.epix_42");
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
            let sent = additions(&baseline, &updated, hub, path, &ctx);
            assert_eq!(sent, [original, edit.clone()]);
            let relay = merge(&baseline, sent);
            let forwarded = additions(&baseline, &relay, hub, path, &ctx);
            let empty_peer = merge(&Value::Null, forwarded);
            assert_eq!(empty_peer, updated);
            assert_eq!(
                live_records(&project_xid_edits(empty_peer, &ctx, &devices)),
                vec![edit]
            );
            assert!(additions(&relay, &updated, hub, path, &ctx).is_empty());
        }
    }

    #[test]
    fn only_exact_references_in_post_hubs_add_an_anchor_once() {
        let ctx = RecordContext::of("hub", POSTS, None);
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
            additions(&previous, &current, true, POSTS, &ctx),
            [original.clone(), first.clone(), second.clone()]
        );
        for (hub, path) in [
            (false, POSTS),
            (true, "data/users/alice.epix/comment_likes.json"),
            (true, "data/users/alice.epix/nested/posts.json"),
            (true, "data/users/key/posts.json"),
        ] {
            assert_eq!(
                additions(&previous, &current, hub, path, &ctx),
                [first.clone(), second.clone()]
            );
        }
        let wrong_id = json!({"post_id":2,"sign":"e","xid_edit_of":"a","ctx":ctx.expected});
        let current = make_container(vec![original.clone(), wrong_id.clone()]);
        assert_eq!(
            additions(&previous, &current, true, POSTS, &ctx),
            [wrong_id]
        );
        let deleted = json!({"post_id":1,"sign":"f","deleted":true});
        let previous = make_container(vec![original.clone(), deleted.clone()]);
        let current = make_container(vec![original, deleted, first.clone()]);
        assert_eq!(additions(&previous, &current, true, POSTS, &ctx), [first]);
    }
}
