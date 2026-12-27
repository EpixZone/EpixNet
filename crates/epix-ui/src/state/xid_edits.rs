//! Only current devices of a certified xID can edit one another's signed
//! records. Collection signers may also include moderators and site owners.

use super::xid_edit_rules::EditRules;
use epix_content::{RecordContext, XidIdentity, XidMap};
use serde_json::Value;

// A checkpoint from disk can still verify historical content, but cannot
// establish that a device is still linked. Do not reuse the moderator list.
pub(super) fn current_devices(
    identities: &[epix_chain::Identity],
    from_cache: bool,
) -> Option<Vec<XidIdentity>> {
    if from_cache || identities.len() < 2 {
        return None;
    }
    let mut seen = std::collections::HashSet::new();
    let mut active = Vec::new();
    for key in identities {
        if !seen.insert(&key.address) {
            return None;
        }
        if key.active && key.revoked_at == 0 && key.revoked_at_time == 0 {
            active.push(XidIdentity {
                address: key.address.clone(),
                active: true,
                revoked_at_time: 0,
            });
        }
    }
    (active.len() >= 2).then_some(active)
}

pub(super) fn contains_edit(container: &Value) -> bool {
    container["post"].as_array().is_some_and(|rows| {
        rows.iter()
            .any(|record| record.get("xid_edit_of").is_some())
    })
}

// Avoid parsing unrelated file writes. This is just a preflight filter.
// Both the actual draft and the declaration are checked under the locks.
pub(super) fn has_edit(path: &str, bytes: &[u8]) -> bool {
    path.rsplit('/')
        .nth(1)
        .is_some_and(epix_content::xid::valid_name)
        && bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
        && serde_json::from_slice::<Value>(bytes)
            .ok()
            .is_some_and(|v| contains_edit(&v))
}

/// Fail before writing or answering the page if a stale read, changed
/// identity or unavailable proof would make this version invisible.
pub(super) fn check_write(
    authority: &super::VerifiedMergeAuthority,
    path: &str,
    signer: &str,
    existing: &Value,
    incoming: &Value,
) -> Result<(), String> {
    let rules = authority
        .edit_rules(path)
        .ok_or("Linked edits require a declared merge collection in a certified xID directory")?;
    let devices = authority
        .edit_devices
        .get(&rules.name)
        .ok_or("Could not verify both devices for this xID. Reconnect and try again.")?;
    let context = authority.record_context(path);
    let verified = epix_content::merge_orset(
        existing,
        incoming,
        &authority.signers,
        epix_core::now_ms(),
        &context,
    );
    let [edit] = incoming["post"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    else {
        return Err("Save one linked edit at a time".into());
    };
    if edit["author"] != signer
        || !epix_content::merge::accepts_xid_edit(
            verified,
            &context,
            devices,
            edit,
            rules.editable.as_deref(),
        )
    {
        return Err(
            "Cannot verify this edit against the original record. Sync this Xite and try again."
                .into(),
        );
    }
    Ok(())
}

pub(super) fn project(
    verified: Value,
    context: &RecordContext,
    devices: &XidMap,
    resolve: impl FnOnce() -> Option<EditRules>,
) -> Value {
    if !contains_edit(&verified) {
        return verified;
    }
    // A marked edit is never an independent record. An unavailable lookup
    // or an invalid declaration must not turn its signer into the creator.
    let rules = resolve();
    let keys = rules
        .as_ref()
        .and_then(|r| devices.get(&r.name))
        .map(Vec::as_slice)
        .unwrap_or_default();
    let editable = rules.as_ref().and_then(|r| r.editable.as_deref());
    epix_content::merge::project_xid_edits(verified, context, keys, editable)
}

#[cfg(test)]
mod tests {
    use super::super::xid_edit_rules;
    use super::{
        check_write, current_devices, has_edit, project, EditRules, RecordContext, Value,
        XidIdentity, XidMap,
    };
    use epix_content::{
        derive_post_id, live_records, make_container, merge_orset, record_signed_data,
    };
    use epix_feed::adapter::{records_from_container, FeedDescriptor};
    use serde_json::json;
    use std::collections::HashMap;

    const MANIFEST: &str = "data/users/alice.epix/content.json";
    const TOPICS: &str = "data/users/alice.epix/topics.json";
    const POSTS: &str = "data/users/alice.epix/posts.json";
    const COMMENTS: &str = "data/users/alice.epix/comments.json";

    fn sign(key: &str, mut record: Value) -> Value {
        record["author"] = json!(epix_crypt::privatekey_to_address(key).unwrap());
        record["sign"] = json!(epix_crypt::sign(&record_signed_data(&record), key).unwrap());
        record
    }

    struct Fixture {
        keys: [String; 3],
        signers: Vec<String>,
        manifests: HashMap<String, Value>,
        names: XidMap,
    }

    impl Fixture {
        fn new() -> Self {
            let keys = std::array::from_fn(|_| epix_crypt::new_seed());
            // The hub allows three writers, but only two belong to Alice.
            let signers: Vec<_> = keys
                .iter()
                .map(|k| epix_crypt::privatekey_to_address(k).unwrap())
                .collect();
            let devices = signers[..2]
                .iter()
                .map(|address| XidIdentity {
                    address: address.clone(),
                    active: true,
                    revoked_at_time: 0,
                })
                .collect();
            let collections = json!({
                "posts.json":{"class":"epix-orset-1"},
                "comments.json":{"class":"epix-orset-1"},
                "topics.json":{"class":"epix-orset-1"},
                "notes.json":{"class":"epix-orset-1", "xid_edit_fields":["caption"]}
            });
            Self {
                keys,
                signers,
                names: HashMap::from([("alice.epix".to_owned(), devices)]),
                manifests: HashMap::from([
                    ("content.json".into(), json!({"address":"hub"})),
                    (
                        "data/users/content.json".into(),
                        json!({"inner_path":"data/users/content.json","user_contents":{
                            "cert_signers":{"xid.epix":["chain"]},
                            "permission_rules":{".*":{"merge_files":collections}}
                        }}),
                    ),
                    (
                        MANIFEST.into(),
                        json!({"inner_path":MANIFEST,"cert_auth_type":"xid","cert_user_id":"alice@xid.epix",
                            "files_merged":collections}),
                    ),
                ]),
            }
        }

        fn pair(&self, path: &str) -> (Value, Value) {
            let nonce = epix_crypt::new_seed();
            let mut record = json!({
                "post_id":derive_post_id(&self.signers[0],&nonce,1),
                "nonce":nonce,"date_added":1,"clock":1,"supersedes":0,"deleted":false,
                "body":"desktop","ctx": format!("hub/{path}")
            });
            if path == COMMENTS {
                record["comment_id"] = json!(123);
                record["post_uri"] = json!("bob.epix_456");
                record["reply_to"] = json!("bob.epix_42");
            } else if path == TOPICS {
                record["topic_id"] = json!(123);
                record["title"] = json!("A topic");
                record["parent_topic_uri"] = json!("17_bob.epix");
            } else {
                record["meta"] = json!("attachment");
            }
            let original = sign(&self.keys[0], record.clone());
            record["xid_edit_of"] = original["sign"].clone();
            record["body"] = json!("phone");
            if path == TOPICS {
                record["title"] = json!("Updated topic");
                record["modified"] = json!(20);
            }
            record["clock"] = json!(2);
            record["supersedes"] = json!(1);
            (original, sign(&self.keys[1], record))
        }

        fn view(&self, path: &str, versions: Vec<Value>) -> Value {
            let context = RecordContext::of("hub", path, self.manifests.get("content.json"));
            let raw = make_container(versions);
            let verified = merge_orset(&Value::Null, &raw, &self.signers, 100, &context);
            project(verified, &context, &self.names, || self.rules(path))
        }

        fn rules(&self, path: &str) -> Option<EditRules> {
            xid_edit_rules::resolve(
                "hub",
                path,
                MANIFEST,
                &self.manifests[MANIFEST],
                &self.manifests,
                &self.names,
            )
        }
    }

    #[test]
    fn linked_edits_keep_the_signed_version_in_db_and_feed_without_changing_history() {
        let f = Fixture::new();
        for path in [POSTS, COMMENTS, TOPICS] {
            let (desktop, phone) = f.pair(path);
            let history = vec![phone.clone(), desktop.clone()];
            let view = f.view(path, history.clone());
            assert_eq!(live_records(&view), vec![phone.clone()]);
            assert_eq!(
                live_records(&make_container(history)),
                vec![desktop.clone()]
            );
            let desc = FeedDescriptor::parse(
                "items",
                &json!({
                    "files":path,"record_key":"post","record_format":"epix-orset-1",
                    "map":{"author":"author","id":"post_id","clock":"clock","target":null},
                    "kind":{"default":"post"}
                }),
                None,
            )
            .unwrap();
            let feed =
                records_from_container(&desc, view["post"].as_array().unwrap(), &f.signers, 100);
            assert_eq!(feed.len(), 1);
            assert_eq!(feed[0].author, f.signers[1]);
            assert_eq!(
                feed[0].canonical,
                epix_content::dumps_sorted(&phone).as_bytes()
            );

            let mut next = desktop.clone();
            next["body"] = json!("desktop again");
            next["clock"] = json!(3);
            next["supersedes"] = json!(2);
            let next = sign(&f.keys[0], next);
            assert_eq!(
                live_records(&f.view(path, vec![desktop, phone, next.clone()])),
                vec![next]
            );
        }
    }

    #[test]
    fn owner_schema_allows_custom_changes_and_rejects_mismatches() {
        let path = "data/users/alice.epix/notes.json";
        let f = Fixture::new();
        let (a, mut b) = f.pair(path);
        assert_eq!(
            live_records(&f.view(path, vec![a.clone(), b.clone()])),
            vec![a.clone()]
        );
        b["body"] = a["body"].clone();
        b["caption"] = json!("changed");
        let b = sign(&f.keys[1], b);
        assert_eq!(live_records(&f.view(path, vec![a, b.clone()])), vec![b]);
    }

    #[test]
    fn linked_edit_requires_two_current_devices_and_exact_xid_directory() {
        let mut f = Fixture::new();
        let (desktop, phone) = f.pair(POSTS);
        let rejected = |f: &Fixture| {
            assert_eq!(
                live_records(&f.view(POSTS, vec![desktop.clone(), phone.clone()])),
                vec![desktop.clone()]
            );
        };
        for i in [0, 1] {
            f.names.get_mut("alice.epix").unwrap()[i].active = false;
            rejected(&f);
            f.names.get_mut("alice.epix").unwrap()[i].active = true;
            f.names.get_mut("alice.epix").unwrap()[i].revoked_at_time = 1;
            rejected(&f);
            f.names.get_mut("alice.epix").unwrap()[i].revoked_at_time = 0;
        }
        for path in [
            "data/users/bob.epix/posts.json",
            "data/users/alice.epix/comment_likes.json",
        ] {
            assert!(f.rules(path).is_none());
        }
        for kind in ["EpixPost", "EpixTalk", "Other"] {
            f.manifests.get_mut("content.json").unwrap()["merged_type"] = json!(kind);
            assert_eq!(
                live_records(&f.view(POSTS, vec![desktop.clone(), phone.clone()])),
                vec![phone.clone()]
            );
        }
        f.manifests.get_mut(MANIFEST).unwrap()["cert_user_id"] = json!("bob@xid.epix");
        rejected(&f);
    }

    #[test]
    fn moderator_replays_and_unanchored_edits_do_not_rewrite_a_reply() {
        let f = Fixture::new();
        let (desktop, phone) = f.pair(COMMENTS);
        let reject = |attempt| {
            assert_eq!(
                live_records(&f.view(COMMENTS, vec![desktop.clone(), attempt])),
                vec![desktop.clone()]
            );
        };
        reject(sign(&f.keys[2], phone.clone()));
        let mut tampered = phone.clone();
        tampered["body"] = json!("unsigned change");
        reject(tampered);
        for (field, bad) in [
            ("xid_edit_of", json!("different signature")),
            ("ctx", json!("elsewhere")),
            ("nonce", json!(epix_crypt::new_seed())),
            ("date_added", json!(2)),
            ("comment_id", json!(456)),
            ("post_uri", json!("other")),
            ("reply_to", json!("other")),
            ("meta", json!("altered")),
            ("supersedes", json!(0)),
            ("clock", json!(1)),
        ] {
            let mut other = phone.clone();
            other[field] = bad;
            reject(sign(&f.keys[1], other));
        }
        let mut unbound = phone.clone();
        unbound.as_object_mut().unwrap().remove("ctx");
        reject(sign(&f.keys[1], unbound));
        assert!(live_records(&f.view(COMMENTS, vec![phone.clone()])).is_empty());
        let mut tombstone = desktop.clone();
        tombstone["deleted"] = json!(true);
        tombstone["body"] = json!("");
        tombstone["clock"] = json!(2);
        tombstone["supersedes"] = json!(1);
        let tombstone = sign(&f.keys[2], tombstone);
        assert!(live_records(&f.view(COMMENTS, vec![phone, desktop, tombstone])).is_empty());
    }

    #[test]
    fn missing_device_proof_hides_orphan_edits_but_preserves_verified_deletions() {
        let mut f = Fixture::new();
        let (desktop, phone) = f.pair(POSTS);
        f.names.clear();
        assert!(live_records(&f.view(POSTS, vec![phone.clone()])).is_empty());
        assert_eq!(
            live_records(&f.view(POSTS, vec![desktop.clone(), phone.clone()])),
            vec![desktop.clone()]
        );
        let mut deletion = phone;
        deletion["deleted"] = json!(true);
        deletion["body"] = json!("");
        let deletion = sign(&f.keys[1], deletion);
        assert!(live_records(&f.view(POSTS, vec![desktop, deletion])).is_empty());
    }

    #[test]
    fn stale_or_revoked_forward_lookups_do_not_grant_edit_authority() {
        let f = Fixture::new();
        let mut keys: Vec<epix_chain::Identity> = f.signers[..2]
            .iter()
            .map(|addr| {
                serde_json::from_value(json!({"address":addr,"label":"device","active":true}))
                    .unwrap()
            })
            .collect();
        assert_eq!(current_devices(&keys, false).unwrap().len(), 2);
        assert!(current_devices(&keys, true).is_none());
        keys[0].revoked_at = 4;
        assert!(current_devices(&keys, false).is_none());
        keys[0].revoked_at = 0;
        keys[1].revoked_at_time = 6;
        assert!(current_devices(&keys, false).is_none());
        keys[1].revoked_at_time = 0;
        keys.push(keys[0].clone());
        assert!(current_devices(&keys, false).is_none());
    }

    #[test]
    fn linked_write_checks_the_current_anchor_and_the_selected_key_before_saving() {
        let f = Fixture::new();
        let (a, b) = f.pair(POSTS);
        let original = make_container(vec![a]);
        let draft = make_container(vec![b]);
        assert!(has_edit(POSTS, &serde_json::to_vec(&draft).unwrap()));
        assert!(!has_edit(POSTS, &serde_json::to_vec(&original).unwrap()));
        let dir = tempfile::tempdir().unwrap();
        let mut authority = super::super::VerifiedMergeAuthority {
            canonical: "hub".into(),
            storage: super::super::XiteStorage::new(dir.path().to_path_buf()),
            governing: MANIFEST.into(),
            authority_chain: vec![],
            accepted_contents: f.manifests,
            declaration: Value::Null,
            xid_map: f.names.clone(),
            edit_devices: f.names,
            signers: f.signers.clone(),
            max_size: None,
        };
        let phone = &f.signers[1];
        check_write(&authority, POSTS, phone, &original, &draft).unwrap();
        let mut deletion = draft["post"][0].clone();
        deletion["deleted"] = json!(true);
        deletion["body"] = json!("");
        let remove = |r| make_container(vec![sign(&f.keys[1], r)]);
        check_write(
            &authority,
            POSTS,
            phone,
            &original,
            &remove(deletion.clone()),
        )
        .unwrap();
        let mut newer = original["post"][0].clone();
        newer["clock"] = json!(3);
        newer["supersedes"] = json!(2);
        let current = make_container(vec![original["post"][0].clone(), sign(&f.keys[0], newer)]);
        assert!(check_write(
            &authority,
            POSTS,
            phone,
            &current,
            &remove(deletion.clone())
        )
        .is_err());
        deletion["xid_edit_of"] = json!("missing");
        assert!(check_write(&authority, POSTS, phone, &original, &remove(deletion)).is_err());
        assert!(check_write(&authority, POSTS, &f.signers[0], &original, &draft).is_err());
        assert!(check_write(&authority, POSTS, phone, &Value::Null, &draft).is_err());
        assert!(check_write(&authority, COMMENTS, phone, &original, &draft).is_err());
        authority.edit_devices.clear();
        assert!(check_write(&authority, POSTS, phone, &original, &draft).is_err());
    }

    #[test]
    fn an_unrelated_moderation_target_cannot_suppress_a_linked_edit() {
        let f = Fixture::new();
        let (desktop, phone) = f.pair(POSTS);
        let mut tombstone = desktop.clone();
        tombstone["deleted"] = json!(true);
        tombstone["body"] = json!("");
        tombstone["target_author"] = json!(f.signers[2]);
        tombstone["clock"] = json!(3);
        tombstone["supersedes"] = json!(2);
        let tombstone = sign(&f.keys[2], tombstone);
        assert_eq!(
            live_records(&f.view(POSTS, vec![phone.clone(), desktop, tombstone])),
            vec![phone]
        );
    }
}
