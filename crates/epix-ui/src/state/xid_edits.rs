//! Linked-device editing is a view of verified Epix Post records only.
//! Do not grant this authority to other Xites or to all signers of a hub.

use epix_content::{RecordContext, XidIdentity, XidMap};
use serde_json::Value;
use std::collections::HashMap;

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

fn edit_file(path: &str) -> bool {
    path.starts_with("data/users/")
        && (path.ends_with("/posts.json") || path.ends_with("/comments.json"))
}

pub(super) fn has_edit(path: &str, bytes: &[u8]) -> bool {
    edit_file(path)
        && serde_json::from_slice::<Value>(bytes)
            .ok()
            .is_some_and(|v| {
                v["post"]
                    .as_array()
                    .is_some_and(|rs| rs.iter().any(|r| r.get("xid_edit_of").is_some()))
            })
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
    let devices = directory_devices(
        path,
        &authority.governing,
        &authority.accepted_contents,
        &authority.edit_devices,
    )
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
        || !epix_content::merge::accepts_xid_edit(verified, &context, devices, edit)
    {
        return Err(
            "Cannot verify this edit against the original record. Sync this hub and try again."
                .into(),
        );
    }
    Ok(())
}

/// Both the requested path and the authority chain must describe this exact
/// xID slot. The hub owner and its moderation keys may also be in the file's
/// valid_signers, so the directory's own forward lookup is essential.
fn directory_devices<'a>(
    path: &str,
    governing: &str,
    contents: &HashMap<String, Value>,
    xid_map: &'a XidMap,
) -> Option<&'a [XidIdentity]> {
    let name = epix_content::xid::manifest_name(governing)?;
    let (dir, file) = path.rsplit_once('/')?;
    if !matches!(file, "posts.json" | "comments.json")
        || governing.strip_suffix("/content.json")? != dir
        || contents.get("content.json")?["merged_type"] != "EpixPost"
    {
        return None;
    }
    let rules = contents.get("data/users/content.json")?;
    let cert = contents.get(governing)?;
    let issuers = rules["user_contents"]["cert_signers"]["xid.epix"].as_array()?;
    if issuers.len() != 1
        || issuers[0] != "chain"
        || cert["cert_auth_type"] != "xid"
        || !cert["cert_user_id"].as_str()?.ends_with("@xid.epix")
        || epix_content::verify::chain_cert_xid_name(rules, cert)? != name
    {
        return None;
    }
    xid_map.get(name).map(Vec::as_slice)
}

pub(super) fn project(
    verified: Value,
    context: &RecordContext,
    path: &str,
    governing: &str,
    contents: &HashMap<String, Value>,
    xid_map: &XidMap,
) -> Value {
    if !edit_file(path)
        || !contents
            .get("content.json")
            .is_some_and(|root| root["merged_type"] == "EpixPost")
    {
        return verified;
    }
    // A marked edit is never an independent post. In particular, a delayed
    // anchor or a stale lookup must not let it become the only known author.
    let devices = directory_devices(path, governing, contents, xid_map).unwrap_or_default();
    epix_content::merge::project_xid_edits(verified, context, devices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use epix_content::{
        derive_post_id, live_records, make_container, merge_orset, record_signed_data,
    };
    use epix_feed::adapter::{records_from_container, FeedDescriptor};
    use serde_json::json;

    const MANIFEST: &str = "data/users/alice.epix/content.json";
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
            Self {
                keys,
                signers,
                names: HashMap::from([("alice.epix".to_owned(), devices)]),
                manifests: HashMap::from([
                    ("content.json".into(), json!({"merged_type":"EpixPost"})),
                    (
                        "data/users/content.json".into(),
                        json!({"user_contents":{"cert_signers":{"xid.epix":["chain"]}}}),
                    ),
                    (
                        MANIFEST.into(),
                        json!({"cert_auth_type":"xid","cert_user_id":"alice@xid.epix"}),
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
            } else {
                record["meta"] = json!("attachment");
            }
            let original = sign(&self.keys[0], record.clone());
            record["xid_edit_of"] = original["sign"].clone();
            record["body"] = json!("phone");
            record["clock"] = json!(2);
            record["supersedes"] = json!(1);
            (original, sign(&self.keys[1], record))
        }

        fn view(&self, path: &str, versions: Vec<Value>) -> Value {
            let context = RecordContext::of("hub", path, self.manifests.get("content.json"));
            let raw = make_container(versions);
            let verified = merge_orset(&Value::Null, &raw, &self.signers, 100, &context);
            project(
                verified,
                &context,
                path,
                MANIFEST,
                &self.manifests,
                &self.names,
            )
        }
    }

    #[test]
    fn linked_edits_keep_the_signed_version_in_db_and_feed_without_changing_history() {
        let f = Fixture::new();
        for path in [POSTS, COMMENTS] {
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
            assert!(directory_devices(path, MANIFEST, &f.manifests, &f.names).is_none());
        }
        f.manifests.get_mut("content.json").unwrap()["merged_type"] = json!("Other");
        rejected(&f);
        f.manifests.get_mut("content.json").unwrap()["merged_type"] = json!("EpixPost");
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
