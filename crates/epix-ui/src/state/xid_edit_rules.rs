//! Bind a linked edit to the verified user directory and its owner's
//! collection rules. Device membership is checked separately at projection.

use super::VerifiedAuthorityContext;
use epix_content::{verify, xid, XidMap, RECORD_FORMAT};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub(super) struct EditRules {
    pub name: String,
    pub editable: Option<Vec<String>>,
}

/// `cert` is the verified governing manifest. During a staged commit it may
/// replace an older entry in `contents`, so read the declaration from it.
pub(super) fn resolve(
    canonical: &str,
    path: &str,
    governing: &str,
    cert: &Value,
    contents: &HashMap<String, Value>,
    xid_map: &XidMap,
) -> Option<EditRules> {
    if !verify::is_valid_relative_path(path) || verify::is_merge_manifest_alias(path) {
        return None;
    }
    let (dir, file) = path.rsplit_once('/')?;
    let name = dir.rsplit('/').next()?;
    if !xid::valid_name(name)
        || governing.strip_suffix("/content.json")? != dir
        || cert.get("inner_path").is_some_and(|v| v != governing)
        || cert["files_merged"][file]["class"] != RECORD_FORMAT
    {
        return None;
    }

    // get_rules gives includes precedence. A declared include cannot also
    // claim the permissions of a chain-certified user directory.
    let parent_path = verify::parent_content_path(governing);
    let parent = contents.get(&parent_path)?;
    let users = parent.get("user_contents")?;
    let issuers = users["cert_signers"]["xid.epix"].as_array()?;
    let subject = cert["cert_user_id"].as_str()?;
    if parent["includes"].is_object()
        || parent
            .get("inner_path")
            .map_or("content.json", |p| p.as_str().unwrap_or(""))
            != parent_path
        || issuers.len() != 1
        || issuers[0] != "chain"
        || cert["cert_auth_type"] != "xid"
        || !subject.ends_with("@xid.epix")
        || verify::chain_cert_xid_name(parent, cert)? != name
    {
        return None;
    }

    let context = VerifiedAuthorityContext {
        canonical,
        contents,
        xid_map,
        storage: None,
        staged: None,
    };
    let rules = verify::get_rules(governing, cert, &context)?;
    // A banned user might also be listed as a moderator. That additional
    // signer role must not restore authority to edit as a linked device.
    let permissions = &users["permissions"];
    let permission = permissions.get(name).or_else(|| permissions.get(subject));
    if rules["user_address"] != name || permission == Some(&Value::Bool(false)) {
        return None;
    }
    let collection = rules["merge_files"].get(file)?;
    if collection["class"] != RECORD_FORMAT {
        return None;
    }
    let editable = match collection.get("xid_edit_fields") {
        None => None,
        Some(value) => Some(selected_fields(value)?),
    };
    Some(EditRules {
        name: name.to_owned(),
        editable,
    })
}

// An invalid policy must never opt a per-key collection into linked edits.
fn selected_fields(value: &Value) -> Option<Vec<String>> {
    let fields = value.as_array()?;
    let mut names = HashSet::new();
    let mut list = Vec::with_capacity(fields.len());
    for field in fields {
        let field = field.as_str()?;
        if field.is_empty()
            || field != field.trim()
            || field.contains(['*', '?'])
            || !names.insert(field)
            || matches!(
                field,
                "post_id"
                    | "nonce"
                    | "date_added"
                    | "key"
                    | "author"
                    | "sign"
                    | "ctx"
                    | epix_content::record::hybrid::PROOF
                    | "clock"
                    | "supersedes"
                    | "deleted"
                    | "xid_edit_of"
                    | "moderated"
                    | "target_author"
            )
        {
            return None;
        }
        list.push(field.to_owned());
    }
    (!list.is_empty()).then_some(list)
}

#[cfg(test)]
mod tests {
    use super::{resolve, EditRules};
    use epix_content::{XidMap, RECORD_FORMAT};
    use serde_json::{json, Value};
    use std::collections::HashMap;

    const PARENT: &str = "teams/writers/content.json";
    const MANIFEST: &str = "teams/writers/alice.epix/content.json";
    const FILE: &str = "teams/writers/alice.epix/notes.json";

    fn fixture() -> (Value, HashMap<String, Value>) {
        let cert = json!({
            "cert_auth_type": "xid", "cert_user_id": "alice@xid.epix",
            "files_merged": {"notes.json": {"class": RECORD_FORMAT}}
        });
        let owner = json!({
            "inner_path": PARENT,
            "user_contents": {
                "cert_signers": {"xid.epix": ["chain"]},
                "permission_rules": {"^xid/alice@xid[.]epix$": {
                    "merge_files": {"notes.json": {"class": RECORD_FORMAT}}
                }}
            }
        });
        (
            cert,
            HashMap::from([
                ("content.json".into(), json!({"includes": {(PARENT): {}}})),
                (PARENT.into(), owner),
            ]),
        )
    }

    fn grant(cert: &Value, contents: &HashMap<String, Value>) -> Option<EditRules> {
        resolve("hub", FILE, MANIFEST, cert, contents, &XidMap::new())
    }

    fn collection(contents: &mut HashMap<String, Value>) -> &mut Value {
        &mut contents.get_mut(PARENT).unwrap()["user_contents"]["permission_rules"]
            ["^xid/alice@xid[.]epix$"]["merge_files"]["notes.json"]
    }

    #[test]
    fn only_the_verified_owner_selects_editable_fields() {
        let (mut cert, mut contents) = fixture();
        cert["files_merged"]["notes.json"]["xid_edit_fields"] = json!(["untrusted"]);
        contents.insert(MANIFEST.into(), json!({}));
        let rules = grant(&cert, &contents).unwrap();
        assert_eq!(rules.name, "alice.epix");
        assert!(rules.editable.is_none());
        collection(&mut contents)["xid_edit_fields"] = json!(["title", "text"]);
        assert_eq!(
            grant(&cert, &contents).unwrap().editable.unwrap(),
            ["title", "text"]
        );
        for invalid in [
            json!(null),
            json!([]),
            json!("title"),
            json!([""]),
            json!(["  "]),
            json!(["text", "text"]),
            json!(["text", 2]),
            json!(["*"]),
            json!(["body?"]),
            json!(["nonce"]),
            json!(["caption", "author"]),
        ] {
            collection(&mut contents)["xid_edit_fields"] = invalid;
            assert!(grant(&cert, &contents).is_none());
        }
    }

    #[test]
    fn direct_root_user_rules_work_without_a_named_hub_or_child_in_the_snapshot() {
        let (cert, mut contents) = fixture();
        let mut root = contents.remove(PARENT).unwrap();
        root["inner_path"] = json!("content.json");
        contents.insert("content.json".into(), root);
        assert!(resolve(
            "hub",
            "alice.epix/notes.json",
            "alice.epix/content.json",
            &cert,
            &contents,
            &XidMap::new(),
        )
        .is_some());
    }

    #[test]
    fn both_declarations_must_authorize_the_same_direct_collection() {
        let (mut cert, mut contents) = fixture();
        for path in [
            "teams/writers/bob.epix/notes.json",
            "teams/writers/alice.epix/drafts/notes.json",
            "teams/writers/alice.epix/other.json",
            "teams/writers/alice.epix/../notes.json",
        ] {
            assert!(resolve("hub", path, MANIFEST, &cert, &contents, &XidMap::new()).is_none());
        }
        cert["files_merged"]["notes.json"]["class"] = json!("other");
        assert!(grant(&cert, &contents).is_none());
        cert["files_merged"]["notes.json"]["class"] = json!(RECORD_FORMAT);
        collection(&mut contents)["class"] = json!("other");
        assert!(grant(&cert, &contents).is_none());
    }

    #[test]
    fn includes_mixed_issuers_and_mismatched_slots_do_not_grant_user_authority() {
        let (cert, contents) = fixture();
        for change in [
            json!({"inner_path": "other/content.json"}),
            json!({"includes": {"alice.epix/content.json": {}}}),
        ] {
            let mut wrong = contents.clone();
            wrong
                .get_mut(PARENT)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            assert!(grant(&cert, &wrong).is_none());
        }
        for issuers in [
            json!(["chain", "moderator"]),
            json!(["moderator"]),
            json!([]),
        ] {
            let mut wrong = contents.clone();
            wrong.get_mut(PARENT).unwrap()["user_contents"]["cert_signers"]["xid.epix"] = issuers;
            assert!(grant(&cert, &wrong).is_none());
        }
        let mut banned = contents.clone();
        banned.get_mut(PARENT).unwrap()["user_contents"]["permissions"]["alice.epix"] =
            json!(false);
        banned.get_mut(PARENT).unwrap()["user_contents"]["permission_rules"][".*"] =
            json!({"signers": ["alice.epix"]});
        assert!(grant(&cert, &banned).is_none());
        let mut other = cert;
        other["cert_user_id"] = json!("bob@xid.epix");
        assert!(grant(&other, &contents).is_none());
    }
}
