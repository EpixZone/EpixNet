use epix_content::{
    sign as classical, signed_data,
    user_proof::{self, LEGACY, PINS, PROOF},
    verify_content_file, verify_signer, VerifyContext, XidIdentity,
};
use serde_json::{json, Value};

struct Peer {
    hub: String,
    governor: Value,
    prior: Option<Value>,
    linked: Vec<XidIdentity>,
}

impl Peer {
    fn new(hub: &str) -> Self {
        Self {
            hub: hub.to_owned(),
            governor: json!({"inner_path":"users/content.json","user_contents":{}}),
            prior: None,
            linked: vec![],
        }
    }

    fn accepts(&self, doc: &Value) -> bool {
        let path = doc["inner_path"].as_str().unwrap();
        let size = epix_content::dumps_content(doc).len() as i64;
        verify_content_file(path, doc, size, self).is_ok()
    }
}

impl VerifyContext for Peer {
    fn xite_address(&self) -> &str {
        &self.hub
    }

    fn resolve_xid_identities(&self, name: &str) -> Option<Vec<XidIdentity>> {
        (name == "alice.epix").then(|| self.linked.clone())
    }

    fn loaded_content(&self, path: &str) -> Option<Value> {
        match path {
            "content.json" => Some(json!({"includes":{"users/content.json":{}}})),
            "users/content.json" => Some(self.governor.clone()),
            _ => self.prior.clone().filter(|old| old["inner_path"] == path),
        }
    }
}

fn account() -> (String, String) {
    let key = epix_crypt::new_private_key();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    (key, address)
}

fn child(hub: &str, user: &str) -> Value {
    json!({
        "address": hub, "inner_path": format!("users/{user}/content.json"),
        "files": {}, "modified": 1, "description": "Hello 🌐"
    })
}

fn approve(doc: &mut Value, key: &str, seed: u8) -> bool {
    let hub = doc["address"].as_str().unwrap().to_owned();
    let path = doc["inner_path"].as_str().unwrap().to_owned();
    user_proof::sign(doc, key, &[seed; 32], &hub, &path).is_ok()
}

#[test]
fn both_address_formats_support_existing_readers_and_pin_enrollment() {
    let (owner, hub) = account();
    let native = epix_crypt::new_xite_address(&epix_crypt::new_seed(), &owner).unwrap();
    let (key, author) = account();
    for address in [hub, native] {
        let mut peer = Peer::new(&address);
        let mut doc = child(&address, &author);
        classical(&mut doc, &key).unwrap();
        assert!(peer.accepts(&doc));
        peer.prior = Some(doc.clone());
        assert!(approve(&mut doc, &key, 4));
        assert!(peer.accepts(&doc));
        let signature = doc["signs"][&author].as_str().unwrap();
        assert!(epix_crypt::verify(&signed_data(&doc), &author, signature));
        let fingerprint =
            epix_crypt::hybrid::fingerprint(&epix_crypt::hybrid::public_key(&[4; 32])).unwrap();
        assert_eq!(user_proof::pin(&doc), Some((author.as_str(), fingerprint)));
        peer.prior = Some(doc.clone());

        doc["modified"] = json!(2);
        assert!(approve(&mut doc, &key, 4));
        assert!(peer.accepts(&doc));
        let original = doc.clone();
        assert!(!approve(&mut doc, &key, 5));
        assert_eq!(doc, original, "wrong seed must not change the draft");

        doc.as_object_mut().unwrap().remove(PROOF);
        doc.as_object_mut().unwrap().remove(PINS);
        classical(&mut doc, &key).unwrap();
        assert!(!peer.accepts(&doc));
        assert!(approve(&mut doc, &key, 5));
        assert!(Peer::new(&address).accepts(&doc));
        assert!(!peer.accepts(&doc));
    }
}

#[test]
fn classical_resigning_cannot_hide_a_broken_or_replayed_ml_dsa_proof() {
    let (_, address) = account();
    let peer = Peer::new(&address);
    let (key, author) = account();
    let mut doc = child(&address, &author);
    assert!(approve(&mut doc, &key, 8));
    assert!(verify_signer(&doc, &author));
    for replacement in [
        json!({"modified":2}),
        json!({"address":account().1}),
        json!({"inner_path":format!("other/{author}/content.json")}),
        json!({(PROOF):null}),
        json!({(PROOF):{"v":2}}),
        json!({(PROOF):{"signature":"invalid"}}),
        json!({(PROOF):{"ml_dsa_65":"invalid"}}),
        json!({(PROOF):{"extra":1}}),
    ] {
        let mut candidate = doc.clone();
        for (field, value) in replacement.as_object().unwrap() {
            if field == PROOF && value.is_object() {
                candidate[PROOF]
                    .as_object_mut()
                    .unwrap()
                    .extend(value.as_object().unwrap().clone());
            } else {
                candidate[field] = value.clone();
            }
        }
        classical(&mut candidate, &key).unwrap();
        assert!(!verify_signer(&candidate, &author));
        assert!(!peer.accepts(&candidate));
    }
    doc["signs"][&author] = json!("invalid");
    assert!(!peer.accepts(&doc));
}

#[test]
fn proof_must_come_from_the_authorized_classical_signer() {
    let (owner, address) = account();
    let mut peer = Peer::new(&address);
    let (key, author) = account();
    let (moderator, other) = account();
    let mut doc = child(&address, &author);
    assert!(approve(&mut doc, &moderator, 8));
    assert!(!peer.accepts(&doc), "proof cannot authorize an outsider");
    doc["signs"][&address] = json!(epix_crypt::sign(&signed_data(&doc), &owner).unwrap());
    assert!(
        !peer.accepts(&doc),
        "a second valid signature must not bypass signer rules"
    );

    assert!(approve(&mut doc, &key, 4));
    peer.prior = Some(doc.clone());
    peer.governor["user_contents"]["permission_rules"] = json!({".*":{"signers":[other]}});
    classical(&mut doc, &moderator).unwrap();
    assert!(
        !peer.accepts(&doc),
        "cannot mix author and moderator signatures"
    );
    assert!(approve(&mut doc, &moderator, 8));
    assert!(peer.accepts(&doc));
    peer.governor["user_contents"]["cert_signers"] = json!({"xid.epix":["chain"]});
    assert!(
        !peer.accepts(&doc),
        "proof cannot replace the required certificate"
    );
}

#[test]
fn user_proofs_do_not_apply_to_roots_or_owner_includes() {
    let (owner, address) = account();
    let mut peer = Peer::new(&address);
    let (key, author) = account();
    let mut child = child(&address, &author);
    let path = format!("users/{author}/content.json");
    assert!(user_proof::is_user_manifest(&path, &child, &peer));
    assert!(approve(&mut child, &key, 3));
    let mut by_owner = child.clone();
    assert!(approve(&mut by_owner, &owner, 5));
    assert!(peer.accepts(&by_owner));
    assert!(!epix_content::signers::verifies_publisher(
        &address, &by_owner, None
    ));
    peer.governor["includes"] = json!({(format!("{author}/content.json")):{
        "user_address":author, "signers":[author]
    }});
    assert!(!user_proof::is_user_manifest(&path, &child, &peer));
    assert!(!peer.accepts(&child));
    let mut root = json!({"address":address, "inner_path":"content.json","files":{}, "modified":3});
    assert!(!approve(&mut root, &owner, 4));
    root[PROOF] = child[PROOF].clone();
    classical(&mut root, &owner).unwrap();
    assert!(!peer.accepts(&root));
    assert!(!epix_content::verify::is_single_owner_signed(
        &root, &address
    ));
}

#[test]
fn skipped_updates_keep_all_signer_pins_and_freeze_the_signed_legacy_list() {
    let (_, address) = account();
    let (author_key, author) = account();
    let (admin_key, admin) = account();
    let mut peer = Peer::new(&address);
    peer.governor["user_contents"]["permission_rules"] = json!({".*":{"signers":[admin]}});
    let mut doc = child(&address, &author);
    doc[LEGACY] = json!({"posts.json":["e".repeat(64)]});
    assert!(approve(&mut doc, &author_key, 9));
    assert!(peer.accepts(&doc));
    peer.prior = Some(doc.clone());
    assert!(approve(&mut doc, &admin_key, 10));
    assert!(peer.accepts(&doc));
    assert_eq!(doc[PINS].as_object().unwrap().len(), 2);
    assert!(approve(&mut doc, &author_key, 9));
    assert!(
        peer.accepts(&doc),
        "a replica can skip intervening versions"
    );
    peer.prior = Some(doc.clone());

    for field in [PINS, LEGACY] {
        let mut revoked = doc.clone();
        if field == PINS {
            revoked[PINS].as_object_mut().unwrap().remove(&admin);
        } else {
            revoked[LEGACY]["posts.json"] = json!(["a".repeat(64)]);
        }
        assert!(approve(&mut revoked, &author_key, 9));
        assert!(Peer::new(&address).accepts(&revoked));
        assert!(!peer.accepts(&revoked));
    }
    doc[PINS][&admin] = json!("c".repeat(64));
    assert!(approve(&mut doc, &author_key, 9));
    assert!(!peer.accepts(&doc));
}

#[test]
fn only_authenticated_manifests_can_carry_well_formed_reserved_fields() {
    let (_, address) = account();
    let (key, author) = account();
    let peer = Peer::new(&address);
    for field in [LEGACY, PINS] {
        let mut doc = child(&address, &author);
        doc[field] = json!({});
        classical(&mut doc, &key).unwrap();
        assert!(!peer.accepts(&doc));
    }

    for list in [
        json!(null),
        json!({"../data.json":[]}),
        json!({"posts.json":false}),
        json!({"content.json":[]}),
        json!({"posts.json":["foo"]}),
    ] {
        let mut doc = child(&address, &author);
        doc[LEGACY] = list;
        assert!(!approve(&mut doc, &key, 4));
    }
    let mut doc = child(&address, &author);
    doc[PINS] = json!({(account().1): "e".repeat(64)});
    assert!(
        !approve(&mut doc, &key, 4),
        "no initial pins supplied by a page"
    );
    doc.as_object_mut().unwrap().remove(PINS);
    assert!(approve(&mut doc, &key, 4));
    for extra in [
        json!({"invalid":"d".repeat(64)}),
        json!({(author):"a".repeat(64)}),
    ] {
        let mut malformed = doc.clone();
        malformed[PINS]
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(!approve(&mut malformed, &key, 4));
    }
}

#[test]
fn user_proof_respects_chain_cert_links_and_revocation_cutoff() {
    let (_, address) = account();
    let (key, author) = account();
    let (stranger, _) = account();
    let mut peer = Peer::new(&address);
    peer.governor["user_contents"]["cert_signers"] = json!({"xid.epix":["chain"]});
    peer.linked.push(XidIdentity {
        address: author.clone(),
        active: true,
        revoked_at_time: 0,
    });
    let mut doc = child(&address, "alice.epix");
    doc["cert_user_id"] = json!("alice@xid.epix");
    doc["cert_auth_type"] = json!("xid");
    doc["cert_sign"] =
        json!(epix_crypt::sign_keccak(&format!("{author}#xid/alice"), &key).unwrap());
    assert!(approve(&mut doc, &key, 2));
    assert!(peer.accepts(&doc));
    let mut copied = doc.clone();
    assert!(approve(&mut copied, &stranger, 4));
    assert!(
        !peer.accepts(&copied),
        "an unrelated signer cannot reuse a public cert"
    );

    peer.linked[0].active = false;
    peer.linked[0].revoked_at_time = 100;
    assert!(
        peer.accepts(&doc),
        "a valid historical publication stays readable"
    );
    doc["modified"] = json!(161);
    assert!(approve(&mut doc, &key, 2));
    assert!(
        !peer.accepts(&doc),
        "revocation plus grace must still apply"
    );
}

#[test]
fn a_valid_record_signature_cannot_be_reinterpreted_as_a_manifest_signature() {
    let (_, address) = account();
    let (key, author) = account();
    let peer = Peer::new(&address);
    let mut record = child(&address, &author);
    let context = epix_content::RecordContext::of(&address, "users/posts.json", None);
    record["ctx"] = json!(context.expected);
    record["author"] = json!(author);
    record["clock"] = json!(1);
    record["date_added"] = json!(1);
    record["post_id"] = json!(1);
    record["nonce"] = json!("example");
    epix_content::record::hybrid::sign(&mut record, &key, &[3; 32], &context).unwrap();
    assert!(
        epix_content::verify_record_in(&record, std::slice::from_ref(&author), 1, &context).is_ok()
    );
    let sig = record.as_object_mut().unwrap().remove("sign").unwrap();
    record["signs"] = json!({(author.clone()):sig});
    assert!(epix_crypt::verify(
        &signed_data(&record),
        &author,
        sig.as_str().unwrap()
    ));
    assert!(!verify_signer(&record, &author));
    assert!(!peer.accepts(&record));
    assert!(!approve(&mut record, &key, 3));
}
