use epix_content::{
    domain_signed_data, publisher, signed_data, signers, verify_all, verify_content_file,
    verify_root_message, verify_signer, VerifyContext,
};
use serde_json::{json, Value};

struct Reader<'a> {
    owner: &'a str,
    accepted: Option<&'a Value>,
}

impl VerifyContext for Reader<'_> {
    fn xite_address(&self) -> &str {
        self.owner
    }

    fn loaded_content(&self, _: &str) -> Option<Value> {
        self.accepted.cloned()
    }

    fn size_limit_bytes(&self) -> i64 {
        i64::MAX
    }
}

fn valid(owner: &str, previous: Option<&Value>, candidate: &Value) -> bool {
    let reader = Reader {
        owner,
        accepted: previous,
    };
    let len = serde_json::to_vec(candidate).unwrap().len() as i64;
    verify_content_file("content.json", candidate, len, &reader).is_ok()
}

fn root() -> (String, String, Value) {
    let key = epix_crypt::new_private_key();
    let owner = epix_crypt::privatekey_to_address(&key).unwrap();
    let root = json!({"address":owner, "inner_path":"content.json", "files":{}, "modified":1});
    (key, owner, root)
}

fn payload(root: &Value) -> String {
    domain_signed_data(root["address"].as_str().unwrap(), &signed_data(root))
}

#[test]
fn hybrid_publisher_requires_both_signatures_for_the_same_canonical_root() {
    let (key, owner, mut manifest) = root();
    let signature = publisher::sign(&mut manifest, &key, &[11; 32]).unwrap();
    let data = payload(&manifest);
    assert!(verify_root_message(&data, &owner, &signature));
    assert!(valid(&owner, None, &manifest));
    assert_eq!(verify_all(&manifest), [(owner.clone(), true)]);
    assert!(signers::verifies_publisher(
        &owner,
        &manifest,
        Some(&manifest)
    ));

    let mut updated = manifest.clone();
    updated["modified"] = json!(2);
    let next = publisher::sign(&mut updated, &key, &[11; 32]).unwrap();
    let (_, old_pq) = signature.rsplit_once(':').unwrap();
    let (old_classical, _) = signature.rsplit_once(':').unwrap();
    let (new_classical, new_pq) = next.rsplit_once(':').unwrap();
    for bad in [
        format!("{old_classical}:{new_pq}"),
        format!("{new_classical}:{old_pq}"),
        epix_crypt::sign_keccak(&data, &key).unwrap(),
        epix_crypt::sign(&signed_data(&manifest), &key).unwrap(),
        format!("{signature}:extra"),
        "hybrid-v1:".into(),
    ] {
        let mut malformed = manifest.clone();
        malformed["signs"][&owner] = json!(bad);
        assert!(!verify_root_message(&data, &owner, &bad));
        assert!(!verify_signer(&malformed, &owner));
        assert!(!valid(&owner, None, &malformed));
        assert!(!signers::verifies_publisher(&owner, &malformed, None));
    }
    assert!(valid(&owner, Some(&manifest), &updated));
    assert!(!signers::verifies_publisher(
        &owner,
        &manifest,
        Some(&updated)
    ));
}

#[test]
fn pinned_publisher_rejects_removal_or_replacement_even_at_a_later_timestamp() {
    let (key, owner, mut legacy) = root();
    epix_content::sign(&mut legacy, &key).unwrap();
    let mut pinned = legacy.clone();
    pinned["modified"] = json!(2);
    publisher::sign(&mut pinned, &key, &[1; 32]).unwrap();
    assert!(valid(&owner, Some(&legacy), &pinned));
    assert_eq!(pinned["address"], owner);

    legacy["modified"] = json!(100);
    epix_content::sign(&mut legacy, &key).unwrap();
    assert!(valid(&owner, None, &legacy));
    assert!(!valid(&owner, Some(&pinned), &legacy));
    assert!(!signers::verifies_publisher(&owner, &legacy, Some(&pinned)));

    let mut replaced = legacy.clone();
    publisher::sign(&mut replaced, &key, &[2; 32]).unwrap();
    assert!(valid(&owner, None, &replaced));
    assert!(!valid(&owner, Some(&pinned), &replaced));
    let original = pinned.clone();
    assert!(publisher::sign(&mut pinned, &key, &[2; 32]).is_err());
    assert!(epix_content::sign_domain(&mut pinned, &key, &owner).is_err());
    assert!(epix_content::sign(&mut pinned, &key).is_err());
    assert_eq!(pinned, original);
}

#[test]
fn unsupported_policies_and_wrong_signing_scopes_do_not_fall_back() {
    let (key, owner, mut manifest) = root();
    publisher::sign(&mut manifest, &key, &[1; 32]).unwrap();
    let policy = manifest[publisher::POLICY].clone();
    for invalid in [
        Value::Null,
        json!({"v":2, "ml_dsa_65":policy["ml_dsa_65"]}),
        json!({"v":1, "ml_dsa_65":"bad"}),
        json!({"v":1, "ml_dsa_65":policy["ml_dsa_65"],"extra":true}),
    ] {
        let mut changed = manifest.clone();
        changed[publisher::POLICY] = invalid;
        assert!(publisher::public_key(&changed).is_err());
        assert!(!valid(&owner, None, &changed));
    }
    let other = epix_crypt::new_private_key();
    assert!(publisher::approve(&mut manifest, &other, &[1; 32]).is_err());
    manifest["inner_path"] = json!("data/content.json");
    assert!(publisher::approve(&mut manifest, &key, &[1; 32]).is_err());
}

#[test]
fn delegated_quorum_needs_the_hybrid_owner_and_counts_that_owner_once() {
    let (key, owner, mut manifest) = root();
    let a = epix_crypt::new_private_key();
    let b = epix_crypt::new_private_key();
    let alice = epix_crypt::privatekey_to_address(&a).unwrap();
    let bob = epix_crypt::privatekey_to_address(&b).unwrap();
    signers::change(&mut manifest, &key, true, &alice).unwrap();
    signers::change(&mut manifest, &key, true, &bob).unwrap();
    signers::set_required(&mut manifest, &key, 2).unwrap();
    publisher::sign(&mut manifest, &key, &[1; 32]).unwrap();
    assert!(!valid(&owner, None, &manifest));
    let data = payload(&manifest);
    let message = epix_content::wallet_root_message(&data, &alice).unwrap();
    let challenge = format!("\x19Ethereum Signed Message:\n{}{message}", message.len());
    manifest["signs"][&alice] = json!(epix_crypt::sign_keccak(&challenge, &a).unwrap());
    assert!(valid(&owner, None, &manifest));
    assert!(signers::verifies_publisher(
        &owner,
        &manifest,
        Some(&manifest)
    ));
    manifest["signs"].as_object_mut().unwrap().remove(&owner);
    manifest["signs"][&bob] = json!(epix_crypt::sign_keccak(&data, &b).unwrap());
    assert!(!valid(&owner, None, &manifest));
    assert!(!signers::verifies_publisher(
        &owner,
        &manifest,
        Some(&manifest)
    ));
    publisher::approve(&mut manifest, &key, &[1; 32]).unwrap();
    assert_eq!(manifest["signs"].as_object().unwrap().len(), 3);
    assert!(valid(&owner, None, &manifest));
}

#[test]
fn protected_includes_use_the_owner_key_from_the_signed_root_and_the_exact_path() {
    let (key, owner, mut manifest) = root();
    let path = "assets/content.json";
    manifest["includes"][path] = json!({"hybrid_owner": true});
    epix_content::sign(&mut manifest, &key).unwrap();
    assert!(!valid(&owner, None, &manifest));
    publisher::sign(&mut manifest, &key, &[1; 32]).unwrap();
    assert!(valid(&owner, None, &manifest));
    let reader = Reader {
        owner: &owner,
        accepted: Some(&manifest),
    };
    let check = |candidate: &Value| verify_content_file(path, candidate, 8192, &reader).is_ok();
    let mut child = json!({"address": owner, "inner_path":path, "modified":3, "files":{}});
    epix_content::sign(&mut child, &key).unwrap();
    assert!(!check(&child));
    assert!(publisher::sign_include(&manifest, &mut child, &key, &[2; 32]).is_err());
    publisher::sign_include(&manifest, &mut child, &key, &[1; 32]).unwrap();
    assert!(check(&child));
    assert!(!signers::verifies_publisher(&owner, &child, None));
    assert!(!valid(&owner, None, &child));
    assert!(verify_content_file("other/content.json", &child, 8192, &reader).is_err());

    let mut alternate = manifest.clone();
    alternate.as_object_mut().unwrap().remove(publisher::POLICY);
    publisher::sign(&mut alternate, &key, &[2; 32]).unwrap();
    publisher::sign_include(&alternate, &mut child, &key, &[2; 32]).unwrap();
    assert!(!check(&child));
}
