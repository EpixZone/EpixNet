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

const NATIVE_SEED: [u8; 32] = [5; 32];

fn native_root() -> (String, String, Value) {
    let key = epix_crypt::new_private_key();
    let secp = epix_crypt::private_to_compressed_pubkey(&key).unwrap();
    let public = epix_crypt::hybrid::public_key(&NATIVE_SEED);
    let owner = epix_crypt::pq_xite_address(&secp, &public).unwrap();
    let mut root = json!({"address":owner,"inner_path":"content.json","modified":1,"files":{}});
    publisher::sign(&mut root, &key, &NATIVE_SEED).unwrap();
    (key, owner, root)
}

#[test]
fn native_first_contact_checks_both_keys_and_both_approvals() {
    let (key, owner, manifest) = native_root();
    let account = epix_crypt::privatekey_to_address(&key).unwrap();
    assert_eq!(publisher::classical_owner(&manifest).unwrap(), account);
    assert_eq!(manifest[publisher::POLICY]["v"], 2);
    assert_eq!(verify_all(&manifest), [(owner.clone(), true)]);
    assert!(valid(&owner, None, &manifest));
    assert!(epix_content::verify::is_single_owner_signed(
        &manifest, &owner
    ));
    assert!(signers::verifies_publisher(&owner, &manifest, None));
    let signature = manifest["signs"][&owner].as_str().unwrap();
    let data = payload(&manifest);
    assert!(verify_root_message(&data, &owner, signature));
    let reject = |candidate: &Value| {
        assert!(!valid(&owner, None, candidate));
        assert!(!epix_content::verify::is_single_owner_signed(
            candidate, &owner
        ));
        assert!(!signers::verifies_publisher(&owner, candidate, None));
    };

    let mut next = manifest.clone();
    next["modified"] = json!(2);
    let (other, _, other_manifest) = native_root();
    let unchanged = next.clone();
    assert!(publisher::sign(&mut next, &other, &NATIVE_SEED).is_err());
    assert!(publisher::sign(&mut next, &key, &[9; 32]).is_err());
    assert_eq!(next, unchanged);
    let fresh = publisher::sign(&mut next, &key, &NATIVE_SEED).unwrap();
    assert!(valid(&owner, Some(&manifest), &next));
    let (old_ec, old_ml) = signature.rsplit_once(':').unwrap();
    let (new_ec, new_ml) = fresh.rsplit_once(':').unwrap();
    for bad in [
        format!("{old_ec}:{new_ml}"),
        format!("{new_ec}:{old_ml}"),
        epix_crypt::sign_keccak(&data, &key).unwrap(),
    ] {
        let mut changed = manifest.clone();
        changed["signs"][&owner] = json!(bad);
        reject(&changed);
    }
    let policy = &manifest[publisher::POLICY];
    for invalid in [
        json!({"v":1,"ml_dsa_65":policy["ml_dsa_65"]}),
        json!({"v":2,"ml_dsa_65":policy["ml_dsa_65"],"secp256k1":other_manifest[publisher::POLICY]["secp256k1"]}),
        json!({"v":2,"ml_dsa_65":epix_crypt::hybrid::public_key(&[9;32]),"secp256k1":policy["secp256k1"]}),
        json!({"v":2,"ml_dsa_65":policy["ml_dsa_65"],"secp256k1":policy["secp256k1"],"other":1}),
    ] {
        let mut changed = manifest.clone();
        changed[publisher::POLICY] = invalid;
        assert!(publisher::public_key(&changed).is_err());
        reject(&changed);
    }
    // A classical signature made after stripping the commitment still fails
    // on a reader with no prior state, including the old single-sign format.
    let mut stripped = manifest.clone();
    stripped.as_object_mut().unwrap().remove(publisher::POLICY);
    assert!(epix_content::sign(&mut stripped, &key).is_err());
    assert!(epix_content::sign_domain(&mut stripped, &key, &owner).is_err());
    for path in ["./content.json", "assets/../content.json", "/content.json"] {
        let mut alias = stripped.clone();
        alias["inner_path"] = json!(path);
        assert!(epix_content::sign(&mut alias, &key).is_err());
        assert!(epix_content::sign_domain(&mut alias, &key, &owner).is_err());
    }
    let bare = epix_crypt::sign(&signed_data(&stripped), &key).unwrap();
    stripped["signs"] = json!({(account):bare});
    reject(&stripped);
    stripped.as_object_mut().unwrap().remove("signs");
    stripped["sign"] = json!(bare);
    reject(&stripped);
}

#[test]
fn native_delegation_binds_policy_to_the_xite_and_never_replaces_owner() {
    let (key, owner, mut root) = native_root();
    let account = publisher::classical_owner(&root).unwrap();
    assert!(signers::change(&mut root, &key, true, &account).is_err());
    let dev_key = epix_crypt::new_private_key();
    let dev = epix_crypt::privatekey_to_address(&dev_key).unwrap();
    let before = root.clone();
    signers::change_with_required(&mut root, &key, true, &dev, 2).unwrap();
    root["modified"] = json!(2);
    publisher::sign(&mut root, &key, &NATIVE_SEED).unwrap();
    signers::validate_policy(&owner, &root).unwrap();
    assert!(!valid(&owner, None, &root));
    let data = payload(&root);
    let signature = epix_crypt::sign_keccak(&data, &dev_key).unwrap();
    assert!(verify_root_message(&data, &dev, &signature));
    root["signs"][&dev] = json!(signature);
    assert!(valid(&owner, None, &root));
    assert!(valid(&owner, Some(&before), &root));
    assert!(signers::verifies_publisher(&owner, &root, Some(&root)));
    let mut forged = root.clone();
    forged["signers_sign"] =
        json!(epix_crypt::sign_keccak(&format!("2:{dev},{account}"), &key).unwrap());
    assert!(signers::validate_policy(&owner, &forged).is_err());
    assert!(publisher::sign(&mut forged, &key, &NATIVE_SEED).is_err());
    forged.as_object_mut().unwrap().remove(signers::POLICY);
    forged["signs_required"] = json!(1);
    assert!(publisher::sign(&mut forged, &key, &NATIVE_SEED).is_err());

    // A single developer approval can satisfy the numerical threshold,
    // but the native owner's signature remains a separate requirement.
    signers::set_required(&mut root, &key, 1).unwrap();
    root["signs"] =
        json!({(dev.clone()):epix_crypt::sign_keccak(&payload(&root), &dev_key).unwrap()});
    assert!(!valid(&owner, None, &root));
    assert!(!signers::verifies_publisher(&owner, &root, Some(&root)));
    root.as_object_mut().unwrap().remove(publisher::POLICY);
    root["signs"][&dev] = json!(epix_crypt::sign_keccak(&payload(&root), &dev_key).unwrap());
    assert!(!valid(&owner, None, &root));
    assert!(!signers::verifies_publisher(&owner, &root, Some(&root)));
}

#[test]
fn native_owner_can_sign_regular_and_protected_children_in_their_own_scopes() {
    let (key, owner, mut root) = native_root();
    let protected = "assets/content.json";
    let ordinary = "data/content.json";
    root["includes"] = json!({(protected):{"hybrid_owner":true},(ordinary):{}});
    publisher::sign(&mut root, &key, &NATIVE_SEED).unwrap();
    assert!(valid(&owner, None, &root));
    let peer = Reader {
        owner: &owner,
        accepted: Some(&root),
    };
    let mut child = json!({"address":owner, "inner_path":ordinary, "files":{},"modified":1});
    epix_content::sign(&mut child, &key).unwrap();
    assert!(verify_content_file(ordinary, &child, 1024, &peer).is_ok());
    assert!(!valid(&owner, None, &child));
    child["inner_path"] = json!(protected);
    epix_content::sign(&mut child, &key).unwrap();
    assert!(verify_content_file(protected, &child, 1024, &peer).is_err());
    publisher::sign_include(&root, &mut child, &key, &NATIVE_SEED).unwrap();
    assert!(verify_content_file(protected, &child, 8192, &peer).is_ok());
    assert!(!valid(&owner, None, &child));
    assert!(!signers::verifies_publisher(&owner, &child, None));
}
