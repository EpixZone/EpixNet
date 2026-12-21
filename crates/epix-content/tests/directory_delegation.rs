use epix_content::{delegation, publisher, signed_data, verify_content_file, VerifyContext};
use epix_crypt::hybrid;
use serde_json::{json, Value};

const PATH: &str = "web/content.json";
const OWNER: [u8; 32] = [5; 32];
const DEVELOPER: [u8; 32] = [6; 32];
const SECOND: [u8; 32] = [7; 32];

struct Peer<'a>(&'a Value);

impl VerifyContext for Peer<'_> {
    fn xite_address(&self) -> &str {
        self.0["address"].as_str().unwrap()
    }

    fn loaded_content(&self, path: &str) -> Option<Value> {
        (path == "content.json").then(|| self.0.clone())
    }
}

fn accepted(root: &Value, path: &str, candidate: &Value) -> bool {
    let len = serde_json::to_vec(candidate).unwrap().len() as i64;
    verify_content_file(path, candidate, len, &Peer(root)).is_ok()
}

fn id(seed: &[u8; 32]) -> String {
    hybrid::fingerprint(&hybrid::public_key(seed)).unwrap()
}

fn grant(root: &mut Value, seed: &[u8; 32], nonce: &str) {
    root["includes"][PATH][delegation::POLICY][id(seed)] =
        json!({"ml_dsa_65":hybrid::public_key(seed),"grant":nonce});
}

fn root() -> (String, Value) {
    let key = epix_crypt::new_private_key();
    let secp = epix_crypt::private_to_compressed_pubkey(&key).unwrap();
    let address = epix_crypt::pq_xite_address(&secp, &hybrid::public_key(&OWNER)).unwrap();
    let mut root = json!({
        "address":address, "inner_path":"content.json", "modified":1, "files":{},
        "includes":{(PATH):{"hybrid_owner":true,"includes_allowed":false}}
    });
    grant(&mut root, &DEVELOPER, &"a".repeat(64));
    publisher::sign(&mut root, &key, &OWNER).unwrap();
    assert!(accepted(&root, "content.json", &root));
    (key, root)
}

fn child(root: &Value) -> Value {
    json!({"address":root["address"], "inner_path":PATH, "modified":2,
        "files":{"index.html":{"size":123,"sha512":"a".repeat(64)}}})
}

#[test]
fn owner_and_developer_can_take_turns_without_sharing_any_keys() {
    let (key, root) = root();
    let mut page = child(&root);
    publisher::sign_include(&root, &mut page, &key, &OWNER).unwrap();
    assert!(accepted(&root, PATH, &page));
    page["modified"] = json!(3);
    delegation::sign(&root, &mut page, &DEVELOPER).unwrap();
    assert!(page.get(publisher::POLICY).is_none());
    assert_eq!(page["signs"].as_object().unwrap().len(), 1);
    assert!(accepted(&root, PATH, &page));
    assert!(!accepted(&root, "content.json", &page));
    assert!(!epix_content::signers::verifies_publisher(
        Peer(&root).xite_address(),
        &page,
        Some(&root)
    ));

    let original = page.clone();
    assert!(delegation::sign(&root, &mut page, &SECOND).is_err());
    assert_eq!(original, page);
    page["files"]["index.html"]["size"] = json!(124);
    assert!(!accepted(&root, PATH, &page));
    publisher::sign_include(&root, &mut page, &key, &OWNER).unwrap();
    assert!(page["signs"].get(id(&DEVELOPER)).is_none());
    assert!(accepted(&root, PATH, &page));
    page.as_object_mut().unwrap().remove(publisher::POLICY);
    epix_content::sign(&mut page, &key).unwrap();
    assert!(!accepted(&root, PATH, &page));
}

#[test]
fn revocation_is_per_key_and_a_new_grant_cannot_reactivate_an_old_proof() {
    let (key, mut root) = root();
    let mut first = child(&root);
    delegation::sign(&root, &mut first, &DEVELOPER).unwrap();
    grant(&mut root, &SECOND, &"b".repeat(64));
    publisher::sign(&mut root, &key, &OWNER).unwrap();
    let mut second = child(&root);
    delegation::sign(&root, &mut second, &SECOND).unwrap();
    assert!(accepted(&root, PATH, &first));
    assert!(accepted(&root, PATH, &second));
    let grants = &mut root["includes"][PATH][delegation::POLICY];
    grants.as_object_mut().unwrap().remove(&id(&DEVELOPER));
    // The modified grants have not yet been authorized by the owner.
    assert!(!accepted(&root, PATH, &second));
    publisher::sign(&mut root, &key, &OWNER).unwrap();
    assert!(!accepted(&root, PATH, &first));
    assert!(accepted(&root, PATH, &second));
    assert!(delegation::sign(&root, &mut first, &DEVELOPER).is_err());

    root["includes"][PATH][delegation::POLICY] = json!({});
    publisher::sign(&mut root, &key, &OWNER).unwrap();
    assert!(accepted(&root, "content.json", &root));
    assert!(!accepted(&root, PATH, &second));
    publisher::sign_include(&root, &mut second, &key, &OWNER).unwrap();
    assert!(accepted(&root, PATH, &second));

    let nonce = "c".repeat(64);
    grant(&mut root, &DEVELOPER, &nonce);
    publisher::sign(&mut root, &key, &OWNER).unwrap();
    assert!(!accepted(&root, PATH, &first));
    let proof = &mut first["signs"][id(&DEVELOPER)];
    *proof = json!(proof.as_str().unwrap().replace(&"a".repeat(64), &nonce));
    assert!(!accepted(&root, PATH, &first));
    delegation::sign(&root, &mut first, &DEVELOPER).unwrap();
    assert!(accepted(&root, PATH, &first));
}

#[test]
fn proofs_are_scoped_to_one_direct_include_one_xite_and_the_current_rules() {
    let (key, mut root_a) = root();
    let (_, root_b) = root();
    let other = "assets/pages/content.json";
    root_a["includes"][other] = root_a["includes"][PATH].clone();
    publisher::sign(&mut root_a, &key, &OWNER).unwrap();
    let mut page = child(&root_a);
    delegation::sign(&root_a, &mut page, &DEVELOPER).unwrap();
    assert!(!accepted(&root_a, other, &page));
    page["inner_path"] = json!(other);
    assert!(!accepted(&root_a, other, &page));
    delegation::sign(&root_a, &mut page, &DEVELOPER).unwrap();
    assert!(accepted(&root_a, other, &page));

    let mut page = child(&root_a);
    delegation::sign(&root_a, &mut page, &DEVELOPER).unwrap();
    assert!(!accepted(&root_b, PATH, &page));
    page["address"] = root_b["address"].clone();
    assert!(!accepted(&root_b, PATH, &page));
    page["address"] = root_a["address"].clone();
    root_a["includes"][PATH]["max_size"] = json!(12);
    publisher::sign(&mut root_a, &key, &OWNER).unwrap();
    assert!(!accepted(&root_a, PATH, &page));

    let mut downgrade = root_a.clone();
    downgrade["includes"][PATH] = json!({});
    publisher::sign(&mut downgrade, &key, &OWNER).unwrap();
    assert!(!accepted(&root_a, "content.json", &downgrade));
}

// Exercise the peer's inbound verifier with a cryptographically signed
// manifest that a compliant signing client refuses to produce.
fn reject_with_real_signature(root: &Value, mut page: Value) {
    assert!(delegation::sign(root, &mut page, &DEVELOPER).is_err());
    let id = id(&DEVELOPER);
    let grant = "a".repeat(64);
    let payload = format!("{id}\0{grant}\0{}", signed_data(&page));
    let signature = hybrid::sign_detached(
        &DEVELOPER,
        "EpixNet-directory-publisher-v1",
        payload.as_bytes(),
    )
    .unwrap();
    page["signs"] = json!({(id):format!("ml-dsa-65-v1:{grant}:{signature}")});
    assert!(!accepted(root, PATH, &page));
}

#[test]
fn delegates_cannot_create_new_authority_or_write_manifest_aliases() {
    let (_, root) = root();
    for field in [
        "includes",
        "user_contents",
        "files_merged",
        "pool",
        "signers",
        "evx",
        delegation::POLICY,
    ] {
        let mut page = child(&root);
        page[field] = json!({});
        reject_with_real_signature(&root, page);
    }
    for path in [
        "../root",
        "sub/content.json",
        "Content.JSON",
        "sub\\content.json",
        ".git/config",
        "Content.json-NEW",
        ".sign-cache.json",
        "c\u{200d}ontent.json",
        "%2e%2e/index.html",
    ] {
        let mut page = child(&root);
        page["files_optional"][path] = page["files"]["index.html"].clone();
        reject_with_real_signature(&root, page);
    }
}

#[test]
fn root_policy_rejects_malformed_keys_and_overlapping_namespaces() {
    let (key, root) = root();
    let reject = |mut candidate: Value| {
        assert!(publisher::sign(&mut candidate, &key, &OWNER).is_err());
        assert!(
            epix_content::signers::validate_policy(Peer(&root).xite_address(), &candidate).is_err()
        );
    };
    for bad in [
        json!(null),
        json!([]),
        json!({"bad":{"ml_dsa_65":"x","grant":"no"}}),
    ] {
        let mut candidate = root.clone();
        candidate["includes"][PATH][delegation::POLICY] = bad;
        reject(candidate);
    }
    for (field, value) in [
        ("grant", json!("A".repeat(64))),
        ("grant", json!("a")),
        ("ml_dsa_65", json!(hybrid::public_key(&SECOND))),
        ("extra", json!(1)),
    ] {
        let mut candidate = root.clone();
        candidate["includes"][PATH][delegation::POLICY][id(&DEVELOPER)][field] = value;
        reject(candidate);
    }
    let mut candidate = root.clone();
    grant(&mut candidate, &OWNER, &"a".repeat(64));
    reject(candidate);
    let mut candidate = root.clone();
    candidate["includes"][PATH]["hybrid_owner"] = json!(false);
    reject(candidate);
    for (field, path) in [
        ("includes", "web/sub/content.json"),
        ("includes", "WEB/content.json"),
        ("files", "WEB"),
        ("files", "web/index.html"),
        ("files_optional", "Web/img.png"),
        ("files_merged", "web/state.json"),
    ] {
        let mut candidate = root.clone();
        candidate[field][path] = json!({});
        reject(candidate);
    }
    let mut legacy = root.clone();
    legacy["address"] = json!(epix_crypt::privatekey_to_address(&key).unwrap());
    legacy.as_object_mut().unwrap().remove(publisher::POLICY);
    assert!(publisher::sign(&mut legacy, &key, &OWNER).is_err());
    let mut nearby = root;
    nearby["includes"]["website/content.json"] = json!({});
    publisher::sign(&mut nearby, &key, &OWNER).unwrap();
}

#[test]
fn directory_names_are_canonical_and_portable() {
    for invalid in [
        "content.json",
        "/content.json",
        "../content.json",
        "web/../content.json",
        "web//content.json",
        "web/content.JSON",
        "web/content.json/content.json",
        "web/.git/content.json",
        "web.%2f/content.json",
        "web\\sub/content.json",
        "NUL/content.json",
    ] {
        assert!(delegation::validate_path(invalid).is_err(), "{invalid}");
    }
    delegation::validate_path("static/ui_v1.2/content.json").unwrap();
}

#[test]
fn a_pending_root_quorum_cannot_grant_authority() {
    let (key, mut root) = root();
    let mut page = child(&root);
    delegation::sign(&root, &mut page, &DEVELOPER).unwrap();
    let co_key = epix_crypt::new_private_key();
    let co_signer = epix_crypt::privatekey_to_address(&co_key).unwrap();
    epix_content::signers::change_with_required(&mut root, &key, true, &co_signer, 2).unwrap();
    publisher::sign(&mut root, &key, &OWNER).unwrap();
    assert!(!accepted(&root, PATH, &page));
    assert!(delegation::sign(&root, &mut page, &DEVELOPER).is_err());
    let message = epix_content::domain_signed_data(Peer(&root).xite_address(), &signed_data(&root));
    root["signs"][&co_signer] = json!(epix_crypt::sign_keccak(&message, &co_key).unwrap());
    assert!(accepted(&root, PATH, &page));
}
