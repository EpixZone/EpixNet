//! `epix-content` - content.json canonicalization, signing, and verification.
//!
//! The signed payload is `content` minus its `sign`/`signs` fields, serialized
//! via [`canonical::dumps_sorted`] (Python-compatible), then signed/recovered
//! with `epix-crypt`'s recoverable ECDSA over Keccak256 or legacy double-SHA256.
//! Native Xite roots also require the address-bound ML-DSA-65 signature.

pub mod canonical;
pub mod delegation;
pub mod diff;
pub mod file_tree;
pub mod merge;
pub mod pool;
pub mod publisher;
pub mod record;
pub mod signers;
pub mod user_proof;
pub mod user_sync;
pub mod verify;
pub mod xid;

pub use canonical::{dumps_content, dumps_sorted};
pub use diff::{patch, DiffAction};
pub use merge::{
    declared_merge_files, live_records, make_container, merge_local, merge_orset, records_of,
    RECORD_FORMAT,
};
pub use pool::{
    all_shard_paths, epoch_now, is_under_pool_dir, make_pool_container, meets_pow, merge_pool,
    parse_shard_path, pool_records_of, pool_rules_of, shard_path, shard_sub, solve_pow,
    sync_shard_paths, verify_pool_record, week_of, PoolError, PoolFloors, PoolRule,
    POOL_RECORDS_KEY,
    POOL_RECORD_FORMAT, POOL_RECORD_FORMAT_2,
};
pub use record::{
    derive_post_id, derive_post_id_keyed, record_context_value, record_signed_data, verify_record,
    verify_record_in, RecordContext, RecordError, RECORD_CONTEXT_FIELD, RECORD_CONTEXT_POLICY_KEY,
    CLOCK_SKEW_BOUND_MS,
};
pub use verify::{
    verify_content_file, verify_content_structure, VerifyContext, VerifyError, XidIdentity, XidMap,
};
use epix_core::{Error, Result};
use serde_json::Value;

/// The canonical signed payload: `content` with `sign` and `signs` removed,
/// dumped exactly as `json.dumps(content, sort_keys=True)`.
pub fn signed_data(content: &Value) -> String {
    let mut c = content.clone();
    if let Value::Object(map) = &mut c {
        map.remove("sign");
        map.remove("signs");
    }
    dumps_sorted(&c)
}

/// The signing domain of a content.json signature: a
/// signature over [`domain_signed_data`] can never double as a merge record,
/// a message an xite asked the identity key to sign, or another xite's
/// manifest, because the payload names its purpose and its xite.
pub const CONTENT_SIGN_DOMAIN: &str = "EpixNet-content-v1";

/// The domain-separated payload of a content.json of xite `xite_address`:
/// `"EpixNet-content-v1\0<xite address>\0<canonical payload>"`.
pub fn domain_signed_data(xite_address: &str, data: &str) -> String {
    format!("{CONTENT_SIGN_DOMAIN}\0{xite_address}\0{data}")
}

fn root_scope(payload: &str) -> Option<(&str, &str)> {
    payload.strip_prefix(CONTENT_SIGN_DOMAIN)?.strip_prefix('\0')?.split_once('\0')
}

/// Build the wallet's readable approval from a canonical, domain-bound
/// root. Only validated addresses and a digest enter the prompt.
pub fn wallet_root_message(payload: &str, signer: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let (owner, data) = root_scope(payload)?;
    if !epix_crypt::is_xite_address(owner)
        || (signer != owner && !epix_crypt::is_valid_address(signer))
        || owner.bytes().chain(signer.bytes()).any(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    let root: Value = serde_json::from_str(data).ok()?;
    publisher::check_root(owner, &root).ok()?;
    if root["address"] != owner
        || user_proof::has_policy(&root)
        || root["inner_path"] != "content.json"
        || !root["files"].is_object()
        || !root["modified"].is_number()
        || signed_data(&root) != data
    {
        return None;
    }
    let mut message = format!("EpixNet Xite update v1\nXite: {owner}\nSigner: {signer}\nSHA-256: ");
    for byte in Sha256::digest(payload.as_bytes()) {
        write!(message, "{byte:02x}").ok()?;
    }
    Some(message)
}

/// Verify an EIP-191 message with a compact signature and the expected Epix address.
pub fn verify_personal_signature(payload: &str, signer: &str, sig: &str) -> bool {
    use base64::Engine as _;
    if sig.len() != 88 || !epix_crypt::is_canonical_recoverable_signature(sig) {
        return false;
    }
    // Only the two parity headers in personal_sign are valid. The length is
    // the number of UTF-8 bytes, not the number of Unicode characters.
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(sig) else {
        return false;
    };
    matches!(raw[0], 27 | 28)
        && epix_crypt::verify_keccak(
            &format!("\x19Ethereum Signed Message:\n{}{payload}", payload.len()),
            signer,
            sig,
        )
}

/// Only personal_sign on this exact approval can complete a wallet prompt.
pub fn verify_wallet_root(payload: &str, signer: &str, sig: &str) -> bool {
    wallet_root_message(payload, signer)
        .is_some_and(|message| verify_personal_signature(&message, signer, sig))
}

/// Verify a canonical Xite root signed by a wallet or a local identity.
/// This intentionally does not enable either scheme for arbitrary messages.
pub fn verify_root_message(payload: &str, signer: &str, sig: &str) -> bool {
    wallet_root_message(payload, signer).is_some_and(|message| {
        let Some((owner, data)) = root_scope(payload) else {
            return false;
        };
        if let Some(valid) = publisher::verify_approval(data, owner, signer, sig) {
            return valid;
        }
        (sig.len() == 88
            && epix_crypt::is_canonical_recoverable_signature(sig)
            && epix_crypt::verify_keccak(payload, signer, sig))
            || verify_personal_signature(&message, signer, sig)
    })
}

/// Verify legacy bare and domain-separated signatures with either historic
/// hash scheme. EIP-191 requires the complete domain and canonical root.
pub fn verify_content_signature(data: &str, xite_address: &str, address: &str, sig: &str) -> bool {
    if let Some(valid) = user_proof::verify_approval(data, xite_address, address, sig) {
        return valid;
    }
    if let Some(valid) = publisher::verify_approval(data, xite_address, address, sig) {
        return valid;
    }
    if epix_crypt::verify(data, address, sig) || epix_crypt::verify_keccak(data, address, sig) {
        return true;
    }
    let domain = domain_signed_data(xite_address, data);
    epix_crypt::verify(&domain, address, sig)
        || epix_crypt::verify_keccak(&domain, address, sig)
        || verify_wallet_root(&domain, address, sig)
}

/// Verify the signature `signs[address]` against the canonical payload.
/// Returns false if the address has no entry in `signs` or the signature is bad.
pub fn verify_signer(content: &Value, address: &str) -> bool {
    let xite = content.get("address").and_then(Value::as_str).unwrap_or("");
    if xite.is_empty() && content.get(publisher::POLICY).is_some() {
        return false;
    }
    match content.get("signs").and_then(|s| s.get(address)).and_then(|v| v.as_str()) {
        Some(sig) => {
            let data = signed_data(content);
            verify_content_signature(&data, xite, address, sig)
        }
        None => false,
    }
}

/// Verify every entry in `signs`, returning `(address, is_valid)` for each.
pub fn verify_all(content: &Value) -> Vec<(String, bool)> {
    let data = signed_data(content);
    content
        .get("signs")
        .and_then(|s| s.as_object())
        .map(|signs| {
            signs
                .iter()
                .map(|(addr, sig)| {
                    let xite = content.get("address").and_then(Value::as_str).unwrap_or("");
                    let ok = sig
                        .as_str()
                        .is_some_and(|s| verify_content_signature(&data, xite, addr, s));
                    (addr.clone(), ok)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn require_classical_scope(content: &Value, xite: Option<&str>) -> Result<()> {
    let child = content["inner_path"].as_str().is_some_and(verify::is_child_manifest_path);
    let native_root = !child && content["address"].as_str().into_iter()
        .chain(xite).any(epix_crypt::is_pq_xite);
    if content.get(publisher::POLICY).is_some() || native_root {
        return Err(Error::Crypt("Use the pinned hybrid publisher key to sign this Xite".into()));
    }
    Ok(())
}

/// Sign `content` with a single private key: strips any prior `sign`/`signs`,
/// signs the canonical payload, and sets `signs = {address: signature}`.
/// Returns the base64 signature. (Multisig / `signers_sign` live a layer up.)
pub fn sign(content: &mut Value, privatekey: &str) -> Result<String> {
    require_classical_scope(content, None)?;
    let data = signed_data(content);
    // Signing a user content.json comes here with a key the user typed, so the
    // failure is user-facing. The base58check/curve detail underneath says
    // nothing actionable - the key simply cannot be used.
    let address = epix_crypt::privatekey_to_address(privatekey)
        .map_err(|_| Error::Crypt("that is not a valid private key".into()))?;
    let sig = epix_crypt::sign(&data, privatekey).map_err(Error::Crypt)?;
    if let Value::Object(map) = content {
        map.remove("sign");
        let mut signs = serde_json::Map::new();
        signs.insert(address, Value::String(sig.clone()));
        map.insert("signs".to_string(), Value::Object(signs));
    } else {
        return Err(Error::Protocol("content is not a JSON object".into()));
    }
    Ok(sig)
}

/// Sign `content` like [`sign`], over the domain-separated payload
/// ([`domain_signed_data`]) of xite `xite_address`. Nodes from this release
/// on verify it; signers switch to it once peers have upgraded.
pub fn sign_domain(content: &mut Value, privatekey: &str, xite_address: &str) -> Result<String> {
    require_classical_scope(content, Some(xite_address))?;
    let data = domain_signed_data(xite_address, &signed_data(content));
    let address = epix_crypt::privatekey_to_address(privatekey)
        .map_err(|_| Error::Crypt("that is not a valid private key".into()))?;
    let sig = epix_crypt::sign(&data, privatekey).map_err(Error::Crypt)?;
    if let Value::Object(map) = content {
        map.remove("sign");
        let mut signs = serde_json::Map::new();
        signs.insert(address, Value::String(sig.clone()));
        map.insert("signs".to_string(), Value::Object(signs));
    } else {
        return Err(Error::Protocol("content is not a JSON object".into()));
    }
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A domain-separated content signature verifies,
    /// for its own xite only, and the bare payload signature still does.
    #[test]
    fn domain_separated_content_signatures_verify_for_their_xite_only() {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let mut content = json!({ "address": address, "modified": 1, "files": {} });
        sign_domain(&mut content, &key, &address).unwrap();
        assert!(verify_signer(&content, &address));
        let data = signed_data(&content);
        let sig = content["signs"][&address].as_str().unwrap();
        assert!(verify_content_signature(&data, &address, &address, sig));
        assert!(!verify_content_signature(&data, "epix1otherxite", &address, sig));
        // The domain signature is not a signature over the bare payload, so a
        // node that only knows the legacy form cannot be fed it as one.
        assert!(!epix_crypt::verify(&data, &address, sig));
        sign(&mut content, &key).unwrap();
        assert!(verify_signer(&content, &address), "the legacy form still verifies");
    }

    #[test]
    fn ethers_personal_sign_preserves_nuls_and_uses_utf8_byte_lengths() {
        // ethers.hashMessage over the exact UTF-8 bytes, secp256k1 scalar 1.
        let address = "epix10e0525sfrf53yh2aljmm3sn9jq5njk7l3tzn82";
        let payload = "EpixNet-content-v1\0epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g\0{\"title\": \"Café 🌱\"}";
        let sig = "HBHy9jIaYMXi0751s8KP0V1v5zxu20lupaMTvuceUKL7LnHHcYp2A9vFp0JmlQ2oEu8hitg3NODNgRr8K7o3w6g=";
        assert!(verify_personal_signature(payload, address, sig));
        assert!(!verify_personal_signature(&payload.replace('\0', ""), address, sig));
        assert!(!verify_wallet_root(payload, address, sig)); // not a full root

        let mut root = json!({"address": address, "files": {}, "inner_path": "content.json", "modified": 12});
        let data = signed_data(&root);
        let domain = domain_signed_data(address, &data);
        let approval = wallet_root_message(&domain, address).unwrap();
        assert_eq!(approval, format!("EpixNet Xite update v1\nXite: {address}\nSigner: {address}\nSHA-256: eccad244c0cd0bd4af54df8f8b874b38db9f2b4ce631fc761c9678c1624e3dc6"));
        let sig = "HKi2vsJ+x0YkRc73ZbruflM/W75VXEhyyQydicKL15qxfO7S6Co1Xlui9J4r0nf00UpND0TZlL+Nbdsjy26I0JM=";
        root["signs"] = json!({ (address): sig });
        assert!(verify_wallet_root(&domain, address, sig));
        assert!(verify_content_signature(&data, address, address, sig));
        assert!(verify_signer(&root, address));
        assert_eq!(verify_all(&root), vec![(address.to_string(), true)]);
        assert!(!verify_wallet_root(&domain.replace("v1", "v2"), address, sig));
        root["modified"] = json!(13);
        assert!(!verify_signer(&root, address));
    }

    #[test]
    fn personal_sign_cannot_authorize_children_or_mismatched_roots() {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let other = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        for (owner, path) in [(&address, "child/content.json"), (&other, "content.json")] {
            let root = json!({"address": address, "inner_path": path, "modified": 1, "files": {}});
            let data = signed_data(&root);
            let domain = domain_signed_data(owner, &data);
            let envelope = format!("\x19Ethereum Signed Message:\n{}{domain}", domain.len());
            let sig = epix_crypt::sign_keccak(&envelope, &key).unwrap();
            assert!(wallet_root_message(&domain, &address).is_none());
            assert!(verify_personal_signature(&domain, &address, &sig));
            assert!(!verify_content_signature(&data, owner, &address, &sig));
            assert!(!verify_root_message(&domain, &address, &sig));
        }
    }

    #[test]
    fn native_and_legacy_signatures_verify_consistently() {
        let owner_key = epix_crypt::new_seed();
        let owner = epix_crypt::privatekey_to_address(&owner_key).unwrap();
        let key = epix_crypt::new_seed();
        let signer = epix_crypt::privatekey_to_address(&key).unwrap();
        let mut root = json!({"address": owner, "modified": 1, "files": {}});
        sign(&mut root, &owner_key).unwrap();
        let data = signed_data(&root);
        let domain = domain_signed_data(&owner, &data);
        for payload in [&data, &domain] {
            let signature = epix_crypt::sign_keccak(payload, &key).unwrap();
            root["signs"][&signer] = json!(signature);
            assert!(verify_content_signature(&data, &owner, &signer, &signature));
            assert!(verify_signer(&root, &signer));
            assert!(verify_signer(&root, &owner));
            assert_eq!(verify_all(&root).len(), 2);
            assert!(verify_all(&root).iter().all(|(_, ok)| *ok));
        }
        root["modified"] = json!(2);
        assert!(verify_all(&root).iter().all(|(_, ok)| !*ok));
    }

    #[test]
    fn separators_and_sorting_match_python() {
        assert_eq!(dumps_sorted(&json!({"b": 1, "a": 2})), r#"{"a": 2, "b": 1}"#);
        assert_eq!(dumps_sorted(&json!([1, 2, 3])), "[1, 2, 3]");
        assert_eq!(dumps_sorted(&json!({})), "{}");
    }

    /// The on-disk format matches Python EpixNet's `helper.jsonDumps` exactly.
    /// The expected string below is that function's verbatim output for this
    /// value (`json.dumps(indent=1, sort_keys=True)` + its compaction passes):
    /// multi-line file entries, the one-entry `signs` dict on a single line, a
    /// flat signers list on a single line.
    #[test]
    fn dumps_content_matches_python_json_dumps() {
        let content = json!({
            "address": "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g",
            "title": "Dashboard",
            "modified": 1783901827,
            "inner_path": "content.json",
            "postmessage_nonce_security": true,
            "signs_required": 1,
            "ignore": "(js/all\\.js|\\.git)",
            "files": {
                "index.html": {"sha512": "5b6a2c352af0e4a85a55fffa42fa1e2463", "size": 3919},
                "css/all.css": {"sha512": "aabbccddee0011223344556677889900aa", "size": 83622},
            },
            "includes": {
                "data/users/content.json": {"signers": ["epix1abc", "epix1def"], "signers_required": 1}
            },
            "optional": "(data/.*|.*\\.zip)",
            "signers_sign": "GzDAK33cGtqcui0MibSu9pX",
            "signs": {"epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g": "HMPzO44Ztew"},
        });
        let expected = "{\n \"address\": \"epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g\",\n \"files\": {\n  \"css/all.css\": {\n   \"sha512\": \"aabbccddee0011223344556677889900aa\",\n   \"size\": 83622\n  },\n  \"index.html\": {\n   \"sha512\": \"5b6a2c352af0e4a85a55fffa42fa1e2463\",\n   \"size\": 3919\n  }\n },\n \"ignore\": \"(js/all\\\\.js|\\\\.git)\",\n \"includes\": {\n  \"data/users/content.json\": {\n   \"signers\": [\"epix1abc\",\"epix1def\"],\n   \"signers_required\": 1\n  }\n },\n \"inner_path\": \"content.json\",\n \"modified\": 1783901827,\n \"optional\": \"(data/.*|.*\\\\.zip)\",\n \"postmessage_nonce_security\": true,\n \"signers_sign\": \"GzDAK33cGtqcui0MibSu9pX\",\n \"signs\": {\"epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g\": \"HMPzO44Ztew\"},\n \"signs_required\": 1,\n \"title\": \"Dashboard\"\n}";
        assert_eq!(dumps_content(&content), expected);
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let priv_hex = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
        let addr = epix_crypt::privatekey_to_address(priv_hex).unwrap();
        let mut content = json!({
            "address": "epix1xite",
            "files": {"index.html": {"size": 10, "sha512": "ab"}},
            "modified": 1777992697,
            "sign": "stale",
            "signs": {"old": "stale"},
        });
        let sig = sign(&mut content, priv_hex).unwrap();
        // signs replaced with our single signer; stale `sign` removed.
        assert!(content.get("sign").is_none());
        assert_eq!(content["signs"][&addr], json!(sig));
        assert!(verify_signer(&content, &addr));
        assert!(!verify_signer(&content, "epix1someoneelse"));
        // Tamper -> verification fails.
        content["modified"] = json!(0);
        assert!(!verify_signer(&content, &addr));
    }
}
