//! `epix-content` - content.json canonicalization, signing, and verification.
//!
//! The signed payload is `content` minus its `sign`/`signs` fields, serialized
//! via [`canonical::dumps_sorted`] (Python-compatible), then signed/recovered
//! with `epix-crypt`'s `dbl`-format recoverable ECDSA.

pub mod canonical;
pub mod diff;
pub mod merge;
pub mod pool;
pub mod record;
pub mod signers;
pub mod verify;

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

/// Whether `sig` by `address` signs the canonical payload `data` of a
/// content.json of xite `xite_address`, in either accepted form: the legacy
/// bare payload or the domain-separated one ([`domain_signed_data`]), each
/// with either hash scheme. Verifiers accept both during the transition; a
/// later release makes signers emit only the domain form.
pub fn verify_content_signature(data: &str, xite_address: &str, address: &str, sig: &str) -> bool {
    if epix_crypt::verify(data, address, sig) || epix_crypt::verify_keccak(data, address, sig) {
        return true;
    }
    let domain = domain_signed_data(xite_address, data);
    epix_crypt::verify(&domain, address, sig) || epix_crypt::verify_keccak(&domain, address, sig)
}

/// Verify the signature `signs[address]` against the canonical payload.
/// Returns false if the address has no entry in `signs` or the signature is bad.
pub fn verify_signer(content: &Value, address: &str) -> bool {
    let xite = content.get("address").and_then(Value::as_str).unwrap_or("");
    match content.get("signs").and_then(|s| s.get(address)).and_then(|v| v.as_str()) {
        Some(sig) => {
            let data = signed_data(content);
            epix_crypt::verify(&data, address, sig)
                || epix_crypt::verify(&domain_signed_data(xite, &data), address, sig)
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
                        .map(|s| {
                            epix_crypt::verify(&data, addr, s)
                                || epix_crypt::verify(&domain_signed_data(xite, &data), addr, s)
                        })
                        .unwrap_or(false);
                    (addr.clone(), ok)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Sign `content` with a single private key: strips any prior `sign`/`signs`,
/// signs the canonical payload, and sets `signs = {address: signature}`.
/// Returns the base64 signature. (Multisig / `signers_sign` live a layer up.)
pub fn sign(content: &mut Value, privatekey: &str) -> Result<String> {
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
