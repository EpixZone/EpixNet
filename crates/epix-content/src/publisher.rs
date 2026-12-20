//! A hybrid owner approval on a Xite root. The existing address identifies
//! the owner. Both signatures cover the canonical root, including its ML-DSA
//! key. After enrollment every update needs that same key, even when a
//! delegate alone could otherwise satisfy the signature threshold.
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_crypt::hybrid;
use serde_json::{json, Value};

pub const POLICY: &str = "epix_publisher";
const DOMAIN: &str = "EpixNet-publisher-v1";
const INCLUDE_DOMAIN: &str = "EpixNet-publisher-include-v1";
const PREFIX: &str = "hybrid-v1:";

/// Read the credential of a previously authenticated root. Presence of an
/// invalid policy is an error, never a request for legacy verification.
pub fn public_key(root: &Value) -> Result<Option<&str>, String> {
    let Some(policy) = root.get(POLICY) else {
        return Ok(None);
    };
    if policy["v"] != 1 || !policy.as_object().is_some_and(|object| object.len() == 2) {
        return Err("Unsupported hybrid publisher policy".into());
    }
    let key = policy["ml_dsa_65"]
        .as_str()
        .ok_or("Missing ML-DSA-65 publisher key")?;
    let mut decoded = [0u8; 1952];
    if Some(key.len()) != base64::encoded_len(decoded.len(), true)
        || STANDARD.decode_slice(key, &mut decoded).ok() != Some(decoded.len())
    {
        return Err("Invalid ML-DSA-65 publisher key".into());
    }
    Ok(Some(key))
}

/// The accepted root pins the public key. Neither a new policy revision nor
/// a later timestamp authorizes a downgrade or implicit rotation.
pub fn check_transition(old: &Value, new: &Value) -> Result<(), String> {
    crate::record::hybrid::check_policy(new)?;
    crate::record::hybrid::check_transition(old, new)?;
    let current = public_key(old)?;
    let next = public_key(new)?;
    if current.is_some() && next != current {
        return Err("Cannot remove or replace the pinned hybrid publisher key".into());
    }
    Ok(())
}

/// Only direct include rules on an authenticated hybrid root can require
/// the hybrid owner approval. Existing user and delegated files are unchanged.
pub fn requires_owner(root: &Value, path: &str) -> bool {
    root["includes"][path]["hybrid_owner"] == true
}

pub(crate) fn check_manifest(
    path: &str,
    content: &Value,
    ctx: &dyn crate::VerifyContext,
) -> Result<(), String> {
    if path == "content.json" {
        crate::record::hybrid::check_policy(content)?;
        return check_includes(content);
    }
    let root = ctx.loaded_content("content.json").unwrap_or(Value::Null);
    if requires_owner(&root, path) {
        let expected = public_key(&root)?;
        if content["inner_path"] != path || expected.is_none() || public_key(content)? != expected {
            return Err("The include needs the pinned hybrid publisher key".into());
        }
    } else if content.get(POLICY).is_some() {
        return Err("The root must authorize this hybrid include".into());
    }
    Ok(())
}

fn check_includes(content: &Value) -> Result<(), String> {
    let Some(includes) = content["includes"].as_object() else {
        return Ok(());
    };
    let enrolled = public_key(content)?.is_some();
    for rules in includes.values() {
        let Some(flag) = rules.get("hybrid_owner") else {
            continue;
        };
        if !flag.is_boolean() || (flag == true && !enrolled) {
            return Err("A hybrid_owner include requires an enrolled Xite root".into());
        }
    }
    Ok(())
}

fn payload(root: &Value, owner: &str) -> Result<String, String> {
    if root["address"] != owner
        || !root["inner_path"].as_str().is_some_and(|path| {
            path == "content.json"
                || (path.ends_with("/content.json") && crate::verify::is_valid_relative_path(path))
        })
        || !root["files"].is_object()
        || !root["modified"].is_number()
    {
        return Err("Hybrid publisher approvals require the owner's Xite root".into());
    }
    Ok(crate::domain_signed_data(owner, &crate::signed_data(root)))
}

/// Add the owner approval without invalidating a delegate who signed the
/// same canonical payload. First enrollment invalidates earlier approvals.
pub fn approve(root: &mut Value, key: &str, seed: &[u8; 32]) -> Result<String, String> {
    if root.get("inner_path").and_then(Value::as_str) != Some("content.json") {
        return Err("A hybrid publisher enrollment must target the Xite root".into());
    }
    sign_manifest(root, key, seed, DOMAIN)
}

pub fn sign_include(
    root: &Value,
    child: &mut Value,
    key: &str,
    seed: &[u8; 32],
) -> Result<(), String> {
    let path = child["inner_path"].as_str().ok_or("Missing include path")?;
    if path == "content.json"
        || !requires_owner(root, path)
        || child["address"] != root["address"]
        || public_key(root)?.is_none()
    {
        return Err("The root must authorize this hybrid include".into());
    }
    let mut candidate = child.clone();
    candidate[POLICY] = root[POLICY].clone();
    candidate["signs"] = json!({});
    sign_manifest(&mut candidate, key, seed, INCLUDE_DOMAIN)?;
    *child = candidate;
    Ok(())
}

fn sign_manifest(
    root: &mut Value,
    key: &str,
    seed: &[u8; 32],
    domain: &str,
) -> Result<String, String> {
    let owner = epix_crypt::privatekey_to_address(key).map_err(|_| "Invalid owner key")?;
    let mut candidate = root.clone();
    let public = hybrid::public_key(seed);
    match public_key(root)? {
        Some(existing) if existing != public => {
            return Err("This node does not hold the pinned hybrid publisher key".into());
        }
        Some(_) => {}
        None => {
            if !candidate.is_object() {
                return Err("Missing Xite root".into());
            }
            candidate[POLICY] = json!({"v":1, "ml_dsa_65":public});
            candidate["signs"] = json!({});
        }
    }
    if domain == DOMAIN {
        crate::record::hybrid::check_policy(&candidate)?;
        check_includes(&candidate)?;
    }
    let data = payload(&candidate, &owner)?;
    let classical = epix_crypt::sign_keccak(&data, key)?;
    let quantum = hybrid::sign_detached(seed, domain, data.as_bytes())?;
    let signature = format!("{PREFIX}{classical}:{quantum}");
    candidate
        .as_object_mut()
        .ok_or("Missing Xite root")?
        .remove("sign");
    if !candidate["signs"].is_object() {
        candidate["signs"] = json!({});
    }
    candidate["signs"][owner] = Value::String(signature.clone());
    *root = candidate;
    Ok(signature)
}

/// Sign a newly rebuilt root as owner, discarding previous signatures.
pub fn sign(root: &mut Value, key: &str, seed: &[u8; 32]) -> Result<String, String> {
    let mut candidate = root.clone();
    candidate
        .as_object_mut()
        .ok_or("Missing Xite root")?
        .remove("signs");
    let signature = approve(&mut candidate, key, seed)?;
    *root = candidate;
    Ok(signature)
}

/// A root carrying the hybrid policy cannot be approved by the owner with
/// a raw classical signature, including one obtained from a wallet. Extra
/// delegates still approve the same payload with their existing keys.
pub(crate) fn verify_approval(
    data: &str,
    xite: &str,
    signer: &str,
    signature: &str,
) -> Option<bool> {
    let hybrid_signature = signature.starts_with(PREFIX);
    if xite != signer || (!hybrid_signature && !data.contains(POLICY)) {
        return None;
    }
    let Ok(root) = serde_json::from_str::<Value>(data) else {
        return Some(false);
    };
    if root.get(POLICY).is_none() && !hybrid_signature {
        return None;
    }
    Some(verify_owner(&root, data, xite, signature))
}

fn verify_owner(root: &Value, data: &str, owner: &str, signature: &str) -> bool {
    let Some((classical, quantum)) = signature
        .strip_prefix(PREFIX)
        .and_then(|s| s.split_once(':'))
    else {
        return false;
    };
    let Ok(Some(public)) = public_key(root) else {
        return false;
    };
    let Ok(payload) = payload(root, owner) else {
        return false;
    };
    let domain = if root["inner_path"] == "content.json" {
        DOMAIN
    } else {
        INCLUDE_DOMAIN
    };
    payload == crate::domain_signed_data(owner, data)
        && classical.len() == 88
        && epix_crypt::is_canonical_recoverable_signature(classical)
        && epix_crypt::verify_keccak(&payload, owner, classical)
        && hybrid::verify_detached(public, domain, payload.as_bytes(), quantum)
}
