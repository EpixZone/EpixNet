//! Hybrid publisher approvals. Legacy addresses pin the ML-DSA key on
//! enrollment. A native address commits to both keys before the first root.
//! Owner approvals are indexed by Xite address under either scheme.
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_crypt::hybrid;
use serde_json::{json, Value};

pub const POLICY: &str = "epix_publisher";
const DOMAIN: &str = "EpixNet-publisher-v1";
const INCLUDE_DOMAIN: &str = "EpixNet-publisher-include-v1";
const PREFIX: &str = "hybrid-v1:";

struct Credential<'a> {
    public: &'a str,
    secp: Option<[u8; 33]>,
}

/// A draft can have no policy yet. A present policy always has to match its
/// address class, including when a client has never seen a previous root.
fn credential(root: &Value) -> Result<Option<Credential<'_>>, String> {
    let Some(policy) = root.get(POLICY) else {
        return Ok(None);
    };
    let address = root["address"].as_str().unwrap_or_default();
    let public = policy["ml_dsa_65"]
        .as_str()
        .ok_or("Missing ML-DSA-65 publisher key")?;
    let fields = policy
        .as_object()
        .ok_or("Invalid hybrid publisher policy")?
        .len();
    let secp = if epix_crypt::is_pq_xite(address) {
        if policy["v"] != 2 || fields != 3 {
            return Err("Native Xite addresses require a version 2 publisher policy".into());
        }
        let encoded = policy["secp256k1"]
            .as_str()
            .ok_or("Missing secp256k1 publisher key")?;
        let mut key = [0u8; 33];
        if encoded.len() != 44
            || STANDARD.decode_slice(encoded, &mut key).ok() != Some(key.len())
            || epix_crypt::pq_xite_address(&key, public)? != address
        {
            return Err("Publisher keys do not match the Xite address".into());
        }
        Some(key)
    } else {
        if policy["v"] != 1 || fields != 2 {
            return Err("Unsupported hybrid publisher policy".into());
        }
        let mut decoded = [0u8; 1952];
        if Some(public.len()) != base64::encoded_len(decoded.len(), true)
            || STANDARD.decode_slice(public, &mut decoded).ok() != Some(decoded.len())
        {
            return Err("Invalid ML-DSA-65 publisher key".into());
        }
        None
    };
    Ok(Some(Credential { public, secp }))
}

pub fn public_key(root: &Value) -> Result<Option<&str>, String> {
    Ok(credential(root)?.map(|keys| keys.public))
}

pub(crate) fn native_key(root: &Value) -> Result<[u8; 33], String> {
    credential(root)?
        .and_then(|keys| keys.secp)
        .ok_or_else(|| "Missing native Xite publisher keys".into())
}

/// The account used for traditional child signatures. It can only be
/// obtained from a native Xite after checking the two-key commitment.
pub fn classical_owner(root: &Value) -> Result<String, String> {
    let owner = root["address"].as_str().ok_or("Missing Xite address")?;
    if epix_crypt::is_pq_xite(owner) {
        epix_crypt::pubkey_to_address(&native_key(root)?)
    } else {
        Ok(owner.to_owned())
    }
}

/// Use the trusted request address to select the required policy, even if
/// the manifest omits or changes the address or declares a child path.
pub(crate) fn check_root(owner: &str, root: &Value) -> Result<(), String> {
    if epix_crypt::is_pq_xite(owner) {
        if root["address"] != owner || root["inner_path"] != "content.json" {
            return Err("Native Xite root address or path mismatch".into());
        }
        native_key(root)?;
    }
    crate::delegation::check_policy(root)
}

/// The accepted root pins the public key. Neither a new policy revision nor
/// a later timestamp authorizes a downgrade or implicit rotation.
pub fn check_transition(old: &Value, new: &Value) -> Result<(), String> {
    if let Some(owner) = old["address"].as_str() {
        check_root(owner, new)?;
    }
    crate::record::hybrid::check_policy(new)?;
    crate::record::hybrid::check_transition(old, new)?;
    crate::delegation::check_transition(old, new)?;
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
        check_root(ctx.xite_address(), content)?;
        crate::record::hybrid::check_policy(content)?;
        return check_includes(content);
    }
    if epix_crypt::is_pq_xite(ctx.xite_address()) && !crate::verify::is_child_manifest_path(path) {
        return Err("Invalid native Xite child path".into());
    }
    let root = ctx.loaded_content("content.json").unwrap_or(Value::Null);
    crate::delegation::check_child(&root, path, content)?;
    if requires_owner(&root, path) {
        // The scoped proof is checked separately against the current root
        // in verify_content_file. It is never a vote for a root or quorum.
        if root["includes"][path].get(crate::delegation::POLICY).is_some()
            && crate::delegation::proof(content).is_some()
            && content.get(POLICY).is_none()
        {
            return Ok(());
        }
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
            path == "content.json" || crate::verify::is_child_manifest_path(path)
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
    crate::delegation::check_child(root, path, child)?;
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
    let owner = root["address"].as_str().ok_or("Missing Xite address")?;
    let public = hybrid::public_key(seed);
    let native = epix_crypt::is_pq_xite(owner);
    let policy = if native {
        let secp =
            epix_crypt::private_to_compressed_pubkey(key).map_err(|_| "Invalid owner key")?;
        if epix_crypt::pq_xite_address(&secp, &public)? != owner {
            return Err("This node does not hold both native Xite publisher keys".into());
        }
        json!({"v":2, "secp256k1": STANDARD.encode(secp), "ml_dsa_65":public})
    } else {
        if epix_crypt::privatekey_to_address(key).map_err(|_| "Invalid owner key")? != owner {
            return Err("This key does not own the Xite".into());
        }
        json!({"v":1, "ml_dsa_65":public})
    };
    let mut candidate = root.clone();
    if let Some(existing) = root.get(POLICY) {
        if existing != &policy {
            return Err("This node does not hold the pinned hybrid publisher key".into());
        }
    } else {
        candidate[POLICY] = policy;
        candidate["signs"] = json!({});
    }
    if domain == DOMAIN {
        crate::record::hybrid::check_policy(&candidate)?;
        check_includes(&candidate)?;
        if native {
            crate::signers::validate_policy(owner, &candidate)?;
        } else {
            crate::delegation::check_policy(&candidate)?;
        }
    }
    let data = payload(&candidate, owner)?;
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
    // A stripped native manifest cannot opt the owner into any of the
    // bare, wallet, or domain-separated classical fallbacks.
    if xite == signer && !hybrid_signature && epix_crypt::is_pq_xite(xite) {
        return Some(false);
    }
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
    let Ok(Some(keys)) = credential(root) else {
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
        && match keys.secp {
            Some(secp) => epix_crypt::verify_keccak_pubkey(&payload, &secp, classical),
            None => epix_crypt::verify_keccak(&payload, owner, classical),
        }
        && hybrid::verify_detached(keys.public, domain, payload.as_bytes(), quantum)
}
