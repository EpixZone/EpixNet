//! Dual signatures for an identity's user_contents manifest. Owner grants and
//! identity certificates still decide who may write. A proof authenticates
//! the authorized signer's independent, per-Xite ML-DSA key.
use crate::{record::hybrid::PROOF as RECORD_PROOF, signed_data, verify, VerifyContext};
use epix_core::Error;
use epix_crypt::hybrid;
use serde_json::{json, Value};

pub const PROOF: &str = "epix_user_proof";
pub const PINS: &str = "epix_user_pins";
pub const LEGACY: &str = "epix_legacy_records";
const DOMAIN: &str = "EpixNet-user-content-v1";

/// Match exactly one user slot below a governing user_contents manifest.
/// Explicit includes take precedence. A user_address in an include rule or
/// a user_contents field in a user's own manifest cannot grant this scope.
pub fn is_user_manifest(path: &str, content: &Value, ctx: &dyn VerifyContext) -> bool {
    if !verify::is_child_manifest_path(path) {
        return false;
    }
    let Some(parent) = ctx.loaded_content(&verify::parent_content_path(path)) else {
        return false;
    };
    parent["user_contents"].is_object()
        && !parent["includes"].is_object()
        && verify::get_rules(path, content, ctx)
            .is_some_and(|rules| rules["user_address"].is_string())
}

/// Extract a pin only from an already verified manifest. The signer, not
/// the folder's name, owns this key (e.g. when a moderator edits a folder).
pub fn pin(content: &Value) -> Option<(&str, String)> {
    let proof = content.get(PROOF)?;
    if proof["v"].as_u64() != Some(1) || proof.as_object()?.len() != 4 {
        return None;
    }
    let signer = proof["signer"].as_str()?;
    let fingerprint = hybrid::fingerprint(proof["ml_dsa_65"].as_str()?)?;
    Some((signer, fingerprint))
}

pub(crate) fn has_policy(content: &Value) -> bool {
    [PROOF, PINS, LEGACY]
        .iter()
        .any(|field| content.get(*field).is_some())
}

fn valid_pin(signer: &str, fingerprint: &Value) -> bool {
    signer.len() == 43
        && !signer.bytes().any(|byte| byte.is_ascii_uppercase())
        && epix_crypt::is_valid_address(signer)
        && verify::is_lower_hash_hex(fingerprint)
}

fn valid_snapshot(snapshot: &Value) -> bool {
    snapshot.as_object().is_some_and(|files| {
        files.iter().all(|(path, list)| {
            verify::is_valid_relative_path(path)
                && !verify::is_merge_manifest_alias(path)
                && list
                    .as_array()
                    .is_some_and(|digests| digests.iter().all(verify::is_lower_hash_hex))
        })
    })
}

fn check_policy(content: &Value) -> Result<(), String> {
    let (signer, key) = pin(content).ok_or("Missing or invalid hybrid user proof")?;
    let pins = content[PINS].as_object().ok_or("Missing user key pins")?;
    if content[PINS][signer] != key || !pins.iter().all(|(name, digest)| valid_pin(name, digest)) {
        return Err("Invalid user key pin".into());
    }
    if content
        .get(LEGACY)
        .is_some_and(|list| !valid_snapshot(list))
    {
        return Err("Invalid legacy record snapshot".into());
    }
    Ok(())
}

/// Previously accepted pins and the original legacy snapshot are immutable.
/// A replica may miss intermediate versions by other authorized signers, so
/// it accepts supersets of pins under a valid signature, scoped to this folder.
pub fn check_transition(old: &Value, new: &Value) -> Result<(), String> {
    if old.get(PROOF).is_some() || has_policy(new) {
        check_policy(new)?;
    }
    if old.get(PROOF).is_none() {
        return Ok(());
    }
    let previous = old[PINS]
        .as_object()
        .ok_or("Missing previous user key pins")?;
    if !previous
        .iter()
        .all(|(address, digest)| new[PINS].get(address) == Some(digest))
    {
        return Err("Cannot remove or replace a pinned user signing key".into());
    }
    if old.get(LEGACY) != new.get(LEGACY) {
        return Err("Cannot change the original legacy record snapshot".into());
    }
    Ok(())
}

pub(crate) fn check_manifest(
    path: &str,
    content: &Value,
    ctx: &dyn VerifyContext,
) -> Result<(), String> {
    if has_policy(content)
        && (content["inner_path"] != path || !is_user_manifest(path, content, ctx))
    {
        return Err("Hybrid user proof outside its authorized directory".into());
    }
    if path == "content.json" {
        return Ok(());
    }
    let old = ctx.loaded_content(path);
    check_transition(old.as_ref().unwrap_or(&Value::Null), content)
}

fn add_pin(candidate: &mut Value, signer: &str, public: &str) -> Result<(), Error> {
    if candidate.get(PROOF).is_some() {
        check_policy(candidate).map_err(Error::Crypt)?;
    } else if candidate.get(PINS).is_some() {
        return Err(Error::Crypt("Unexpected pins before enrollment".into()));
    } else {
        candidate[PINS] = json!({});
    }
    let digest =
        hybrid::fingerprint(public).ok_or_else(|| Error::Crypt("Invalid ML-DSA key".into()))?;
    if candidate[PINS]
        .get(signer)
        .is_some_and(|prior| prior != &digest)
    {
        return Err(Error::Crypt(
            "Cannot replace the pinned user signing key".into(),
        ));
    }
    candidate[PINS][signer] = Value::String(digest);
    Ok(())
}

fn valid_scope(content: &Value, xite: &str, path: &str) -> bool {
    verify::is_child_manifest_path(path)
        && content["inner_path"] == path
        && content["address"] == xite
        && epix_crypt::is_xite_address(xite)
        && content.get(crate::publisher::POLICY).is_none()
        && content.get(RECORD_PROOF).is_none()
}

/// The ML-DSA transcript includes address, exact path, signer and public key.
/// The existing secp256k1 signature then authenticates the entire proof as
/// well. No existing signature or draft proof is copied into the transcript.
pub fn sign(
    content: &mut Value,
    key: &str,
    seed: &[u8; 32],
    xite: &str,
    path: &str,
) -> crate::Result<()> {
    if !valid_scope(content, xite, path) {
        return Err(Error::Crypt("Invalid user manifest scope".into()));
    }
    let signer = epix_crypt::privatekey_to_address(key)
        .map_err(|_| Error::Crypt("Invalid user signing key".into()))?;
    let secret = hybrid::SigningKey::from_seed(seed);
    let mut candidate = content.clone();
    let public = secret.public_key();
    add_pin(&mut candidate, &signer, &public)?;
    candidate[PROOF] = json!({"v":1, "signer":signer, "ml_dsa_65":public});
    let signature = secret
        .sign_detached(DOMAIN, signed_data(&candidate).as_bytes())
        .map_err(Error::Crypt)?;
    candidate[PROOF]["signature"] = json!(signature);
    check_transition(content, &candidate).map_err(Error::Crypt)?;
    crate::sign(&mut candidate, key)?;
    *content = candidate;
    Ok(())
}

/// A marked manifest cannot fall through to any classical signature,
/// including a valid second signature from another eligible signer.
pub(crate) fn verify_approval(
    data: &str,
    xite: &str,
    signer: &str,
    signature: &str,
) -> Option<bool> {
    if ![PROOF, PINS, LEGACY, RECORD_PROOF]
        .iter()
        .any(|field| data.contains(*field))
    {
        return None;
    }
    let Ok(mut content) = serde_json::from_str::<Value>(data) else {
        return Some(false);
    };
    if content.get(RECORD_PROOF).is_some() {
        return Some(false);
    }
    if !has_policy(&content) {
        return None;
    }
    let proof = &content[PROOF];
    let path = content["inner_path"].as_str().unwrap_or_default();
    if proof["signer"] != signer
        || !valid_scope(&content, xite, path)
        || signature.len() != 88
        || !epix_crypt::is_canonical_recoverable_signature(signature)
        || !epix_crypt::verify(data, signer, signature)
    {
        return Some(false);
    }
    Some(check_policy(&content).is_ok() && verify_quantum(&mut content))
}

fn verify_quantum(content: &mut Value) -> bool {
    let Some(fields) = content[PROOF].as_object_mut() else {
        return false;
    };
    let Some(Value::String(sig)) = fields.remove("signature") else {
        return false;
    };
    content[PROOF]["ml_dsa_65"].as_str().is_some_and(|public| {
        hybrid::verify_detached(public, DOMAIN, signed_data(content).as_bytes(), &sig)
    })
}
