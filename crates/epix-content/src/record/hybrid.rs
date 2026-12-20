//! An owner-signed roster for attributed OR-Set records. A digest pins the
//! key, while the record carries enough public material to verify offline.
//! Each proof names the actual signer, including a moderator deleting a post.
use super::{record_signed_data, RecordContext, RecordError, RECORD_CONTEXT_FIELD};
use epix_crypt::hybrid;
use serde_json::{json, Value};

pub const KEYS: &str = "epix_record_keys";
pub const PROOF: &str = "epix_record_proof";
const DOMAIN: &str = "EpixNet-record-v1";

fn valid_pin(pin: &Value) -> bool {
    pin.is_null()
        || pin.as_str().is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
}

/// A null value permanently retires a signer on this hub. Removing addresses
/// entirely would let a later root implicitly enroll replacement keys.
pub(crate) fn check_policy(root: &Value) -> Result<(), String> {
    let Some(keys) = root.get(KEYS) else {
        return Ok(());
    };
    if crate::publisher::public_key(root)?.is_none() {
        return Err("Hybrid records require an enrolled Xite publisher".into());
    }
    for (address, pin) in keys.as_object().ok_or("Invalid record signing roster")? {
        if !epix_crypt::is_valid_address(address)
            || address.bytes().any(|c| c.is_ascii_uppercase())
            || !valid_pin(pin)
        {
            return Err("Invalid record signer address or ML-DSA key fingerprint".into());
        }
    }
    Ok(())
}

pub(crate) fn check_transition(old: &Value, new: &Value) -> Result<(), String> {
    let Some(previous) = old.get(KEYS) else {
        return Ok(());
    };
    let next = new[KEYS]
        .as_object()
        .ok_or("Cannot remove the hybrid record policy")?;
    for (author, key) in previous
        .as_object()
        .ok_or("Invalid record signing roster")?
    {
        if !next
            .get(author)
            .is_some_and(|pin| pin.is_null() || pin == key)
        {
            return Err("Record key changes require a new signer address".into());
        }
    }
    Ok(())
}

/// Public enrollment details only. The caller derives a separate seed per
/// (hub, address) pair, independent of the classical signing key.
pub fn enrollment(signer: &str, seed: &[u8; 32]) -> Result<Value, String> {
    let public = hybrid::public_key(seed);
    let digest = hybrid::fingerprint(&public).ok_or("Invalid ML-DSA-65 key")?;
    Ok(json!({"v":1, "signer":signer, "ml_dsa_65":public, "fingerprint":digest}))
}

pub(crate) fn check_pin(record: &Value, context: &RecordContext) -> Result<(), RecordError> {
    let Some(roster) = &context.record_keys else {
        return Ok(());
    };
    let proof = &record[PROOF];
    let signer = proof["signer"].as_str().ok_or(RecordError::BadSignature)?;
    let pin = roster[signer]
        .as_str()
        .ok_or(RecordError::UnauthorizedAuthor)?;
    if proof["ml_dsa_65"]
        .as_str()
        .and_then(hybrid::fingerprint)
        .as_deref()
        != Some(pin)
    {
        return Err(RecordError::BadSignature);
    }
    Ok(())
}

/// Reject an unpinned or invalid local draft before `fileWrite` stores
/// it. The folder may still be awaiting its first signed declaration.
/// This is a cryptographic preflight only. Verified merges independently
/// enforce the per-folder author and moderator permissions.
pub fn check_local_draft(
    container: &Value,
    context: &RecordContext,
    now_ms: i64,
) -> Result<(), String> {
    let Some(roster) = &context.record_keys else {
        return Ok(());
    };
    let signers: Vec<String> = roster
        .as_object()
        .ok_or("Invalid record signing roster")?
        .keys()
        .cloned()
        .collect();
    let records = container["post"]
        .as_array()
        .ok_or("Missing merge records")?;
    for record in records {
        super::verify_record_in(record, &signers, now_ms, context)
            .map_err(|_| "Invalid hybrid record in local merge draft")?;
    }
    Ok(())
}

/// The ML-DSA proof covers the complete scoped record excluding the two
/// signatures. The classical signature then binds that proof too, keeping
/// the existing canonical OR-Set identity and signature checks intact.
pub fn sign(
    record: &mut Value,
    private_key: &str,
    seed: &[u8; 32],
    context: &RecordContext,
) -> Result<(), String> {
    if context.record_keys.is_none()
        || context.expected.is_empty()
        || record[RECORD_CONTEXT_FIELD] != context.expected
    {
        return Err("Missing hybrid record signing context".into());
    }
    let signer = epix_crypt::privatekey_to_address(private_key).map_err(|_| "Invalid signer")?;
    let mut candidate = record.clone();
    candidate[PROOF] = json!({"v":1, "signer":signer, "ml_dsa_65": hybrid::public_key(seed)});
    check_pin(&candidate, context)
        .map_err(|_| "The hub has not enrolled this record signing key")?;
    let body = record_signed_data(&candidate);
    candidate[PROOF]["signature"] = json!(hybrid::sign_detached(seed, DOMAIN, body.as_bytes())?);
    candidate["sign"] = json!(epix_crypt::sign(
        &record_signed_data(&candidate),
        private_key
    )?);
    *record = candidate;
    Ok(())
}

fn check_signer(record: &Value, signers: &[String], signer: &str) -> bool {
    let moderation = record["deleted"] == true && record["moderated"] == true;
    if !moderation && record["author"] != signer {
        return false;
    }
    signers.iter().any(|address| address == signer)
        && record[RECORD_CONTEXT_FIELD]
            .as_str()
            .is_some_and(|scope| !scope.is_empty())
}

pub(crate) fn verify(
    record: &Value,
    signers: &[String],
    classical: &str,
) -> Result<(), RecordError> {
    let proof = &record[PROOF];
    let signer = proof["signer"].as_str().ok_or(RecordError::BadSignature)?;
    let public = proof["ml_dsa_65"]
        .as_str()
        .ok_or(RecordError::BadSignature)?;
    let sig = proof["signature"]
        .as_str()
        .ok_or(RecordError::BadSignature)?;
    if proof["v"] != 1
        || proof.as_object().is_none_or(|object| object.len() != 4)
        || !check_signer(record, signers, signer)
        || !epix_crypt::verify(&record_signed_data(record), signer, classical)
    {
        return Err(RecordError::BadSignature);
    }
    let mut body = record.clone();
    body[PROOF]
        .as_object_mut()
        .ok_or(RecordError::BadSignature)?
        .remove("signature");
    if !hybrid::verify_detached(public, DOMAIN, record_signed_data(&body).as_bytes(), sig) {
        return Err(RecordError::BadSignature);
    }
    Ok(())
}
