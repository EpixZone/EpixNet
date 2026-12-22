//! Hybrid OR-Set records. Verified user manifests pin each linked signer
//! independently. An optional hub roster can impose stricter admission.
//! Each proof names the actual signer, including a moderator deleting a post.
use super::{record_signed_data, RecordContext, RecordError, RECORD_CONTEXT_FIELD};
use epix_crypt::hybrid;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[cfg(test)]
mod tests;

pub const KEYS: &str = "epix_record_keys";
pub const PROOF: &str = "epix_record_proof";
const DOMAIN: &str = "EpixNet-record-v1";
const HUB_DOMAIN: &str = "EpixNet-hub-record-v2";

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

/// Commit the exact signed legacy version, including its classical signature.
/// A backdated edit must not inherit the original record's exception.
pub fn legacy_digest(record: &Value) -> String {
    use std::fmt::Write;
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(crate::dumps_sorted(record).as_bytes()) {
        write!(&mut digest, "{byte:02x}").expect("formatting a String cannot fail");
    }
    digest
}

/// A moderation tombstone may name the victim as author. Its signer must
/// still obey their own pin, irrespective of the author they chose to name.
pub(crate) fn classical_from(record: &Value, pinned: impl Fn(&str) -> bool) -> bool {
    if record["deleted"] != true || record["moderated"] != true {
        return record["author"].as_str().is_some_and(pinned);
    }
    let Some(sig) = record["sign"].as_str() else {
        return false;
    };
    let payload = record_signed_data(record);
    epix_crypt::get_sign_address_64(&payload, sig).is_ok_and(|s| pinned(&s))
        || epix_crypt::get_sign_address_keccak(&payload, sig).is_ok_and(|s| pinned(&s))
}

pub(crate) fn check_pin(record: &Value, context: &RecordContext) -> Result<(), RecordError> {
    let Some(proof) = record.get(PROOF) else {
        return check_legacy(record, context);
    };
    if proof["v"] == 2 {
        check_hub(proof, context)?;
    }
    let signer = proof["signer"].as_str().ok_or(RecordError::BadSignature)?;
    let fingerprint = proof["ml_dsa_65"]
        .as_str()
        .and_then(hybrid::fingerprint)
        .ok_or(RecordError::BadSignature)?;
    if let Some(roster) = &context.record_keys {
        let pin = roster[signer]
            .as_str()
            .ok_or(RecordError::UnauthorizedAuthor)?;
        if pin != fingerprint {
            return Err(RecordError::BadSignature);
        }
    }
    if context
        .user_pins
        .get(signer)
        .is_some_and(|pin| pin != &fingerprint)
    {
        return Err(RecordError::BadSignature);
    }
    Ok(())
}

fn check_legacy(record: &Value, context: &RecordContext) -> Result<(), RecordError> {
    if context.record_keys.is_some() {
        return Err(RecordError::BadSignature);
    }
    // The signed history is frozen for the directory, including identities
    // that have not yet made their first hybrid write on this device.
    if !context.user_pins.is_empty()
        && !context.legacy_records.contains(&legacy_digest(record))
    {
        return Err(RecordError::BadSignature);
    }
    Ok(())
}

fn check_hub(proof: &Value, context: &RecordContext) -> Result<(), RecordError> {
    if context.required {
        return Err(RecordError::MissingContext);
    }
    // Like file-scoped records, a downstream fold may recheck just the
    // signatures after the merge verified the hub. An explicit context
    // must always match the hub in the proof.
    if context.expected.is_empty() {
        return Ok(());
    }
    let Some((hub, _)) = context.expected.split_once('/') else {
        return Err(RecordError::MissingContext);
    };
    if proof["hub"] != hub {
        return Err(RecordError::WrongContext);
    }
    Ok(())
}

/// Preflight checks cryptographic integrity and pins. The verified merge
/// independently enforces folder permissions on authors and moderators.
pub fn check_local_draft(
    container: &Value,
    context: &RecordContext,
    now_ms: i64,
) -> Result<(), String> {
    if !context.hybrid_required() {
        return Ok(());
    }
    let records = container["post"]
        .as_array()
        .ok_or("Missing merge records")?;
    for record in records {
        preflight_record(record, context, now_ms)
            .map_err(|_| "Invalid hybrid record in local merge draft")?;
    }
    Ok(())
}

fn preflight_record(
    record: &Value,
    context: &RecordContext,
    now_ms: i64,
) -> Result<(), RecordError> {
    if record.get(PROOF).is_none() {
        return check_legacy(record, context);
    }
    let signer = record[PROOF]["signer"]
        .as_str()
        .ok_or(RecordError::BadSignature)?;
    let author = record["author"].as_str().ok_or(RecordError::BadSignature)?;
    if let Some(roster) = &context.record_keys {
        if roster.get(author).is_none() {
            return Err(RecordError::UnauthorizedAuthor);
        }
    }
    super::verify_record_in(
        record,
        &[signer.to_owned(), author.to_owned()],
        now_ms,
        context,
    )
}

/// Old callers that supply no file still sign the exact hub. The separate
/// domain and version cannot satisfy a policy requiring a file-bound proof.
fn unsigned_proof(
    record: &Value,
    signer: &str,
    public: &str,
    context: &RecordContext,
) -> Result<(Value, &'static str), String> {
    let (hub, path) = context
        .expected
        .split_once('/')
        .ok_or("Missing record signing context")?;
    if hub.is_empty() {
        return Err("Missing record signing hub".into());
    }
    if path.is_empty() && !context.required && record.get(RECORD_CONTEXT_FIELD).is_none() {
        let proof = json!({"v":2, "signer":signer, "ml_dsa_65":public, "hub":hub});
        return Ok((proof, HUB_DOMAIN));
    }
    if !crate::verify::is_valid_relative_path(path)
        || record[RECORD_CONTEXT_FIELD] != context.expected
    {
        return Err("Missing hybrid record signing context".into());
    }
    Ok((json!({"v":1, "signer":signer, "ml_dsa_65":public}), DOMAIN))
}

/// The ML-DSA proof covers the complete scoped record excluding the two
/// signatures. The classical signature then binds that proof too.
pub fn sign(
    record: &mut Value,
    private_key: &str,
    seed: &[u8; 32],
    context: &RecordContext,
) -> Result<(), String> {
    if !record.is_object() {
        return Err("Expected a record object".into());
    }
    let signer = epix_crypt::privatekey_to_address(private_key).map_err(|_| "Invalid signer")?;
    let secret = hybrid::SigningKey::from_seed(seed);
    let (proof, domain) = unsigned_proof(record, &signer, &secret.public_key(), context)?;
    let mut candidate = record.clone();
    candidate[PROOF] = proof;
    check_pin(&candidate, context).map_err(|_| "Record key does not match the enrolled signer")?;
    let body = record_signed_data(&candidate);
    candidate[PROOF]["signature"] = json!(secret.sign_detached(domain, body.as_bytes())?);
    candidate["sign"] = json!(epix_crypt::sign(
        &record_signed_data(&candidate),
        private_key
    )?);
    *record = candidate;
    Ok(())
}

fn check_signer(record: &Value, signers: &[String], signer: &str) -> bool {
    let moderation = record["deleted"] == true && record["moderated"] == true;
    (moderation || record["author"] == signer) && signers.iter().any(|address| address == signer)
}

fn domain(record: &Value) -> Option<&'static str> {
    let proof = record.get(PROOF)?;
    let len = proof.as_object()?.len();
    match (proof["v"].as_u64()?, len, record.get(RECORD_CONTEXT_FIELD)) {
        (1, 4, Some(Value::String(ctx))) if !ctx.is_empty() => Some(DOMAIN),
        (2, 5, None)
            if proof["hub"]
                .as_str()
                .is_some_and(|h| !h.is_empty() && !h.contains('/')) =>
        {
            Some(HUB_DOMAIN)
        }
        _ => None,
    }
}

pub(crate) fn verify(
    record: &Value,
    signers: &[String],
    classical: &str,
) -> Result<(), RecordError> {
    let domain = domain(record).ok_or(RecordError::BadSignature)?;
    let proof = &record[PROOF];
    let signer = proof["signer"].as_str().ok_or(RecordError::BadSignature)?;
    let public = proof["ml_dsa_65"]
        .as_str()
        .ok_or(RecordError::BadSignature)?;
    let sig = proof["signature"]
        .as_str()
        .ok_or(RecordError::BadSignature)?;
    if !check_signer(record, signers, signer)
        || !epix_crypt::verify(&record_signed_data(record), signer, classical)
    {
        return Err(RecordError::BadSignature);
    }
    let mut body = record.clone();
    body[PROOF]
        .as_object_mut()
        .ok_or(RecordError::BadSignature)?
        .remove("signature");
    if !hybrid::verify_detached(public, domain, record_signed_data(&body).as_bytes(), sig) {
        return Err(RecordError::BadSignature);
    }
    Ok(())
}
