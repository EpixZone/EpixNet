//! Portable, incomplete approvals never enter the Xite's files or peer queues.
//! Rebuild content from local files. A policy change alone can only replace
//! the listed fields on the last committed root, with the owner's signature.
use super::{digest, domain, now_secs};
use epix_content::signers;
use epix_xite::Xite;
use serde_json::{json, Value};

const FIELDS: [&str; 5] = [
    "signers",
    "signers_sign",
    "signs_required",
    "signers_required",
    signers::POLICY,
];

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Approvals {
    base: String,
    modified: f64,
    signatures: serde_json::Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<serde_json::Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    salt: Option<String>,
}

fn policy_fields(root: &Value) -> serde_json::Map<String, Value> {
    FIELDS
        .iter()
        .filter_map(|&k| root.get(k).map(|v| (k.to_owned(), v.clone())))
        .collect()
}

pub(super) fn check_published_files(view: &Xite) -> Result<(), String> {
    if !view.files_needed().is_empty() {
        return Err("Some published files are missing or changed. Restore them or finish publishing your edits before changing the signing rules.".into());
    }
    Ok(())
}

pub(super) fn rebuild(
    view: &mut Xite,
    root: &Value,
    revision: &str,
    text: &str,
    version: &str,
) -> Result<Value, String> {
    if text.len() > 512 * 1024 {
        return Err("The approval is too large".into());
    }
    let packet: Approvals =
        serde_json::from_str(text).map_err(|_| "Paste a complete Xite approval")?;
    if packet.base != revision {
        return Err(
            "This approval is for another Xite or an older revision. Refresh first.".into(),
        );
    }
    let modified = packet.modified;
    if modified <= root["modified"].as_f64().unwrap_or_default()
        || modified > now_secs() as f64 + 86400.0
    {
        return Err("Invalid approval timestamp".into());
    }
    let owner = view.address.as_str().to_owned();
    let mut next = root.clone();
    next.as_object_mut().ok_or("Invalid root")?.remove("sign");
    let changing = packet.policy.is_some();
    if let Some(fields) = packet.policy {
        check_published_files(view)?;
        if packet.salt.is_some()
            || fields.keys().any(|k| !FIELDS.contains(&k.as_str()))
            || modified.fract() != 0.0
        {
            return Err("Invalid signer policy fields".into());
        }
        let map = next.as_object_mut().ok_or("Invalid root")?;
        for key in FIELDS {
            map.remove(key);
        }
        map.extend(fields);
        next["modified"] = json!(modified as i64);
        if signers::revision(&owner, &next)?
            != signers::revision(&owner, root)?
                .checked_add(1)
                .ok_or("Signer revision exhausted")?
        {
            return Err("Unexpected signer policy revision".into());
        }
    } else {
        next["epixnet_version"] = json!(version);
        if let Some(salt) = packet.salt {
            if next.get("edx_salt").is_some()
                || salt.len() != 64
                || !salt.bytes().all(|c| c.is_ascii_hexdigit())
            {
                return Err("Invalid approval salt".into());
            }
            next["edx_salt"] = json!(salt);
        }
        view.content = Some(next);
        next = view
            .prepare_external_root(modified)
            .map_err(|e| e.to_string())?;
    }
    next["signs"] = Value::Object(packet.signatures);
    signers::check_transition(&owner, root, &next)?;
    signers::validate_policy(&owner, &next)?;
    let required = signers::required(&next)?;
    let list = signers::delegates(&owner, &next)?;
    let signs = next["signs"].as_object().ok_or("Missing approvals")?;
    let needs_owner = epix_content::publisher::public_key(root)?.is_some()
        && !signs.contains_key(&owner);
    if signs.is_empty()
        || (signs.len() as u64 >= required && !needs_owner)
        || (changing && !signs.contains_key(&owner))
    {
        return Err(
            "Expected incomplete approvals with an owner signature for signer changes".into(),
        );
    }
    let payload = domain(&owner, &next);
    for (signer, sig) in signs {
        if (signer != &owner && !list.contains(signer))
            || !sig
                .as_str()
                .is_some_and(|s| epix_content::verify_root_message(&payload, signer, s))
        {
            return Err(
                "Invalid approval. Check the signer and use the same files and EpixNet version."
                    .into(),
            );
        }
    }
    Ok(next)
}

pub(super) fn describe(root: &Value, content: &Value, revision: &str) -> Result<Value, String> {
    let owner = root["address"].as_str().ok_or("Missing Xite address")?;
    let changing = root.get(signers::POLICY) != content.get(signers::POLICY);
    let packet = Approvals {
        base: revision.into(),
        modified: content["modified"]
            .as_f64()
            .ok_or("Missing modified time")?,
        signatures: content["signs"]
            .as_object()
            .ok_or("Missing signatures")?
            .clone(),
        policy: changing.then(|| policy_fields(content)),
        salt: if !changing && root.get("edx_salt").is_none() {
            content["edx_salt"].as_str().map(str::to_owned)
        } else {
            None
        },
    };
    let bundle = serde_json::to_string(&packet).map_err(|e| e.to_string())?;
    Ok(json!({
        "bundle":bundle, "policy":changing, "signs_required":signers::required(content)?,
        "signers":signers::delegates(owner,content)?, "approved":packet.signatures.keys().collect::<Vec<_>>(),
        "digest":digest(domain(owner,content).as_bytes())
    }))
}
