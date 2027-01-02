//! The only indirect payload grant is a direct, owner-signed optional
//! directory. Delegate, quota and general include rules remain flat.
use crate::publisher;
use serde_json::Value;

pub const MAX_PAGE: usize = 512 * 1024;
const INVALID: &str = "Invalid paged optional file declaration";

/// Exclude the signing unit itself and the directory reserved for indexes
/// under the same filesystem folding as other control paths.
pub fn reserved(name: &str) -> bool {
    let folded = crate::verify::folded_component(name);
    folded.eq_ignore_ascii_case("pages") || folded.eq_ignore_ascii_case("content.json")
}

pub fn permitted(rules: &Value) -> bool {
    rules["optional_page"] == true
        && rules["hybrid_owner"] == true
        && rules["files_allowed"] == "^$"
        && rules["includes_allowed"] == false
        && rules.get("max_size_optional").is_none()
        && rules
            .get("files_allowed_optional")
            .is_none_or(Value::is_string)
}

fn valid_root(name: &str, entry: &Value) -> bool {
    let Some(digit) = name
        .strip_prefix("pages/files-")
        .and_then(|s| s.strip_suffix(".json"))
    else {
        return false;
    };
    matches!(digit.as_bytes(), [b'0'..=b'9' | b'a'..=b'f'])
        && entry.as_object().is_some_and(|map| map.len() == 3)
        && crate::verify::is_lower_hash_hex(&entry["b3"])
        && crate::verify::is_lower_hash_hex(&entry["sha512"])
        && entry["size"]
            .as_u64()
            .is_some_and(|size| (1..=MAX_PAGE as u64).contains(&size))
}

/// Validate the namespace and proof type before treating index pages as
/// exceptions to a payload filename rule. The normal signature and pin
/// checks still authenticate the exact manifest bytes.
pub fn verify_header(root: &Value, path: &str, manifest: &Value) -> Result<(), String> {
    let owner = publisher::public_key(root)?.ok_or(INVALID)?;
    let entries = manifest["files_optional"].as_object().ok_or(INVALID)?;
    if !crate::verify::is_child_manifest_path(path)
        || !permitted(&root["includes"][path])
        || publisher::public_key(manifest)? != Some(owner)
        || manifest["inner_path"] != path
        || manifest["file_tree"] != 1
        || manifest["optional_tree"] != 1
        || !manifest["files"]
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
        || entries.len() > 16
        || !entries.iter().all(|(name, entry)| valid_root(name, entry))
    {
        return Err(INVALID.into());
    }
    for field in [
        "includes",
        "user_contents",
        "files_merged",
        "files_shard",
        "archived",
        "bundles",
        "file_tree_removed",
    ] {
        if manifest.get(field).is_some() {
            return Err(INVALID.into());
        }
    }
    Ok(())
}
