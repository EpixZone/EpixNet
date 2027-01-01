//! An optional page is a direct, digest-pinned, optional-only include.
//! The digest constrains the signed child. It never replaces signature checks.
use super::XiteStorage;
use serde_json::Value;

pub const MAX_PAGE: usize = 8 << 20;

pub fn is_optional_page(root: &Value, path: &str) -> bool {
    page_digest(root, path).is_some()
}

pub fn page_digest<'a>(root: &'a Value, path: &str) -> Option<&'a str> {
    let rules = root.get("includes")?.get(path)?;
    let digest = rules.get("page_sha512")?.as_str()?;
    (rules["optional_page"] == true
        && rules["includes_allowed"] == false
        && rules["files_allowed"] == "^$"
        && epix_content::verify::is_child_manifest_path(path)
        && digest.len() == 64
        && digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    .then_some(digest)
}

pub fn validate_page(bytes: &[u8], digest: &str, limit: usize) -> Result<(), String> {
    if bytes.len() > limit || XiteStorage::hash_bytes(bytes) != digest {
        return Err("Optional page exceeds the limit or has changed".into());
    }
    let page: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    validate_listing(&page)
}

pub fn validate_listing(page: &Value) -> Result<(), String> {
    if page["files"]
        .as_object()
        .is_none_or(|files| !files.is_empty())
        || [
            "includes",
            "user_contents",
            "files_merged",
            "files_shard",
            "archived",
        ]
        .iter()
        .any(|key| page.get(*key).is_some())
    {
        return Err("Optional pages may only list optional files".into());
    }
    Ok(())
}

/// Enforce the pin on every ingress path, including a stored child being
/// re-indexed after a restart. A malformed opt-in must fail closed.
pub fn verify_pin(root: &Value, path: &str, bytes: &[u8]) -> Result<(), String> {
    if root
        .get("includes")
        .and_then(|rules| rules.get(path))
        .and_then(|rule| rule.get("optional_page"))
        != Some(&Value::Bool(true))
    {
        return Ok(());
    }
    // A publisher first grants an empty folder, then signs the page and
    // pins it in the next root. This bootstrap cannot authorize any bytes.
    let rules = &root["includes"][path];
    if rules.get("page_sha512").is_none()
        && rules["includes_allowed"] == false
        && rules["files_allowed"] == "^$"
        && bytes.len() <= MAX_PAGE
    {
        let page: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        validate_listing(&page)?;
        if page
            .get("files_optional")
            .is_none_or(|v| v.as_object().is_some_and(|m| m.is_empty()))
            && page.get("bundles").is_none()
            && page.get("file_tree").is_none()
        {
            return Ok(());
        }
    }
    let digest = page_digest(root, path).ok_or("Invalid optional page rules")?;
    validate_page(bytes, digest, MAX_PAGE)
}
