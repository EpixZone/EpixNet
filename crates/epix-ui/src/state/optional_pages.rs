//! Opt-in pages are direct includes containing only optional declarations.
//! The root pins the exact page revision. Child signatures and the normal
//! inbound verifier still control which files the page can declare.
use super::{AppState, UpdatePayload, XiteStorage};
use serde_json::Value;
use std::sync::Arc;

const MAX_PAGE: usize = 8 << 20;

pub fn is_optional_page(root: &Value, path: &str) -> bool {
    page_digest(root, path).is_some()
}

fn page_digest<'a>(root: &'a Value, path: &str) -> Option<&'a str> {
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

fn validate_page(bytes: &[u8], digest: &str, limit: usize) -> Result<(), String> {
    if bytes.len() > limit || XiteStorage::hash_bytes(bytes) != digest {
        return Err("Optional page exceeds the limit or has changed".into());
    }
    let page: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    validate_listing(&page)
}

fn validate_listing(page: &Value) -> Result<(), String> {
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

impl AppState {
    fn installed_page(&self, address: &str, path: &str, digest: &str, limit: usize) -> bool {
        self.verified_manifest_content_locked(address, path)
            .is_some_and(|page| {
                let bytes = epix_content::dumps_content(&page);
                bytes.len() <= limit
                    && XiteStorage::hash_bytes(bytes.as_bytes()) == digest
                    && validate_listing(&page).is_ok()
            })
    }

    pub(crate) async fn need_optional_page(
        self: &Arc<Self>,
        address: &str,
        path: &str,
        max: Option<u64>,
        asker: Option<u64>,
    ) -> Option<Result<(), String>> {
        let root = self.content(address).await?;
        let digest = page_digest(&root, path)?;
        let canonical = root["address"].as_str()?;
        let limit = max.unwrap_or(MAX_PAGE as u64).min(MAX_PAGE as u64) as usize;
        if self.installed_page(canonical, path, digest, limit) {
            return Some(Ok(()));
        }
        if !self.optional_fetch_allowed(address).await {
            self.prompt_optional_access(address, path, 0, asker, false);
            return Some(Err(self.optional_downloads_off(address, asker).await));
        }
        Some(
            self.pull_page(address, canonical, path, digest, limit)
                .await,
        )
    }

    async fn pull_page(
        self: &Arc<Self>,
        address: &str,
        canonical: &str,
        path: &str,
        digest: &str,
        limit: usize,
    ) -> Result<(), String> {
        let peers = self.fetch_candidate_peers(address, 20).await;
        let bytes = self
            .edx_fetch_signed_many(canonical, vec![path.to_owned()], peers.clone(), None)
            .await
            .and_then(|mut pages| pages.remove(path))
            .ok_or("Optional page unavailable from peers")?;
        validate_page(&bytes, digest, limit)?;
        let root = self.content(address).await.ok_or("Unknown Xite")?;
        if page_digest(&root, path) != Some(digest) {
            return Err("Page changed during download".into());
        }
        self.apply_inbound_update(
            canonical,
            path,
            Some(bytes),
            None,
            None,
            None,
            UpdatePayload {
                defer_required_fetch: true,
                ..Default::default()
            },
            peers,
        )
        .await?;
        if !self.installed_page(canonical, path, digest, limit) {
            return Err("Optional page not accepted".into());
        }
        Ok(())
    }

    pub(super) async fn missing_optional_pages(
        &self,
        address: &str,
        directory: Option<&str>,
    ) -> Vec<(String, String)> {
        let Some(root) = self.content(address).await else {
            return Vec::new();
        };
        let canonical = root["address"].as_str().unwrap_or(address);
        root["includes"]
            .as_object()
            .into_iter()
            .flat_map(|includes| includes.keys())
            .filter(|name| directory.is_none_or(|prefix| name.starts_with(prefix)))
            .filter_map(|name| {
                let hash = page_digest(&root, name)?;
                (!self.installed_page(canonical, name, hash, MAX_PAGE))
                    .then(|| (name.clone(), hash.to_owned()))
            })
            .collect()
    }

    pub(super) async fn fetch_optional_pages(
        self: &Arc<Self>,
        address: &str,
        directory: Option<&str>,
    ) -> usize {
        let missing = self.missing_optional_pages(address, directory).await;
        if missing.is_empty() || !self.optional_pass_should_continue(address, directory).await {
            return 0;
        }
        self.ensure_optional_peers(address, false).await;
        let Some(root) = self.content(address).await else {
            return missing.len();
        };
        let canonical = root["address"].as_str().unwrap_or(address);
        let mut failed = 0;
        for (name, digest) in missing {
            if !self.optional_pass_should_continue(address, directory).await {
                break;
            }
            if self
                .pull_page(address, canonical, &name, &digest, MAX_PAGE)
                .await
                .is_err()
            {
                failed += 1;
            }
        }
        failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn optional_pages_are_pinned_optional_only_and_bounded() {
        let path = "docs/content.json";
        let page = br#"{"files":{},"files_optional":{"photo.jpg":{"size":42}}}"#;
        let hash = XiteStorage::hash_bytes(page);
        let mut root = json!({"includes":{(path):{"optional_page":true,"includes_allowed":false,"files_allowed":"^$","page_sha512":hash}}});
        assert!(is_optional_page(&root, path));
        assert!(!is_optional_page(&root, "unknown/content.json"));
        assert!(validate_page(page, &hash, page.len()).is_ok());
        assert!(validate_page(page, &hash, page.len() - 1).is_err());
        assert!(validate_page(b"{}", &hash, MAX_PAGE).is_err());
        let invalid = br#"{"files":{"main.js":{}}}"#;
        assert!(validate_page(invalid, &XiteStorage::hash_bytes(invalid), MAX_PAGE).is_err());
        root["includes"][path]["includes_allowed"] = json!(true);
        assert!(!is_optional_page(&root, path));
    }
}
