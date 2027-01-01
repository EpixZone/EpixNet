//! Removing an optional declaration must not discard missing neighbours or
//! invalidate a published proof. Keep tree pages intact until the next sign.
use super::{AppState, XiteStorage};
use epix_xite::{file_tree, optional_page, optional_tree::Page};
use serde_json::{Map, Value};

const REMOVED: &str = "file_tree_removed";
const CHANGED: &str = "The signed file listing changed. Review the directory again.";

impl AppState {
    /// The tree header may already contain local removals. Its signed fields
    /// must still match the current parent pin before looking up a new name.
    fn removal_rules(&self, canonical: &str, path: &str, header: &Value) -> Result<Value, String> {
        let digest = XiteStorage::hash_bytes(epix_content::dumps_content(header).as_bytes());
        self.with_verified_manifest(canonical, "content.json", |root| {
            (optional_page::page_digest(root, path) == Some(digest.as_str())
                && file_tree::enabled(root, path, header))
            .then(|| root["includes"][path].clone())
        })
        .flatten()
        .ok_or_else(|| CHANGED.to_owned())
    }

    fn mark_removal(
        &self,
        storage: &XiteStorage,
        canonical: &str,
        path: &str,
        name: &str,
        header: &mut Value,
    ) -> Result<bool, String> {
        if Page::parse(name).is_some_and(|page| page.stem() == "files") {
            return Err("Remove the listed file to update its signed index.".into());
        }
        if name.contains('/') {
            return Ok(false);
        }
        let mut removed = header
            .as_object_mut()
            .ok_or(CHANGED)?
            .remove(REMOVED)
            .unwrap_or_else(|| Value::Object(Map::new()));
        let rules = self.removal_rules(canonical, path, header)?;
        let base = path.strip_suffix("content.json").ok_or(CHANGED)?;
        let row = file_tree::lookup(&rules, header, name, |page, desc| {
            storage
                .read_bounded(&format!("{base}{page}"), desc.size)
                .map(Some)
                .map_err(|_| CHANGED.to_owned())
        })?;
        if row.is_none() {
            return Ok(false);
        }
        let names = removed.as_object_mut().ok_or(CHANGED)?;
        if names.insert(name.into(), Value::Bool(true)).is_some() {
            return Err(CHANGED.into());
        }
        header[REMOVED] = removed;
        Ok(true)
    }

    /// A flat local draft can also declare a new file before the next sign.
    /// Only return new manifest bytes after verifying the exact declaration.
    pub(super) fn deletion_draft(
        &self,
        storage: &XiteStorage,
        canonical: &str,
        path: &str,
        name: &str,
        verified: bool,
    ) -> Result<Option<String>, String> {
        let bytes = match storage.read(path) {
            Ok(bytes) => bytes,
            Err(epix_core::Error::Io(error))
                if !verified && error.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(None);
            }
            Err(error) => return Err(format!("Could not read {path}: {error}")),
        };
        let mut header: Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("Could not parse {path}: {error}"))?;
        let found = if header["file_tree"] == 1 {
            self.mark_removal(storage, canonical, path, name, &mut header)?
        } else {
            header
                .get_mut("files_optional")
                .and_then(Value::as_object_mut)
                .is_some_and(|map| map.remove(name).is_some())
        };
        if verified && !found {
            return Err(format!("{path} no longer declares optional file {name}"));
        }
        Ok(found.then(|| epix_content::dumps_content(&header)))
    }
}

#[cfg(test)]
mod tests;
