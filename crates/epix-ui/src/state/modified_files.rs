//! The root signing panel must see newly copied files without exposing
//! private, unpublished names to a page or a gateway visitor.

use super::AppState;
use epix_xite::{
    xite::{cached_signing_hashes, root_signing_files},
    XiteStorage,
};
use serde_json::{json, Value};
use std::collections::HashMap;

pub(super) type FileCache = HashMap<String, ((u64, i64), String, bool)>;

#[derive(Default)]
struct Changes {
    modified: Vec<String>,
    added: Vec<String>,
    deleted: Vec<String>,
}

impl AppState {
    /// Original page command. Only disclose changes to declared root files.
    pub async fn list_modified_files(&self, address: &str) -> Vec<String> {
        self.file_changes(address, false)
            .await
            .unwrap_or_default()
            .modified
    }

    /// Called only by a local operator or trusted wrapper. Never let the
    /// page select a directory, target Xite or ignore policy for this walk.
    pub(crate) async fn list_owner_changes(&self, address: &str) -> Result<Value, String> {
        let changes = self.file_changes(address, true).await?;
        Ok(json!({
            "modified_files": changes.modified,
            "new_files": changes.added,
            "deleted_files": changes.deleted,
        }))
    }

    async fn file_changes(&self, address: &str, owner: bool) -> Result<Changes, String> {
        let (storage, content) = {
            let xites = self.xites.read().await;
            let Some(x) = self.resolve_xite(&xites, address) else {
                return Ok(Changes::default());
            };
            if owner && !x.settings.own {
                return Err("File discovery requires an owned Xite".into());
            }
            (x.storage.clone(), x.content.clone())
        };
        let Some(content) = content else {
            return Ok(Changes::default());
        };
        // Filesystem work stays off runtime workers. A cold scan of a
        // thousand-file Xite can take seconds. Cache by size, mtime and
        // signed hash so an unchanged file costs just a stat next time.
        let cached = self
            .modified_scan_cache
            .lock()
            .unwrap()
            .get(address)
            .cloned();
        let (changes, cache) = tokio::task::spawn_blocking(move || {
            Self::scan_modified_files(&storage, &content, cached.unwrap_or_default(), owner)
        })
        .await
        .map_err(|_| "Could not check the local files".to_string())??;
        self.modified_scan_cache
            .lock()
            .unwrap()
            .insert(address.to_owned(), cache);
        Ok(changes)
    }

    fn scan_modified_files(
        storage: &XiteStorage,
        content: &Value,
        cache: FileCache,
        owner: bool,
    ) -> Result<(Changes, FileCache), String> {
        let include_dirs: Vec<_> = content
            .get("includes")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.keys())
            .filter_map(|k| k.rsplit_once('/').map(|(d, _)| format!("{d}/")))
            .collect();
        let in_child = |name: &str| {
            include_dirs
                .iter()
                .any(|dir| name.starts_with(dir.as_str()))
        };
        let mut out = Changes::default();
        let mut fresh = FileCache::new();
        let files = content.get("files").and_then(Value::as_object);
        for (rel, info) in files.into_iter().flatten() {
            if in_child(rel) {
                continue;
            }
            match Self::judge_file(storage, rel, info, &cache) {
                None => {
                    out.modified.push(rel.clone());
                    out.deleted.push(rel.clone());
                }
                Some(entry) => {
                    if entry.2 {
                        out.modified.push(rel.clone());
                    }
                    fresh.insert(rel.clone(), entry);
                }
            }
        }
        if owner {
            Self::scan_owner_paths(storage, content, cache, &mut fresh, &mut out, in_child)?;
        }
        Ok((out, fresh))
    }

    /// Walk only the signing unit. A missing optional file can be a
    /// remote-only download or an eviction. Neither is a deletion.
    fn scan_owner_paths(
        storage: &XiteStorage,
        content: &Value,
        mut cache: FileCache,
        fresh: &mut FileCache,
        out: &mut Changes,
        in_child: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        let paths = root_signing_files(storage, content).map_err(|e| e.to_string())?;
        let mut primed = false;
        for path in paths {
            if content["files"].get(&path).is_some()
                || in_child(&path)
                || content["files_shard"].get(&path).is_some()
            {
                continue;
            }
            let Some(info) = content["files_optional"].get(&path) else {
                if storage.complete_metadata(&path).is_some() {
                    out.modified.push(path.clone());
                    out.added.push(path);
                }
                continue;
            };
            if !primed && !cache.contains_key(&path) {
                Self::prime_optional_cache(storage, &content["files_optional"], &mut cache);
                primed = true;
            }
            if let Some(entry) = Self::judge_file(storage, &path, info, &cache) {
                if entry.2 {
                    out.modified.push(path.clone());
                }
                fresh.insert(path, entry);
            }
        }
        Ok(())
    }

    /// On a cold open, avoid re-reading entire movies solely to populate
    /// the signing panel. Keep edits observed since the last signature.
    fn prime_optional_cache(storage: &XiteStorage, optional: &Value, cache: &mut FileCache) {
        for (name, stat, hash) in cached_signing_hashes(storage) {
            if stat.1 != 0 && optional.get(&name).is_some() {
                cache.entry(name).or_insert((stat, hash, false));
            }
        }
    }

    /// One file's modified verdict for [`Self::scan_modified_files`], plus
    /// the (size, mtime, declared hash) it was judged against so the next
    /// scan can reuse it. `None` when the file is missing on disk. A size
    /// that disagrees with the manifest is modified with no read; a cached
    /// verdict for the same metadata and declared hash is reused; only
    /// genuinely new or touched files get read and hashed.
    fn judge_file(
        storage: &XiteStorage,
        rel: &str,
        info: &Value,
        cache: &FileCache,
    ) -> Option<((u64, i64), String, bool)> {
        let declared_size = info
            .get("size")
            .and_then(epix_content::verify::exact_nonnegative_size);
        let declared_hash = info.get("sha512").and_then(|v| v.as_str()).unwrap_or("");
        let meta = Self::file_size_mtime(storage, rel)?;
        let cached = cache
            .get(rel)
            .filter(|(m, h, _)| *m == meta && h == declared_hash)
            .map(|(_, _, v)| *v);
        let modified = if declared_size.is_none_or(|size| meta.0 != size as u64) {
            true
        } else if let Some(verdict) = cached {
            verdict
        } else {
            storage
                .hash_file(rel)
                .map(|(size, hash)| size != meta.0 || hash != declared_hash)
                .unwrap_or(true)
        };
        Some((meta, declared_hash.to_string(), modified))
    }

    /// A stored file's (size, mtime-in-nanos), or `None` if it is absent.
    fn file_size_mtime(storage: &XiteStorage, rel: &str) -> Option<(u64, i64)> {
        let meta = storage.complete_metadata(rel)?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        Some((meta.len(), mtime))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modified_scan_uses_signing_exclusions_without_treating_evictions_as_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let original = json!({"sha512": XiteStorage::hash_bytes(b"first"), "size": 5});
        let content = json!({
            "ignore": "^ignore/",
            "optional": "^items/",
            "files_optional": {"items/not-downloaded":original, "items/edited":original},
            "files_merged": {"posts.json":{}},
            "files_shard": {"private":{}},
            "includes": {"child/content.json":{}}
        });
        for path in [
            "ignored.txt",
            "ignore/private.txt",
            ".hidden",
            "items/edited",
            "items/new",
            "posts.json",
            "private",
            "child/unsignable",
            "scratch-old",
        ] {
            storage.write(path, b"after").unwrap();
        }
        let (result, _) =
            AppState::scan_modified_files(&storage, &content, FileCache::new(), true).unwrap();
        assert_eq!(result.added, ["ignored.txt", "items/new"]);
        assert!(result.deleted.is_empty());
        assert!(result.modified.contains(&"items/edited".to_string()));
        assert_eq!(result.modified.len(), 3);
    }

    #[test]
    fn modified_scan_reuses_a_signed_optional_hash_only_for_matching_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let path = "media/movie.bin";
        storage.write(path, b"first").unwrap();
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let mut xite =
            epix_xite::Xite::new(epix_core::Address::parse(address).unwrap(), storage.clone());
        xite.content = Some(json!({"optional": "^media/"}));
        xite.sign(&key, 1000.0).unwrap();
        let mut root = xite.content.unwrap();
        let (size, time) = AppState::file_size_mtime(&storage, path).unwrap();
        let mtime = storage.complete_metadata(path).unwrap().modified().unwrap();
        let touch = |when| {
            std::fs::File::options()
                .append(true)
                .open(storage.path(path).unwrap())
                .unwrap()
                .set_modified(when)
                .unwrap();
        };
        let scan = |root: &Value| {
            AppState::scan_modified_files(&storage, root, FileCache::new(), true)
                .unwrap()
                .0
                .modified
        };
        // Like the signer's cache test, preserve size and mtime to prove
        // the scanner did not rehash bytes on a cold open.
        storage.write(path, b"after").unwrap();
        touch(mtime);
        assert_eq!(
            AppState::file_size_mtime(&storage, path),
            Some((size, time))
        );
        assert!(scan(&root).is_empty());
        let original = root["files_optional"][path]["sha512"].clone();
        root["files_optional"][path]["sha512"] = json!("changed declaration");
        assert_eq!(scan(&root), [path]);
        root["files_optional"][path]["sha512"] = original;
        touch(mtime + std::time::Duration::from_secs(5));
        assert_eq!(scan(&root), [path]);
    }

    #[cfg(unix)]
    #[test]
    fn modified_scan_refuses_discovery_across_links() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("secret.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(other.path(), dir.path().join("link")).unwrap();
        assert!(
            AppState::scan_modified_files(&storage, &json!({}), FileCache::new(), true).is_err()
        );
    }
}
