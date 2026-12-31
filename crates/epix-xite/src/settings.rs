//! Per-xite runtime state (`XiteSettings`) and the stats derived from
//! content.json. This is the EpixNet `Site.settings` model: the persisted facts
//! about a xite (is it served, do we own it, when added, size, peer count, …)
//! plus the sizes/counts computed from its content.json.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;

/// Transient per-xite cache persisted with settings.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Cache {
    /// A verified newer root was deferred. Do not resume optional uploads
    /// from an older root just because the node restarted without peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_seed_revision: Option<f64>,
    /// inner_path -> retry count for files that failed to download/verify.
    #[serde(default)]
    pub bad_files: HashMap<String, i64>,
    /// Per-optional-file counters for the dashboard's Files tab:
    /// `inner_path -> {uploaded, time_downloaded}` (EpixNet keeps these in
    /// content.db's `file_optional` table).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub optional_stats: HashMap<String, OptionalFileStat>,
}

/// Counters for one optional file (persisted in [`Cache`]).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OptionalFileStat {
    /// Bytes of this file served to peers (the Files tab's ratio dots).
    #[serde(default)]
    pub uploaded: i64,
    /// Unix time the download completed (0 = not downloaded / unknown).
    #[serde(default)]
    pub time_downloaded: i64,
}

fn default_true() -> bool {
    true
}

fn random_key() -> String {
    epix_crypt::new_seed()
}

/// The persisted per-xite state, mirroring EpixNet's `Site.settings`. Every
/// field Python doesn't write has a serde default, so an EpixNet-written
/// `xites.json` entry deserializes as-is.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XiteSettings {
    #[serde(default = "default_true")]
    pub serving: bool,
    #[serde(default)]
    pub own: bool,
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Unix time the xite was added.
    #[serde(default)]
    pub added: i64,
    /// Unix time the last file finished downloading (None until first sync).
    #[serde(default)]
    pub downloaded: Option<i64>,
    /// content.json `modified` (the xite's version clock).
    #[serde(default)]
    pub modified: f64,
    /// Total size of required files, bytes.
    #[serde(default)]
    pub size: i64,
    /// Total size of optional files, bytes.
    #[serde(default)]
    pub size_optional: i64,
    /// Bytes of optional files actually downloaded.
    #[serde(default)]
    pub optional_downloaded: i64,
    /// Cumulative bytes served to peers, across runs (EpixNet's
    /// `settings.bytes_sent`). The dashboard's per-xite upload/download
    /// ratio badge divides these two.
    #[serde(default)]
    pub bytes_sent: u64,
    /// Cumulative bytes downloaded from peers, across runs.
    #[serde(default)]
    pub bytes_recv: u64,
    #[serde(default)]
    pub size_files_optional: i64,
    /// Last known peer count for the xite.
    #[serde(default)]
    pub peers: i64,
    /// Whether the sidebar warns about possibly-unsigned modified files
    /// (`siteSetSettingsValue`, the one key EpixNet lets a page toggle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_files_notification: Option<bool>,
    /// Per-xite size limit override (MB); falls back to the global default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_limit: Option<i64>,
    /// Maximum outbound peer endpoints on each network for this Xite. None inherits the node setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_limit: Option<usize>,
    /// Weeks of this xite's pool that the node's user chose to keep (one of
    /// `epix_content::pool::RETENTION_CHOICES`). `None` keeps everything the
    /// owner's rule allows. It covers the pool only, never a private inbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_retention_weeks: Option<i64>,
    #[serde(default)]
    pub autodownloadoptional: bool,
    /// Maximum size of one optional file fetched automatically, in MB.
    /// Missing or zero keeps the historical unlimited behavior. Opening a
    /// larger file explicitly is still allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autodownload_bigfile_size_limit: Option<i64>,
    /// Optional files may be fetched on demand for this xite (the sidebar's
    /// "Download optional files" toggle, also granted through the wrapper
    /// prompt the first time a page asks for one). `autodownloadoptional`
    /// (help distribute = fetch everything) implies this.
    #[serde(default)]
    pub download_optional: bool,
    /// Explicit whole-file requests that have not completed. Bind each path
    /// to its signed EDX object so a later replacement needs a fresh click.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub requested_optional: std::collections::BTreeMap<String, String>,
    /// Directories the user opted to help distribute (optionalHelp):
    /// `{dir_prefix: title}`. Files under these auto-download like
    /// autodownloadoptional does for the whole xite.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub optional_help: Map<String, Value>,
    /// Directories whose "help distribute" request from a page the user
    /// declined: the node does not ask again for them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub optional_help_declined: Vec<String>,
    /// Whether the user favourited this xite (sidebar star).
    #[serde(default)]
    pub favorite: bool,
    /// Random key authorizing this xite's WebSocket (part of the wrapper URL).
    #[serde(default = "random_key")]
    pub wrapper_key: String,
    /// Random key authorizing AJAX/media requests.
    #[serde(default = "random_key")]
    pub ajax_key: String,
    #[serde(default)]
    pub cache: Cache,
}

impl XiteSettings {
    /// Fresh settings for a newly added xite (`added` = now, as unix time).
    pub fn new(added: i64) -> Self {
        Self {
            serving: true,
            own: false,
            permissions: Vec::new(),
            added,
            downloaded: None,
            modified: 0.0,
            size: 0,
            size_optional: 0,
            optional_downloaded: 0,
            bytes_sent: 0,
            bytes_recv: 0,
            size_files_optional: 0,
            peers: 0,
            modified_files_notification: None,
            size_limit: None,
            peer_limit: None,
            pool_retention_weeks: None,
            autodownloadoptional: false,
            autodownload_bigfile_size_limit: None,
            download_optional: false,
            requested_optional: Default::default(),
            optional_help: Map::new(),
            optional_help_declined: Vec::new(),
            favorite: false,
            wrapper_key: epix_crypt::new_seed(),
            ajax_key: epix_crypt::new_seed(),
            cache: Cache::default(),
        }
    }

    /// Fold in sizes/modified computed from content.json. `modified` only
    /// advances (EpixNet semantics): it is the newest `modified` seen across
    /// EVERY content.json of the xite, per-user ones included - a hub whose
    /// root rarely changes still reads "hours ago" on the dashboard when
    /// users post. Reloading the (older) root must not walk it back.
    pub fn apply_content_stats(&mut self, stats: &ContentStats) {
        self.size = stats.size;
        self.size_optional = stats.size_optional;
        self.modified = self.modified.max(stats.modified);
    }

    /// The effective size limit in bytes: the per-xite override or `default`.
    pub fn size_limit(&self, default: i64) -> i64 {
        self.size_limit.unwrap_or(default)
    }
}

/// Sizes and counts derived from a content.json (root only; includes are their
/// own content.json and contribute when merged).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContentStats {
    pub size: i64,
    pub size_optional: i64,
    pub files: usize,
    pub files_optional: usize,
    pub includes: usize,
    pub modified: f64,
}

/// Sum the `size` fields of a content.json file map, ignoring negatives.
fn sum_sizes(map: Option<&serde_json::Map<String, Value>>) -> i64 {
    map.map(|m| {
        m.values()
            .filter_map(|v| {
                v.get("size")
                    .and_then(epix_content::verify::exact_nonnegative_size)
            })
            .fold(0i64, i64::saturating_add)
    })
    .unwrap_or(0)
}

/// Compute sizes and counts from a content.json.
pub fn content_stats(content: &Value) -> ContentStats {
    let files = content.get("files").and_then(|f| f.as_object());
    let files_optional = content.get("files_optional").and_then(|f| f.as_object());
    ContentStats {
        size: sum_sizes(files),
        size_optional: sum_sizes(files_optional),
        files: files.map(|f| f.len()).unwrap_or(0),
        files_optional: files_optional.map(|f| f.len()).unwrap_or(0),
        includes: content.get("includes").and_then(|i| i.as_object()).map(|i| i.len()).unwrap_or(0),
        modified: content.get("modified").and_then(|m| m.as_f64()).unwrap_or(0.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stats_sum_sizes_and_count() {
        let content = json!({
            "modified": 1777992697.0,
            "files": {
                "index.html": {"size": 100, "sha512": "a"},
                "js/app.js": {"size": 250, "sha512": "b"},
            },
            "files_optional": {
                "big.mp4": {"size": 9000, "sha512": "c"},
            },
            "includes": {"data/content.json": {}},
        });
        let s = content_stats(&content);
        assert_eq!(s.size, 350);
        assert_eq!(s.size_optional, 9000);
        assert_eq!(s.files, 2);
        assert_eq!(s.files_optional, 1);
        assert_eq!(s.includes, 1);
        assert_eq!(s.modified, 1777992697.0);
    }

    #[test]
    fn stats_saturate_untrusted_size_totals() {
        let content = json!({
            "files": {
                "first.bin": {"size": i64::MAX},
                "second.bin": {"size": 1},
            },
            "files_optional": {
                "first-optional.bin": {"size": i64::MAX},
                "second-optional.bin": {"size": 1},
            },
        });
        let stats = content_stats(&content);
        assert_eq!(stats.size, i64::MAX);
        assert_eq!(stats.size_optional, i64::MAX);
    }

    #[test]
    fn settings_apply_and_limit() {
        let mut set = XiteSettings::new(1000);
        assert!(set.serving && !set.own);
        assert_eq!(set.wrapper_key.len(), 64);
        assert_ne!(set.wrapper_key, set.ajax_key);

        let content = json!({"modified": 42.0, "files": {"a": {"size": 5, "sha512": "x"}}});
        set.apply_content_stats(&content_stats(&content));
        assert_eq!(set.size, 5);
        assert_eq!(set.modified, 42.0);

        assert_eq!(set.size_limit(10_000_000), 10_000_000);
        set.size_limit = Some(20);
        assert_eq!(set.size_limit(10_000_000), 20);
    }
}
