//! A foreground wake can find an old full sync waiting on the dead route.
//! Read a few already authorized record containers on the first healthy
//! replacement. Leave the queued sync intact for discovery and convergence.

use super::{canonical_address, AppState, MergeFetchOutcome, PeerAddr};
use futures_util::stream::{self, StreamExt};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use tokio::time::{timeout_at, Duration, Instant};

const MAX_VIEWS: usize = 2;
const MAX_FILES: usize = 4;
const MAX_BYTES: usize = 128 * 1024;

/// One authenticated session. Neither operation may start another dial.
#[async_trait::async_trait]
pub trait LiveRecordSource: Send + Sync {
    async fn listing(&self, xite: &str, since: u64) -> Vec<(String, u64, u64)>;
    async fn read(&self, xite: &str, path: &str, limit: usize) -> Option<Vec<u8>>;
}

/// Shared only by the bounded recovery jobs from one wake.
#[derive(Default)]
pub struct LiveCatchup {
    claimed: Mutex<HashSet<String>>,
}

impl LiveCatchup {
    fn claim(&self, canonical: &str) -> bool {
        let mut claimed = self.claimed.lock().unwrap();
        claimed.len() < MAX_VIEWS && claimed.insert(canonical.to_owned())
    }
}

// A listing is only a freshness hint. Always derive the requested paths
// from local verified declarations, never from filenames supplied by a peer.
fn paths(contents: &HashMap<String, Value>, hints: Option<&[(String, u64, u64)]>) -> Vec<String> {
    let mut files = Vec::new();
    let mut add = |manifest: &str, content: &Value, limit: usize| {
        if let Some(merged) = content.get("files_merged").and_then(Value::as_object) {
            for rel in merged.keys() {
                let path = AppState::child_merge_full_path(manifest, rel);
                if !files.contains(&path) {
                    files.push(path);
                    if files.len() == limit {
                        return true;
                    }
                }
            }
        }
        false
    };
    if let Some(hints) = hints {
        for (manifest, modified, _) in hints {
            let Some((path, content)) = contents.get_key_value(manifest) else {
                continue;
            };
            let local = content
                .get("modified")
                .and_then(Value::as_f64)
                .unwrap_or_default();
            if *modified > local as u64 && add(path, content, MAX_FILES) {
                break;
            }
        }
    } else {
        for (manifest, content) in contents {
            if add(manifest, content, MAX_FILES + 1) {
                break;
            }
        }
    }
    files
}

impl AppState {
    fn recovery_paths(&self, canonical: &str, hints: Option<&[(String, u64, u64)]>) -> Vec<String> {
        let index = self.verified_manifest_contents.read().unwrap();
        index
            .get(canonical)
            .map(|tree| paths(tree, hints))
            .unwrap_or_default()
    }

    // Ask for recent changes only. A missed hint (clock skew, backfill or
    // an unchanged manifest) is still covered by the ordinary queued pass.
    fn recovery_since(&self, canonical: &str) -> u64 {
        let index = self.verified_manifest_contents.read().unwrap();
        index
            .get(canonical)
            .into_iter()
            .flat_map(|tree| tree.values())
            .filter_map(|content| content.get("modified")?.as_f64())
            .map(|time| time as u64)
            .max()
            .unwrap_or_default()
            .saturating_sub(1)
    }

    // A tab may be bound to an alias while live_registration resolves to
    // the canonical key. Both must serve the exact same tree.
    async fn recovery_view_open(&self, key: &str, generation: u64, canonical: &str) -> bool {
        let open = self.live_view_keys().await;
        let sites = self.xites.read().await;
        let Some(target) = sites.get(key) else {
            return false;
        };
        target.settings.serving
            && target.membership_generation == generation
            && canonical_address(target.content.as_ref(), key) == canonical
            && open.iter().any(|name| {
                (!epix_crypt::is_xite_address(name) || name == canonical)
                    && sites.get(name).is_some_and(|site| {
                        site.settings.serving
                            && site.storage.root() == target.storage.root()
                            && canonical_address(site.content.as_ref(), name) == canonical
                    })
            })
    }

    pub async fn catch_up_live_records(
        &self,
        peer: &PeerAddr,
        addresses: &[String],
        wake: &LiveCatchup,
    ) {
        let Some(fetcher) = self.edx_fetcher.read().await.clone() else {
            return;
        };
        // Recovering a failed dial may only clear backoff. Don't claim a
        // page until we really have an authenticated, reusable session.
        let Some(source) = fetcher.live_record_source(peer) else {
            return;
        };
        let active = self.live_view_peers(usize::MAX, 0).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        for canonical in addresses {
            if !active
                .iter()
                .any(|(site, p)| site == canonical && p == peer)
                || self.uses_user_sync(canonical).await
            {
                continue;
            }
            let Some((key, generation)) = self.live_registration(canonical).await else {
                continue;
            };
            if !self.recovery_view_open(&key, generation, canonical).await {
                continue;
            }
            let mut files = self.recovery_paths(canonical, None);
            if files.is_empty() || !wake.claim(canonical) {
                continue;
            }
            if files.len() > MAX_FILES {
                // On a busy site ask which known authors have advanced.
                let since = self.recovery_since(canonical);
                let Ok(mut hints) = timeout_at(deadline, source.listing(canonical, since)).await
                else {
                    return;
                };
                hints.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.1));
                files = self.recovery_paths(canonical, Some(&hints));
            }
            let storage = {
                let xites = self.xites.read().await;
                let Some(site) = xites.get(&key) else {
                    continue;
                };
                site.storage.clone()
            };
            let key = key.as_str();
            let source = source.as_ref();
            let storage = &storage;
            stream::iter(files)
                .for_each_concurrent(MAX_FILES, |path| async move {
                    // Avoid requesting known large histories. Bound incoming
                    // bytes separately in case the remote copy has grown.
                    let Some(local) = storage.path(&path).ok() else {
                        return;
                    };
                    if tokio::fs::metadata(local)
                        .await
                        .is_ok_and(|m| m.len() > MAX_BYTES as u64)
                        || self.uses_user_sync(key).await
                        || !self.recovery_view_open(key, generation, canonical).await
                    {
                        return;
                    }
                    if let Ok(Some(bytes)) =
                        timeout_at(deadline, source.read(canonical, &path, MAX_BYTES)).await
                    {
                        // Only the network wait has a deadline. Never cancel a
                        // durable commit because another read took too long.
                        self.merge_recovered_records(key, generation, &path, &bytes)
                            .await;
                    }
                })
                .await;
        }
    }

    pub(super) async fn merge_recovered_records(
        &self,
        address: &str,
        generation: u64,
        inner_path: &str,
        bytes: &[u8],
    ) -> MergeFetchOutcome {
        if bytes.len() > MAX_BYTES || !self.xite_update_is_current(address, generation).await {
            return MergeFetchOutcome::default();
        }
        let Ok(authority) = self.verified_merge_authority(address, inner_path).await else {
            return MergeFetchOutcome::default();
        };
        let context = authority.record_context(inner_path);
        let Ok((verified, _)) = Self::verify_merge_copy(bytes, &authority.signers, &context) else {
            return MergeFetchOutcome::default();
        };
        self.commit_fetched_records(
            address,
            generation,
            inner_path,
            None,
            authority,
            verified,
            MergeFetchOutcome {
                tried: 1,
                served: 1,
                changed: false,
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn large_views_use_only_advanced_locally_declared_paths() {
        let mut tree = HashMap::new();
        let mut hints = vec![("other/content.json".into(), u64::MAX, 100)];
        for i in 0..10 {
            let path = format!("users/{i}/content.json");
            tree.insert(
                path.clone(),
                json!({
                    "modified": 1.7, "files_merged":{"feed.json":{}}, "files":{"private.json":{}}
                }),
            );
            hints.push((path.clone(), i, 10));
            hints.push((path, i, 10));
        }
        assert_eq!(paths(&tree, None).len(), MAX_FILES + 1);
        assert_eq!(
            paths(&tree, Some(&hints)),
            (2..6)
                .map(|i| format!("users/{i}/feed.json"))
                .collect::<Vec<_>>()
        );
        assert!(paths(&tree, Some(&[])).is_empty());
    }

    #[test]
    fn shared_wake_has_a_global_view_limit() {
        let wake = LiveCatchup::default();
        assert!(wake.claim("page"));
        assert!(!wake.claim("page"));
        assert!(wake.claim("hub"));
        assert!(!wake.claim("third"));
    }
}

#[cfg(test)]
#[tokio::test]
async fn aliases_must_share_the_same_registered_tree() {
    use super::{XiteEntry, XiteStorage};
    let dir = tempfile::tempdir().unwrap();
    let canonical = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    let state = AppState::new("reader");
    for (key, path) in [
        (canonical.as_str(), "shared"),
        ("forum.epix", "shared"),
        ("copy.epix", "copy"),
    ] {
        state
            .add_xite(
                key,
                XiteEntry {
                    storage: XiteStorage::new(dir.path().join(path)),
                    content: Some(serde_json::json!({"address":canonical,"files":{}})),
                },
            )
            .await;
    }
    let (key, generation) = state.live_registration(&canonical).await.unwrap();
    state.register_bound_conn("copy.epix", 1);
    assert!(!state.recovery_view_open(&key, generation, &canonical).await);
    state.register_bound_conn("forum.epix", 2);
    assert!(state.recovery_view_open(&key, generation, &canonical).await);
    state.set_serving(&key, false).await;
    assert!(!state.recovery_view_open(&key, generation, &canonical).await);
}
