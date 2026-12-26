//! A Xite inherits the node's per-network limit until the user saves an override.
//! The transport counts peers separately by network. Aliases share the canonical Xite's limits.
use super::{canonical_address, AppState};
use crate::config_schema::{peer_limit, DEFAULT_PEER_LIMIT, MAX_PEER_LIMIT};

fn valid(limit: usize) -> bool {
    (1..=MAX_PEER_LIMIT).contains(&limit)
}

impl AppState {
    pub(super) async fn default_peer_limit(&self) -> usize {
        self.config_get("peer_limit")
            .await
            .as_ref()
            .and_then(peer_limit)
            .unwrap_or(DEFAULT_PEER_LIMIT)
    }

    /// Clones without a registration use the default from the first manifest.
    pub async fn xite_peer_limit(&self, address: &str) -> (String, usize) {
        let default = self.default_peer_limit().await;
        let xites = self.xites.read().await;
        let Some(xite) = self.resolve_xite(&xites, address) else {
            return (address.to_owned(), default);
        };
        let key = canonical_address(xite.content.as_ref(), address);
        let settings = &xites.get(&key).unwrap_or(xite).settings;
        (key, settings.peer_limit.filter(|n| valid(*n)).unwrap_or(default))
    }

    pub(super) async fn apply_default_peer_limit(&self) {
        let Some(fetcher) = self.edx_fetcher.read().await.clone() else {
            return;
        };
        let limit = self.default_peer_limit().await;
        let xites = self.xites.read().await;
        for (key, xite) in xites.iter() {
            let canonical = canonical_address(xite.content.as_ref(), key);
            if canonical != *key && xites.contains_key(&canonical) {
                continue;
            }
            if !xite.settings.peer_limit.is_some_and(valid) {
                fetcher.set_xite_peer_limit(&canonical, limit);
            }
        }
    }
}
