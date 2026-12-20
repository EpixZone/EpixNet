//! Opt-in seeders consume sorted, bounded pages. Cursors live only for
//! active peers in this profile. Listing rows are hints, never authority.

use super::{AppState, Arc, Instant, JoinSet, OnDemand, PeerAddr, Xite};
use crate::{fetch_child_manifest_candidates, sync_deferred_children, CHILD_MANIFEST_PAGE_SIZE};
use epix_content::xid::manifest_name;
use epix_ui::state::InboundUpdate;
use std::collections::HashMap;
use std::time::Duration;

type Key = (String, PeerAddr);
pub(crate) type Cursors = std::sync::Mutex<HashMap<Key, Cursor>>;

#[derive(Default)]
pub(crate) struct Cursor {
    after: String,
    retry: Vec<Row>,
}

type Row = (String, u64, u64);
const PAGE_LIMIT: usize = 512;
// Enough pages to stream a fast local replica. A slow network or expensive
// verification hits the time budget first. Both bounds apply per pass.
const MAX_PAGES: usize = 128;
const PASS_BUDGET: Duration = Duration::from_secs(60);

fn valid_page(rows: &[Row], after: &str) -> bool {
    rows.len() <= PAGE_LIMIT
        && rows
            .first()
            .is_none_or(|(path, _, _)| path.as_str() > after)
        && rows.windows(2).all(|pair| pair[0].0 < pair[1].0)
        && rows
            .iter()
            .all(|(path, _, _)| manifest_name(path).is_some())
}

async fn next_page(state: Arc<AppState>, key: Key, after: String) -> Option<(Key, Vec<Row>)> {
    let request = state.edx_list_xid(key.1.clone(), &key.0, &after);
    let Ok(Some(Ok(Some(rows)))) = tokio::time::timeout(key.1.connect_timeout(), request).await
    else {
        return None;
    };
    valid_page(&rows, &after).then_some((key, rows))
}

type Pages = JoinSet<Option<(Key, Vec<Row>)>>;

fn start_pages(node: &OnDemand, address: &str, peers: &[PeerAddr]) -> (Pages, Vec<Row>) {
    let mut pages = JoinSet::new();
    let mut retries = Vec::new();
    let mut cursors = node.xid_cursors.lock().unwrap();
    cursors.retain(|(site, peer), _| site == address && peers.contains(peer));
    for peer in peers {
        let key = (address.to_string(), peer.clone());
        let cursor = cursors.entry(key.clone()).or_default();
        retries.append(&mut cursor.retry);
        pages.spawn(next_page(node.state.clone(), key, cursor.after.clone()));
    }
    (pages, retries)
}

pub(super) async fn resume(node: &OnDemand, xite: &Xite, peers: &[PeerAddr]) {
    let address = xite.address.as_str();
    let Some(generation) = node.state.xite_membership_generation(address).await else {
        return;
    };
    let started = Instant::now();
    let _sync = node.state.begin_child_sync(address).await;
    let (mut pages, mut retries) = start_pages(node, address, peers);
    // Retry missed rows once against the whole swarm. A permanently invalid
    // slot cannot block all subsequent names. New sweeps revisit all gaps.
    retries.sort_unstable();
    retries.dedup();
    for batch in retries.chunks(CHILD_MANIFEST_PAGE_SIZE) {
        if !active(node, address, generation, started).await {
            return;
        }
        mirror_batch(&node.state, xite, peers, peers, batch).await;
    }
    for _ in 0..MAX_PAGES {
        let Some(reply) = pages.join_next().await else {
            break;
        };
        let Ok(Some((key, rows))) = reply else {
            continue;
        };
        if rows.is_empty() {
            // Next pass starts at the beginning to see edits and insertions.
            node.xid_cursors
                .lock()
                .unwrap()
                .entry(key)
                .or_default()
                .after
                .clear();
            continue;
        }
        for batch in rows.chunks(CHILD_MANIFEST_PAGE_SIZE) {
            if !active(node, address, generation, started).await {
                return;
            }
            let failed = mirror_batch(
                &node.state,
                xite,
                std::slice::from_ref(&key.1),
                peers,
                batch,
            )
            .await;
            record_batch(node, &key, batch, failed);
            tokio::task::yield_now().await;
        }
        if rows.len() == PAGE_LIMIT {
            let after = rows[PAGE_LIMIT - 1].0.clone();
            pages.spawn(next_page(node.state.clone(), key, after));
        }
    }
}

async fn active(node: &OnDemand, address: &str, generation: u64, started: Instant) -> bool {
    started.elapsed() < PASS_BUDGET
        && node.state.xite_update_is_current(address, generation).await
        && !node.state.xid_selective(address).await
}

fn record_batch(node: &OnDemand, key: &Key, batch: &[Row], failed: Vec<Row>) {
    let mut cursors = node.xid_cursors.lock().unwrap();
    let cursor = cursors.entry(key.clone()).or_default();
    cursor.after.clone_from(&batch[batch.len() - 1].0);
    cursor.retry.extend(failed);
    cursor.retry.truncate(CHILD_MANIFEST_PAGE_SIZE);
}

fn up_to_date(xite: &Xite, row: &Row) -> bool {
    xite.storage()
        .read(&row.0)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|manifest| manifest["modified"].as_f64())
        .is_some_and(|modified| modified >= row.1 as f64)
}

/// Ask the peer that advertised the versions for the signed manifests,
/// then permit any holder to serve their authenticated data. Re-check
/// local versions before every batch so overlapping listings from other
/// mirrors do not repeatedly transfer the same signed data.
async fn mirror_batch(
    state: &Arc<AppState>,
    xite: &Xite,
    sources: &[PeerAddr],
    peers: &[PeerAddr],
    batch: &[Row],
) -> Vec<Row> {
    let address = xite.address.as_str();
    let wants: Vec<_> = batch
        .iter()
        .filter(|row| !up_to_date(xite, row))
        .map(|row| row.0.clone())
        .collect();
    if wants.is_empty() {
        return Vec::new();
    }
    let outcomes = fetch_child_manifest_candidates(state, address, wants, sources).await;
    if outcomes
        .values()
        .any(|(result, _)| matches!(result, Ok(InboundUpdate::Deferred)))
    {
        sync_deferred_children(Some(state), address, peers, Instant::now()).await;
    }
    batch
        .iter()
        .filter(|row| !up_to_date(xite, row))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{valid_page, Row, PAGE_LIMIT};

    #[test]
    fn xid_replica_pages_require_bounded_increasing_canonical_names() {
        let page: Vec<Row> = (0..=PAGE_LIMIT)
            .map(|index| {
                (
                    format!("data/users/user{index:04}.epix/content.json"),
                    1,
                    123,
                )
            })
            .collect();
        assert!(valid_page(&page[..PAGE_LIMIT], ""));
        assert!(valid_page(&page[1..], &page[0].0));
        assert!(valid_page(&[], &page.last().unwrap().0));
        assert!(!valid_page(&page, ""));
        assert!(!valid_page(&page[..1], &page[0].0));
        assert!(!valid_page(&[page[1].clone(), page[0].clone()], ""));
        assert!(!valid_page(&[page[0].clone(), page[0].clone()], ""));
        assert!(!valid_page(
            &[("data/users/content.json".into(), 1, 123)],
            ""
        ));
    }
}
