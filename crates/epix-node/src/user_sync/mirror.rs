//! Opt-in seeders consume sorted, bounded pages. Cursors live only for
//! active peers in this profile. Listing rows are hints, never authority.

use super::{AppState, Arc, Instant, JoinSet, OnDemand, PeerAddr, Xite};
use crate::{fetch_child_manifest_candidates, sync_deferred_children, CHILD_MANIFEST_PAGE_SIZE};
use epix_content::user_sync::{manifest_user, MANIFEST_BYTES};
use epix_ui::state::InboundUpdate;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

type Key = (String, PeerAddr, u64);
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

fn valid_page(rows: &[Row], after: &str, xid: bool) -> bool {
    rows.len() <= PAGE_LIMIT
        && rows
            .first()
            .is_none_or(|(path, _, _)| path.as_str() > after)
        && rows.windows(2).all(|pair| pair[0].0 < pair[1].0)
        && rows.iter().all(|(path, _, size)| {
            *size <= MANIFEST_BYTES
                && manifest_user(path)
                    .is_some_and(|name| !xid || epix_content::xid::valid_name(name))
        })
}

async fn next_page(state: Arc<AppState>, key: Key, after: String) -> Option<(Key, Vec<Row>)> {
    let request = state.edx_list_users(key.1.clone(), &key.0, &after);
    let Ok(Some(Ok(Some(rows)))) = tokio::time::timeout(key.1.connect_timeout(), request).await
    else {
        return None;
    };
    valid_page(&rows, &after, state.is_xid_directory(&key.0).await).then_some((key, rows))
}

type Pages = JoinSet<Option<(Key, Vec<Row>)>>;

/// A sweep of one Xite must not reset another. Discard stale peers for the
/// current registration and any entries belonging to removed Xites.
fn prune_cursors(
    cursors: &mut HashMap<Key, Cursor>,
    address: &str,
    generation: u64,
    peers: &[PeerAddr],
    installed: &HashSet<String>,
) {
    cursors.retain(|(site, peer, epoch), _| {
        if site == address {
            *epoch == generation && peers.contains(peer)
        } else {
            installed.contains(site)
        }
    });
}

async fn start_pages(
    node: &OnDemand,
    address: &str,
    generation: u64,
    peers: &[PeerAddr],
) -> (Pages, Vec<Row>) {
    let mut pages = JoinSet::new();
    let mut retries = Vec::new();
    let installed = node.state.xite_addresses().await.into_iter().collect();
    let mut cursors = node.user_cursors.lock().unwrap();
    prune_cursors(&mut cursors, address, generation, peers, &installed);
    for peer in peers {
        let key = (address.to_string(), peer.clone(), generation);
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
    let (mut pages, mut retries) = start_pages(node, address, generation, peers).await;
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
            node.user_cursors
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
        && node.state.uses_user_sync(address).await
        && !node.state.selective_user_sync(address).await
}

fn record_batch(node: &OnDemand, key: &Key, batch: &[Row], failed: Vec<Row>) {
    let mut cursors = node.user_cursors.lock().unwrap();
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
    use super::{
        prune_cursors, valid_page, Cursor, HashMap, HashSet, PeerAddr, Row, MANIFEST_BYTES,
        PAGE_LIMIT,
    };

    #[test]
    fn independent_mirror_cursors_survive_a_sweep_of_another_site() {
        let peer = PeerAddr::Rns([1; 16]);
        let mut cursors = HashMap::new();
        let first = ("a".to_owned(), peer.clone(), 1);
        let second = ("b".to_owned(), peer.clone(), 2);
        for key in [
            first.clone(),
            second.clone(),
            ("a".to_owned(), peer.clone(), 0),
            ("a".to_owned(), PeerAddr::Rns([2; 16]), 1),
            ("removed".to_owned(), peer.clone(), 3),
        ] {
            cursors.insert(key, Cursor::default());
        }
        let installed = HashSet::from(["a".to_owned(), "b".to_owned()]);
        prune_cursors(&mut cursors, "a", 1, &[peer], &installed);
        assert_eq!(cursors.len(), 2);
        assert!(cursors.contains_key(&first));
        assert!(cursors.contains_key(&second));
    }

    #[test]
    fn address_slots_are_only_available_for_generic_user_content() {
        let author = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        let mut page = [(format!("data/users/{author}/content.json"), 1, 0)];
        assert!(valid_page(&page, "", false));
        assert!(!valid_page(&page, "", true));
        page[0].2 = MANIFEST_BYTES + 1;
        assert!(!valid_page(&page, "", false));
    }

    #[test]
    fn user_replica_pages_require_bounded_increasing_canonical_names() {
        let page: Vec<Row> = (0..=PAGE_LIMIT)
            .map(|index| {
                (
                    format!("data/users/user{index:04}.epix/content.json"),
                    1,
                    123,
                )
            })
            .collect();
        assert!(valid_page(&page[..PAGE_LIMIT], "", true));
        assert!(valid_page(&page[1..], &page[0].0, true));
        assert!(valid_page(&[], &page.last().unwrap().0, true));
        assert!(!valid_page(&page, "", true));
        assert!(!valid_page(&page[..1], &page[0].0, true));
        assert!(!valid_page(&[page[1].clone(), page[0].clone()], "", true));
        assert!(!valid_page(&[page[0].clone(), page[0].clone()], "", true));
        assert!(!valid_page(
            &[("data/users/content.json".into(), 1, 123)],
            "",
            true
        ));
    }
}
