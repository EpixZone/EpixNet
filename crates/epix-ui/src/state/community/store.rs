use super::{ballots, valid_address, Entry, Policy, Snapshot, FULL, INVALID, LIMIT, UNAVAILABLE};
use crate::{data_relocation::ProtectedDirectory, AppState};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Mutex,
};

const DIRECTORY: &str = "community-index";

/// Keep a digest of the last admitted local bytes. There is no cache of
/// listing text outside the single replaceable snapshot.
#[derive(Default)]
pub(in crate::state) struct Indexes {
    verified: Mutex<HashMap<String, blake3::Hash>>,
}

#[derive(PartialEq, Clone)]
pub(super) struct Authority {
    pub index: String,
    pub policy: Policy,
    generation: u64,
}

fn file(index: &str) -> String {
    format!("{index}.json")
}

impl AppState {
    pub(super) fn directory(&self) -> Result<ProtectedDirectory, String> {
        let root = self.data_root_path().ok_or(UNAVAILABLE)?;
        ProtectedDirectory::open_child(&root.join("private"), DIRECTORY)
            .map_err(|_| UNAVAILABLE.into())
    }

    pub(in crate::state) fn forget_community(&self, index: &str) -> Result<(), String> {
        if !valid_address(index) {
            return Ok(());
        }
        self.community_indexes
            .verified
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .remove(index);
        let Some(root) = self.data_root_path() else {
            return Ok(());
        };
        if root
            .join("private")
            .join(DIRECTORY)
            .try_exists()
            .map_err(|_| UNAVAILABLE)?
        {
            self.directory()?
                .remove(&file(index))
                .map_err(|_| UNAVAILABLE)?;
        }
        Ok(())
    }

    pub(super) async fn authority_for_index(&self, index: &str) -> Result<Authority, String> {
        if !valid_address(index) || self.siteblock_reason(index).await.is_some() {
            return Err(UNAVAILABLE.into());
        }
        let (generation, policy) = {
            let sites = self.xites.read().await;
            let site = sites.get(index).ok_or(UNAVAILABLE)?;
            if !site.settings.serving || site.registered_address.as_deref() != Some(index) {
                return Err(UNAVAILABLE.into());
            }
            let root = site.content.as_ref().ok_or(UNAVAILABLE)?;
            (site.membership_generation, Policy::parse(root)?)
        };
        let raw = self
            .local_verified_manifest(index, "content.json", LIMIT as u64)
            .await
            .map_err(|_| UNAVAILABLE)?
            .ok_or(UNAVAILABLE)?;
        let verified: Value = serde_json::from_str(&raw).map_err(|_| UNAVAILABLE)?;
        if verified["address"] != index || Policy::parse(&verified)? != policy {
            return Err(UNAVAILABLE.into());
        }
        Ok(Authority {
            index: index.to_owned(),
            generation,
            policy,
        })
    }

    pub(crate) async fn community_enabled(&self, index: &str) -> bool {
        self.authority_for_index(index).await.is_ok()
    }

    // Re-check the accepted policy and membership under the same locks as
    // the commit. Never hold these locks while contacting peers or the chain.
    pub(super) async fn current_index(&self, a: &Authority) -> Result<(), String> {
        let sites = self.xites.read().await;
        let site = sites.get(&a.index).ok_or(UNAVAILABLE)?;
        let root = site.content.as_ref().ok_or(UNAVAILABLE)?;
        if !site.settings.serving
            || site.membership_generation != a.generation
            || site.registered_address.as_ref() != Some(&a.index)
            || Policy::parse(root)? != a.policy
            || self
                .verified_chain_contents(&a.index, &[])
                .and_then(|mut c| c.remove("content.json"))
                .as_ref()
                != Some(root)
        {
            return Err(UNAVAILABLE.into());
        }
        Ok(())
    }

    fn remember_index(&self, index: &str, digest: blake3::Hash) -> Result<(), String> {
        self.community_indexes
            .verified
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .insert(index.to_owned(), digest);
        Ok(())
    }

    pub(super) async fn read_snapshot(
        &self,
        a: &Authority,
        dir: &ProtectedDirectory,
    ) -> Result<Snapshot, String> {
        let index = &a.index;
        let Some(raw) = dir
            .read(&file(index), LIMIT as u64)
            .map_err(|_| UNAVAILABLE)?
        else {
            return Ok(Snapshot::empty(index));
        };
        let digest = blake3::hash(&raw);
        let known = self
            .community_indexes
            .verified
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .get(index)
            == Some(&digest);
        let state = Snapshot::decode(index, &raw)?;
        if known {
            return Ok(state);
        }
        // This directory is private node state. Previously checked xID
        // bindings are retained across restarts. Recheck signed bytes offline.
        let state = tokio::task::spawn_blocking(move || -> Result<Snapshot, String> {
            let proofs = state
                .entries
                .iter()
                .map(Entry::proof)
                .collect::<Result<Vec<_>, _>>()?;
            ballots::check_signatures(&state.index, &state.votes, &proofs)?;
            Ok(state)
        })
        .await
        .map_err(|_| UNAVAILABLE)??;
        self.remember_index(index, digest)?;
        Ok(state)
    }

    pub(super) async fn index_transaction<F>(
        &self,
        a: &Authority,
        edit: F,
    ) -> Result<(Snapshot, bool), String>
    where
        F: FnOnce(&Snapshot) -> Result<Option<Snapshot>, String>,
    {
        let _gate = self.xite_activation_gate.clone().read_owned().await;
        let _lock = self.tree_mutation_lock(&a.index).lock_owned().await;
        self.current_index(a).await?;
        let directory = self.directory()?;
        let current = self.read_snapshot(a, &directory).await?;
        let mut next = current.clone();
        let delta = edit(&current)?.unwrap_or_else(|| Snapshot::empty(&a.index));
        next.merge(&a.policy, delta);
        if next == current {
            return Ok((current, false));
        }
        let bytes = next.encode()?;
        directory
            .write(&file(&a.index), &bytes)
            .map_err(|_| UNAVAILABLE)?;
        self.remember_index(&a.index, blake3::hash(&bytes))?;
        Ok((next, true))
    }

    pub(super) async fn index_snapshot(&self, a: &Authority) -> Result<Snapshot, String> {
        self.index_transaction(a, |_| Ok(None))
            .await
            .map(|(s, _)| s)
    }

    /// Virtual EDX payload. Never register a historical object or a search
    /// index containing an earlier generation of the directory.
    pub async fn community_export(&self, index: &str) -> Option<Vec<u8>> {
        let a = self.authority_for_index(index).await.ok()?;
        self.index_snapshot(&a).await.ok()?.encode().ok()
    }

    pub(crate) async fn community_import(&self, index: &str, bytes: &[u8]) -> Result<bool, String> {
        if bytes.len() > LIMIT {
            return Err(FULL.into());
        }
        self.community_import_batch(index, vec![bytes.to_vec()])
            .await
    }

    // Consider all complete, authentic replies to the same poll together.
    // A faster peer that lacks some keep votes cannot determine the result.
    pub(crate) async fn community_import_batch(
        &self,
        index: &str,
        replies: Vec<Vec<u8>>,
    ) -> Result<bool, String> {
        let a = self.authority_for_index(index).await?;
        let local = self.index_snapshot(&a).await?;
        let mut delta = Snapshot::empty(index);
        let mut accepted = false;
        for bytes in replies {
            let Ok(mut verified) = self.verified_delta(&a, &local, &bytes).await else {
                continue;
            };
            accepted = true;
            delta.entries.append(&mut verified.entries);
            delta.votes.append(&mut verified.votes);
        }
        if !accepted {
            return Err(INVALID.into());
        }
        if delta.entries.is_empty() && delta.votes.is_empty() {
            return Ok(false);
        }
        let (_, changed) = self.index_transaction(&a, |_| Ok(Some(delta))).await?;
        if changed {
            self.push_xite_info_event(index, "community_index").await;
        }
        Ok(changed)
    }

    async fn verified_delta(
        &self,
        a: &Authority,
        local: &Snapshot,
        bytes: &[u8],
    ) -> Result<Snapshot, String> {
        let index = &a.index;
        let mut delta = Snapshot::decode(index, bytes)?;
        if delta == *local {
            return Ok(Snapshot::empty(index));
        }
        let blocked = local.blocked(&a.policy);
        let known: BTreeSet<_> = local.votes.iter().cloned().collect();
        delta
            .votes
            .retain(|v| a.policy.moderation && !blocked.contains(&v.key) && !known.contains(v));
        let entries: BTreeMap<_, _> = local.entries.iter().map(|e| (e.id(), e)).collect();
        delta.entries.retain(|e| {
            e.record.permitted(&a.policy)
                && !e.record.suppressed(&blocked)
                && entries.get(&e.id()).copied() != Some(e)
        });
        let proofs = delta
            .entries
            .iter()
            .map(Entry::proof)
            .collect::<Result<Vec<_>, _>>()?;
        let inactive = ballots::verify(self, index, &delta.votes, &proofs).await?;
        delta.exclude_inactive(&inactive);
        Ok(delta)
    }
}
