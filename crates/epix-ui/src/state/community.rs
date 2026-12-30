//! A community directory is a signed policy plus independently signed records.
//! Only the policy belongs to the Xite. A committed peer snapshot contains
//! live values and address-free evidence, never a log of replaced values.
mod ballots;
mod command;
mod store;
#[cfg(test)]
mod tests;

pub(crate) use command::Command;
pub(super) use store::Indexes;

use ballots::{Ballot, Count};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

const INVALID: &str = "Invalid community index";
const FULL: &str = "Community index capacity reached";
const UNAVAILABLE: &str = "Verified community index unavailable";
const LIMIT: usize = epix_edx::fetch::MAX_SIGNED_BYTES;
const MAX_ENTRIES: usize = 8192;
const MAX_VALUE: usize = 16 * 1024;
const MAX_VOTES: usize = 65_536;
const MAX_VOTERS: usize = 2048;

fn valid_address(address: &str) -> bool {
    !address.bytes().any(|b| b.is_ascii_uppercase()) && epix_crypt::is_xite_address(address)
}

fn valid_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9'|b'a'..=b'f'))
}

// Compatible with the existing EpixSites removal registry. The signature
// binds a ballot to one index even when two indexes use the same digest.
fn target_key(address: &str) -> Result<String, String> {
    if !valid_address(address) {
        return Err(INVALID.into());
    }
    let mut digest = Sha256::new();
    for field in [
        "epix-removal-v1",
        "epix-xite-removal-v1",
        "address",
        address,
    ] {
        digest.update((field.len() as u32).to_be_bytes());
        digest.update(field.as_bytes());
    }
    Ok(hex::encode(digest.finalize()))
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    minimum: usize,
    percent: usize,
    submissions: String,
    #[serde(default)]
    manager: Option<String>,
    #[serde(default)]
    blocked: BTreeSet<String>,
}

impl Policy {
    fn parse(root: &Value) -> Result<Self, String> {
        let policy: Self = serde_json::from_value(root["settings"]["communityIndex"].clone())
            .map_err(|_| UNAVAILABLE)?;
        if policy.version != 1
            || !(1..=MAX_VOTERS).contains(&policy.minimum)
            || !(51..=100).contains(&policy.percent)
            || policy.submissions != "xid"
            || policy.manager.as_ref().is_some_and(|a| !valid_address(a))
            || policy.blocked.len() > 10_000
            || !policy.blocked.iter().all(|key| valid_key(key))
        {
            return Err(INVALID.into());
        }
        Ok(policy)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
    key: String,
    slot: String,
    clock: u64,
    // A withdrawal supersedes a value using only its key.
    address: Option<String>,
    value: Value,
}

impl Record {
    // A comment, URL or object key on another listing can repeat an
    // address. Drop the signed record as a unit rather than editing it.
    fn references_block(&self, blocked: &BTreeSet<String>) -> bool {
        if blocked.is_empty() || self.value.is_null() {
            return false;
        }
        let text = self.value.to_string().to_ascii_lowercase();
        text.match_indices("epix1").any(|(start, _)| {
            [43, 63].into_iter().any(|len| {
                text.get(start..start + len)
                    .and_then(|addr| target_key(addr).ok())
                    .is_some_and(|key| blocked.contains(&key))
            })
        })
    }

    fn encoded(&self) -> Result<String, String> {
        if !valid_key(&self.key)
            || self.slot.is_empty()
            || self.slot.len() > 24
            || !self
                .slot
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || self.clock == 0
            || self.clock > now_ms() + 300_000
        {
            return Err(INVALID.into());
        }
        match &self.address {
            Some(addr)
                if self.value.is_object()
                    && self.key == target_key(addr)?
                    && self.value.to_string().len() <= MAX_VALUE => {}
            None if self.value.is_null() => {}
            _ => return Err(INVALID.into()),
        }
        serde_json::to_string(self).map_err(|_| INVALID.into())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    xid: String,
    auth: String,
    signature: String,
    record: Record,
}

impl Entry {
    fn proof(&self) -> Result<(String, String, String, String), String> {
        Ok((
            self.xid.clone(),
            self.auth.clone(),
            self.signature.clone(),
            self.record.encoded()?,
        ))
    }

    fn id(&self) -> (String, String, String) {
        (
            self.record.key.clone(),
            self.xid.clone(),
            self.record.slot.clone(),
        )
    }

    fn rank(&self) -> (u64, bool, &str) {
        (
            self.record.clock,
            self.record.address.is_none(),
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    index: String,
    votes: Vec<Ballot>,
    entries: Vec<Entry>,
}

impl Snapshot {
    fn empty(index: &str) -> Self {
        Self {
            version: 1,
            index: index.into(),
            entries: Vec::new(),
            votes: Vec::new(),
        }
    }

    fn decode(index: &str, bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > LIMIT {
            return Err(FULL.into());
        }
        let snapshot: Self = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        if snapshot.version != 1 || snapshot.index != index {
            return Err(INVALID.into());
        }
        snapshot.check_size()?;
        Ok(snapshot)
    }

    fn check_size(&self) -> Result<(), String> {
        if self.votes.len() > MAX_VOTES
            || self.entries.len() > MAX_ENTRIES
            || self
                .votes
                .iter()
                .map(|v| &v.xid)
                .collect::<BTreeSet<_>>()
                .len()
                > MAX_VOTERS
        {
            return Err(FULL.into());
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        self.check_size()?;
        let bytes = serde_json::to_vec(self).map_err(|_| INVALID)?;
        if bytes.len() > LIMIT {
            return Err(FULL.into());
        }
        Ok(bytes)
    }

    fn counts(&self, policy: &Policy, own: Option<&str>) -> BTreeMap<String, Count> {
        let mut counts = ballots::tally(&self.votes, own, policy.minimum, policy.percent);
        for key in &policy.blocked {
            counts.entry(key.clone()).or_default().removed = true;
        }
        counts
    }

    fn blocked(&self, policy: &Policy) -> BTreeSet<String> {
        self.counts(policy, None)
            .into_iter()
            .filter_map(|(key, c)| c.removed.then_some(key))
            .collect()
    }

    // A revoked signer must not prevent a new peer from learning unrelated
    // decisions. Skip the affected vote set as a unit so losing a keep vote
    // cannot turn a minority into a removal. Never import an inactive author.
    fn exclude_inactive(&mut self, inactive: &BTreeSet<String>) {
        if inactive.is_empty() {
            return;
        }
        let uncertain: BTreeSet<_> = self
            .votes
            .iter()
            .filter(|v| inactive.contains(&v.xid))
            .map(|v| v.key.clone())
            .collect();
        self.votes.retain(|v| !uncertain.contains(&v.key));
        self.entries
            .retain(|e| !inactive.contains(&e.xid) && !uncertain.contains(&e.record.key));
    }

    fn listed(&self, key: &str) -> bool {
        self.entries.iter().any(|e| {
            e.record.key == key && e.record.slot == "listing" && e.record.address.is_some()
        })
    }

    // Use the union of verified votes, including local keeps, never a
    // sender's tally or a bare removal flag. Once accepted, retain the
    // exact deciding votes. Later updates cannot resurrect that address.
    fn merge(&mut self, policy: &Policy, update: Self) {
        let frozen = self.blocked(policy);
        let incoming = update
            .votes
            .into_iter()
            .filter(|v| !frozen.contains(&v.key));
        let mut votes = BTreeMap::new();
        for vote in self.votes.drain(..).chain(incoming) {
            let id = (vote.key.clone(), vote.xid.clone());
            let winner = votes.entry(id).or_insert_with(|| vote.clone());
            if (vote.reason != "keep", &vote.reason, &vote.signature)
                < (winner.reason != "keep", &winner.reason, &winner.signature)
            {
                *winner = vote;
            }
        }
        self.votes = votes.into_values().collect();
        let blocked = self.blocked(policy);
        let mut latest = BTreeMap::new();
        for entry in self.entries.drain(..).chain(update.entries) {
            if blocked.contains(&entry.record.key) || entry.record.references_block(&blocked) {
                continue;
            }
            let winner = latest.entry(entry.id()).or_insert_with(|| entry.clone());
            if entry.rank() > winner.rank() {
                *winner = entry;
            }
        }
        self.entries = latest.into_values().collect();
    }

    fn view(&self, policy: &Policy, own: Option<&str>) -> Value {
        let counts = self.counts(policy, own);
        let entries: Vec<_> = self
            .entries
            .iter()
            .filter_map(|entry| {
                let r = &entry.record;
                let address = r.address.as_ref()?;
                if counts.get(&r.key).is_some_and(|count| count.removed) {
                    return None;
                }
                Some(json!({"address":address,"key":r.key,"xid":entry.xid,
              "slot":r.slot,"value":r.value,"clock":r.clock}))
            })
            .collect();
        json!({"version":1,"entries":entries,"counts":counts,"minimum":policy.minimum,"percent":policy.percent})
    }
}
