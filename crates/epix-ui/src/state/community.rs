//! A community directory is a signed policy plus independently signed records.
//! Only the policy belongs to the Xite. A committed peer snapshot contains
//! live values and address-free evidence, never a log of replaced values.
mod ballots;
mod command;
mod moderation;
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
fn commitment(subject: &[&str]) -> String {
    let mut digest = Sha256::new();
    for field in ["epix-removal-v1", "epix-xite-removal-v1"]
        .into_iter()
        .chain(subject.iter().copied())
    {
        digest.update((field.len() as u32).to_be_bytes());
        digest.update(field.as_bytes());
    }
    hex::encode(digest.finalize())
}

fn target_key(address: &str) -> Result<String, String> {
    if !valid_address(address) {
        return Err(INVALID.into());
    }
    Ok(commitment(&["address", address]))
}

// RemovalRegistry item IDs are case-sensitive opaque names, never paths
// to open locally. Only live, explicitly published listings include IDs.
fn valid_item_id(id: &str) -> bool {
    id.len() <= 256
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@/-".contains(&b))
        && !id.split('/').any(|part| matches!(part, "" | "." | ".."))
}

fn item_key(address: &str, id: &str) -> Result<String, String> {
    if !valid_address(address) || !valid_item_id(id) {
        return Err(INVALID.into());
    }
    Ok(commitment(&["item", address, id]))
}

fn record_key(address: &str, slot: &str, item: Option<&str>) -> Result<String, String> {
    match item {
        Some(id) if slot == "listing" => item_key(address, id),
        Some(_) => Err(INVALID.into()),
        None => target_key(address),
    }
}

// Absence means an address operation. A null itemId must never sign a
// submission, withdrawal or vote for the whole source.
fn item_id<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de).map(Some)
}

fn default_moderation() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    minimum: usize,
    percent: usize,
    submissions: String,
    #[serde(default = "default_moderation")]
    moderation: bool,
    #[serde(default, rename = "itemListings")]
    item_listings: bool,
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
    // Omission preserves the exact signed bytes of pre-existing V1 records.
    #[serde(
        default,
        rename = "itemId",
        deserialize_with = "item_id",
        skip_serializing_if = "Option::is_none"
    )]
    item_id: Option<String>,
    value: Value,
}

// Match only a query on this address, including its dotted host form.
// Never pair an address with a filename or parameter from another link.
// Keep the original case of the item ID even when the host was uppercase.
fn references_item(address: &str, suffix: &str, blocked: &BTreeSet<String>) -> bool {
    let suffix = if suffix
        .get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case(".epix"))
    {
        &suffix[5..]
    } else {
        suffix
    };
    let Some(query) = suffix
        .strip_prefix("/?")
        .or_else(|| suffix.strip_prefix('?'))
    else {
        return false;
    };
    let end = query
        .find(|c: char| c.is_whitespace() || r#"?#"\'<>()[]"#.contains(c))
        .unwrap_or(query.len());
    query[..end].split('&').any(|part| {
        let Some(("file" | "item", id)) = part.split_once('=') else {
            return false;
        };
        valid_item_id(id) && blocked.contains(&commitment(&["item", address, id]))
    })
}

impl Record {
    // A source decision covers all its items. An item decision covers
    // only records under that exact source-scoped commitment.
    fn any_target(&self, matches: impl Fn(&str) -> bool) -> bool {
        matches(&self.key)
            || (self.item_id.is_some()
                && self
                    .address
                    .as_deref()
                    .is_some_and(|a| matches(&commitment(&["address", a]))))
    }

    fn permitted(&self, policy: &Policy) -> bool {
        self.item_id.is_none() || policy.item_listings
    }

    fn suppressed(&self, blocked: &BTreeSet<String>) -> bool {
        !blocked.is_empty() && self.any_target(|key| blocked.contains(key))
    }

    // A comment, URL or object key on another listing can repeat an
    // address. Drop the signed record as a unit rather than editing it.
    fn references_block(&self, blocked: &BTreeSet<String>) -> bool {
        if blocked.is_empty() || self.value.is_null() {
            return false;
        }
        let mut raw = self.value.to_string();
        if let Some(id) = &self.item_id {
            raw.push(' ');
            raw.push_str(id);
        }
        let text = raw.to_ascii_lowercase();
        text.match_indices("epix1").any(|(start, _)| {
            [43, 63].into_iter().any(|len| {
                let Some(address) = text.get(start..start + len) else {
                    return false;
                };
                let Ok(key) = target_key(address) else {
                    return false;
                };
                blocked.contains(&key) || references_item(address, &raw[start + len..], blocked)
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
        match (&self.address, &self.item_id) {
            (Some(address), item)
                if self.value.is_object() && self.value.to_string().len() <= MAX_VALUE =>
            {
                if self.key != record_key(address, &self.slot, item.as_deref())? {
                    return Err(INVALID.into());
                }
            }
            (None, None) if self.value.is_null() => {}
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
            .retain(|e| !inactive.contains(&e.xid) && !e.record.suppressed(&uncertain));
    }

    fn listed(&self, key: &str) -> bool {
        self.entries.iter().any(|e| {
            e.record.key == key && e.record.slot == "listing" && e.record.address.is_some()
        })
    }

    // A direct item listing admits votes on itself and its source, not
    // arbitrary siblings. An address listing also covers the source's
    // signed catalog without publishing those items in this directory.
    fn listed_for_vote(&self, source: &str, target: &str) -> bool {
        if target != source {
            return self.listed(target) || self.listed(source);
        }
        self.entries.iter().any(|entry| {
            let record = &entry.record;
            record.slot == "listing"
                && record.address.is_some()
                && record.any_target(|key| key == source)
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
            .filter(|v| policy.moderation && !frozen.contains(&v.key));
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
            if !entry.record.permitted(policy)
                || entry.record.suppressed(&blocked)
                || entry.record.references_block(&blocked)
            {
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
                if !r.permitted(policy)
                    || (!counts.is_empty()
                        && r.any_target(|key| counts.get(key).is_some_and(|count| count.removed)))
                {
                    return None;
                }
                let mut row = json!({"address":address,"key":r.key,"xid":entry.xid,
                    "slot":r.slot,"value":r.value,"clock":r.clock});
                if let Some(id) = &r.item_id {
                    row["itemId"] = json!(id);
                }
                Some(row)
            })
            .collect();
        json!({"version":1,"itemVotes":true,"itemListings":policy.item_listings,
            "moderation":policy.moderation,
            "entries":entries,"counts":counts,"minimum":policy.minimum,"percent":policy.percent})
    }
}
