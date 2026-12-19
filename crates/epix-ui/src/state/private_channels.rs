//! Channel eligibility comes from held xites and their pool descriptors.
//! A page's authority to use a channel is a separate, per-xite grant.

use super::{AppState, ManagedXite};
use std::collections::HashMap;
use tokio::sync::watch;

#[derive(PartialEq)]
enum ChannelPolicy {
    Unavailable,
    Carried,
    Refused(String),
}

impl AppState {
    pub async fn private_channels_enabled(&self) -> bool {
        self.config_bool("channel_enabled", true).await && self.plugin_enabled("Channel").await
    }

    /// Subscribe before reading the initial list. Re-read it after a change
    /// to membership, serving, pool policy, grants or channel settings.
    pub fn subscribe_private_channel_changes(&self) -> watch::Receiver<()> {
        self.private_channel_changes.subscribe()
    }

    fn private_channel_policy(&self, xite: &ManagedXite, address: &str) -> ChannelPolicy {
        let Some(root) = xite
            .content
            .as_ref()
            .filter(|root| root.get("pool").is_some())
        else {
            return ChannelPolicy::Unavailable;
        };
        if !xite.settings.serving
            || xite.registered_address.as_deref() != Some(address)
            || self.pool_is_retired(address)
        {
            return ChannelPolicy::Unavailable;
        }
        let floors = self.pool_floors();
        let mut policy = ChannelPolicy::Unavailable;
        for rule in epix_content::pool::pool_rules_of(root) {
            if rule.is_class_2() && rule.channel == address {
                match floors.as_ref().and_then(|f| f.refusal(&rule)) {
                    Some(reason) => policy = ChannelPolicy::Refused(reason),
                    None => return ChannelPolicy::Carried,
                }
            }
        }
        policy
    }

    /// Config diagnostics for serving channel owners with no usable class 2
    /// pool. A refusal for a different kind of pool is irrelevant here.
    pub async fn refused_private_channels(&self) -> Vec<(String, String)> {
        let xites = self.xites.read().await;
        let mut refused = Vec::new();
        for (key, xite) in xites.iter() {
            if let ChannelPolicy::Refused(reason) = self.private_channel_policy(xite, key) {
                refused.push((key.clone(), reason));
            }
        }
        refused.sort_unstable();
        refused
    }

    pub(super) fn private_channel_scope<'a>(
        &self,
        xites: &'a HashMap<String, ManagedXite>,
        address: &str,
    ) -> Option<&'a str> {
        // Pool storage is addressed by the canonical key. An alias can use
        // that pool only while both it and the registered owner are active.
        // Never follow an address supplied by a page or an edited root.
        let caller = xites.get(address)?;
        let canonical = caller.registered_address.as_deref()?;
        if address != canonical
            && self.private_channel_policy(caller, canonical) != ChannelPolicy::Carried
        {
            return None;
        }
        (self.private_channel_policy(xites.get(canonical)?, canonical) == ChannelPolicy::Carried)
            .then_some(canonical)
    }

    /// Canonical channel for a held, serving xite. Does not imply consent.
    pub async fn private_channel_address(&self, address: &str) -> Option<String> {
        let xites = self.xites.read().await;
        self.private_channel_scope(&xites, address)
            .map(str::to_owned)
    }

    /// A single pool can be viewed through several verified aliases, each
    /// with its own selected identity and WebSocket event target.
    pub async fn private_channel_aliases(&self, owner: &str) -> Vec<String> {
        let xites = self.xites.read().await;
        xites
            .iter()
            .filter(|(key, xite)| {
                key.as_str() != owner
                    && xite.registered_address.as_deref() == Some(owner)
                    && self.private_channel_scope(&xites, key) == Some(owner)
            })
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// List distinct usable channel pools, without cloning entire root
    /// manifests or loading shards. The caller applies its own grant policy.
    pub async fn private_channel_addresses(&self) -> Vec<String> {
        let xites = self.xites.read().await;
        let mut addresses: Vec<_> = xites
            .iter()
            .filter(|(key, xite)| self.private_channel_policy(xite, key) == ChannelPolicy::Carried)
            .map(|(key, _)| key.clone())
            .collect();
        addresses.sort_unstable();
        addresses
    }
}
