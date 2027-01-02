//! Select a web destination from freshly verified xID records. Public DNS
//! and IP policy belong to the transport, after the entire alias chain passes.

use epix_chain::DomainSnapshot;
use epix_core::{classify_label, LabelClass};
use std::collections::HashSet;
use std::net::IpAddr;

const A: u32 = 1;
const CNAME: u32 = 5;
const AAAA: u32 = 28;
const MAX_CNAME_HOPS: usize = 8;
const INVALID_NAME: &str = "Invalid .epix name";
const UNVERIFIED: &str = "Could not verify xID records";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Target {
    Xite,
    Addresses(Vec<IpAddr>),
    Host(String),
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn epix_label(host: &str) -> Option<&str> {
    let label = host.strip_suffix(".epix")?;
    (label != "content" && valid_label(label)).then_some(label)
}

pub(super) fn valid_host(host: &str) -> bool {
    epix_label(host).is_some_and(|label| classify_label(label) != LabelClass::AddressShaped)
}

fn public_name(host: &str) -> bool {
    let Some((_, tld)) = host.rsplit_once('.') else {
        return false;
    };
    // Require a DNS suffix, excluding numeric address forms, local names
    // and namespaces that have their own routing rules.
    host.len() <= 253
        && host.split('.').all(valid_label)
        && tld.len() >= 2
        && (tld.bytes().all(|b| b.is_ascii_lowercase()) || tld.starts_with("xn--"))
        && !matches!(
            tld,
            "epix"
                | "onion"
                | "i2p"
                | "local"
                | "localhost"
                | "internal"
                | "arpa"
                | "home"
                | "lan"
                | "localdomain"
                | "invalid"
                | "test"
                | "example"
                | "alt"
        )
}

fn select(domain: &DomainSnapshot) -> Result<Target, &'static str> {
    // Even a broken xite record must never redirect its origin to the web.
    if domain.xite_address().is_some() {
        return Ok(Target::Xite);
    }
    let record = |kind| {
        domain
            .dns_records
            .iter()
            .find(|r| r.record_type == kind)
            .map(|r| r.value.as_str())
    };
    let mut addresses = Vec::new();
    if let Some(value) = record(A) {
        addresses.push(IpAddr::V4(value.parse().map_err(|_| "Invalid A record")?));
    }
    if let Some(value) = record(AAAA) {
        addresses.push(IpAddr::V6(
            value.parse().map_err(|_| "Invalid AAAA record")?,
        ));
    }
    if !addresses.is_empty() {
        return Ok(Target::Addresses(addresses));
    }
    let cname = record(CNAME).ok_or("No web address for this name")?;
    let host = cname
        .strip_suffix('.')
        .unwrap_or(cname)
        .to_ascii_lowercase();
    if !valid_host(&host) && !public_name(&host) {
        return Err("Invalid CNAME target");
    }
    Ok(Target::Host(host))
}

struct Answer {
    domain: DomainSnapshot,
    checkpoint: (u64, String),
}

async fn lookup(label: &str) -> Result<Answer, &'static str> {
    // Never ask the registry in legacy RPC-only mode or fall back to a
    // previously saved xite mapping if the current lookup fails.
    if !epix_chain::verify_finality_enabled() || !epix_chain::trust_usable() {
        return Err(UNVERIFIED);
    }
    let (domain, binding) = epix_chain::shared_resolver()
        .resolve_fresh_bound(label, "epix")
        .await
        .map_err(|_| UNVERIFIED)?;
    let checkpoint = binding.ok_or(UNVERIFIED)?;
    if !epix_chain::finality_checkpoint_matches(checkpoint.0, &checkpoint.1) {
        return Err(UNVERIFIED);
    }
    Ok(Answer { domain, checkpoint })
}

pub(super) async fn resolve(host: &str) -> Result<Target, &'static str> {
    if classify_label(host) == LabelClass::Address {
        return Ok(Target::Xite);
    }
    follow(host, lookup).await
}

async fn follow(
    host: &str,
    lookup: impl AsyncFn(&str) -> Result<Answer, &'static str>,
) -> Result<Target, &'static str> {
    let mut current = host.to_owned();
    let mut visited = HashSet::new();
    let mut checkpoint = None;
    loop {
        if !visited.insert(current.clone()) {
            return Err("CNAME loop");
        }
        let label = epix_label(&current).ok_or(INVALID_NAME)?;
        let target = match classify_label(label) {
            LabelClass::Address => Target::Xite,
            LabelClass::Name => {
                let answer = lookup(label).await?;
                // Never combine records proven against different chain states.
                if checkpoint.as_ref().is_some_and(|c| c != &answer.checkpoint) {
                    return Err(UNVERIFIED);
                }
                checkpoint = Some(answer.checkpoint);
                select(&answer.domain)?
            }
            LabelClass::AddressShaped => return Err(INVALID_NAME),
        };
        match target {
            Target::Xite if visited.len() > 1 => return Err("CNAME points to a xite"),
            Target::Host(_) if visited.len() > MAX_CNAME_HOPS => return Err("Too many CNAMEs"),
            Target::Host(next) if next.ends_with(".epix") => current = next,
            _ => return Ok(target),
        }
    }
}

#[cfg(test)]
mod tests;
