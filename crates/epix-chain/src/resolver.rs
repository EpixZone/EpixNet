//! `XidResolver` - chain-verified `.epix` name resolution.

use crate::merkle::verify_proof;
use crate::types::{DnsRecord, DomainSnapshot, Identity};
use crate::{ChainError, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

mod reverse;

pub const DEFAULT_RPC_URL: &str = "https://api.epix.zone";
type SnapshotCacheEntry = (DomainSnapshot, Instant, Option<(u64, String)>);
type SnapshotCache = HashMap<String, SnapshotCacheEntry>;

/// Resolves `.epix` names against the Epix chain, verifying every answer with a
/// Merkle proof against a finalized state digest.
pub struct XidResolver {
    /// The HTTP client plus the SOCKS generation it was built for. Rebuilt when
    /// the proxy setting changes, so a client built direct before Tor came up
    /// (Always mode) does not keep sending over clearnet afterwards.
    client: RwLock<Option<(u64, reqwest::Client)>>,
    /// Endpoint fallbacks, in preference order. Every request starts at
    /// `preferred` and rotates to the next on failure (see
    /// [`crate::rotate_endpoints`]).
    rpc_urls: Vec<String>,
    preferred: std::sync::atomic::AtomicUsize,
    /// Re-read the node-configured endpoint list per request instead of
    /// `rpc_urls` (the shared resolver: it may be built before config loads,
    /// and a Config change must apply without a rebuild).
    follow_configured: bool,
    /// Cached snapshot plus the accepted finality height it came from. A newer
    /// checkpoint invalidates older snapshots immediately, independent of TTL.
    /// `Some((height, digest))` exists only for pinned-validator verification.
    /// Legacy cache entries use `None`, so enabling finality at height zero can
    /// never reinterpret an old legacy snapshot as cryptographically verified.
    cache: RwLock<SnapshotCache>,
    ttl: Duration,
    /// The last digest confirmed finalized, cached briefly. Every resolve
    /// checks its proof against the current attested + finalized digest; that
    /// digest is global chain state, identical for every name resolved in the
    /// same moment. Caching it turns a burst of N resolves from 3N HTTP calls
    /// (proof + digest + attestations, each) into N + 2.
    /// `(digest, cached_at, verified_height)`. `Some(height)` records a digest
    /// proven by pinned-validator signatures and durably checkpointed. `None`
    /// records a legacy RPC boolean result. The cryptographic fast path also
    /// confirms that the tuple still matches the process-wide checkpoint.
    digest: RwLock<Option<(String, Instant, Option<u64>)>>,
    /// Shared, bounded discovery hints; these never replace forward proofs.
    reverse_index: tokio::sync::Mutex<reverse::Index>,
    reverse_epoch: std::sync::atomic::AtomicU64,
    reverse_changed: tokio::sync::Notify,
}

/// How long a confirmed-finalized digest is reused. Short: the digest advances
/// each block, so a proof for a just-changed name must still be verifiable, but
/// long enough that one burst of resolves shares a single digest fetch.
const DIGEST_TTL: Duration = Duration::from_secs(3);

#[derive(Clone, Debug)]
struct FinalityBinding {
    digest: String,
    /// `Some` only when pinned-validator signatures were verified and the exact
    /// height and digest were durably checkpointed.
    height: Option<u64>,
}

impl XidResolver {
    pub fn new(rpc_url: impl Into<String>) -> Self {
        Self::new_multi(vec![rpc_url.into()])
    }

    /// A resolver with endpoint FALLBACKS: requests start at the preferred
    /// (initially first) URL and rotate to the next on failure, remembering
    /// whichever answered.
    pub fn new_multi(rpc_urls: Vec<String>) -> Self {
        let client = crate::http_client(Duration::from_secs(15)).ok();
        let rpc_urls: Vec<String> = rpc_urls
            .into_iter()
            .map(|url| url.trim().trim_end_matches('/').to_string())
            .filter(|url| !url.is_empty())
            .collect();
        Self {
            client: RwLock::new(client),
            rpc_urls,
            preferred: std::sync::atomic::AtomicUsize::new(0),
            follow_configured: false,
            cache: RwLock::new(HashMap::new()),
            ttl: Duration::from_secs(30 * 60),
            digest: RwLock::new(None),
            reverse_index: tokio::sync::Mutex::new(reverse::Index::default()),
            reverse_epoch: std::sync::atomic::AtomicU64::new(0),
            reverse_changed: tokio::sync::Notify::new(),
        }
    }

    /// Follow the node-configured endpoint list live (see the field note).
    pub(crate) fn following_configured_endpoints(mut self) -> Self {
        self.follow_configured = true;
        self
    }

    /// The endpoints this request should try, in order of preference.
    fn endpoints(&self) -> Vec<String> {
        if self.follow_configured {
            let configured = crate::configured_chain_rpc_urls();
            if !configured.is_empty() {
                return configured;
            }
        }
        self.rpc_urls.clone()
    }

    /// The endpoint most recently confirmed working (or the most preferred
    /// one before any traffic has flowed). What a xite asking for "the"
    /// chain RPC should be handed.
    pub fn preferred_endpoint(&self) -> String {
        let endpoints = self.endpoints();
        if endpoints.is_empty() {
            return crate::DEFAULT_RPC_URL.to_string();
        }
        let index = self.preferred.load(std::sync::atomic::Ordering::Relaxed) % endpoints.len();
        endpoints[index].clone()
    }

    /// The HTTP client for the current SOCKS setting, rebuilding it if the proxy
    /// changed since it was last built.
    async fn client(&self) -> Result<reqwest::Client> {
        let generation = crate::chain_route_snapshot()?.generation;
        {
            let cur = self.client.read().await;
            if let Some((cached_generation, client)) = cur.as_ref() {
                if *cached_generation == generation {
                    return Ok(client.clone());
            }
        }
        }
        let (generation, client) = crate::http_client(Duration::from_secs(15))?;
        *self.client.write().await = Some((generation, client.clone()));
        Ok(client)
    }

    /// Override the positive-cache TTL (default 30 minutes).
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Drop every cached snapshot (and the finalized-digest memo), so the next
    /// resolve of any name fetches and re-verifies from the chain.
    pub async fn clear(&self) {
        // Invalidate hints immediately and cancel a scan without waiting for
        // its network request or the index mutex it owns. The next lookup
        // discards the old generation before reading any of its hints.
        self.reverse_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.reverse_changed.notify_waiters();
        self.cache.write().await.clear();
        *self.digest.write().await = None;
    }

    /// Resolve `name.tld`, returning a **chain-verified** snapshot.
    ///
    /// Pipeline: fetch the record + Merkle proof, recompute the root, require it
    /// to equal the current attested state digest, and require that digest to be
    /// finalized by validators. Any failure is an error (fail closed).
    pub async fn resolve(&self, name: &str, tld: &str) -> Result<DomainSnapshot> {
        self.resolve_inner(name, tld, true)
            .await
            .map(|(snapshot, _)| snapshot)
    }

    /// Resolve without reusing a cached domain snapshot. Security-sensitive
    /// revocation checks use this path so the general 30-minute profile cache
    /// cannot extend a revoked identity's authorization.
    pub async fn resolve_fresh(&self, name: &str, tld: &str) -> Result<DomainSnapshot> {
        self.resolve_inner(name, tld, false)
            .await
            .map(|(snapshot, _)| snapshot)
    }

    /// Fresh security-sensitive resolution together with its exact finality
    /// height and digest binding. Derived authorization caches use this instead
    /// of sampling global state after the fact. Legacy mode returns `None`.
    pub async fn resolve_fresh_bound(
        &self,
        name: &str,
        tld: &str,
    ) -> Result<(DomainSnapshot, Option<(u64, String)>)> {
        self.resolve_inner(name, tld, false).await
    }

    /// Resolve with its exact finality binding, reusing only a current verified
    /// snapshot. This has no stale-answer fallback when a new fetch fails.
    pub async fn resolve_bound(
        &self,
        name: &str,
        tld: &str,
    ) -> Result<(DomainSnapshot, Option<(u64, String)>)> {
        self.resolve_inner(name, tld, true).await
    }

    /// Unverified DNS-record hints for an address. Callers must forward-verify
    /// every name before using it as a browser origin.
    pub async fn xite_name_candidates(&self, address: &str) -> Result<Vec<String>> {
        self.xite_name_candidates_excluding(address, &[]).await
    }

    /// Continue discovery past hints already tried during this lookup. Failed
    /// forward checks are not removed from the shared index: a network failure
    /// must not become a cached negative result for every other caller.
    pub async fn xite_name_candidates_excluding(
        &self,
        address: &str,
        tried: &[String],
    ) -> Result<Vec<String>> {
        reverse::lookup(self, address, tried).await
    }

    async fn resolve_inner(
        &self,
        name: &str,
        tld: &str,
        use_snapshot_cache: bool,
    ) -> Result<(DomainSnapshot, Option<(u64, String)>)> {
        // A concurrent resolution can advance the checkpoint between our RPC
        // fetch and snapshot publication. Retry once against the newer state
        // instead of returning or caching the now-stale snapshot.
        for _ in 0..2 {
            match self.resolve_once(name, tld, use_snapshot_cache).await {
                Err(ChainError::FinalityAdvanced) => continue,
                result => return result,
            }
        }
        Err(ChainError::FinalityUnverified(
            "xID finality advanced repeatedly while publishing the resolved snapshot".into(),
        ))
    }

    async fn resolve_once(
        &self,
        name: &str,
        tld: &str,
        use_snapshot_cache: bool,
    ) -> Result<(DomainSnapshot, Option<(u64, String)>)> {
        if !lookup_name_is_valid(name, tld) {
            return Err(ChainError::Malformed("invalid xID name".into()));
        }
        let key = format!("{name}.{tld}");
        if let Some(cached) = self.cached_snapshot(&key, use_snapshot_cache).await {
            return Ok(cached);
        }

        // Fail closed BEFORE any network I/O: with verification on and no
        // usable pin the answer could not be verified anyway, and asking would
        // leak the name to an RPC before any trust exists. The caller waits
        // for the light client to anchor and retries. verify_finality_gated
        // re-checks the pin later as the second line of defence.
        if crate::verify_finality_enabled() && !crate::trust_usable() {
            return Err(ChainError::TrustNotEstablished);
        }

        let data = self
            .get_json(&format!("/xid/v1/resolve_with_proof/{tld}/{name}"))
            .await?;

        // An unregistered name comes back as a gRPC-gateway error body (no proof
        // and no domain). Report it as NotFound — a definite, negatively-cacheable
        // answer — rather than Malformed, which reads as a transient chain fault
        // (re-hit every lookup) and blurs "name available" with "chain broken".
        if data.get("proof").is_none() && data.get("domain").is_none() {
            let code = data.get("code").and_then(|v| v.as_i64());
            let msg = data.get("message").and_then(|v| v.as_str()).unwrap_or("");
            if code == Some(5) || msg.to_lowercase().contains("not found") {
                return Err(ChainError::NotFound(key.clone()));
            }
        }

        let proof = data
            .get("proof")
            .ok_or_else(|| ChainError::Malformed("missing proof".into()))?;

        let leaf_hash = str_field(proof, "leaf_hash")?;
        let leaf_index = u64_field(proof, "leaf_index").unwrap_or(0);
        let proof_root = proof
            .get("root")
            .and_then(|v| v.as_str())
            .or_else(|| data.get("root").and_then(|v| v.as_str()))
            .ok_or_else(|| ChainError::Malformed("missing proof root".into()))?;
        let siblings: Vec<String> = proof
            .get("siblings")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
            .unwrap_or_default();

        let verify = crate::verify_finality_enabled();

        // Step 1 - LEAF BINDING. The Merkle proof only proves *a* leaf is in the
        // tree; the returned data must actually BE that leaf. The chain serves the
        // canonical `leaf_preimage` (hex); we hash it (== leaf_hash), bind the name,
        // and parse the snapshot FROM it. When verification is on, the preimage is
        // REQUIRED (an RPC can't downgrade by omitting it). Pre-upgrade chains omit
        // it, so with verification off we fall back to the (unbound) domain payload.
        let leaf_preimage: Option<Vec<u8>> = data
            .get("leaf_preimage")
            .and_then(|v| v.as_str())
            .and_then(|s| hex::decode(s.trim()).ok());
        let snapshot = match &leaf_preimage {
            Some(pre) => crate::verify_and_parse_leaf(pre, leaf_hash, name, tld)?,
            None if verify => {
                return Err(ChainError::LeafBindingFailed(
                    "leaf_preimage required when finality verification is enabled".into(),
                ))
            }
            None => {
                let domain = data
                    .get("domain")
                    .filter(|d| !d.is_null())
                    .ok_or_else(|| ChainError::NotFound(key.clone()))?;
                parse_domain(name, tld, domain)?
            }
        };

        // Step 2 - Merkle inclusion proof over the (now name-bound) leaf.
        if !verify_proof(leaf_hash, leaf_index, &siblings, proof_root)? {
            return Err(ChainError::MerkleInvalid);
        }

        // Step 3 - the proof root must be a state digest validators finalized.
        let binding = self.finality_binding(proof_root, verify).await?;

        let binding = self
            .publish_snapshot(key, snapshot.clone(), &binding)
            .await?;
        Ok((snapshot, binding))
    }

    async fn cached_snapshot(
        &self,
        key: &str,
        use_snapshot_cache: bool,
    ) -> Option<(DomainSnapshot, Option<(u64, String)>)> {
        if !use_snapshot_cache {
            return None;
        }
        let cache = self.cache.read().await;
        let (snapshot, cached_at, binding) = cache.get(key)?;
        let checkpoint_current =
            snapshot_binding_current(binding.as_ref(), crate::verify_finality_enabled());
        (cached_at.elapsed() < self.ttl && checkpoint_current)
            .then(|| (snapshot.clone(), binding.clone()))
    }

    async fn finality_binding(&self, proof_root: &str, verify: bool) -> Result<FinalityBinding> {
        if verify {
            // Cryptographic: verify signed validator power over `proof_root`
            // against the pinned set (no trust in any RPC boolean).
            return self.verify_finality_gated(proof_root).await;
        }

        // Legacy: the digest is confirmed finalized via the RPC boolean,
        // cached briefly (global chain state). A proof that doesn't match the
        // cached digest forces a fresh fetch before we reject it.
        match self.digest_matches(proof_root, false).await? {
            Some(binding) => Ok(binding),
            None => self
                .digest_matches(proof_root, true)
                .await?
                .ok_or(ChainError::DigestMismatch),
        }
    }

    async fn publish_snapshot(
        &self,
        key: String,
        snapshot: DomainSnapshot,
        binding: &FinalityBinding,
    ) -> Result<Option<(u64, String)>> {
        let mut cache = self.cache.write().await;
        if let Some(height) = binding.height {
            if !crate::xid_verified_binding_current(height, &binding.digest) {
                return Err(ChainError::FinalityAdvanced);
            }
        }
        // Store the height and digest that verified THIS snapshot. Reading newer
        // global state here would mislabel a lower snapshot during a race.
        let stored_binding = binding
            .height
            .map(|height| (height, binding.digest.clone()));
        cache.insert(key, (snapshot, Instant::now(), stored_binding.clone()));
        Ok(stored_binding)
    }

    /// Cryptographically verify that `digest` was signed by the required share of
    /// PINNED validator voting power (replaces the RPC `finalized` boolean). The
    /// last verified digest is memoized for [`DIGEST_TTL`] since it is global chain
    /// state. Fails closed if no pin is installed.
    async fn verify_finality_gated(&self, digest: &str) -> Result<FinalityBinding> {
        if let Some((d, at, Some(height))) = self.digest.read().await.as_ref() {
            // Only reuse a memo that is still the durable process-wide
            // checkpoint. This prevents a lower-height result from being
            // republished by a concurrent request after a higher result wins.
            if d == digest
                && at.elapsed() < DIGEST_TTL
                && crate::xid_verified_binding_current(*height, d)
            {
                return Ok(FinalityBinding {
                    digest: d.clone(),
                    height: Some(*height),
                });
            }
        }
        let pinned = crate::pinned_validators()
            .ok_or_else(|| ChainError::FinalityUnverified("no pinned validator set installed".into()))?;
        let att = self
            .get_json(&format!("/xid/v1/attestations?digest={digest}"))
            .await?;
        let bundle = crate::parse_bundle(digest, &att)
            .ok_or_else(|| ChainError::Malformed("attestation bundle malformed".into()))?;
        let height = crate::checkpoint::verify_and_commit(&bundle, &pinned, crate::now_unix())
            .map_err(ChainError::FinalityUnverified)?;
        // A higher concurrent result may have advanced the global checkpoint
        // after our commit. Never publish this memo unless it remains current.
        if !crate::xid_verified_binding_current(height, digest) {
            return Err(ChainError::FinalityAdvanced);
        }
        *self.digest.write().await = Some((digest.to_string(), Instant::now(), Some(height)));
        Ok(FinalityBinding {
            digest: digest.to_string(),
            height: Some(height),
        })
    }

    /// Verify and durably checkpoint one digest through the same pinned-
    /// validator path used by proof-bound name resolution.
    pub(crate) async fn verify_signed_digest(&self, digest: &str) -> Result<u64> {
        self.verify_finality_gated(digest)
            .await?
            .height
            .ok_or_else(|| {
                ChainError::FinalityUnverified(
                    "signed finality verification returned no checkpoint height".into(),
                )
            })
    }

    /// Whether `proof_root` equals the current attested + finalized state
    /// digest. `force_fresh` bypasses the short-lived digest cache and fetches
    /// (and re-verifies finalization of) a fresh digest.
    async fn digest_matches(
        &self,
        proof_root: &str,
        force_fresh: bool,
    ) -> Result<Option<FinalityBinding>> {
        if !force_fresh {
            if let Some((digest, at, height)) = self.digest.read().await.as_ref() {
                // The legacy path needs only RPC-level trust, so either memo kind
                // (crypto- or RPC-verified) is acceptable here.
                if at.elapsed() < DIGEST_TTL {
                    return Ok((digest == proof_root).then(|| FinalityBinding {
                        digest: digest.clone(),
                        height: *height,
                    }));
                }
            }
        }
        // Fetch the current digest and confirm validators finalized it.
        let digest_info =
            self.get_json("/xid/v1/state_digest").await?;
        let attested = str_field(&digest_info, "digest")?.to_string();
        let att = self
            .get_json(&format!("/xid/v1/attestations?digest={attested}"))
            .await?;
        if !att.get("finalized").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Err(ChainError::NotFinalized);
        }
        let matches = attested == proof_root;
        *self.digest.write().await = Some((attested.clone(), Instant::now(), None));
        Ok(matches.then_some(FinalityBinding {
            digest: attested,
            height: None,
        }))
    }

    /// The chain's UNVERIFIED reverse lookup for an identity address
    /// (`/xid/v1/reverse_identity/<address>`), through the same endpoint list
    /// and failover as forward resolves. It only names a candidate domain;
    /// callers must confirm it with a forward resolve.
    pub(crate) async fn reverse_identity_record(&self, address: &str) -> Result<Value> {
        if !lookup_address_is_valid(address) {
            return Err(ChainError::Malformed("invalid identity address".into()));
        }
        self.get_json(&format!("/xid/v1/reverse_identity/{address}")).await
    }

    /// The chain's RLN roster (`/xid/v1/rln_roster`), with every entry
    /// checked against its name's proven leaf: the entry counts only if the
    /// leaf holds an active identity at that address carrying that exact
    /// commitment. The endpoint can leave members out (they then cannot prove
    /// on this node) but cannot add one. Returns the accepted commitments
    /// sorted and deduplicated, and how many listed entries were refused.
    /// Fails closed when a name cannot be resolved for any reason other than
    /// not existing.
    pub async fn rln_roster_verified(&self) -> Result<(Vec<String>, usize)> {
        use std::collections::{BTreeMap, BTreeSet};
        const MAX_PAGES: usize = 1_000;
        let mut listed: Vec<(String, String, String, String)> = Vec::new();
        let mut next_key: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let path = match &next_key {
                Some(key) => format!(
                    "/xid/v1/rln_roster?pagination.limit=1000&pagination.key={}",
                    url_encode_query(key)
                ),
                None => "/xid/v1/rln_roster?pagination.limit=1000".to_string(),
            };
            let page = self.get_json(&path).await?;
            for entry in roster_page_entries(&page)? {
                let field = |k: &str| {
                    entry.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
                };
                listed.push((field("name"), field("tld"), field("address"), field("commitment")));
            }
            next_key = page
                .pointer("/pagination/next_key")
                .and_then(Value::as_str)
                .filter(|k| !k.is_empty())
                .map(str::to_string);
            if next_key.is_none() {
                break;
            }
        }
        if next_key.is_some() {
            return Err(ChainError::Malformed("the RLN roster has too many pages".into()));
        }
        let mut by_name: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
        for (name, tld, address, commitment) in listed {
            by_name.entry((name, tld)).or_default().push((address, commitment));
        }
        let mut accepted = BTreeSet::new();
        let mut refused = 0usize;
        for ((name, tld), entries) in by_name {
            if !lookup_name_is_valid(&name, &tld) {
                refused += entries.len();
                continue;
            }
            // A name the chain does not have cannot hold a member (only a
            // hostile endpoint lists one): refuse its entries rather than
            // let it block every roster update. Other errors fail closed.
            let snapshot = match self.resolve_fresh(&name, &tld).await {
                Ok(snapshot) => snapshot,
                Err(ChainError::NotFound(_)) => {
                    refused += entries.len();
                    continue;
                }
                Err(error) => return Err(error),
            };
            for (address, commitment) in entries {
                let proven = snapshot.identities.iter().any(|identity| {
                    identity.active
                        && identity.address == address
                        && !commitment.is_empty()
                        && identity.rln_commitment == commitment
                });
                if proven {
                    accepted.insert(commitment);
                } else {
                    refused += 1;
                }
            }
        }
        Ok((accepted.into_iter().collect(), refused))
    }

    /// GET `path` (endpoint-relative, starting with `/`) as JSON, rotating
    /// across the configured endpoints on failure.
    async fn get_json(&self, path: &str) -> Result<Value> {
        // Refuse to egress over clearnet before Tor is ready in Always mode.
        // Checked ONCE, outside the rotation: this failure is local policy,
        // not an endpoint's fault, so trying the others would be noise.
        crate::chain_egress_ok()?;
        let client = self.client().await?;
        crate::rotate_endpoints(&self.endpoints(), &self.preferred, |base| {
            let client = client.clone();
            let url = format!("{base}{path}");
            async move {
                client
                    .get(url)
                    .send()
                    .await
                    .map_err(crate::endpoint_request_error)?
                    .json::<Value>()
                    .await
                    .map_err(crate::endpoint_request_error)
            }
        })
        .await
    }
}

/// The entries of one `/xid/v1/rln_roster` page. A reply without an `entries`
/// list is an error body (for example "Not Implemented" from a chain node
/// that does not serve the roster), never an empty roster: taking it for one
/// would replace a verified roster with nothing.
fn roster_page_entries(page: &Value) -> Result<&[Value]> {
    page.get("entries")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| ChainError::Malformed("the RLN roster reply lists no entries".into()))
}

/// Percent-encode a pagination key (base64 may hold `+`, `/` and `=`).
fn url_encode_query(raw: &str) -> String {
    raw.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Whether `name` and `tld` can be put in a request path. Checked BEFORE any
/// I/O, because both reach here from page script (`xidResolve`): `/`, `?`,
/// `#` or `%` would steer the request to another REST path, and a name past
/// the URI length limit can never be sent. Deliberately looser than the
/// chain's own rules (lowercase alphanumerics and hyphens, at most 64; a
/// 2-16 letter TLD) so nothing the chain could hold is refused here.
fn lookup_name_is_valid(name: &str, tld: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && (1..=16).contains(&tld.len())
        && tld.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Whether an identity address can be put in a request path: bech32 and
/// 0x-hex addresses are plain alphanumerics, well under 128 characters.
fn lookup_address_is_valid(address: &str) -> bool {
    (1..=128).contains(&address.len()) && address.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn snapshot_binding_current(binding: Option<&(u64, String)>, verification_enabled: bool) -> bool {
    crate::xid_cache_binding_current(binding, verification_enabled)
}

fn parse_domain(name: &str, tld: &str, domain: &Value) -> Result<DomainSnapshot> {
    let record = domain.get("record");
    let owner = record
        .and_then(|r| r.get("owner"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let content_root = domain
        .get("content_root")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let identities = domain
        .get("identities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|id| {
                    Some(Identity {
                        address: id.get("address")?.as_str()?.to_string(),
                        label: id.get("label").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        active: id.get("active").and_then(|v| v.as_bool()).unwrap_or(false),
                        revoked_at: id.get("revoked_at").and_then(u64_value).unwrap_or(0),
                        revoked_at_time: id
                            .get("revoked_at_time")
                            .and_then(u64_value)
                            .unwrap_or(0),
                        rln_commitment: id
                            .get("rln_commitment")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let dns_records = domain
        .get("dns_records")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|r| {
                    Some(DnsRecord {
                        record_type: r.get("record_type").and_then(as_u32)?,
                        value: r.get("value")?.as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let profile = domain.get("profile");
    let avatar = profile
        .and_then(|p| p.get("avatar"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let bio = profile
        .and_then(|p| p.get("bio"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    Ok(DomainSnapshot {
        name: name.to_string(),
        tld: tld.to_string(),
        owner,
        content_root,
        identities,
        dns_records,
        avatar,
        bio,
    })
}

fn u64_value(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn as_u32(v: &Value) -> Option<u32> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .map(|n| n as u32)
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(|x| x.as_str())
        .ok_or_else(|| ChainError::Malformed(format!("missing `{key}`")))
}

fn u64_field(v: &Value, key: &str) -> Option<u64> {
    let f = v.get(key)?;
    f.as_u64().or_else(|| f.as_str().and_then(|s| s.parse().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const CHAIN: &str = "epix_1917-1";
    const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn snapshot() -> DomainSnapshot {
        DomainSnapshot {
            name: "alice".into(),
            tld: "epix".into(),
            owner: "epix1alice".into(),
            content_root: String::new(),
            identities: Vec::new(),
            dns_records: Vec::new(),
            avatar: String::new(),
            bio: String::new(),
        }
    }

    fn pinned_set() -> crate::finality::PinnedSet {
        let validators = std::collections::HashMap::from([(
            "epixvalcons1test".to_string(),
            crate::finality::PinnedValidator {
                pubkey: [1; 32],
                voting_power: 1,
            },
        )]);
        crate::finality::PinnedSet::new(validators, CHAIN, 1, 1).unwrap()
    }

    #[tokio::test]
    async fn reverse_identity_lookup_uses_the_resolver_endpoints_with_failover() {
        // The lookup consults the global chain route (the Tor egress check),
        // which other tests switch while holding this guard.
        let _route_guard = crate::chain_route_test_guard().await;
        use std::io::{Read as _, Write as _};
        // An endpoint that refuses connections, then a live one.
        let dead = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dead_url = format!("http://{}", dead.local_addr().unwrap());
        drop(dead);
        let live = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let live_url = format!("http://{}", live.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = live.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
            }
            let body = br#"{"name_record":{"name":"alice","tld":"epix"}}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(body).unwrap();
            String::from_utf8(request).unwrap()
        });
        let resolver = XidResolver::new_multi(vec![dead_url, live_url.clone()]);
        let record = resolver.reverse_identity_record("epix1linked").await.unwrap();
        assert_eq!(record["name_record"]["name"], "alice");
        let request = server.join().unwrap();
        assert!(
            request.starts_with("GET /xid/v1/reverse_identity/epix1linked "),
            "{request}"
        );
        assert_eq!(resolver.preferred_endpoint(), live_url, "failover is remembered");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_higher_checkpoint_never_relabels_lower_snapshot() {
        let _finality_guard = crate::finality_state_test_guard().await;
        crate::checkpoint::reset_for_test();
        let dir = tempfile::tempdir().unwrap();
        crate::checkpoint::configure(dir.path().join("checkpoint.json"), &pinned_set()).unwrap();
        crate::checkpoint::record_for_test(100, D1).unwrap();

        let resolver = Arc::new(XidResolver::new("http://127.0.0.1:1"));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));

        // The lower request has already verified height 100. Race its cache
        // publication against a second resolver accepting height 200.
        let lower = {
            let resolver = Arc::clone(&resolver);
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                resolver
                    .publish_snapshot(
                        "alice.epix".into(),
                        snapshot(),
                        &FinalityBinding {
                            digest: D1.into(),
                            height: Some(100),
                        },
                    )
                    .await
            })
        };
        let higher = {
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                crate::checkpoint::record_for_test(200, D2).unwrap();
            })
        };
        higher.await.unwrap();
        let lower_result = lower.await.unwrap();
        assert_eq!(crate::xid_max_height(), 200);

        let cache = resolver.cache.read().await;
        match cache.get("alice.epix") {
            Some((_, _, Some((height, digest)))) => {
                // Publication linearized first. It retains its exact binding and
                // is already invalid against the newer global checkpoint.
                assert!(lower_result.is_ok());
                assert_eq!(*height, 100);
                assert_eq!(digest, D1);
                assert_ne!(*height, crate::xid_max_height());
            }
            Some((_, _, None)) => panic!("verified snapshot was stored as a legacy entry"),
            None => {
                // The higher checkpoint linearized first, so publication failed
                // and resolve_inner would retry the RPC fetch.
                assert!(matches!(lower_result, Err(ChainError::FinalityAdvanced)));
            }
        }
        drop(cache);
        crate::checkpoint::reset_for_test();
    }

    #[test]
    fn a_roster_reply_without_entries_is_not_an_empty_roster() {
        // What a chain node answers before it serves the roster.
        let not_implemented = serde_json::json!({"code": 12, "message": "Not Implemented", "details": []});
        assert!(matches!(roster_page_entries(&not_implemented), Err(ChainError::Malformed(_))));
        let wrong_type = serde_json::json!({"entries": null});
        assert!(matches!(roster_page_entries(&wrong_type), Err(ChainError::Malformed(_))));

        // A chain with no members yet answers an empty list.
        let empty = serde_json::json!({"entries": [], "pagination": {"next_key": null, "total": "0"}});
        assert!(roster_page_entries(&empty).unwrap().is_empty());
        let one = serde_json::json!({"entries": [{"name": "a", "tld": "epix"}]});
        assert_eq!(roster_page_entries(&one).unwrap().len(), 1);
    }

    #[test]
    fn legacy_snapshot_never_becomes_verified_at_height_zero() {
        assert!(snapshot_binding_current(None, false));
        assert!(!snapshot_binding_current(None, true));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proxy_publication_cannot_pair_new_route_with_cached_direct_generation() {
        let _route_guard = crate::chain_route_test_guard().await;
        crate::set_chain_require_tor(false);
        crate::set_chain_socks(None);
        let resolver = Arc::new(XidResolver::new("http://127.0.0.1:1"));
        let direct_generation = resolver.client.read().await.as_ref().unwrap().0;

        crate::set_chain_require_tor(true);
        let (setter_entered_tx, setter_entered_rx) = std::sync::mpsc::channel();
        let release_setter = Arc::new(std::sync::Barrier::new(2));
        let setter_release = Arc::clone(&release_setter);
        let setter = std::thread::spawn(move || {
            crate::set_chain_socks_with_hook(Some("socks5h://127.0.0.1:43111".into()), || {
                setter_entered_tx.send(()).unwrap();
                setter_release.wait();
            });
        });
        setter_entered_rx.recv().unwrap();

        let (getter_entered_tx, getter_entered_rx) = std::sync::mpsc::channel();
        let getter_resolver = Arc::clone(&resolver);
        let getter = tokio::spawn(async move {
            getter_entered_tx.send(()).unwrap();
            getter_resolver.client().await
        });
        getter_entered_rx.recv().unwrap();
        assert!(
            crate::chain_route().try_read().is_err(),
            "route readers must block while proxy and generation publish together"
        );
        release_setter.wait();
        setter.join().unwrap();
        getter.await.unwrap().unwrap();

        let current_generation = crate::socks_generation();
        let cached_generation = resolver.client.read().await.as_ref().unwrap().0;
        assert_ne!(current_generation, direct_generation);
        assert_eq!(cached_generation, current_generation);
        assert_eq!(
            crate::chain_socks().as_deref(),
            Some("socks5h://127.0.0.1:43111")
        );

        crate::set_chain_socks(None);
        crate::set_chain_require_tor(false);
    }

    /// A chain REST endpoint stand-in that answers every request with the
    /// given status line and body and records each request line it receives.
    fn recording_endpoint(
        status: &'static str,
        content_type: &'static str,
        body: &'static str,
    ) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                let line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                log.lock().unwrap().push(line);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (url, seen)
    }

    /// Puts the process-wide finality verification switch back on drop.
    struct VerifyRestore(bool);

    impl Drop for VerifyRestore {
        fn drop(&mut self) {
            crate::set_verify_finality(self.0);
        }
    }

    // A lookup that can never be sent (a page-supplied name longer than
    // the 65534-byte URI limit) must not record "every endpoint unreachable"
    // and freeze every other xID lookup in the process for 30 s.
    #[tokio::test]
    async fn oversized_lookup_does_not_freeze_the_endpoints() {
        let _route_guard = crate::chain_route_test_guard().await;
        let (url, seen) = recording_endpoint(
            "200 OK",
            "application/json",
            r#"{"name_record":null}"#,
        );
        let resolver = XidResolver::new(url);

        let oversized = resolver.reverse_identity_record(&"a".repeat(70_000)).await;
        assert!(oversized.is_err(), "an oversized lookup cannot succeed");
        assert!(seen.lock().unwrap().is_empty(), "nothing was sent for it");

        let probe = resolver.reverse_identity_record("epix1probe").await;
        assert!(
            probe.is_ok(),
            "a normal lookup right after the oversized one was refused: {probe:?}; requests the endpoint saw: {:?}",
            seen.lock().unwrap()
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    // The dotted-name path the xidResolve command takes (verification
    // off, as with EPIX_XID_ALLOW_INSECURE_LEGACY or before it can matter).
    #[tokio::test]
    async fn oversized_name_does_not_freeze_forward_resolves() {
        // Same lock order as the other tests: finality state, then route.
        let _finality_guard = crate::finality_state_test_guard().await;
        let _route_guard = crate::chain_route_test_guard().await;
        let _restore = VerifyRestore(crate::verify_finality_enabled());
        crate::set_verify_finality(false);
        let (url, seen) = recording_endpoint(
            "200 OK",
            "application/json",
            r#"{"name_record":null}"#,
        );
        let resolver = XidResolver::new(url);

        assert!(resolver.resolve(&"a".repeat(70_000), "epix").await.is_err());
        let probe = resolver.reverse_identity_record("epix1probe").await;
        assert!(
            probe.is_ok(),
            "a lookup right after an oversized forward resolve was refused: {probe:?}; requests the endpoint saw: {:?}",
            seen.lock().unwrap()
        );
    }

    // The non-JSON variant: an endpoint (or the proxy in front of it)
    // that ANSWERS with an HTML error page is up. It must not be recorded as
    // unreachable, or one bad lookup freezes every other one for 30 s.
    #[tokio::test]
    async fn non_json_error_page_is_not_an_outage() {
        let _route_guard = crate::chain_route_test_guard().await;
        let (url, seen) = recording_endpoint(
            "414 URI Too Long",
            "text/html",
            "<html><body>414 Request-URI Too Large</body></html>",
        );
        let resolver = XidResolver::new(url);

        assert!(resolver.reverse_identity_record("epix1first").await.is_err());
        let second = resolver.reverse_identity_record("epix1second").await;
        assert_eq!(
            seen.lock().unwrap().len(),
            2,
            "the second lookup was not sent after the endpoint answered the first with an error page: {second:?}"
        );
    }

    // Input hygiene: a page-supplied name or address must not be able
    // to steer the request to another REST path or add a query string.
    #[tokio::test]
    async fn lookup_input_cannot_reach_another_rest_path() {
        // Same lock order as the other tests: finality state, then route.
        let _finality_guard = crate::finality_state_test_guard().await;
        let _route_guard = crate::chain_route_test_guard().await;
        let _restore = VerifyRestore(crate::verify_finality_enabled());
        crate::set_verify_finality(false);
        let (url, seen) = recording_endpoint(
            "200 OK",
            "application/json",
            r#"{"name_record":null}"#,
        );
        let resolver = XidResolver::new(url);

        let mut accepted = Vec::new();
        for address in [
            "../../../cosmos/bank/v1beta1/balances/epix1victim",
            "epix1x?pagination.limit=1000000",
            "epix1x#frag",
            "epix1x%2f..",
        ] {
            if let Ok(answer) = resolver.reverse_identity_record(address).await {
                accepted.push(format!("reverse {address} -> {answer}"));
            }
        }
        for (name, tld) in [
            ("../../../cosmos/bank/v1beta1/balances/epix1victim", "epix"),
            ("alice?x=1", "epix"),
            ("alice", "epix/../../x"),
            ("", "epix"),
        ] {
            if let Ok(answer) = resolver.resolve(name, tld).await {
                accepted.push(format!("resolve {name}.{tld} -> {answer:?}"));
            }
        }
        assert!(
            accepted.is_empty() && seen.lock().unwrap().is_empty(),
            "lookups the page shaped were sent; answers {accepted:?}; requests the endpoint saw: {:?}",
            seen.lock().unwrap()
        );
    }
}
