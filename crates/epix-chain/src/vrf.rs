//! `Vrf` - verifiable randomness from the Epix chain's per-block random beacon.
//!
//! Every block carries a random beacon (produced during its `EndBlock`).
//! Applications get unbiasable randomness by deriving values from a beacon plus
//! an application seed:
//!
//! ```text
//! value[i] = SHA256(beacon_hex || seed || decimal(i))
//! ```
//!
//! Because the beacon is fixed once its block is produced, the derivation is
//! deterministic and publicly checkable: nobody can pick the seed after seeing
//! the beacon, and nobody can pick the beacon after seeing the seed. Combining N
//! consecutive blocks ([`combine_beacons`]) raises the bar for manipulation to
//! "every proposer across the whole range colludes".
//!
//! With client-side finality verification on (the node's default once a pin
//! is installed), every beacon is checked against the validators' signed vote
//! extensions ([`crate::beacon_attest`]): beacon `h` must be the value more
//! than 2/3 of the pinned voting power signed in the extensions block `h + 2`
//! carries, or the command fails. Heights the chain attested before it carried
//! beacons come back with `verified: false`. [`Vrf::latest_beacon`] takes the
//! head from the CometBFT endpoint, so it also requires the signed block time
//! to be within the finality clock skew of now: an endpoint can pick among the
//! beacons of that window only. With verification off, the REST answer is
//! returned after shape checks only (docs/vrf-verification.md).
//!
//! [`derive_random`] and [`combine_beacons`] are pure and match the Python
//! implementation byte-for-byte - the encoding (the beacon **hex string** is
//! hashed as UTF-8 bytes, not decoded; the index as its decimal ASCII) is the
//! easy-to-get-wrong part, so it is pinned by known-answer tests below.

use crate::{ChainError, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

const BEACON_TTL: Duration = Duration::from_secs(300);
const LATEST_TTL: Duration = Duration::from_secs(6);

/// A block's random beacon.
#[derive(Clone, Debug)]
pub struct Beacon {
    pub height: u64,
    pub beacon: String,
    pub proposer: String,
    pub timestamp: u64,
    /// Whether validators' signed vote extensions proved `beacon`.
    pub verified: bool,
}

/// Derive `count` deterministic 32-byte hex random values from a beacon + seed.
///
/// `value[i] = SHA256(beacon_hex_utf8 || seed_utf8 || decimal(i)_utf8)`. Pure
/// and publicly verifiable - this is the primitive dapps rely on.
pub fn derive_random(beacon_hex: &str, seed: &str, count: usize) -> Vec<String> {
    (0..count)
        .map(|i| {
            let mut h = Sha256::new();
            h.update(beacon_hex.as_bytes());
            h.update(seed.as_bytes());
            h.update(i.to_string().as_bytes());
            hex::encode(h.finalize())
        })
        .collect()
}

/// Combine several block beacons into one, by hashing their hex strings in
/// order: `SHA256(beacon0_hex || beacon1_hex || …)`.
pub fn combine_beacons<S: AsRef<str>>(beacons: &[S]) -> String {
    let mut h = Sha256::new();
    for b in beacons {
        h.update(b.as_ref().as_bytes());
    }
    hex::encode(h.finalize())
}

/// Fetches (and caches) random beacons from the chain's VRF REST API.
pub struct Vrf {
    /// HTTP client + the SOCKS generation it was built for (rebuilt on change,
    /// so a direct client from before Tor came up doesn't keep sending direct).
    client: RwLock<Option<(u64, reqwest::Client)>>,
    /// Endpoint fallbacks, in preference order; requests rotate to the next
    /// on failure and remember which one answered (see
    /// [`crate::rotate_endpoints`]).
    rpc_urls: Vec<String>,
    preferred: std::sync::atomic::AtomicUsize,
    cmt_preferred: std::sync::atomic::AtomicUsize,
    beacons: RwLock<HashMap<u64, (Beacon, Instant)>>,
    latest: RwLock<Option<(Beacon, Instant)>>,
}

impl Vrf {
    pub fn new(rpc_url: impl Into<String>) -> Self {
        Self::new_multi(vec![rpc_url.into()])
    }

    /// A VRF client with endpoint fallbacks (first = most preferred).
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
            cmt_preferred: std::sync::atomic::AtomicUsize::new(0),
            beacons: RwLock::new(HashMap::new()),
            latest: RwLock::new(None),
        }
    }

    /// The HTTP client for the current SOCKS setting, rebuilding on change.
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

    /// The random beacon at `height` (immutable once produced; cached 5 min).
    pub async fn beacon(&self, height: u64) -> Result<Beacon> {
        if let Some((b, at)) = self.beacons.read().await.get(&height) {
            if at.elapsed() < BEACON_TTL {
                return Ok(b.clone());
            }
        }
        let data = self
            .get_json(&format!("/vrf/v1/beacon/{height}"))
            .await?;
        let bd = data
            .get("beacon")
            .filter(|b| !b.is_null())
            .ok_or_else(|| ChainError::NotFound(format!("beacon {height}")))?;
        // Input hygiene only: the answer must be the beacon asked for and
        // shaped like one (the chain stores SHA-256 hex). This does NOT make
        // the value verified: a hostile endpoint can still serve a
        // well-formed beacon of its choosing (docs/vrf-verification.md).
        if num_field(bd, "height") != Some(height) {
            return Err(ChainError::Malformed(format!(
                "beacon answer is not for height {height}"
            )));
        }
        let value = str_or_empty(bd, "beacon");
        if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ChainError::Malformed(format!(
                "beacon {height} is not a 32-byte hex digest"
            )));
        }
        let verified = match self.attest(height).await? {
            Some(attested) if attested.beacon == value => true,
            Some(_) => {
                return Err(ChainError::Malformed(format!(
                    "beacon {height} differs from the one the validators signed"
                )))
            }
            None => false,
        };
        let beacon = Beacon {
            height,
            beacon: value,
            proposer: str_or_empty(bd, "proposer"),
            timestamp: num_field(bd, "timestamp").unwrap_or(0),
            verified,
        };
        self.beacons
            .write()
            .await
            .insert(height, (beacon.clone(), Instant::now()));
        Ok(beacon)
    }

    /// The most recent usable beacon (cached 6s). Uses `latest height - 1`,
    /// since the current block's beacon isn't stored until its `EndBlock`.
    pub async fn latest_beacon(&self) -> Result<Beacon> {
        if let Some((b, at)) = &*self.latest.read().await {
            if at.elapsed() < LATEST_TTL {
                return Ok(b.clone());
            }
        }
        if crate::verify_finality_enabled() {
            let beacon = self.latest_attested_beacon().await?;
            *self.latest.write().await = Some((beacon.clone(), Instant::now()));
            return Ok(beacon);
        }
        let block = self
            .get_json("/cosmos/base/tendermint/v1beta1/blocks/latest")
            .await?;
        let height = block
            .get("block")
            .and_then(|b| b.get("header"))
            .and_then(|h| h.get("height"))
            .and_then(value_u64)
            .ok_or_else(|| ChainError::Malformed("no latest block height".into()))?;
        if height < 2 {
            return Err(ChainError::NotFound("no beacon produced yet".into()));
        }
        let beacon = self.beacon(height - 1).await?;
        *self.latest.write().await = Some((beacon.clone(), Instant::now()));
        Ok(beacon)
    }

    /// A combined beacon over `blocks` consecutive blocks ending at
    /// `end_height` - every proposer in the range contributes entropy.
    /// The combined beacon of `blocks` heights ending at `end_height`, and
    /// whether every one of them was verified.
    pub async fn multi_block_beacon(&self, end_height: u64, blocks: u64) -> Result<(String, bool)> {
        if !(1..=256).contains(&blocks) {
            return Err(ChainError::Malformed("blocks must be between 1 and 256".into()));
        }
        if end_height < blocks {
            return Err(ChainError::Malformed("end_height must be >= blocks".into()));
        }
        let start = end_height - blocks + 1;
        let mut hexes = Vec::with_capacity(blocks as usize);
        let mut verified = true;
        for height in start..=end_height {
            let b = self.beacon(height).await?;
            if b.beacon.is_empty() {
                return Err(ChainError::NotFound(format!("beacon {height}")));
            }
            verified &= b.verified;
            hexes.push(b.beacon);
        }
        Ok((combine_beacons(&hexes), verified))
    }

    /// GET `path` (endpoint-relative, starting with `/`) as JSON, rotating
    /// across the configured endpoints on failure.
    /// In verified mode, the beacon of `height` as the validators signed it
    /// (`Some`), or `None` when the chain did not attest beacons at that
    /// height. Fails closed on anything else. `None` without a check when
    /// verification is off.
    async fn attest(&self, height: u64) -> Result<Option<crate::beacon_attest::AttestedBeacon>> {
        if !crate::verify_finality_enabled() {
            return Ok(None);
        }
        Ok(match self.attestation(height).await? {
            crate::beacon_attest::BeaconAttestation::Attested(b) => Some(b),
            crate::beacon_attest::BeaconAttestation::NotCarried { .. } => None,
        })
    }

    /// Verify beacon `height` from the vote extensions block `height + 2`
    /// carries, against the pinned validator set.
    async fn attestation(&self, height: u64) -> Result<crate::beacon_attest::BeaconAttestation> {
        let pinned = crate::pinned_validators().ok_or_else(|| {
            ChainError::FinalityUnverified("no pinned validator set to verify the beacon".into())
        })?;
        let block_height = height
            .checked_add(2)
            .ok_or_else(|| ChainError::Malformed("height overflow".into()))?;
        let block = self
            .get_cmt_json(&format!("/block?height={block_height}"))
            .await?;
        let tx0 = block
            .pointer("/result/block/data/txs/0")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ChainError::FinalityUnverified(format!(
                    "block {block_height} is not available yet to prove beacon {height}"
                ))
            })?;
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(tx0.trim())
            .map_err(|_| ChainError::Malformed(format!("block {block_height} tx[0] is not base64")))?;
        let commit = crate::beacon_attest::parse_extended_commit(&bytes).ok_or_else(|| {
            ChainError::Malformed(format!("block {block_height} tx[0] is not vote extensions"))
        })?;
        let (skew, ws_period, min_power_bps) = crate::finality_policy();
        crate::beacon_attest::verify_beacon_attestation(
            &commit,
            height,
            &pinned,
            crate::now_unix(),
            ws_period,
            skew,
            min_power_bps,
        )
        .map_err(|e| ChainError::FinalityUnverified(format!("beacon {height}: {e}")))
    }

    /// Verified-mode latest beacon: the head comes from the CometBFT endpoint,
    /// so the signed block time must be within the clock skew of now.
    async fn latest_attested_beacon(&self) -> Result<Beacon> {
        let status = self.get_cmt_json("/status").await?;
        let head = status
            .pointer("/result/sync_info/latest_block_height")
            .and_then(value_u64)
            .ok_or_else(|| ChainError::Malformed("no latest block height".into()))?;
        if head < 3 {
            return Err(ChainError::NotFound("no beacon produced yet".into()));
        }
        let height = head - 2;
        let (skew, _, _) = crate::finality_policy();
        let signed_time = match self.attestation(height).await? {
            crate::beacon_attest::BeaconAttestation::Attested(b) => b.signed_block_time,
            crate::beacon_attest::BeaconAttestation::NotCarried { signed_block_time } => signed_block_time,
        };
        if crate::now_unix().saturating_sub(signed_time).saturating_abs() > skew {
            return Err(ChainError::FinalityUnverified(format!(
                "the latest beacon the endpoint offered (height {height}) is not recent"
            )));
        }
        self.beacon(height).await
    }

    /// GET a CometBFT RPC path, rotating across [`crate::cmt_rpc_urls`].
    async fn get_cmt_json(&self, path: &str) -> Result<Value> {
        crate::chain_egress_ok()?;
        let client = self.client().await?;
        let urls = crate::cmt_rpc_urls();
        crate::rotate_endpoints(&urls, &self.cmt_preferred, |base| {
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

    async fn get_json(&self, path: &str) -> Result<Value> {
        // Refuse to egress over clearnet before Tor is ready in Always mode.
        // Local policy, not an endpoint fault: checked once, outside rotation.
        crate::chain_egress_ok()?;
        let client = self.client().await?;
        crate::rotate_endpoints(&self.rpc_urls, &self.preferred, |base| {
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

fn str_or_empty(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn num_field(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(value_u64)
}

/// A u64 the chain may encode as a JSON number or a string.
fn value_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Known answers computed from the Python VrfPlugin (`_derive_random_values`
    // and the multi-block SHA256), pinning byte-exact compatibility.
    #[test]
    fn derive_random_matches_python() {
        let vals = derive_random("abc123def456", "my-raffle-2026", 3);
        assert_eq!(
            vals,
            vec![
                "10940abe465529ed407372f606de7c703764ae2d530cad5143f4a923ce806980",
                "46498e3d688923ad3a308c9d32b8a63c16b4665d6b2ae1b22623ec22935b9c27",
                "6dd2f3919179d69eb448119eb33b6ca8ef43aa78010c119fe6df1a5a1856bb72",
            ]
        );
    }

    #[test]
    fn combine_beacons_matches_python() {
        assert_eq!(
            combine_beacons(&["aa11", "bb22", "cc33"]),
            "378d594d7bb48098fcf2c87a56e85e5f9f5b3b91b39e6898c1bbfff2b041a40d"
        );
    }

    /// A chain REST endpoint stand-in that answers one request with `body`.
    fn endpoint(body: String) -> String {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&chunk[..read]),
                }
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        });
        url
    }

    // Input hygiene: an answer that is not the beacon the node
    // asked for, or is not a beacon at all, must be refused rather than
    // handed to a xite as randomness.
    #[tokio::test]
    async fn beacon_answer_must_match_the_request() {
        let _route_guard = crate::chain_route_test_guard().await;
        let genuine = "5d0a6b1c2e3f405162738495a6b7c8d9eaf0b1c2d3e4f5061728394a5b6c7d8e";
        let refused = [
            // A different height than the one requested.
            format!(r#"{{"beacon":{{"height":"7","beacon":"{genuine}","proposer":"x","timestamp":"1"}}}}"#),
            // Not a 32-byte hex digest.
            r#"{"beacon":{"height":"424242","beacon":"deadbeef","proposer":"x","timestamp":"1"}}"#.to_string(),
            // No beacon value at all: derived randomness would be a function of the seed alone.
            r#"{"beacon":{}}"#.to_string(),
            // No height, so nothing binds the value to the requested block.
            format!(r#"{{"beacon":{{"beacon":"{genuine}","proposer":"x","timestamp":"1"}}}}"#),
        ];
        let mut accepted = Vec::new();
        for body in refused {
            let vrf = Vrf::new(endpoint(body.clone()));
            if let Ok(beacon) = vrf.beacon(424242).await {
                accepted.push(format!("{body} -> {beacon:?}"));
            }
        }
        assert!(
            accepted.is_empty(),
            "answers accepted as beacon 424242:\n{}",
            accepted.join("\n")
        );

        // The well-formed answer the chain really gives still works.
        let vrf = Vrf::new(endpoint(format!(
            r#"{{"beacon":{{"height":"424242","beacon":"{genuine}","proposer":"epixvalcons1x","timestamp":"1700000000"}}}}"#
        )));
        let beacon = vrf.beacon(424242).await.unwrap();
        assert_eq!(beacon.height, 424242);
        assert_eq!(beacon.beacon, genuine);
        assert_eq!(beacon.proposer, "epixvalcons1x");
        assert_eq!(beacon.timestamp, 1_700_000_000);
    }
}
