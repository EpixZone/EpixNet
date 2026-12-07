//! The HTTP client every web-seed / `.torrent` fetch uses.
//!
//! Mirrors `epix-chain`'s pattern: a process-global SOCKS setting so fetches
//! route through the node's Tor listener (`socks5h://127.0.0.1:<port>`), and a
//! Tor-required gate so that in Tor-always mode a fetch is REFUSED until Tor is
//! up rather than leaking the node's real IP over clearnet. `socks5h` keeps DNS
//! resolution inside Tor too, so the web-seed hostname is never resolved
//! locally.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

static BT_SOCKS: RwLock<Option<String>> = RwLock::new(None);
static REQUIRE_TOR: AtomicBool = AtomicBool::new(false);
/// The Tor SOCKS listener as a bare `host:port` (no scheme) - the swarm dials
/// peers through it with a raw SOCKS5 CONNECT. Distinct from `BT_SOCKS` (a
/// reqwest proxy URL for HTTP web seeds): set whenever Tor is running, even in
/// plain `enable` mode, so peer traffic can ride Tor while DHT discovery (UDP,
/// un-tunnelable) stays on clearnet.
static PEER_SOCKS: RwLock<Option<String>> = RwLock::new(None);

/// Route all BitTorrent HTTP fetches through `socks` (e.g.
/// `socks5h://127.0.0.1:<selected-port>`), or clearnet when `None`. Set by the node as
/// its Tor state changes.
pub fn set_socks(socks: Option<String>) {
    if let Ok(mut w) = BT_SOCKS.write() {
        *w = socks.filter(|s| !s.is_empty());
    }
}

/// Set the `host:port` the swarm dials peers through (the node's Tor SOCKS
/// listener), or `None` for direct connections. Set whenever Tor is up.
pub fn set_peer_socks(host_port: Option<String>) {
    if let Ok(mut w) = PEER_SOCKS.write() {
        *w = host_port.filter(|s| !s.is_empty());
    }
}

/// The peer SOCKS `host:port`, if peer traffic should route through Tor.
pub fn peer_socks() -> Option<String> {
    PEER_SOCKS.read().ok().and_then(|s| s.clone())
}

/// Whether the DHT + peer-wire swarm may run. It needs UDP (mainline DHT), which
/// Tor cannot carry, so it is disabled in Tor-`always` mode. In `enable`/
/// `disable` mode discovery runs on clearnet (and peer data optionally over Tor
/// via [`peer_socks`]).
pub fn swarm_allowed() -> bool {
    !REQUIRE_TOR.load(Ordering::Relaxed)
}

/// In Tor-always mode a fetch before the SOCKS proxy is wired would egress over
/// clearnet and leak the IP + the web-seed host, so it is refused until Tor is
/// ready (the caller retries). A no-op otherwise.
pub fn set_require_tor(required: bool) {
    REQUIRE_TOR.store(required, Ordering::Relaxed);
}

fn socks() -> Option<String> {
    BT_SOCKS.read().ok().and_then(|s| s.clone())
}

/// Whether a fetch may egress right now.
pub fn egress_ok() -> Result<(), HttpError> {
    if REQUIRE_TOR.load(Ordering::Relaxed) && socks().is_none() {
        return Err(HttpError::TorNotReady);
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("Tor-always mode: fetch blocked until Tor is ready")]
    TorNotReady,
    #[error("http client: {0}")]
    Client(String),
    #[error("request failed: {0}")]
    Request(String),
    #[error("unexpected status {0}")]
    Status(u16),
    #[error("refused destination: only public http(s) hosts may be fetched")]
    Destination,
    #[error("response too large")]
    TooLarge,
}

/// Whether `ip` is a public unicast address. The URLs fetched here come from
/// whoever wrote the magnet link or `.torrent` (any page can hand one to the
/// node), so the node must not be steered into its own loopback services, the
/// LAN, or cloud metadata endpoints. Same rule as the community tracker check
/// in `epix-discovery`.
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
                && !(a == 198 && (b == 18 || b == 19))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            // Global unicast only. Exclude special-use, documentation, and 6to4.
            (a & 0xe000) == 0x2000
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
                && !(a == 0x3fff && (b & 0xf000) == 0)
        }
    }
}

/// Check a URL before it is fetched (and every redirect hop): an `http(s)`
/// scheme, and an IP-literal host must be public. A host NAME is checked when
/// it resolves, by [`PublicResolver`], so the address checked is the address
/// connected to.
pub fn check_url(url: &str) -> Result<reqwest::Url, HttpError> {
    let url = reqwest::Url::parse(url).map_err(|_| HttpError::Destination)?;
    check_parsed(&url)?;
    Ok(url)
}

fn check_parsed(url: &reqwest::Url) -> Result<(), HttpError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(HttpError::Destination);
    }
    // The URL parser has already normalised every IPv4 spelling (`127.1`,
    // `2130706433`, `0x7f.0.0.1`) to dotted form; IPv6 comes bracketed.
    let host = url.host_str().ok_or(HttpError::Destination)?;
    let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() else {
        return Ok(()); // a name: checked by `PublicResolver`
    };
    let port = url.port_or_known_default().unwrap_or(0);
    if public_ip(ip) || test_allowed(SocketAddr::new(ip, port)) {
        Ok(())
    } else {
        Err(HttpError::Destination)
    }
}

/// Resolves host names for the fetch client and keeps only public addresses,
/// so a name that points at loopback, the LAN or a metadata service (or is
/// re-pointed there between lookups) is never connected to.
struct PublicResolver;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(HttpError::Destination) as _);
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Read at most `limit` bytes of a response body, after discarding its first
/// `skip` bytes. Returns the bytes kept and whether the body went on past
/// them, so a source can never make the node buffer more than it asked for.
pub async fn read_window(
    mut resp: reqwest::Response,
    mut skip: u64,
    limit: usize,
) -> Result<(Vec<u8>, bool), HttpError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| HttpError::Request(e.to_string()))? {
        let mut chunk = &chunk[..];
        if skip > 0 {
            let n = skip.min(chunk.len() as u64) as usize;
            skip -= n as u64;
            chunk = &chunk[n..];
        }
        let room = limit - out.len();
        if chunk.len() > room {
            out.extend_from_slice(&chunk[..room]);
            return Ok((out, true));
        }
        out.extend_from_slice(chunk);
    }
    Ok((out, false))
}

/// Build a client honoring the current SOCKS setting. Cheap to call per fetch;
/// reqwest clients share a connection pool internally when cloned, but the
/// engine holds one and reuses it, so this is mainly for one-shot fetches
/// (a `.torrent`).
pub fn client(timeout: Duration) -> Result<reqwest::Client, HttpError> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .dns_resolver(Arc::new(PublicResolver))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                attempt.error("too many redirects")
            } else if check_parsed(attempt.url()).is_err() {
                attempt.error(HttpError::Destination)
            } else {
                attempt.follow()
            }
        }));
    if let Some(s) = socks() {
        let proxy = reqwest::Proxy::all(&s).map_err(|e| HttpError::Client(e.to_string()))?;
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(|e| HttpError::Client(e.to_string()))
}

#[cfg(test)]
static TEST_ALLOWED: std::sync::Mutex<Vec<SocketAddr>> = std::sync::Mutex::new(Vec::new());

/// Test support: let the engine tests reach the throwaway server they bind
/// on this exact loopback address.
#[cfg(test)]
pub(crate) fn allow_for_test(addr: SocketAddr) {
    TEST_ALLOWED.lock().unwrap().push(addr);
}

#[cfg(test)]
fn test_allowed(addr: SocketAddr) -> bool {
    TEST_ALLOWED.lock().unwrap().contains(&addr)
}

#[cfg(not(test))]
fn test_allowed(_addr: SocketAddr) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Public hosts stay fetchable; loopback, LAN, link-local
    /// (cloud metadata) and non-http schemes do not, in any spelling.
    #[test]
    fn check_url_allows_only_public_http_destinations() {
        for ok in ["https://webtorrent.io/torrents/x.torrent", "http://93.184.215.14/x", "http://[2606:4700::1111]/x"] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://127.0.0.1:1317/x",
            "http://127.1/x",
            "http://2130706433/x",
            "http://0x7f.0.0.1/x",
            "http://[::1]/x",
            "http://[::ffff:127.0.0.1]/x",
            "http://192.168.1.1/config.cgi",
            "http://10.0.0.1/x",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/x",
            "file:///etc/passwd",
            "ftp://93.184.215.14/x",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tor_gate_blocks_until_socks_is_set() {
        set_require_tor(true);
        set_socks(None);
        assert!(matches!(egress_ok(), Err(HttpError::TorNotReady)));
        set_socks(Some("socks5h://127.0.0.1:43111".into()));
        assert!(egress_ok().is_ok());
        // A built client with the proxy set is Ok.
        assert!(client(Duration::from_secs(5)).is_ok());
        // Reset globals so other tests aren't affected.
        set_require_tor(false);
        set_socks(None);
    }
}
