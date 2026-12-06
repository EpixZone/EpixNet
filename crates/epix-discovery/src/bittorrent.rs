//! AnnounceBitTorrent - announce a xite to HTTP(S) BitTorrent trackers and read
//! the peers they report (compact format). The `info_hash` is `sha1(address)`,
//! matching how EpixNet maps a xite onto the BitTorrent DHT/tracker space.

use super::public_tracker_ip;
use epix_core::PeerAddr;
use sha1::{Digest, Sha1};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Announce `address` to a BitTorrent tracker and return the peers it reports.
/// Dispatches by URL scheme: `udp://` uses the BEP-15 UDP protocol, otherwise
/// HTTP(S). `Err` when the tracker could not be reached or answered garbage -
/// a reachable tracker that knows no peers is `Ok(empty)`, so the caller can
/// tell "alive but lonely" from "dead" and back off only the latter.
pub async fn announce_bittorrent(
    tracker_url: &str,
    address: &str,
    my_port: u16,
) -> Result<Vec<PeerAddr>, String> {
    if tracker_url.starts_with("udp://") {
        return announce_bittorrent_udp(tracker_url, address, my_port).await;
    }
    announce_bittorrent_http(tracker_url, address, my_port).await
}

/// Plain tracker announces resolve and dial from the real IP. In Tor-always
/// mode the node's configured route policy forbids that for the whole run,
/// whatever the live Tor status reads (Bootstrapping, Recovering, Failed).
fn direct_route_allowed() -> Result<(), String> {
    if epix_core::route_all_via_overlay() {
        Err("BitTorrent trackers require a direct route".to_owned())
    } else {
        Ok(())
    }
}

/// Community lists are user-authored. Resolve once for each announce and dial only
/// a public answer. The HTTP client retains the hostname for Host and TLS SNI.
pub async fn announce_community_tracker(
    raw: &str,
    address: &str,
    port: u16,
) -> Result<Vec<PeerAddr>, String> {
    announce_community_with_policy(raw, address, port, epix_core::route_all_via_overlay).await
}

async fn announce_community_with_policy(
    raw: &str,
    address: &str,
    port: u16,
    overlay_only: impl Fn() -> bool,
) -> Result<Vec<PeerAddr>, String> {
    // The UI's Tor status can be Bootstrapping or Recovering. Direct
    // tracker DNS and sockets must obey the node's configured route policy
    // throughout those transitions.
    let allow_direct = || {
        if overlay_only() {
            Err("community trackers require a direct route".to_owned())
        } else {
            Ok(())
        }
    };
    tokio::time::timeout(HTTP_ANNOUNCE_TIMEOUT, async {
        allow_direct()?;
        let url = reqwest::Url::parse(raw).map_err(|_| "invalid tracker URL")?;
        if !matches!(url.scheme(), "http" | "https" | "udp")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err("unsupported community tracker URL".into());
        }
        let host = url
            .host_str()
            .ok_or("missing tracker host")?
            .trim_matches(['[', ']']);
        let destination_port = url
            .port_or_known_default()
            .filter(|port| *port != 0)
            .ok_or("missing tracker port")?;
        let target = tokio::net::lookup_host((host, destination_port))
            .await
            .map_err(|_| "tracker lookup failed")?
            .find(|addr| public_tracker_ip(addr.ip()))
            .ok_or("no public tracker address")?;
        let peers = if url.scheme() == "udp" {
            let bind = if target.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let sock = tokio::net::UdpSocket::bind(bind)
                .await
                .map_err(|e| e.to_string())?;
            allow_direct()?;
            sock.connect(target).await.map_err(|e| e.to_string())?;
            udp_announce(sock, address, port).await?
        } else {
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .resolve(host, target)
                .timeout(HTTP_ANNOUNCE_TIMEOUT)
                .build()
                .map_err(|e| e.to_string())?;
            allow_direct()?;
            http_announce(&client, url.as_str(), address, port, Some(128 * 1024)).await?
        };
        Ok(peers
            .into_iter()
            .filter(|peer| matches!(peer, PeerAddr::Ip(addr) if public_tracker_ip(addr.ip())))
            .collect())
    })
    .await
    .map_err(|_| "community tracker timed out".to_string())?
}

/// The whole-request budget for one HTTP(S) tracker announce. Without it a
/// tracker that accepts the connection and stalls holds the announce until
/// the caller's outer timeout.
const HTTP_ANNOUNCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Announce `address` to an HTTP(S) tracker (`http(s)://host/announce`) and
/// return the peers it reports.
pub async fn announce_bittorrent_http(
    tracker_url: &str,
    address: &str,
    my_port: u16,
) -> Result<Vec<PeerAddr>, String> {
    direct_route_allowed()?;
    let client = reqwest::Client::builder()
        .timeout(HTTP_ANNOUNCE_TIMEOUT)
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    http_announce(&client, tracker_url, address, my_port, None).await
}

async fn http_announce(
    client: &reqwest::Client,
    tracker_url: &str,
    address: &str,
    my_port: u16,
    max_response: Option<usize>,
) -> Result<Vec<PeerAddr>, String> {
    let info_hash: [u8; 20] = Sha1::digest(address.as_bytes()).into();
    let peer_id = b"-EPX0001-aaaaaaaaaaaa";
    let url = format!(
        "{}?info_hash={}&peer_id={}&port={}&uploaded=0&downloaded=0&left=431&compact=1&event=started&numwant=30",
        tracker_url.trim_end_matches('/'),
        percent_encode(&info_hash),
        percent_encode(&peer_id[..20]),
        my_port,
    );
    let mut resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("announce failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("announce failed: HTTP {}", resp.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("announce body: {e}"))?
    {
        if max_response.is_some_and(|limit| chunk.len() > limit.saturating_sub(body.len())) {
            return Err("tracker reply too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    // A bencoded dict without `peers` is either a tracker failure message or
    // not a tracker at all - not a "zero peers" answer.
    if find_subslice(&body, b"5:peers").is_none() {
        return Err("announce reply carried no peer list".into());
    }
    Ok(parse_compact_peers(&extract_bstring(&body, "peers")))
}

// ---- UDP tracker protocol (BEP 15) -----------------------------------------

const UDP_PROTOCOL_ID: u64 = 0x41727101980;
const ACTION_CONNECT: u32 = 0;
const ACTION_ANNOUNCE: u32 = 1;
/// A fixed transaction id: each announce uses its own socket, so it only has to
/// be echoed back for us to match the response.
const TXN_ID: u32 = 0x4550_4958; // "EPIX"

/// Announce over a `udp://host:port` tracker (BEP 15): connect handshake, then
/// announce, returning the compact peers.
pub async fn announce_bittorrent_udp(
    tracker_url: &str,
    address: &str,
    my_port: u16,
) -> Result<Vec<PeerAddr>, String> {
    use tokio::net::UdpSocket;

    let host_port = tracker_url
        .trim_start_matches("udp://")
        .split('/')
        .next()
        .unwrap_or("");
    if host_port.is_empty() {
        return Err("no host in tracker url".into());
    }
    direct_route_allowed()?;
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("bind: {e}"))?;
    sock.connect(host_port)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    udp_announce(sock, address, my_port).await
}

async fn udp_announce(
    sock: tokio::net::UdpSocket,
    address: &str,
    my_port: u16,
) -> Result<Vec<PeerAddr>, String> {
    use tokio::time::{timeout, Duration};
    let info_hash: [u8; 20] = Sha1::digest(address.as_bytes()).into();
    let peer_id = b"-EPX0001-aaaaaaaaaaaa";
    let wait = Duration::from_secs(5);

    // Connect handshake -> connection_id.
    sock.send(&build_connect_request())
        .await
        .map_err(|e| format!("send: {e}"))?;
    let mut buf = [0u8; 2048];
    let n = match timeout(wait, sock.recv(&mut buf)).await {
        Ok(res) => res.map_err(|e| format!("recv: {e}"))?,
        Err(_) => return Err("connect timed out".into()),
    };
    let Some(connection_id) = parse_connect_response(&buf[..n]) else {
        return Err("bad connect response".into());
    };

    // Announce -> peers. A valid response with zero peers is still Ok: the
    // tracker answered, it just knows nobody (yet).
    let req = build_announce_request(connection_id, &info_hash, &peer_id[..20], my_port);
    sock.send(&req).await.map_err(|e| format!("send: {e}"))?;
    let n = match timeout(wait, sock.recv(&mut buf)).await {
        Ok(res) => res.map_err(|e| format!("recv: {e}"))?,
        Err(_) => return Err("announce timed out".into()),
    };
    let ipv6 = sock.peer_addr().map_err(|e| e.to_string())?.is_ipv6();
    parse_announce_response(&buf[..n], ipv6).ok_or_else(|| "bad announce response".into())
}

/// 16-byte connect request: protocol id, action=connect, transaction id.
fn build_connect_request() -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&UDP_PROTOCOL_ID.to_be_bytes());
    out[8..12].copy_from_slice(&ACTION_CONNECT.to_be_bytes());
    out[12..16].copy_from_slice(&TXN_ID.to_be_bytes());
    out
}

/// Parse a connect response, returning the `connection_id` if the action and
/// transaction id match.
fn parse_connect_response(buf: &[u8]) -> Option<u64> {
    if buf.len() < 16 {
        return None;
    }
    let action = u32::from_be_bytes(buf[0..4].try_into().ok()?);
    let txn = u32::from_be_bytes(buf[4..8].try_into().ok()?);
    if action != ACTION_CONNECT || txn != TXN_ID {
        return None;
    }
    Some(u64::from_be_bytes(buf[8..16].try_into().ok()?))
}

/// 98-byte announce request.
fn build_announce_request(
    connection_id: u64,
    info_hash: &[u8],
    peer_id: &[u8],
    port: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(98);
    out.extend_from_slice(&connection_id.to_be_bytes());
    out.extend_from_slice(&ACTION_ANNOUNCE.to_be_bytes());
    out.extend_from_slice(&TXN_ID.to_be_bytes());
    out.extend_from_slice(&info_hash[..20]);
    out.extend_from_slice(&peer_id[..20]);
    out.extend_from_slice(&0u64.to_be_bytes()); // downloaded
    out.extend_from_slice(&431u64.to_be_bytes()); // left
    out.extend_from_slice(&0u64.to_be_bytes()); // uploaded
    out.extend_from_slice(&2u32.to_be_bytes()); // event = started
    out.extend_from_slice(&0u32.to_be_bytes()); // ip (0 = use source)
    out.extend_from_slice(&0u32.to_be_bytes()); // key
    out.extend_from_slice(&30i32.to_be_bytes()); // num_want
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// Parse an announce response: skip the 20-byte header (action, txn, interval,
/// leechers, seeders) and read the trailing compact peer list. `None` when the
/// datagram is not our announce's answer at all - distinct from a well-formed
/// answer naming zero peers.
fn parse_announce_response(buf: &[u8], ipv6: bool) -> Option<Vec<PeerAddr>> {
    if buf.len() < 20 {
        return None;
    }
    let action = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let txn = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if action != ACTION_ANNOUNCE || txn != TXN_ID {
        return None;
    }
    if !ipv6 {
        return Some(parse_compact_peers(&buf[20..]));
    }
    // BEP 15 encodes each peer in the address family used by the socket.
    let data = &buf[20..];
    if data.len() % 18 != 0 {
        return None;
    }
    Some(
        data.chunks_exact(18)
            .filter_map(|peer| {
                let address = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&peer[..16]).ok()?);
                let port = u16::from_be_bytes([peer[16], peer[17]]);
                (port != 0).then(|| PeerAddr::Ip(SocketAddr::new(address.into(), port)))
            })
            .collect(),
    )
}

/// Percent-encode raw bytes for a URL query value (BitTorrent `info_hash` style).
fn percent_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Compact peers: 6 bytes each - 4-byte IPv4 + 2-byte big-endian port.
fn parse_compact_peers(data: &[u8]) -> Vec<PeerAddr> {
    data.chunks_exact(6)
        .filter_map(|c| {
            let port = u16::from_be_bytes([c[4], c[5]]);
            if port == 0 {
                return None;
            }
            let ip = Ipv4Addr::new(c[0], c[1], c[2], c[3]);
            Some(PeerAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        })
        .collect()
}

/// Read a bencoded byte-string value for `key` from a tracker response body.
fn extract_bstring(body: &[u8], key: &str) -> Vec<u8> {
    let needle = format!("{}:{}", key.len(), key);
    let Some(pos) = find_subslice(body, needle.as_bytes()) else {
        return Vec::new();
    };
    let mut i = pos + needle.len();
    let mut len = 0usize;
    while i < body.len() && body[i].is_ascii_digit() {
        let Some(next) = len
            .checked_mul(10)
            .and_then(|v| v.checked_add((body[i] - b'0') as usize))
        else {
            return Vec::new();
        };
        len = next;
        i += 1;
    }
    if i >= body.len() || body[i] != b':' {
        return Vec::new();
    }
    i += 1;
    body.get(i..)
        .and_then(|rest| rest.get(..len))
        .map(|s| s.to_vec())
        .unwrap_or_default()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn community_announce_refuses_overlay_only_before_lookup_and_before_dial() {
        let reason = "community trackers require a direct route";
        let blocked = announce_community_with_policy("invalid", "test", 0, || true).await;
        assert_eq!(blocked.unwrap_err(), reason);
        // A numeric public literal needs no DNS. Changing the policy on
        // the next check must refuse both transports without dialing it.
        for scheme in ["https", "udp"] {
            let url = format!("{scheme}://1.1.1.1:443/announce");
            let checks = std::sync::atomic::AtomicUsize::new(0);
            let result = announce_community_with_policy(&url, "test", 0, || {
                checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) != 0
            })
            .await;
            assert_eq!(result.unwrap_err(), reason);
        }
    }

    /// The community path that peer-gossiped
    /// tracker hostnames are routed to re-checks the DNS answer, so a hostname
    /// that resolves to loopback is never dialed.
    #[tokio::test]
    async fn community_path_refuses_hostname_resolving_to_loopback() {
        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://ip6-localhost:{port}/announce");
        assert!(crate::Tracker::community_bt(&url).is_some());
        let result = announce_community_with_policy(&url, "test", 1, || false).await;
        assert!(result.is_err(), "{result:?}");
        let accepted =
            tokio::time::timeout(std::time::Duration::from_millis(500), listener.accept()).await;
        assert!(accepted.is_err(), "the loopback listener was dialed");
    }

    #[test]
    fn community_destinations_are_public_unicast() {
        for address in [
            "127.0.0.1",
            "10.0.12.8",
            "224.0.0.1",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "fd00::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "ff02::1",
        ] {
            assert!(!public_tracker_ip(address.parse().unwrap()), "{address}");
        }
        for address in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public_tracker_ip(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn parses_compact_peers_from_a_bencode_response() {
        // d ... 5:peers 12:<two 6-byte peers> e
        let mut body = b"d8:completei1e5:peers12:".to_vec();
        body.extend_from_slice(&[1, 2, 3, 4, 0x3c, 0x41]); // 1.2.3.4:15425
        body.extend_from_slice(&[10, 0, 0, 1, 0x1a, 0xe1]); // 10.0.0.1:6881
        body.extend_from_slice(b"e");

        let peers = parse_compact_peers(&extract_bstring(&body, "peers"));
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].to_string(), "1.2.3.4:15425");
        assert_eq!(peers[1].to_string(), "10.0.0.1:6881");
    }

    #[test]
    fn info_hash_style_percent_encoding() {
        assert_eq!(percent_encode(&[0x12, 0xAB, b'a', b'-']), "%12%ABa-");
    }

    #[test]
    fn udp_connect_request_and_response_roundtrip() {
        let req = build_connect_request();
        assert_eq!(
            u64::from_be_bytes(req[0..8].try_into().unwrap()),
            UDP_PROTOCOL_ID
        );
        assert_eq!(
            u32::from_be_bytes(req[8..12].try_into().unwrap()),
            ACTION_CONNECT
        );

        // A well-formed connect response yields the connection id.
        let mut resp = Vec::new();
        resp.extend_from_slice(&ACTION_CONNECT.to_be_bytes());
        resp.extend_from_slice(&TXN_ID.to_be_bytes());
        resp.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        assert_eq!(parse_connect_response(&resp), Some(0x1122_3344_5566_7788));

        // Wrong transaction id is rejected.
        let mut bad = resp.clone();
        bad[4] ^= 0xFF;
        assert_eq!(parse_connect_response(&bad), None);
    }

    #[test]
    fn udp_announce_request_shape_and_response_peers() {
        let info_hash = [7u8; 20];
        let peer_id = b"-EPX0001-aaaaaaaaaaaa";
        let req = build_announce_request(0xABCD, &info_hash, &peer_id[..20], 26552);
        assert_eq!(req.len(), 98);
        assert_eq!(u64::from_be_bytes(req[0..8].try_into().unwrap()), 0xABCD);
        assert_eq!(
            u32::from_be_bytes(req[8..12].try_into().unwrap()),
            ACTION_ANNOUNCE
        );
        assert_eq!(u16::from_be_bytes(req[96..98].try_into().unwrap()), 26552);

        // Announce response: 20-byte header then two compact peers.
        let mut resp = Vec::new();
        resp.extend_from_slice(&ACTION_ANNOUNCE.to_be_bytes());
        resp.extend_from_slice(&TXN_ID.to_be_bytes());
        resp.extend_from_slice(&900u32.to_be_bytes()); // interval
        resp.extend_from_slice(&1u32.to_be_bytes()); // leechers
        resp.extend_from_slice(&2u32.to_be_bytes()); // seeders
        resp.extend_from_slice(&[1, 2, 3, 4, 0x3c, 0x41]); // 1.2.3.4:15425
        resp.extend_from_slice(&[10, 0, 0, 1, 0x1a, 0xe1]); // 10.0.0.1:6881
        let peers = parse_announce_response(&resp, false).unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].to_string(), "1.2.3.4:15425");

        let mut ipv6 = resp[..20].to_vec();
        let endpoint: SocketAddr = "[2606:4700:4700::1111]:6881".parse().unwrap();
        if let IpAddr::V6(ip) = endpoint.ip() {
            ipv6.extend_from_slice(&ip.octets());
        }
        ipv6.extend_from_slice(&endpoint.port().to_be_bytes());
        assert_eq!(
            parse_announce_response(&ipv6, true),
            Some(vec![PeerAddr::Ip(endpoint)])
        );
        assert_eq!(parse_announce_response(&ipv6[..ipv6.len() - 1], true), None);
        assert!(
            extract_bstring(b"5:peers99999999999999999999999999999999999:", "peers").is_empty()
        );

        // A valid response naming zero peers is an answer, not a failure.
        assert_eq!(
            parse_announce_response(&resp[..20], false),
            Some(Vec::new())
        );

        // A response for a different action is no answer at all.
        let mut wrong = resp.clone();
        wrong[3] = 9;
        assert_eq!(parse_announce_response(&wrong, false), None);
    }
}
