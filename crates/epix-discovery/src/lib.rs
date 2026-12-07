//! `epix-discovery` - finding peers for a xite.
//!
//! The primary method on the live network is the **Epix tracker** (`epix://`):
//! an `announce` carried by the EDX `Announce` request. BitTorrent trackers,
//! the mainline DHT, PEX, and local discovery sit alongside it.
//!
//! [`tracker_pc`] is the announce payload (postcard); [`tracker`] is the
//! two-call challenge-sign flow over whatever link the caller injects.

#[cfg(feature = "bittorrent")]
pub mod bittorrent;
pub mod tracker;
pub mod tracker_pc;

#[cfg(feature = "bittorrent")]
pub use bittorrent::{announce_bittorrent, announce_community_tracker};

use epix_core::PeerAddr;
use sha2::{Digest, Sha256};

/// A xite's tracker hash: `sha256(address)` (matches the reference address_hash).
pub fn address_hash(address: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(address.as_bytes());
    h.finalize().into()
}

pub use tracker::{
    discover_via_epix_tracker, discover_via_epix_tracker_attempt, AnnounceParams, AnnounceSender,
    OnionSigner, ViaTor,
};
pub use tracker_pc::{AnnounceReply, AnnounceReq, AnnounceResp, PeerBuckets};

/// One announcer, whichever protocol it speaks. The announce set mixes both
/// kinds: Epix trackers (nodes speaking the wire protocol's `announce`) and
/// public BitTorrent trackers, which serve as free rendezvous infrastructure -
/// every node announcing `sha1(address)` as an infohash finds the others, the
/// way the Python client's AnnounceBitTorrent plugin did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tracker {
    /// An Epix-protocol announcer (`epix://host:port`, any peer transport).
    Epix(PeerAddr),
    /// A BitTorrent tracker announce URL (`udp://host:port/announce`,
    /// `http(s)://host/announce`).
    Bt(String),
    /// From a signed community contribution. Dial only pinned public destinations.
    CommunityBt(String),
}

fn public_tracker_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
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

impl Tracker {
    /// Parse a shared BitTorrent endpoint. Dial code separately checks the
    /// actual DNS answer and pins it for the duration of the connection.
    pub fn community_bt(raw: &str) -> Option<Self> {
        if raw.len() > 1024 || raw.chars().any(char::is_whitespace) {
            return None;
        }
        let url = url::Url::parse(raw).ok()?;
        let host = url.host_str()?.trim_matches(['[', ']']);
        if !matches!(url.scheme(), "udp" | "http" | "https")
            || url.port_or_known_default().is_none_or(|port| port == 0)
            || !url.username().is_empty() || url.password().is_some() || url.fragment().is_some()
            || host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
            || host.parse::<std::net::IpAddr>().is_ok_and(|ip| !public_tracker_ip(ip)) {
            return None;
        }
        Some(Self::CommunityBt(raw.to_owned()))
    }

    /// Parse one announcer entry. `udp://` / `http://` / `https://` URLs are
    /// BitTorrent trackers. Epix announcers name their transport explicitly -
    /// `tcp://host:port`, `onion://…`, `i2p://…` (a node can front its
    /// announcer on any of them, so the scheme says how to reach it); the
    /// legacy blanket `epix://host:port` and a bare `host:port` still parse,
    /// with the transport inferred from the host form.
    pub fn parse(s: &str) -> Option<Tracker> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        if s.starts_with("udp://") || s.starts_with("http://") || s.starts_with("https://") {
            // Minimal shape check: a host after the scheme.
            let rest = s.split_once("://").map(|(_, r)| r).unwrap_or("");
            if rest.is_empty() || rest.starts_with('/') {
                return None;
            }
            return Some(Tracker::Bt(s.to_string()));
        }
        // Transport-explicit or legacy scheme, else bare. The host form
        // itself determines the PeerAddr transport; an explicit scheme must
        // agree with it (a `tcp://x.onion:1` is a lie, not a tracker).
        let (scheme, bare) = match s.split_once("://") {
            Some((sch, rest)) if matches!(sch, "tcp" | "onion" | "i2p" | "epix") => {
                (Some(sch), rest)
            }
            Some(_) => return None,
            None => (None, s),
        };
        let addr = PeerAddr::parse(bare).ok()?;
        if let Some(scheme) = scheme {
            if scheme != "epix" && scheme != addr.scheme() {
                return None;
            }
        }
        Some(Tracker::Epix(addr))
    }
}

impl std::fmt::Display for Tracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The canonical form names the actual transport - the same key
            // the per-announcer stats use, so the two never drift apart.
            Tracker::Epix(p) => write!(f, "{}://{p}", p.scheme()),
            Tracker::Bt(url) | Tracker::CommunityBt(url) => write!(f, "{url}"),
        }
    }
}

#[cfg(test)]
mod tracker_type_tests {
    use super::Tracker;

    #[test]
    fn every_default_tracker_parses() {
        for t in epix_core::DEFAULT_TRACKERS {
            assert!(Tracker::parse(t).is_some(), "unparseable default tracker: {t}");
        }
    }

    #[test]
    fn parses_each_kind_and_roundtrips() {
        // Transport-explicit, legacy epix://, and bare all parse; the
        // canonical (Display) form always names the real transport.
        for spelled in ["tcp://1.2.3.4:15441", "epix://1.2.3.4:15441", "1.2.3.4:15441"] {
            let t = Tracker::parse(spelled).unwrap();
            assert!(matches!(t, Tracker::Epix(_)));
            assert_eq!(t.to_string(), "tcp://1.2.3.4:15441");
        }
        let onion = "onion://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:15441";
        assert_eq!(Tracker::parse(onion).unwrap().to_string(), onion);
        // An explicit transport that contradicts the host form is a lie, not
        // a tracker.
        assert!(Tracker::parse("tcp://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:15441").is_none());
        let bt = Tracker::parse("udp://tracker.opentrackr.org:1337/announce").unwrap();
        assert!(matches!(&bt, Tracker::Bt(u) if u.starts_with("udp://")));
        assert_eq!(bt.to_string(), "udp://tracker.opentrackr.org:1337/announce");
        assert!(matches!(
            Tracker::parse("https://tracker.example.org:443/announce"),
            Some(Tracker::Bt(_))
        ));
        assert!(Tracker::parse("").is_none());
        assert!(Tracker::parse("udp://").is_none());
        assert!(Tracker::parse("not a tracker").is_none());
        assert!(Tracker::parse("ftp://1.2.3.4:15441").is_none());
    }
}
