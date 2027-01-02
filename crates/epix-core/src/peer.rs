//! Transport-agnostic peer addressing across TCP, Tor, and Reticulum mesh.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

#[cfg(test)]
#[path = "peer_session_tests.rs"]
mod session_tests;

/// Public unicast destinations for web requests and community trackers.
/// Check the numeric address that will be dialed, including DNS answers.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            (1..224).contains(&a)
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(
                    (a, b, c),
                    (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
                )
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            // Exclude special-use, documentation, 6to4 and IPv4-mapped addresses.
            (a & 0xe000) == 0x2000
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
                && !(a == 0x3fff && (b & 0xf000) == 0)
        }
    }
}

/// The peer-address category, matching EpixNet's `helper.getIpType` and the
/// PEX buckets (`ipv4`/`ipv6`/`onion`/`i2p`). Reticulum peers are `rns`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpType {
    Ipv4,
    Ipv6,
    Onion,
    /// I2P destination (`<b32>.b32.i2p`). Carried in PEX as the 32-byte
    /// destination hash so peers gossip I2P addresses like onion ones.
    I2p,
    Rns,
}

impl IpType {
    /// The PEX field name a peer of this type is packed into
    /// (`peers`/`peers_ipv6`/`peers_onion`/`peers_i2p`), or None for types PEX
    /// doesn't carry.
    pub fn pex_field(self) -> Option<&'static str> {
        match self {
            IpType::Ipv4 => Some("peers"),
            IpType::Ipv6 => Some("peers_ipv6"),
            IpType::Onion => Some("peers_onion"),
            IpType::I2p => Some("peers_i2p"),
            IpType::Rns => Some("peers_rns"),
        }
    }
}

/// Whether ALL peer traffic rides an overlay (Tor-always mode): Ip peers are
/// then dialed through exit circuits and need overlay-sized timeouts, not
/// clearnet ones. The node sets this at boot before restoring any Xites.
static ROUTE_ALL_VIA_OVERLAY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Declare that every peer dial is overlay-routed (Tor-always), so
/// [`PeerAddr::connect_timeout`]/[`PeerAddr::file_timeout`] use the overlay
/// budget even for Ip peers.
pub fn set_route_all_via_overlay(on: bool) {
    ROUTE_ALL_VIA_OVERLAY.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// See [`set_route_all_via_overlay`].
pub fn route_all_via_overlay() -> bool {
    ROUTE_ALL_VIA_OVERLAY.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether our own address `own` may be offered over a link to `peer`.
/// A self-address is only ever claimed where it adds no
/// linkage: an onion peer learns our onion, an i2p peer our i2p destination,
/// a mesh peer our rns hash, and a clearnet peer, which sees our real IP
/// anyway, only our clearnet address. In Tor-always mode a clearnet peer sees
/// a Tor exit as our source, so the onion is the only address offered there.
/// The rule `epix_protocol::advert` documents for the Hello, applied
/// everywhere the node advertises itself (Hello, PEX, update pushes,
/// tracker lists, DHT claims).
pub fn self_addr_fits_link(own: &PeerAddr, peer: &PeerAddr) -> bool {
    let clearnet = |t: IpType| matches!(t, IpType::Ipv4 | IpType::Ipv6);
    let (own_type, peer_type) = (own.ip_type(), peer.ip_type());
    if clearnet(peer_type) {
        if route_all_via_overlay() {
            own_type == IpType::Onion
        } else {
            clearnet(own_type)
        }
    } else {
        own_type == peer_type
    }
}

/// The transport whose outbound Xite slots a peer uses. PEX continues
/// to distinguish address types even when they share the same transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerNetwork {
    Tor,
    I2p,
    Direct,
    Rns,
}

impl PeerNetwork {
    pub const ALL: [Self; 4] = [Self::Tor, Self::I2p, Self::Direct, Self::Rns];
}

/// A peer endpoint. The `Rns` variant is what makes mesh a first-class
/// transport: trackers/PEX can carry Reticulum destination hashes alongside
/// IP and onion endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PeerAddr {
    /// Clearnet IPv4/IPv6.
    Ip(SocketAddr),
    /// Tor onion service (`<host>.onion:<port>`), host without the `.onion`.
    Onion { host: String, port: u16 },
    /// I2P destination: the `.b32.i2p` host (without the suffix) and the
    /// vestigial port from the `epix://` URL (I2P streams are addressed by
    /// destination, not port, so it round-trips but isn't dialed on).
    I2p { dest: String, port: u16 },
    /// Reticulum 16-byte destination hash.
    Rns([u8; 16]),
    /// A process-local handle to an authenticated, accepted EDX connection.
    /// It is never an address another node can dial or advertise.
    #[serde(skip)]
    Session { id: [u8; 32], network: IpType },
}

impl PeerAddr {
    /// IP dials through Tor exits share the onion allowance. An accepted
    /// session keeps the network it arrived on when used in reverse.
    pub fn peer_network(&self) -> PeerNetwork {
        self.network_for_routing(route_all_via_overlay())
    }

    fn network_for_routing(&self, private: bool) -> PeerNetwork {
        match self.ip_type() {
            IpType::Onion => PeerNetwork::Tor,
            IpType::I2p => PeerNetwork::I2p,
            IpType::Rns => PeerNetwork::Rns,
            IpType::Ipv4 | IpType::Ipv6 if private && !self.is_session() => PeerNetwork::Tor,
            IpType::Ipv4 | IpType::Ipv6 => PeerNetwork::Direct,
        }
    }

    pub fn scheme(&self) -> &'static str {
        match self {
            PeerAddr::Ip(_) => "tcp",
            PeerAddr::Onion { .. } => "onion",
            PeerAddr::I2p { .. } => "i2p",
            PeerAddr::Rns(_) => "rns",
            PeerAddr::Session { network, .. } => match network {
                IpType::Ipv4 | IpType::Ipv6 => "tcp",
                IpType::Onion => "onion",
                IpType::I2p => "i2p",
                IpType::Rns => "rns",
            },
        }
    }

    /// Whether this peer rides a slow overlay network (Tor onion, I2P, or the
    /// Reticulum mesh) rather than a direct clearnet TCP socket. Overlay dials
    /// and transfers need far more generous timeouts: a Tor circuit + onion
    /// rendezvous alone can take tens of seconds, and multi-hop bandwidth is a
    /// fraction of clearnet. Note this is about the ADDRESS type; in Tor-always
    /// mode even Ip peers ride Tor - see [`set_route_all_via_overlay`].
    pub fn is_overlay(&self) -> bool {
        matches!(
            self,
            PeerAddr::Onion { .. } | PeerAddr::I2p { .. } | PeerAddr::Rns(_)
                | PeerAddr::Session { network: IpType::Onion | IpType::I2p | IpType::Rns, .. }
        )
    }

    pub fn is_session(&self) -> bool {
        matches!(self, PeerAddr::Session { .. })
    }

    /// Whether this address is a complete, dialable shape - not one of the
    /// placeholder forms an inbound connection carries before the handshake
    /// fills it in (empty onion host, empty i2p destination, port-0 onion, or
    /// the all-zero rns sentinel an inbound mesh link is served under - its
    /// link id is not a dialable destination hash). Placeholders must never
    /// enter a peer registry: they can't be dialed, they don't round-trip
    /// `to_string()`/`parse()`, and they waste selection slots. Ip addresses
    /// count even at port 0 (`is_connectable` handles selection), but not at
    /// port 1: that is a "Tor mode, no clearnet port"
    /// tracker placeholder, still echoed around by old swarms - never a real
    /// listener, so registering it burns a dial timeout every selection pass.
    pub fn is_wellformed(&self) -> bool {
        match self {
            PeerAddr::Ip(sa) => sa.port() != 1,
            PeerAddr::Onion { host, port } => !host.is_empty() && *port != 0,
            PeerAddr::I2p { dest, .. } => !dest.is_empty(),
            PeerAddr::Rns(hash) => *hash != [0u8; 16],
            PeerAddr::Session { id, .. } => *id != [0; 32],
        }
    }

    /// Deadline for dialing this peer and completing the handshake (plus a
    /// small request, e.g. a PEX exchange or a content.json fetch): 15s for a
    /// direct clearnet socket (an unreachable peer must not hang its caller;
    /// the OS TCP timeout is ~75s), 45s for an overlay peer - building a Tor
    /// circuit and finishing an onion rendezvous routinely takes 20-40s, so
    /// clearnet-sized bounds cut off reachable overlay peers mid-handshake.
    /// Every per-peer dial xite shares this so no path is overlay-blind.
    /// In Tor-always mode ([`set_route_all_via_overlay`]) an Ip peer is dialed
    /// through an exit circuit, so it gets the overlay budget too - the
    /// clearnet 15s cut off every tracker dial and blacked out discovery.
    pub fn connect_timeout(&self) -> std::time::Duration {
        if self.is_overlay() || route_all_via_overlay() {
            std::time::Duration::from_secs(45)
        } else {
            std::time::Duration::from_secs(15)
        }
    }

    /// Deadline for one file transfer from this peer: 60s clearnet (a peer
    /// that stalls mid-transfer gets requeued quickly), 180s overlay -
    /// multi-hop circuits move data at a fraction of clearnet bandwidth, so a
    /// file that lands in seconds directly can take a minute-plus over Tor.
    /// Ip peers get the overlay budget in Tor-always mode for the same reason
    /// as [`Self::connect_timeout`].
    pub fn file_timeout(&self) -> std::time::Duration {
        if self.is_overlay() || route_all_via_overlay() {
            std::time::Duration::from_secs(180)
        } else {
            std::time::Duration::from_secs(60)
        }
    }

    /// The I2P destination host (`<b32>.i2p`) yosemite's SAM connect expects,
    /// or None for non-I2P peers.
    pub fn i2p_dest(&self) -> Option<String> {
        match self {
            PeerAddr::I2p { dest, .. } => Some(format!("{dest}.i2p")),
            _ => None,
        }
    }

    /// Parse `ip:port`, `<host>.onion:port`, `<b32>.i2p:port`, or `rns:<32-hex>`.
    pub fn parse(s: &str) -> Result<Self> {
        if let Some(hash_hex) = s.strip_prefix("rns:") {
            let bytes = hex::decode(hash_hex).map_err(|_| Error::InvalidPeer(s.into()))?;
            let arr: [u8; 16] = bytes.try_into().map_err(|_| Error::InvalidPeer(s.into()))?;
            return Ok(PeerAddr::Rns(arr));
        }
        // I2P: a `.b32.i2p` (or bare `.i2p`) host, port optional. An empty
        // host (".i2p", ".onion:0") is junk - a node whose overlay address
        // wasn't up yet advertised a blank - and must not become a peer.
        if let Some(host) = s.strip_suffix(".i2p") {
            if host.is_empty() {
                return Err(Error::InvalidPeer(s.into()));
            }
            return Ok(PeerAddr::I2p { dest: host.to_string(), port: 0 });
        }
        if let Some((host, port)) = s.rsplit_once(':') {
            if let Some(onion_host) = host.strip_suffix(".onion") {
                let port: u16 = port.parse().map_err(|_| Error::InvalidPeer(s.into()))?;
                if onion_host.is_empty() {
                    return Err(Error::InvalidPeer(s.into()));
                }
                return Ok(PeerAddr::Onion { host: onion_host.to_string(), port });
            }
            if let Some(dest) = host.strip_suffix(".i2p") {
                let port: u16 = port.parse().map_err(|_| Error::InvalidPeer(s.into()))?;
                if dest.is_empty() {
                    return Err(Error::InvalidPeer(s.into()));
                }
                return Ok(PeerAddr::I2p { dest: dest.to_string(), port });
            }
        }
        s.parse::<SocketAddr>()
            .map(PeerAddr::Ip)
            .map_err(|_| Error::InvalidPeer(s.into()))
    }

    /// This peer's address category.
    pub fn ip_type(&self) -> IpType {
        match self {
            PeerAddr::Ip(SocketAddr::V4(_)) => IpType::Ipv4,
            PeerAddr::Ip(SocketAddr::V6(_)) => IpType::Ipv6,
            PeerAddr::Onion { .. } => IpType::Onion,
            PeerAddr::I2p { .. } => IpType::I2p,
            PeerAddr::Rns(_) => IpType::Rns,
            PeerAddr::Session { network, .. } => *network,
        }
    }

    /// True for IPs that are not globally routable: loopback, RFC1918,
    /// link-local (v4 and v6), CGNAT 100.64/10 (carrier NAT, Tailscale)
    /// and v6 ULA. EpixNet skips these in PEX with `allow_private=False`,
    /// and under Tor-always they class as direct paths (an exit cannot
    /// reach any of them, so such a dial never rides the exit).
    pub fn is_private(&self) -> bool {
        match self {
            PeerAddr::Ip(addr) => match addr.ip() {
                IpAddr::V4(ip) => {
                    ip.is_private()
                        || ip.is_loopback()
                        || ip.is_link_local()
                        // 100.64.0.0/10 (RFC 6598 shared address space).
                        || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 0x40)
                }
                IpAddr::V6(ip) => {
                    ip.is_loopback()
                        // fc00::/7 (unique local).
                        || (ip.segments()[0] & 0xfe00) == 0xfc00
                        // fe80::/10 (link-local).
                        || (ip.segments()[0] & 0xffc0) == 0xfe80
                }
            },
            PeerAddr::Session { .. } => true,
            _ => false,
        }
    }

    /// Pack to EpixNet's compact wire form: 6 bytes (ipv4) / 18 (ipv6) / onion
    /// b32-decoded host + 2 / i2p 32-byte destination hash + 2, all with a
    /// little-endian port / rns 16-byte destination hash (no port - Reticulum
    /// destinations aren't port-addressed).
    pub fn pack(&self) -> Option<Vec<u8>> {
        match self {
            PeerAddr::Ip(SocketAddr::V4(a)) => {
                let mut out = a.ip().octets().to_vec();
                out.extend_from_slice(&a.port().to_le_bytes());
                Some(out)
            }
            PeerAddr::Ip(SocketAddr::V6(a)) => {
                let mut out = a.ip().octets().to_vec();
                out.extend_from_slice(&a.port().to_le_bytes());
                Some(out)
            }
            PeerAddr::Onion { host, port } => {
                let raw = data_encoding::BASE32_NOPAD
                    .decode(host.to_uppercase().as_bytes())
                    .ok()?;
                let mut out = raw;
                out.extend_from_slice(&port.to_le_bytes());
                Some(out)
            }
            PeerAddr::I2p { dest, port } => {
                // The `.b32.i2p` short address is base32(sha256(destination)).
                // Pack the 32-byte hash (the b32 label, sans `.b32`) + LE port.
                let b32 = dest.strip_suffix(".b32").unwrap_or(dest);
                let raw = data_encoding::BASE32_NOPAD.decode(b32.to_uppercase().as_bytes()).ok()?;
                if raw.len() != 32 {
                    return None; // only the compact b32 form is PEX-packable
                }
                let mut out = raw;
                out.extend_from_slice(&port.to_le_bytes());
                Some(out)
            }
            PeerAddr::Rns(hash) => Some(hash.to_vec()),
            PeerAddr::Session { .. } => None,
        }
    }

    /// Unpack a compact ipv4 (6) or ipv6 (18) address (little-endian port).
    pub fn unpack_ip(packed: &[u8]) -> Option<Self> {
        match packed.len() {
            6 => {
                let ip = Ipv4Addr::new(packed[0], packed[1], packed[2], packed[3]);
                let port = u16::from_le_bytes([packed[4], packed[5]]);
                Some(PeerAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))))
            }
            18 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packed[0..16]);
                let port = u16::from_le_bytes([packed[16], packed[17]]);
                Some(PeerAddr::Ip(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    0,
                    0,
                ))))
            }
            _ => None,
        }
    }

    /// Unpack a compact onion address (b32 host + little-endian port).
    pub fn unpack_onion(packed: &[u8]) -> Option<Self> {
        if packed.len() < 3 {
            return None;
        }
        let (host_bytes, port_bytes) = packed.split_at(packed.len() - 2);
        let host = data_encoding::BASE32_NOPAD.encode(host_bytes).to_lowercase();
        let port = u16::from_le_bytes([port_bytes[0], port_bytes[1]]);
        Some(PeerAddr::Onion { host, port })
    }

    /// Unpack a Reticulum destination hash (16 raw bytes).
    pub fn unpack_rns(packed: &[u8]) -> Option<Self> {
        if packed.len() != 16 {
            return None;
        }
        let mut hash = [0u8; 16];
        hash.copy_from_slice(packed);
        Some(PeerAddr::Rns(hash))
    }

    /// Unpack a compact i2p address (32-byte destination hash + little-endian
    /// port) into a `.b32.i2p` peer.
    pub fn unpack_i2p(packed: &[u8]) -> Option<Self> {
        if packed.len() != 34 {
            return None;
        }
        let (hash, port_bytes) = packed.split_at(32);
        let b32 = data_encoding::BASE32_NOPAD.encode(hash).to_lowercase();
        let port = u16::from_le_bytes([port_bytes[0], port_bytes[1]]);
        Some(PeerAddr::I2p { dest: format!("{b32}.b32"), port })
    }
}

impl std::fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerAddr::Ip(a) => write!(f, "{a}"),
            PeerAddr::Onion { host, port } => write!(f, "{host}.onion:{port}"),
            PeerAddr::I2p { dest, port } => write!(f, "{dest}.i2p:{port}"),
            PeerAddr::Rns(h) => write!(f, "rns:{}", hex::encode(h)),
            PeerAddr::Session { id, .. } => write!(f, "session:{}", hex::encode(id)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_roundtrip_each_transport() {
        for (s, scheme) in [
            ("127.0.0.1:20790", "tcp"),
            ("[::1]:8080", "tcp"),
            ("abcdefghij234567.onion:43110", "onion"),
            ("ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.i2p:15441", "i2p"),
            ("rns:0123456789abcdef0123456789abcdef", "rns"),
        ] {
            let p = PeerAddr::parse(s).unwrap_or_else(|_| panic!("parse {s}"));
            assert_eq!(p.scheme(), scheme);
            assert_eq!(PeerAddr::parse(&p.to_string()).unwrap(), p, "roundtrip {s}");
        }
    }

    #[test]
    fn xite_network_follows_the_route_and_preserves_session_provenance() {
        for addr in ["192.0.2.1:26552", "[2001:db8::1]:26552"] {
            let peer = PeerAddr::parse(addr).unwrap();
            assert_eq!(peer.network_for_routing(true), PeerNetwork::Tor);
            assert_eq!(peer.network_for_routing(false), PeerNetwork::Direct);
        }
        for (network, expected) in [
            (IpType::Onion, PeerNetwork::Tor),
            (IpType::I2p, PeerNetwork::I2p),
            (IpType::Ipv4, PeerNetwork::Direct),
            (IpType::Ipv6, PeerNetwork::Direct),
            (IpType::Rns, PeerNetwork::Rns),
        ] {
            let peer = PeerAddr::Session { id: [7; 32], network };
            assert_eq!(peer.network_for_routing(true), expected);
            assert_eq!(peer.network_for_routing(false), expected);
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(PeerAddr::parse("nonsense").is_err());
        assert!(PeerAddr::parse("rns:xyz").is_err());
        assert!(PeerAddr::parse("1.2.3.4:99999").is_err());
        // Empty overlay hosts (a node advertising before its address was up)
        // must not become peers.
        assert!(PeerAddr::parse(".onion:0").is_err());
        assert!(PeerAddr::parse(".onion:26552").is_err());
        assert!(PeerAddr::parse(".i2p").is_err());
        assert!(PeerAddr::parse(".i2p:26552").is_err());
    }

    #[test]
    fn wellformed_rejects_inbound_placeholders() {
        // The placeholder shapes inbound overlay connections carry before the
        // handshake fills them in must never enter a peer registry.
        assert!(!PeerAddr::Onion { host: String::new(), port: 0 }.is_wellformed());
        assert!(!PeerAddr::Onion { host: "abcdefghij234567".into(), port: 0 }.is_wellformed());
        assert!(!PeerAddr::I2p { dest: String::new(), port: 0 }.is_wellformed());
        // The all-zero rns sentinel an inbound mesh link is served under (its
        // link id is not a dialable destination hash) is rejected.
        assert!(!PeerAddr::Rns([0u8; 16]).is_wellformed());
        // Port 1 is the legacy "Tor mode, no clearnet port" tracker
        // placeholder - never a real listener.
        assert!(!PeerAddr::parse("1.2.3.4:1").unwrap().is_wellformed());
        // Complete addresses pass, including port-0 Ip (selection filters it)
        // and portless-by-design rns.
        assert!(PeerAddr::parse("1.2.3.4:0").unwrap().is_wellformed());
        assert!(PeerAddr::parse("abcdefghij234567.onion:43110").unwrap().is_wellformed());
        assert!(PeerAddr::parse(
            "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.i2p:15441"
        )
        .unwrap()
        .is_wellformed());
        assert!(PeerAddr::parse("rns:0123456789abcdef0123456789abcdef").unwrap().is_wellformed());
    }

    #[test]
    fn overlay_peers_get_the_longer_timeouts() {
        // Every dial xite shares these bounds; an overlay peer (Tor/I2P/mesh)
        // must get the generous ones or it is cut off mid-handshake.
        let clearnet = PeerAddr::parse("1.2.3.4:20790").unwrap();
        assert!(!clearnet.is_overlay());
        assert_eq!(clearnet.connect_timeout().as_secs(), 15);
        assert_eq!(clearnet.file_timeout().as_secs(), 60);

        for s in [
            "abcdefghij234567.onion:43110",
            "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.i2p:15441",
            "rns:0123456789abcdef0123456789abcdef",
        ] {
            let p = PeerAddr::parse(s).unwrap();
            assert!(p.is_overlay(), "{s}");
            assert_eq!(p.connect_timeout().as_secs(), 45, "{s}");
            assert_eq!(p.file_timeout().as_secs(), 180, "{s}");
        }
    }

    #[test]
    fn packs_and_unpacks_ipv4_ipv6_onion() {
        // ipv4: 6 bytes, little-endian port.
        let p = PeerAddr::parse("127.0.0.1:11111").unwrap();
        let packed = p.pack().unwrap();
        assert_eq!(packed.len(), 6);
        assert_eq!(&packed[4..], &11111u16.to_le_bytes());
        assert_eq!(PeerAddr::unpack_ip(&packed).unwrap(), p);

        // ipv6: 18 bytes.
        let p = PeerAddr::parse("[::1]:8080").unwrap();
        let packed = p.pack().unwrap();
        assert_eq!(packed.len(), 18);
        assert_eq!(PeerAddr::unpack_ip(&packed).unwrap(), p);

        // onion: b32 host + 2, roundtrips.
        let p = PeerAddr::parse("abcdefghij234567.onion:43110").unwrap();
        let packed = p.pack().unwrap();
        assert_eq!(PeerAddr::unpack_onion(&packed).unwrap(), p);

        // i2p: 32-byte destination hash + 2, roundtrips to the canonical
        // `.b32.i2p` form. This b32 is base32(sha256(dest)) of a real
        // destination, so it decodes to exactly 32 bytes.
        let p = PeerAddr::I2p {
            dest: "narvewf7cmhowltv4vybkf4y4zgt63xxf2kbiantnzrb3slglw2q.b32".into(),
            port: 15441,
        };
        let packed = p.pack().unwrap();
        assert_eq!(packed.len(), 34);
        assert_eq!(&packed[32..], &15441u16.to_le_bytes());
        assert_eq!(PeerAddr::unpack_i2p(&packed).unwrap(), p);

        // Rns packs as the 16 raw destination-hash bytes (no port).
        let p = PeerAddr::parse("rns:0123456789abcdef0123456789abcdef").unwrap();
        let packed = p.pack().unwrap();
        assert_eq!(packed.len(), 16);
        assert_eq!(PeerAddr::unpack_rns(&packed).unwrap(), p);
    }

    #[test]
    fn ip_type_and_private() {
        assert_eq!(PeerAddr::parse("8.8.8.8:1").unwrap().ip_type(), IpType::Ipv4);
        assert_eq!(PeerAddr::parse("[2001:db8::1]:1").unwrap().ip_type(), IpType::Ipv6);
        assert_eq!(PeerAddr::parse("aaa.onion:1").unwrap().ip_type(), IpType::Onion);
        assert!(PeerAddr::parse("127.0.0.1:1").unwrap().is_private());
        assert!(PeerAddr::parse("192.168.1.5:1").unwrap().is_private());
        assert!(!PeerAddr::parse("8.8.8.8:1").unwrap().is_private());
        // CGNAT shared space (Tailscale-style addresses): 100.64/10 only.
        assert!(PeerAddr::parse("100.64.0.1:1").unwrap().is_private());
        assert!(PeerAddr::parse("100.127.255.254:1").unwrap().is_private());
        assert!(!PeerAddr::parse("100.63.0.1:1").unwrap().is_private());
        assert!(!PeerAddr::parse("100.128.0.1:1").unwrap().is_private());
        // v6 link-local and ULA; global v6 stays public.
        assert!(PeerAddr::parse("[fe80::1]:1").unwrap().is_private());
        assert!(PeerAddr::parse("[fd00::1]:1").unwrap().is_private());
        assert!(!PeerAddr::parse("[2001:db8::1]:1").unwrap().is_private());
    }
}
