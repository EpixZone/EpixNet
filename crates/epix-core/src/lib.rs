//! `epix-core` - shared domain types and the UI-agnostic `Emitter` seam.
//!
//! This crate is intentionally free of any platform, UI, async-runtime, or
//! networking dependency. Everything above it (runtime, transports, UI shells)
//! builds on these types and the [`Emitter`] trait.

pub mod address;
pub mod attempt;
pub mod emitter;
pub mod error;
pub mod peer;
pub mod ports;
pub mod time;

pub use address::{classify_label, Address, LabelClass};
pub use attempt::{AttemptError, DeferredAttempt};
pub use emitter::{CollectingEmitter, Emitter, NoopEmitter};
pub use error::{Error, Result};
pub use peer::{
    route_all_via_overlay, self_addr_fits_link, set_route_all_via_overlay, IpType, PeerAddr,
    PeerNetwork,
};
pub use time::{now_ms, now_secs};

/// The default bootstrap announcers: Epix-protocol trackers (`host:port`) and
/// public BitTorrent trackers (announce URLs - rendezvous by `sha1(address)`
/// infohash, the free public infrastructure the Python client also used). A
/// fresh node announces to all of these, so no single machine is a point of
/// failure. Every entry was verified live in December 2026; the Beacon plugin
/// seeds its book with them, health-checks them like any other announcer,
/// prunes the ones that die, and keeps discovering fresh ones from peers - so
/// this list only has to be good enough to reach the network once.
/// (Parse coverage is tested in epix-discovery, where the Tracker type lives.)
pub const DEFAULT_TRACKERS: &[&str] = &[
    // Epix announcers (community nodes speaking the wire protocol), with
    // the transport named explicitly - a node can front its announcer over
    // tcp, onion, or i2p. Refreshed December 2026 from the announce records
    // of two long-running nodes and a fresh Tor-always node: every entry
    // below answered announces; entries with no success in hundreds of
    // attempts, and one that had gone silent on every node, were dropped.
    "tcp://74.208.249.9:48333",
    "tcp://145.223.69.23:26959",
    // Reachable over Tor / I2P only; skipped automatically while that
    // overlay is off.
    "onion://jszogollvhtyttpbcdhghuewsbojgdioixvoqphtyq5bqyvfkjx3k5qd.onion:48333",
    "onion://eoijldxrqkge5velndxphzhibmegkwcqelthuqevl3qodnfgv4fkinid.onion:26552",
    "onion://ve5xi4oastkihvn34dntqvbd55ta2dwsv5mtx7zuiqzahfjwi56shyqd.onion:26552",
    // The I2P announcers a fresh node starts with. While all of them are
    // dead, its I2P side is connected but has no announcer to report.
    "i2p://ukbfazirw4fakyohvdf27dcnci5vbkwqdukqwsxmvo6ugn45xmva.b32.i2p:48333",
    "i2p://vkbxf5k5dxoxp23x3olpvng6vxojjsqhlgh7ms6n2y5e7ppsxyra.b32.i2p:26552",
    "i2p://qdpsgacbwqrdmsqsvpbclaiutjcrkgnspzg7jziuslp2fry7z77q.b32.i2p:26552",
    "i2p://3xttv6gs7wp7g4ke2j5w6jlhe6cjiifpwg3zbkgdn74dcv7pqh3q.b32.i2p:26552",
    // Public BitTorrent trackers (hostname form - they survive IP churn).
    "udp://tracker.opentrackr.org:1337/announce",
    "udp://open.stealth.si:80/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://exodus.desync.com:6969/announce",
    "udp://open.demonii.com:1337/announce",
    "udp://tracker.dler.org:6969/announce",
    "http://tracker.opentrackr.org:1337/announce",
];
