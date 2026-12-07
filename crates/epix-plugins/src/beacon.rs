//! Beacon - announcer discovery. Keeps the node's announcer (tracker) set
//! alive without anyone shipping a list: the book starts from the built-in
//! bootstrap defaults ([`epix_core::DEFAULT_TRACKERS`]), peers exchange their
//! working announcers over the EDX `GetTrackers` request (EpixNet's
//! AnnounceShare), Beacon remembers them in `trackers.json` at the data root -
//! the same file and schema the Python client uses, so an upgrade carries the
//! list over (legacy `epix://` keys are re-spelled to the transport-explicit
//! form on load) - health-checks them against announce results, prunes the
//! dead, and folds the live set into every announce pass.
//!
//! A community can still publish a curated list on a xite (the old Syncronite
//! bootstrap): point the `trackers_xite` config at
//! `<address>/<inner_path>` (e.g.
//! `epix1syncas…/cache/1/Syncronite.html`) and Beacon keeps that xite synced
//! and folds its list in each cycle. Optional - peer exchange is the default.
//!
//! And when this node OWNS that xite (its private key is stored), Beacon
//! maintains the published list itself: every [`PUBLISH_INTERVAL`] it writes
//! the currently-working announcers to the configured file (as JSON grouped
//! by kind: `{"updated": …, "epix": ["tcp://…", "onion://…"],
//! "bittorrent": ["udp://…"]}`), signs, and publishes - the job the old
//! Syncronite setup did with a python script on a cron, now built in.
//! Consuming accepts that JSON, a flat `{"trackers": […]}`/bare array, and
//! the legacy line format.

use epix_core::PeerAddr;
use epix_plugin::Plugin;
use epix_discovery::Tracker;
use epix_ui::AppState;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

/// Discovery cadence (EpixNet's AnnounceShare discovers every 5 minutes).
const REFRESH: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// How often an owned tracker-list xite is re-published (when changed). The
/// old Syncronite cron ran its updater hourly.
const PUBLISH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// Stop asking peers for more once this many announcers work
/// (EpixNet's `--working-shared-trackers-limit`).
const WORKING_LIMIT: usize = 5;
/// How many peers to ask per discovery pass.
const DISCOVER_PEERS: usize = 5;
/// Total time one discovery pass may spend asking peers, well inside
/// [`REFRESH`] so the rest of the cycle (the announce set, the i2p gating,
/// the book) is never delayed past the next tick.
const DISCOVER_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);
/// Longest announcer entry accepted from anywhere (peer gossip, a published
/// list, the book on disk). The longest real one is a v3 onion at 75 chars.
/// Peer-gossiped entries are otherwise unbounded, and they end up in our own
/// single-frame `GetTrackers` reply.
const MAX_ENTRY_LEN: usize = 128;
/// Most announcers the book remembers. Peers can gossip endlessly; without a
/// cap the book (and every announce pass over it) grows without bound.
const BOOK_CAP: usize = 200;
/// An entry that sat in the book this long without ever being judged (its
/// overlay gated the whole time, so no announce reached it) is dropped -
/// previously a tor/i2p-gated entry kept `time_success: 0` forever, never
/// judged, never pruned.
const UNJUDGED_MAX_AGE: i64 = 7 * 24 * 3600;

pub struct BeaconPlugin;

impl Plugin for BeaconPlugin {
    fn name(&self) -> &str {
        "Beacon"
    }

    fn start(&self, state: &Arc<AppState>) {
        let state = state.clone();
        tokio::spawn(async move {
            let Some(path) = state.data_root_path().map(|r| r.join("trackers.json")) else {
                return; // in-memory node: nothing to persist or announce for
            };
            let mut book = TrackerBook::load(&path);
            // Seed the book with the bootstrap defaults so they are
            // health-tracked (and pruned/revived) like every discovered
            // announcer. found() keeps existing entries' stats and stores
            // the canonical form (transport-explicit for Epix announcers,
            // BitTorrent URLs as-is).
            for t in epix_core::DEFAULT_TRACKERS {
                if let Some(tracker) = Tracker::parse(t) {
                    book.found(&tracker.to_string());
                }
            }
            let mut last_publish = std::time::Instant::now() - PUBLISH_INTERVAL;
            loop {
                if state.plugin_enabled("Beacon").await {
                    run_cycle(&state, &mut book, &path).await;
                    if last_publish.elapsed() >= PUBLISH_INTERVAL
                        && publish_owned_list(&state, &mut book).await
                    {
                        last_publish = std::time::Instant::now();
                    }
                } else {
                    state.set_extra_trackers(Vec::new()).await;
                    state.set_gossip_trackers(Vec::new()).await;
                }
                tokio::time::sleep(REFRESH).await;
            }
        });
    }
}

/// One Beacon pass: fold announce results into the book, register our own
/// announcer address, discover more announcers from peers when short, fold in
/// the optional xite list, prune, and hand the live set to the announcer and
/// the working set to the gossip reply.
async fn run_cycle(state: &Arc<AppState>, book: &mut TrackerBook, path: &PathBuf) {
    book.absorb_stats(&state.announcer_stats().await);

    // Self-registration: when this node IS a dialable tracker (tracker
    // enabled, open port or overlay service), its own address goes in the
    // book as `my: true` - the way the Python client registered itself after
    // a successful port check - so peers learn peer-tracker addresses
    // first-hand instead of only second-hand.
    let my: Vec<String> =
        state.own_tracker_addresses().await.iter().map(|t| t.to_string()).collect();
    book.set_my(&my);
    book.prune();

    if book.working().len() < WORKING_LIMIT {
        discover_from_peers(state, book).await;
    }

    // Re-resolve the configured community source on each pass.
    let mut sources = Vec::new();
    match state.config_get("trackers_file").await {
        Some(Value::String(paths)) => sources.extend(paths.lines().map(|s| s.trim().to_owned())),
        Some(Value::Array(paths)) => sources.extend(paths.iter().filter_map(Value::as_str).map(|s| s.trim().to_owned())),
        _ => {}
    }
    if let Some(spec) = state
        .config_get("trackers_xite")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
        .filter(|s| !s.trim().is_empty())
    {
        if user_source(spec.trim()).is_some() {
            sources.push(spec.trim().to_owned());
        } else if !reserved_user_source(spec.trim()) {
            for tracker in load_xite_list(state, spec.trim()).await {
                book.found(&tracker.to_string());
            }
        }
    }

    // I2P trackers (`.b32.i2p`) are only reachable when I2P is enabled; drop
    // them from the announce set otherwise so they don't pile up as failures.
    let i2p_enabled = state
        .config_get("i2p")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
        .map(|m| m != "disable" && !m.is_empty())
        .unwrap_or(false);
    let mut live: Vec<Tracker> = book
        .addresses()
        .into_iter()
        .filter(|t| i2p_enabled || !matches!(t, Tracker::Epix(PeerAddr::I2p { .. })))
        .collect();
    // Keep this snapshot out of the persistent gossip book. Switching the
    // selected user (or clearing the setting) drops the old contribution.
    let mut checked = std::collections::HashSet::new();
    for (address, trusted) in sources.iter().filter_map(|spec| user_source(spec)) {
        if checked.insert((address, trusted)) {
            for tracker in load_user_list(state, address, trusted).await {
                if !live.iter().any(|known| known.to_string() == tracker.to_string()) {
                    live.push(tracker);
                }
            }
        }
    }
    let prev = state.extra_trackers().await;
    if live != prev {
        state
            .log("INFO", format!("Beacon: {} announcer(s) live ({} working)", live.len(), book.working().len()))
            .await;
    }
    state.set_extra_trackers(live).await;
    // Peers asking for our trackers get the verified-working subset only -
    // gossiping the whole book (dead entries included) is how every node's
    // trackers.json used to fill with garbage.
    state
        .set_gossip_trackers(book.working().iter().filter_map(|w| parse_tracker_line(w)).collect())
        .await;
    book.save(path);
}

/// Ask a few connected/known peers for their working announcers - one new
/// entry accepted per peer, like EpixNet, so a single peer can't flood the
/// book.
async fn discover_from_peers(state: &Arc<AppState>, book: &mut TrackerBook) {
    let mut peers: Vec<PeerAddr> = Vec::new();
    for address in state.xite_addresses().await {
        for p in state.connectable_peers(&address, 3).await {
            if !peers.contains(&p) {
                peers.push(p);
            }
        }
        if peers.len() >= DISCOVER_PEERS {
            break;
        }
    }
    // The EDX call bounds its own dial (45s on an overlay) and request (30s),
    // but five of those in sequence outlast REFRESH, so the pass gets a
    // deadline of its own. It is spent, not divided: a warm overlay dial still
    // gets the time it needs, a stalled one just costs the peers behind it.
    let started = std::time::Instant::now();
    for peer in peers.into_iter().take(DISCOVER_PEERS) {
        let Some(left) = DISCOVER_BUDGET.checked_sub(started.elapsed()) else { break };
        let Ok(Some(Ok(list))) = tokio::time::timeout(left, state.edx_get_trackers(peer)).await
        else {
            continue;
        };
        for entry in list {
            if parse_tracker_line(&entry).is_some() && book.found(&entry) {
                break; // one new announcer per peer per pass
            }
        }
    }
}

/// Maintain the tracker list this node publishes: when `trackers_xite` names
/// a xite whose private key we hold, write the currently-working announcers
/// to the configured file, sign, and publish - the old Syncronite cron job,
/// built in. Returns true when the preconditions held (configured + owned +
/// something to publish), so the caller only re-runs it each
/// [`PUBLISH_INTERVAL`]; the write/sign/publish is skipped when the list is
/// unchanged.
async fn publish_owned_list(state: &Arc<AppState>, book: &mut TrackerBook) -> bool {
    let Some(spec) = state
        .config_get("trackers_xite")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
        .filter(|s| !s.trim().is_empty())
    else {
        return false;
    };
    // A dynamic user source is read-only, including on the owner's node.
    if reserved_user_source(spec.trim()) {
        return false;
    }
    let Some((address, inner_path)) = spec.trim().split_once('/') else { return false };
    // Consume-only unless this node holds the xite's signing key.
    let Some(key) = state.xite_privatekey(address).await else { return false };

    let (epix, bt) = canonical_groups(&book.working());
    if epix.is_empty() && bt.is_empty() {
        // Nothing verified this hour: keep the last published list rather
        // than wiping it (a restart or offline stretch shouldn't empty the
        // community's bootstrap).
        return false;
    }
    // Compare entries, not bytes: the JSON body carries an `updated` stamp
    // that must not force an hourly re-sign of an unchanged list.
    let flat: Vec<String> = epix.iter().chain(bt.iter()).cloned().collect();
    let current = state.read_file(address, inner_path).await;
    if current.as_deref().map(list_entries) == Some(flat.clone()) {
        // Up to date - re-checked next interval. Logged (at most hourly) so
        // an operator can see the maintenance ran.
        state
            .log(
                "INFO",
                format!(
                    "Beacon: published list at {spec} is up to date ({} announcer(s))",
                    flat.len()
                ),
            )
            .await;
        return true;
    }
    let body = render_list(&epix, &bt);
    if let Err(e) = state.write_file(address, inner_path, body.as_bytes()).await {
        state.log("WARNING", format!("Beacon: could not write {spec}: {e}")).await;
        return true;
    }
    if let Err(e) = state.sign_xite(address, &key).await {
        state.log("WARNING", format!("Beacon: could not sign {address}: {e}")).await;
        return true;
    }
    // Best-effort: the beacon re-broadcasts hourly, so one batch is enough -
    // an exhaustive walk would block this loop for minutes on a junk-heavy
    // registry for no benefit.
    let peers = state.publish(address, "content.json", None, false).await.unwrap_or(0);
    state
        .log(
            "INFO",
            format!(
                "Beacon: published {} working announcer(s) to {spec} ({peers} peer(s) notified)",
                flat.len()
            ),
        )
        .await;
    true
}

fn reserved_user_source(spec: &str) -> bool {
    spec.contains(['{', '}'])
        || spec.split_once('/').is_some_and(|(_, path)| path.starts_with("data/users/") && path.ends_with("/trackers.txt"))
}

/// A logical path in the synced xite store. No host filesystem expansion.
fn user_source(spec: &str) -> Option<(&str, Option<&str>)> {
    let spec = spec.strip_prefix("{data_dir}/").unwrap_or(spec);
    let (address, rest) = spec.split_once("/data/users/")?;
    let user = rest.strip_suffix("/trackers.txt")?;
    if !epix_crypt::is_valid_address(address) {
        return None;
    }
    if user == "{newest_dir}" {
        return Some((address, None));
    }
    let (name, tld) = user.split_once('.')?;
    (tld.eq_ignore_ascii_case("epix") && (1..=63).contains(&name.len())
        && !name.starts_with('-') && !name.ends_with('-')
        && name.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'-'))
        .then_some((address, Some(user)))
}

async fn load_user_list(state: &Arc<AppState>, address: &str, trusted: Option<&str>) -> Vec<Tracker> {
    if !state.has_xite(address).await {
        state.ensure_xite(address).await;
    }
    // Use the node's bounded sync coordinator. The next pass sees new
    // contributions even if no peer pushed an announcement to this reader.
    state.request_xite_update(address).await;
    state.user_tracker_list(address, trusted, |bytes| {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut trackers = Vec::new();
        for line in text.lines().map(str::trim) {
            if let Some(tracker) = Tracker::community_bt(line) {
                if !trackers.contains(&tracker) {
                    trackers.push(tracker);
                }
                if trackers.len() == BOOK_CAP {
                    break;
                }
            }
        }
        (!trackers.is_empty()).then_some(trackers)
    }).await.unwrap_or_default()
}

/// Read + parse a tracker list published on a xite (`<address>/<inner_path>`),
/// cloning the xite on demand the first time so the list keeps syncing.
async fn load_xite_list(state: &Arc<AppState>, spec: &str) -> Vec<Tracker> {
    let Some((address, inner_path)) = spec.split_once('/') else { return Vec::new() };
    if !state.has_xite(address).await {
        state.ensure_xite(address).await;
    }
    let Some(bytes) = state.read_file(address, inner_path).await else { return Vec::new() };
    let mut out = Vec::new();
    for entry in list_entries(&bytes) {
        if let Some(addr) = parse_tracker_line(&entry) {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// The raw entries of a published tracker list, whichever format it is in: a
/// JSON document (the grouped `{"epix": […], "bittorrent": […]}` shape, a
/// flat `{"trackers": […]}`, or a bare array) or the classic line-per-entry
/// text (Syncronite.html).
fn list_entries(bytes: &[u8]) -> Vec<String> {
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        let mut out: Vec<String> = Vec::new();
        for key in ["epix", "bittorrent", "trackers"] {
            if let Some(arr) = v.get(key).and_then(|t| t.as_array()) {
                out.extend(arr.iter().filter_map(|e| e.as_str().map(str::to_string)));
            }
        }
        if !out.is_empty() {
            return out;
        }
        if let Some(arr) = v.as_array() {
            return arr.iter().filter_map(|e| e.as_str().map(str::to_string)).collect();
        }
    }
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Canonicalize + group a working set for publishing: entries parse through
/// [`Tracker`] (so legacy `epix://` book keys come out transport-explicit),
/// split into Epix announcers and BitTorrent trackers, each group deduplicated
/// and sorted the old updater's way (short first, then alphabetical).
fn canonical_groups(working: &[String]) -> (Vec<String>, Vec<String>) {
    let mut epix: Vec<String> = Vec::new();
    let mut bt: Vec<String> = Vec::new();
    for w in working {
        match parse_tracker_line(w) {
            Some(t @ Tracker::Epix(_)) => {
                let s = t.to_string();
                if !epix.contains(&s) {
                    epix.push(s);
                }
            }
            Some(t @ (Tracker::Bt(_) | Tracker::CommunityBt(_))) => {
                let s = t.to_string();
                if !bt.contains(&s) {
                    bt.push(s);
                }
            }
            None => {}
        }
    }
    let ord = |a: &String, b: &String| a.len().cmp(&b.len()).then(a.cmp(b));
    epix.sort_by(ord);
    bt.sort_by(ord);
    (epix, bt)
}

/// Render the published list: a JSON document with an `updated` stamp and the
/// entries grouped by kind - the type is part of the document, not inferred
/// from schemes. The automated publisher is new to the Rust network, so there
/// is exactly one output format (the legacy line format is still ACCEPTED
/// when consuming, for lists like the old Syncronite.html).
fn render_list(epix: &[String], bt: &[String]) -> String {
    let doc = json!({ "updated": now_secs(), "epix": epix, "bittorrent": bt });
    serde_json::to_string_pretty(&doc).unwrap_or_default() + "\n"
}

/// Parse one announcer line into a [`Tracker`]: an Epix announcer
/// (transport-explicit `tcp://`/`onion://`/`i2p://`, legacy `epix://`, or a
/// bare `host:port`), or a BitTorrent tracker URL (`udp://`, `http(s)://` -
/// the old Syncronite lists are mostly these). Tolerates published quirks:
/// unbracketed IPv6 hosts and stray spaces.
fn parse_tracker_line(line: &str) -> Option<Tracker> {
    let s = line.trim();
    if s.len() > MAX_ENTRY_LEN {
        return None;
    }
    if s.starts_with("udp://") || s.starts_with("http://") || s.starts_with("https://") {
        // The built-in defaults are this build's own list. Every other URL in
        // the book came from a peer (GetTrackers) or a published list, so it
        // is dialed only through the pinned community path: no loopback or
        // private host, the DNS answer checked on each announce, no
        // redirects, a bounded reply.
        if epix_core::DEFAULT_TRACKERS.contains(&s) {
            return Tracker::parse(s);
        }
        return Tracker::community_bt(s);
    }
    // Split a declared Epix-side scheme off before host parsing, so the
    // quirk handling below applies to every spelling alike.
    let (scheme, rest) = match s.split_once("://") {
        Some((sch, rest)) if matches!(sch, "tcp" | "onion" | "i2p" | "epix") => (Some(sch), rest),
        Some(_) => return None,
        None => (None, s),
    };
    let rest = rest.replace(' ', "");
    if rest.is_empty() {
        return None;
    }
    // i2p is kept (parsed into PeerAddr::I2p); whether it's announced to is
    // gated on the I2P config at announce-set build time (run_cycle).
    let addr = parse_announcer_addr(&rest)?;
    // A declared transport must agree with what the host form actually is.
    if let Some(sch) = scheme {
        if sch != "epix" && sch != addr.scheme() {
            return None;
        }
    }
    // Skip addresses that can't serve as anyone's announcer: mesh overlays we
    // have no transport for (a node only reaches Yggdrasil or Lokinet if it
    // runs that daemon, which we don't) and non-routable ranges (loopback,
    // RFC1918, CGNAT, link-local - the old community list accumulated
    // exactly this junk). Including them would just pile up as permanent
    // announce failures on the dashboard. i2p is skipped above for the same
    // reason. Public IPv4/IPv6 and Tor onion are kept - those we can reach.
    if is_unreachable(&addr) {
        return None;
    }
    Some(Tracker::Epix(addr))
}

/// Parse the host part of an Epix announcer entry (the scheme already split
/// off) into a [`PeerAddr`], tolerating a published quirk: a bare IPv6 host
/// written without brackets.
fn parse_announcer_addr(rest: &str) -> Option<PeerAddr> {
    if let Ok(addr) = PeerAddr::parse(rest) {
        return Some(addr);
    }
    // A bare IPv6 host: the last colon separates the port; bracket the rest.
    let (host, port) = rest.rsplit_once(':')?;
    if host.contains(':') && !host.starts_with('[') {
        PeerAddr::parse(&format!("[{host}]:{port}")).ok()
    } else {
        None
    }
}

/// True for an IP no one can dial as a shared announcer: a mesh overlay we
/// don't run - Yggdrasil (`0200::/7`) or the Lokinet/ULA range (`fc00::/7`) -
/// or a non-routable range (loopback, unspecified, RFC1918 private, CGNAT
/// `100.64/10`, link-local, IETF-reserved `192.0.0/24`, documentation,
/// broadcast).
fn is_unreachable(addr: &PeerAddr) -> bool {
    use std::net::SocketAddr;
    match addr {
        PeerAddr::Ip(SocketAddr::V4(a)) => {
            let ip = a.ip();
            let o = ip.octets();
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF 192.0.0.0/24
        }
        PeerAddr::Ip(SocketAddr::V6(a)) => {
            let ip = a.ip();
            let first = ip.segments()[0];
            ip.is_loopback()
                || ip.is_unspecified()
                || (first & 0xfe00) == 0x0200 // Yggdrasil 0200::/7
                || (first & 0xfe00) == 0xfc00 // ULA fc00::/7 (incl. Lokinet fd00::/8)
                || (first & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
        _ => false,
    }
}

/// The persistent announcer book: EpixNet AnnounceShare's `trackers.json`
/// (`{"shared": {"epix://host:port": {time_added, time_success, num_error,
/// …}}}`), read and written in place so a Python install's book carries over.
pub struct TrackerBook {
    content: Value,
    /// Announce-stats counters already folded in (`num_request`,
    /// `num_success`), so each cycle only judges the announces made since the
    /// last one.
    seen: std::collections::HashMap<String, (i64, i64)>,
}

impl TrackerBook {
    pub fn load(path: &PathBuf) -> Self {
        let content = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .filter(|v| v.is_object())
            .unwrap_or_else(|| json!({}));
        let mut book = Self { content, seen: Default::default() };
        // Canonicalize keys carried over from older books (a Python upgrade
        // wrote `epix://host:port`): re-key to the transport-explicit form,
        // keeping the existing stats. Duplicates collapse to one entry.
        let legacy: Vec<String> = book
            .shared()
            .keys()
            .filter(|k| {
                parse_tracker_line(k).map(|t| t.to_string() != **k).unwrap_or(false)
            })
            .cloned()
            .collect();
        for old in legacy {
            let Some(stats) = book.shared().remove(&old) else { continue };
            let Some(tracker) = parse_tracker_line(&old) else { continue };
            book.shared().entry(tracker.to_string()).or_insert(stats);
        }
        // Unparseable keys (junk a peer once gossiped, or an entry kind we no
        // longer accept) can never be announced to or judged - carrying them
        // just re-saves and re-gossips them forever.
        let junk: Vec<String> = book
            .shared()
            .keys()
            .filter(|k| parse_tracker_line(k).is_none())
            .cloned()
            .collect();
        for k in junk {
            book.shared().remove(&k);
        }
        book
    }

    pub fn save(&self, path: &PathBuf) {
        if let Ok(bytes) = serde_json::to_vec_pretty(&self.content) {
            let _ = std::fs::write(path, bytes);
        }
    }

    fn shared(&mut self) -> &mut serde_json::Map<String, Value> {
        let obj = self.content.as_object_mut().expect("book is an object");
        obj.entry("shared").or_insert_with(|| json!({}));
        obj.get_mut("shared").and_then(|v| v.as_object_mut()).expect("shared is an object")
    }

    /// Record an announcer. The stored key is the canonical form
    /// (transport-explicit for Epix announcers, the URL for BitTorrent), so
    /// one tracker cannot appear under two spellings. True if new.
    pub fn found(&mut self, address: &str) -> bool {
        let Some(tracker) = parse_tracker_line(address) else {
            return false;
        };
        let key = tracker.to_string();
        let now = now_secs();
        let shared = self.shared();
        let new = !shared.contains_key(&key);
        let entry = shared.entry(key).or_insert_with(|| {
            json!({ "time_added": now, "time_success": 0, "latency": 99.0, "num_error": 0, "my": false })
        });
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("time_found".into(), json!(now));
        }
        new
    }

    /// Fold the node's announce stats in: an announcer that ANSWERED an
    /// announce since the last cycle (`num_success` moved - reachability, not
    /// peer count: a live tracker that knows no peers for our xites is still
    /// alive) is a success; one that was tried without an answer is an error.
    /// Errored-out entries are pruned like EpixNet (persistently failing and
    /// no success for an hour).
    pub fn absorb_stats(&mut self, stats: &Value) {
        let Some(stats) = stats.as_object() else { return };
        let now = now_secs();
        let error_limit = if self.working().len() >= WORKING_LIMIT { 5 } else { 30 };

        // Judge each announcer's announces since the last cycle...
        let mut successes: Vec<(String, Option<f64>)> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        for address in self.shared().keys().cloned().collect::<Vec<_>>() {
            // Book keys and announce-stats keys share the canonical
            // transport-explicit form; parsing normalizes any legacy
            // `epix://` entry that predates the canonical book. (The health
            // check was once silently dead because these two disagreed -
            // keep them derived from the same Display.)
            let Some(stat_key) = parse_tracker_line(&address).map(|t| t.to_string()) else {
                continue;
            };
            let Some(stat) = stats.get(&stat_key).and_then(|v| v.as_object()) else { continue };
            let requests = stat.get("num_request").and_then(|v| v.as_i64()).unwrap_or(0);
            let succeeded = stat.get("num_success").and_then(|v| v.as_i64()).unwrap_or(0);
            let (seen_req, seen_success) = self.seen.get(&address).copied().unwrap_or((0, 0));
            if requests <= seen_req {
                continue; // not announced to since last cycle
            }
            self.seen.insert(address.clone(), (requests, succeeded));
            if succeeded > seen_success {
                let latency = stat.get("latency").and_then(|v| v.as_f64());
                successes.push((address, latency));
            } else {
                failures.push(address);
            }
        }

        // ...then apply the verdicts.
        for (address, latency) in successes {
            if let Some(obj) = self.shared().get_mut(&address).and_then(|v| v.as_object_mut()) {
                obj.insert("time_success".into(), json!(now));
                obj.insert("num_error".into(), json!(0));
                // The measured announce round-trip - the placeholder 99.0 was
                // previously written once and never updated.
                if let Some(latency) = latency {
                    obj.insert("latency".into(), json!(latency));
                }
            }
        }
        for address in failures {
            let mut drop = false;
            if let Some(obj) = self.shared().get_mut(&address).and_then(|v| v.as_object_mut()) {
                let errors = obj.get("num_error").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                obj.insert("num_error".into(), json!(errors));
                obj.insert("time_error".into(), json!(now));
                let last_success = obj.get("time_success").and_then(|v| v.as_f64()).unwrap_or(0.0);
                drop = errors > error_limit && last_success < (now as f64) - 3600.0;
            }
            if drop {
                self.shared().remove(&address);
                self.seen.remove(&address);
            }
        }
    }

    /// Register our own announcer addresses as `my: true` entries, counted as
    /// working while we run (we answer our own tracker requests by
    /// definition), so they flow into the gossiped working set and any
    /// published community list. Entries no longer ours (a rotated onion, a
    /// closed port) are demoted so pruning can reap them.
    pub fn set_my(&mut self, addrs: &[String]) {
        let now = now_secs();
        let canonical: Vec<String> =
            addrs.iter().filter_map(|a| parse_tracker_line(a).map(|t| t.to_string())).collect();
        let stale: Vec<String> = self
            .shared()
            .iter()
            .filter(|(k, v)| {
                v.get("my").and_then(|m| m.as_bool()).unwrap_or(false) && !canonical.contains(k)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale {
            if let Some(obj) = self.shared().get_mut(&k).and_then(|v| v.as_object_mut()) {
                obj.insert("my".into(), json!(false));
            }
        }
        for key in canonical {
            self.found(&key);
            if let Some(obj) = self.shared().get_mut(&key).and_then(|v| v.as_object_mut()) {
                obj.insert("my".into(), json!(true));
                obj.insert("time_success".into(), json!(now));
                obj.insert("num_error".into(), json!(0));
            }
        }
    }

    /// Reap what the per-announce judging can't: entries never judged at all
    /// (their overlay gated since they arrived) age out after
    /// [`UNJUDGED_MAX_AGE`], and the book is capped at [`BOOK_CAP`] entries,
    /// evicting the worst (most consecutive errors, then oldest success)
    /// first. `my` entries are never reaped - they are ours by observation,
    /// not hearsay.
    pub fn prune(&mut self) {
        let now = now_secs() as f64;
        let cutoff = now - UNJUDGED_MAX_AGE as f64;
        let is_my =
            |v: &Value| v.get("my").and_then(|m| m.as_bool()).unwrap_or(false);
        let stale: Vec<String> = self
            .shared()
            .iter()
            .filter(|(_, v)| {
                let get = |k: &str| v.get(k).and_then(|t| t.as_f64()).unwrap_or(0.0);
                !is_my(v)
                    && get("time_success") < cutoff
                    && get("time_error") < cutoff
                    && get("time_added").max(get("time_found")) < cutoff
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale {
            self.shared().remove(&k);
            self.seen.remove(&k);
        }

        let len = self.shared().len();
        if len <= BOOK_CAP {
            return;
        }
        let mut ranked: Vec<(String, i64, f64)> = self
            .shared()
            .iter()
            .filter(|(_, v)| !is_my(v))
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.get("num_error").and_then(|e| e.as_i64()).unwrap_or(0),
                    v.get("time_success").and_then(|t| t.as_f64()).unwrap_or(0.0),
                )
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.1.cmp(&a.1).then(a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
        });
        for (k, _, _) in ranked.into_iter().take(len - BOOK_CAP) {
            self.shared().remove(&k);
            self.seen.remove(&k);
        }
    }

    /// Announcers that succeeded within the last hour (EpixNet's "working").
    pub fn working(&mut self) -> Vec<String> {
        let cutoff = (now_secs() as f64) - 3600.0;
        self.shared()
            .iter()
            .filter(|(_, v)| v.get("time_success").and_then(|t| t.as_f64()).unwrap_or(0.0) > cutoff)
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Every remembered announcer, parsed for the announce pass - except our
    /// own (`my`) entries: a node announcing to itself would only ever hear
    /// back an empty list (the tracker db excludes the asker's own addresses).
    pub fn addresses(&mut self) -> Vec<Tracker> {
        self.shared()
            .iter()
            .filter(|(_, v)| !v.get("my").and_then(|m| m.as_bool()).unwrap_or(false))
            .filter_map(|(k, _)| parse_tracker_line(k))
            .collect()
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn community_sources_support_rotation_and_explicit_identity() {
        let address = "epix1th0pdva7du8y3uw0l8zxe42dctc4v36j9sfqv6";
        for prefix in ["", "{data_dir}/"] {
            let base = format!("{prefix}{address}/data/users/");
            let newest = format!("{base}{{newest_dir}}/trackers.txt");
            assert_eq!(user_source(&newest), Some((address, None)));
            let fixed = format!("{base}mud.epix/trackers.txt");
            assert_eq!(user_source(&fixed), Some((address, Some("mud.epix"))));
            assert!(reserved_user_source(&fixed));
            for name in ["..", "x/y", "mud.epix/..", "-mud.epix", "mud.example"] {
                let invalid = format!("{base}{name}/trackers.txt");
                assert_eq!(user_source(&invalid), None);
                assert!(reserved_user_source(&invalid));
            }
        }
    }

    #[test]
    fn book_reads_and_extends_the_python_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trackers.json");
        std::fs::write(
            &path,
            br#"{"shared": {"epix://145.223.69.23:26959": {"latency": 1.2, "my": false,
                "num_error": 0, "time_added": 1776060225.2, "time_success": 1782860321.6}}}"#,
        )
        .unwrap();
        let mut book = TrackerBook::load(&path.clone());
        assert_eq!(book.addresses().len(), 1, "python entry parsed");
        assert!(book.found("epix://1.2.3.4:15441"), "new announcer added");
        assert!(!book.found("epix://1.2.3.4:15441"), "legacy-spelled duplicate not re-added");
        assert!(!book.found("tcp://1.2.3.4:15441"), "canonical-spelled duplicate not re-added");
        assert!(!book.found("garbage"), "unparseable rejected");
        book.save(&path);
        let reloaded: Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        // The python-era `epix://` key is migrated to the transport-explicit
        // canonical form on load, its stats intact.
        assert!(reloaded["shared"]["tcp://145.223.69.23:26959"]["latency"].is_number());
        assert!(reloaded["shared"].get("epix://145.223.69.23:26959").is_none());
        assert!(reloaded["shared"]["tcp://1.2.3.4:15441"].is_object());
    }

    #[test]
    fn stats_mark_success_and_prune_failures() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trackers.json");
        let mut book = TrackerBook::load(&path);
        book.found("epix://1.2.3.4:1");
        book.found("epix://5.6.7.8:2");

        // 1.2.3.4 answered (zero peers - it is still alive; every node is a
        // tracker and small ones usually know nobody for our xites); 5.6.7.8
        // was tried and never answered. Success keys on num_success, not
        // num_added. Stats are keyed by real transport (`tcp://…`), the way
        // record_tracker writes them - the same canonical form the book now
        // keys entries with (the health check was silently dead when the two
        // disagreed).
        let stats = json!({
            "tcp://1.2.3.4:1": { "num_request": 1, "num_success": 1, "num_added": 0, "latency": 0.25 },
            "tcp://5.6.7.8:2": { "num_request": 1, "num_success": 0, "num_added": 0 },
        });
        book.absorb_stats(&stats);
        assert_eq!(book.working(), vec!["tcp://1.2.3.4:1".to_string()]);
        // The measured round-trip replaces the 99.0 placeholder on success.
        assert_eq!(book.shared()["tcp://1.2.3.4:1"]["latency"], json!(0.25));

        // Keep failing 5.6.7.8 past the limit: it gets pruned.
        for i in 2..40 {
            book.absorb_stats(&json!({
                "tcp://5.6.7.8:2": { "num_request": i, "num_success": 0 },
            }));
        }
        assert_eq!(book.addresses().len(), 1, "dead announcer pruned");
    }

    #[test]
    fn prune_ages_out_unjudged_entries_and_caps_the_book() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trackers.json");
        let mut book = TrackerBook::load(&path);

        // An entry that sat gated (never judged: no success, no error) for
        // over a week ages out; a fresh unjudged one stays.
        book.found("epix://1.2.3.4:1");
        let old = now_secs() - UNJUDGED_MAX_AGE - 10;
        if let Some(obj) = book.shared().get_mut("tcp://1.2.3.4:1").and_then(|v| v.as_object_mut())
        {
            obj.insert("time_added".into(), json!(old));
            obj.insert("time_found".into(), json!(old));
        }
        book.found("epix://5.6.7.8:2");
        book.prune();
        assert!(book.shared().get("tcp://1.2.3.4:1").is_none(), "aged-out gated entry dropped");
        assert!(book.shared().get("tcp://5.6.7.8:2").is_some(), "fresh entry kept");

        // Overfill way past the cap: one healthy keeper, our own entry, and
        // a flood of erroring gossip. The cap evicts worst-first (most
        // consecutive errors, oldest success) and never our own entry.
        book.found("epix://8.0.0.1:15441");
        if let Some(obj) =
            book.shared().get_mut("tcp://8.0.0.1:15441").and_then(|v| v.as_object_mut())
        {
            obj.insert("time_success".into(), json!(now_secs()));
        }
        book.set_my(&["epix://9.9.9.9:3".to_string()]);
        for i in 0..300u32 {
            let addr = format!("epix://8.1.{}.{}:15441", i / 256, i % 256);
            book.found(&addr);
            let key = format!("tcp://8.1.{}.{}:15441", i / 256, i % 256);
            if let Some(obj) = book.shared().get_mut(&key).and_then(|v| v.as_object_mut()) {
                obj.insert("num_error".into(), json!(5));
            }
        }
        assert!(book.shared().len() > BOOK_CAP);
        book.prune();
        assert_eq!(book.shared().len(), BOOK_CAP, "book capped");
        assert!(book.shared().get("tcp://8.0.0.1:15441").is_some(), "healthy entry survives");
        assert!(book.shared().get("tcp://9.9.9.9:3").is_some(), "own entry never evicted");
    }

    #[test]
    fn set_my_registers_own_address_as_working_but_never_announces_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut book = TrackerBook::load(&dir.path().join("trackers.json"));
        book.set_my(&["1.2.3.4:15441".to_string()]);
        // Ours counts as working (we answer announces while we run), so it is
        // gossiped and published first-hand...
        assert_eq!(book.working(), vec!["tcp://1.2.3.4:15441".to_string()]);
        assert_eq!(book.shared()["tcp://1.2.3.4:15441"]["my"], json!(true));
        // ...but we never announce to ourselves.
        assert!(book.addresses().is_empty());

        // The address rotates: the old entry is demoted to hearsay (so
        // pruning can reap it), the new one takes over.
        book.set_my(&["5.6.7.8:15441".to_string()]);
        assert_eq!(book.shared()["tcp://1.2.3.4:15441"]["my"], json!(false));
        assert_eq!(book.shared()["tcp://5.6.7.8:15441"]["my"], json!(true));
        assert_eq!(book.addresses(), vec![Tracker::parse("1.2.3.4:15441").unwrap()]);
    }

    #[test]
    fn load_drops_unparseable_book_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trackers.json");
        std::fs::write(
            &path,
            br#"{"shared": {
                "tcp://1.2.3.4:15441": {"time_added": 1, "time_success": 0, "num_error": 0},
                "garbage no one can dial": {"time_added": 1},
                "epix://192.168.1.10:15441": {"time_added": 1}
            }}"#,
        )
        .unwrap();
        let mut book = TrackerBook::load(&path);
        // Junk a peer once gossiped (and the non-routable range entry) is
        // gone; it used to survive load forever because only addresses()
        // filtered it, while save() and the gossip reply carried it on.
        assert_eq!(
            book.shared().keys().cloned().collect::<Vec<_>>(),
            vec!["tcp://1.2.3.4:15441".to_string()]
        );
    }

    #[test]
    fn parses_the_published_line_formats() {
        assert!(matches!(
            parse_tracker_line("epix://145.223.69.23:26959"),
            Some(Tracker::Epix(PeerAddr::Ip(a))) if a.port() == 26959
        ));
        // Real global IPv6 (a RIR-allocated 2a05::) is kept - reachable given
        // IPv6 connectivity.
        assert!(matches!(
            parse_tracker_line("epix://2a05:dfc1:4000:1e00::a:15441"),
            Some(Tracker::Epix(PeerAddr::Ip(a))) if a.port() == 15441
        ));
        // Tor onion is kept - we route it through arti.
        assert!(matches!(
            parse_tracker_line(
                "epix://5vczpwawviukvd7grfhsfxp7a6huz77hlis4fstjkym5kmf4pu7i7myd.onion:15441"
            ),
            Some(Tracker::Epix(PeerAddr::Onion { port: 15441, .. }))
        ));
        // Yggdrasil (0200::/7, bracketed and bare) and Lokinet (fd00::/8) have
        // no transport - always skipped.
        assert!(parse_tracker_line("epix://[201:57:d3b2:6291:174e:5643:413c:6c51]:15441").is_none());
        assert!(parse_tracker_line("epix://202:7d01:9137:6c29:afea:ce96:300e:336e:15441").is_none());
        assert!(parse_tracker_line("epix://[fd00::1]:15441").is_none());
        // Non-routable ranges no one can dial as an announcer (all of these
        // appeared in the old community list): loopback, RFC1918, CGNAT,
        // IETF-reserved 192.0.0/24, IPv6 loopback.
        assert!(parse_tracker_line("epix://127.0.0.1:15441").is_none());
        assert!(parse_tracker_line("epix://192.168.1.10:15441").is_none());
        assert!(parse_tracker_line("epix://10.0.0.5:15441").is_none());
        assert!(parse_tracker_line("epix://100.125.125.74:34899").is_none());
        assert!(parse_tracker_line("epix://192.0.0.4:20781").is_none());
        assert!(parse_tracker_line("epix://[::1]:15441").is_none());
        // i2p now parses (we have an I2P transport); whether it's announced to
        // is gated on the I2P config at announce time, not here.
        assert!(matches!(
            parse_tracker_line(
                "epix://gv54ndn4fbtj3ermicvbapilptjmts3qosf7xmxuorybsvz7bbva.i2p :15441"
            ),
            Some(Tracker::Epix(PeerAddr::I2p { .. }))
        ));
        assert!(parse_tracker_line("").is_none());
        // A peer can gossip any string it likes. An oversized one would be
        // stored in the book, re-announced, and handed back in our own
        // single-frame tracker reply, which no peer could then decode.
        let huge = format!("onion://{}.onion:15441", "a".repeat(60_000));
        assert!(parse_tracker_line(&huge).is_none());
        let dir = tempfile::tempdir().unwrap();
        let mut book = TrackerBook::load(&dir.path().join("trackers.json"));
        assert!(!book.found(&huge), "oversized entry never enters the book");
    }

    #[test]
    fn defaults_seed_the_book_and_survive_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trackers.json");
        let mut book = TrackerBook::load(&path);
        for t in epix_core::DEFAULT_TRACKERS {
            let canon = Tracker::parse(t).unwrap().to_string();
            assert!(book.found(&canon), "default {t} seeds as new");
        }
        assert_eq!(book.addresses().len(), epix_core::DEFAULT_TRACKERS.len());
        book.save(&path);

        // A reload + reseed keeps them (with stats) rather than duplicating.
        let mut book = TrackerBook::load(&path);
        for t in epix_core::DEFAULT_TRACKERS {
            let canon = Tracker::parse(t).unwrap().to_string();
            assert!(!book.found(&canon), "reseed of {t} is a no-op");
        }
        assert_eq!(book.addresses().len(), epix_core::DEFAULT_TRACKERS.len());
    }

    #[test]
    fn published_list_roundtrips_and_accepts_legacy_lines() {
        // A working set as book keys: a legacy epix:// spelling, a canonical
        // onion, and a BitTorrent URL. Canonicalization groups and re-keys.
        let working = vec![
            "epix://1.2.3.4:15441".to_string(),
            "onion://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:15441"
                .to_string(),
            "udp://tracker.example.org:1337/announce".to_string(),
        ];
        let (epix, bt) = canonical_groups(&working);
        assert_eq!(
            epix,
            vec![
                "tcp://1.2.3.4:15441".to_string(),
                "onion://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:15441"
                    .to_string(),
            ]
        );
        assert_eq!(bt, vec!["udp://tracker.example.org:1337/announce".to_string()]);

        // The published document is JSON grouped by kind with an `updated`
        // stamp, and parses back to the same flat entries (unchanged-detection
        // relies on this).
        let body = render_list(&epix, &bt);
        let doc: Value = serde_json::from_str(&body).unwrap();
        assert!(doc["updated"].as_i64().unwrap() > 0);
        assert_eq!(doc["epix"].as_array().unwrap().len(), 2);
        assert_eq!(doc["bittorrent"].as_array().unwrap().len(), 1);
        let flat: Vec<String> = epix.iter().chain(bt.iter()).cloned().collect();
        assert_eq!(list_entries(body.as_bytes()), flat);

        // Consuming still accepts a flat trackers object, a bare JSON array,
        // and the legacy line-per-entry file (the old Syncronite.html).
        assert_eq!(
            list_entries(br#"{"trackers": ["tcp://1.2.3.4:15441"]}"#),
            vec!["tcp://1.2.3.4:15441".to_string()]
        );
        assert_eq!(
            list_entries(br#"["epix://1.2.3.4:15441"]"#),
            vec!["epix://1.2.3.4:15441".to_string()]
        );
        assert_eq!(
            list_entries(b"epix://1.2.3.4:15441\n\nepix://5.6.7.8:1 \n"),
            vec!["epix://1.2.3.4:15441".to_string(), "epix://5.6.7.8:1".to_string()]
        );
    }

    /// A BitTorrent URL a peer gossips (GetTrackers) is
    /// stored by `found()` and announced to for every xite. It must not be
    /// able to aim the node at its own UI, loopback or the LAN.
    #[test]
    fn gossiped_bt_url_cannot_target_private_hosts() {
        for url in [
            "http://127.0.0.1:42222/bt/stream?m=http://attacker.example/x.torrent&x=",
            "http://192.168.1.1/apply.cgi?reboot=1&x=",
            "http://169.254.169.254/latest/meta-data/",
            "https://[::1]:8443/announce",
            "udp://10.0.0.1:6969/announce",
            "udp://100.64.0.1:6969/announce",
            "http://localhost:9001/announce",
        ] {
            let parsed = parse_tracker_line(url);
            let mut book = TrackerBook { content: json!({}), seen: Default::default() };
            let stored = book.found(url);
            assert!(
                parsed.is_none() && !stored && book.addresses().is_empty(),
                "gossiped {url:?} accepted: parsed {parsed:?}, stored in book {stored}"
            );
        }
    }

    /// A gossiped tracker HOSTNAME cannot be screened at
    /// intake (its DNS answer can be loopback, and an HTTP tracker can
    /// redirect). It must be announced to only through the pinned community
    /// path (resolve once, public address only, no redirects, bounded reply),
    /// i.e. come out of the book as `Tracker::CommunityBt`. The built-in
    /// defaults are this build's own list and stay plain `Tracker::Bt`.
    #[test]
    fn gossiped_bt_hostname_uses_the_pinned_public_path() {
        let url = "http://tracker.attacker.example/announce";
        let mut book = TrackerBook { content: json!({}), seen: Default::default() };
        assert!(book.found(url));
        let live = book.addresses();
        assert!(
            matches!(live.as_slice(), [Tracker::CommunityBt(u)] if u == url),
            "gossiped hostname tracker would be announced to as {live:?}"
        );
        for default in epix_core::DEFAULT_TRACKERS {
            if default.starts_with("udp://") || default.starts_with("http") {
                assert!(
                    matches!(parse_tracker_line(default), Some(Tracker::Bt(_))),
                    "default {default}"
                );
            }
        }
    }
}
