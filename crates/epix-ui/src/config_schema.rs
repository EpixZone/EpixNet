//! The Config page's schema: which node settings exist, how each renders, and
//! which of them the node only reads at boot.
//!
//! Split out of `state.rs` because it is a declarative table, not logic: every
//! row is the same `(section, key, label, default, kind)` shape by
//! construction. That makes it noise for copy-paste detection - each new
//! config key "duplicates" the rows around it - so this file is listed under
//! `sonar.cpd.exclusions` in sonar-project.properties. Keeping the table in
//! its own file makes that exclusion surgical: `state.rs` itself stays fully
//! covered, including the real clones worth knowing about.
//!
//! Re-exported from `state`, so `state::CONFIG_SCHEMA` keeps working.

use crate::state::{DEFAULT_CHAIN_EVM_RPC_URL, DEFAULT_CHAIN_EXPLORER_URL, DEFAULT_VOLUNTEER_QUOTA};

pub const DEFAULT_PEER_LIMIT: usize = 8;
pub const MAX_PEER_LIMIT: usize = 128;
pub const PEER_LIMIT_ERROR: &str = "Enter a whole number from 1 to 128 peers.";

/// Editable node config keys shown on the Config page:
/// `(section, key, label, default, kind)`. Keep each section contiguous.
/// The form combines related keys without changing the command API.
/// `kind` drives the input widget:
///   - `"text"` / `"textarea"` - free text
///   - `"bool"` - checkbox
///   - `"minutes"` - mobile background interval, zero disables
///   - `"select:Label=value|Label2=value2"` - dropdown (label defaults to value
///     when there's no `=`)
///   - `"button:actionName"` - an action button (not a stored config key)
///   - `"identities"` - the linked-identity table (rendered from users.json,
///     not a stored config key)
///   - `"soon:<inner>"` - unavailable in this build
pub const CONFIG_SCHEMA: &[(&str, &str, &str, &str, &str)] = &[
    // --- General
    ("General", "language", "Interface language", "en", "text"),
    ("General", "open_browser", "Open browser on startup", "true", "bool"),
    ("General", "browser", "Browser on startup", "epix", "select:EpixNet Browser=epix|System browser=system"),
    ("General", "ui_port", "Dashboard port", "42222", "text"),
    ("General", "log_level", "Log level", "INFO", "select:Everything=DEBUG|Important messages=INFO|Errors only=ERROR"),
    #[cfg(any(target_os = "android", target_os = "ios"))]
    ("Background sync", "mobile_sync_interval_minutes", "Sync interval (minutes)", "0", "minutes"),
    // --- Network
    ("Network", "offline", "Offline mode", "false", "bool"),
    ("Network", "peer_limit", "Default maximum peers per Xite", "8", "text"),
    (
        "Network",
        "fileserver_ip_type",
        "File server network",
        "ipv4",
        "select:IPv4=ipv4|IPv6=ipv6|Dual (IPv4 & IPv6)=dual",
    ),
    ("Network", "fileserver_port", "File server port", "26552", "text"),
    ("Network", "ip_external", "Public IP address", "", "text"),
    // --- Tor & I2P
    (
        "Tor & I2P",
        "tor",
        // "Enable" is easy to read as "I am anonymous now" - it is not. It
        // routes .onion peers over Tor and dials every clearnet peer directly,
        // from the real IP, which the trackers also see. Say so in the option
        // itself: by the time someone reads a tooltip they have already chosen.
        "Tor routing",
        "always",
        "select:Disable=disable|Enable (IP visible on clearnet)=enable|\
         Always private (Tor/I2P)=always",
    ),
    #[cfg(feature = "bridges")]
    ("Tor & I2P", "tor_use_bridges", "Use Tor bridges", "false", "bool"),
    #[cfg(not(feature = "bridges"))]
    ("Tor & I2P", "tor_use_bridges", "Use Tor bridges", "false", "soon:bool"),
    (
        "Tor & I2P",
        "i2p",
        "I2P router",
        if cfg!(feature = "i2p-autostart") { "embedded" } else { "disable" },
        "select:Disable=disable|Embedded router=embedded|External router=external",
    ),
    ("Tor & I2P", "i2p_sam_port", "External SAM port", "7656", "text"),
    // --- Trackers. An empty bootstrap override uses the node's built-in list.
    ("Trackers", "trackers", "Bootstrap trackers", "", "textarea"),
    ("Trackers", "trackers_file", "Tracker files", "", "textarea"),
    ("Trackers", "trackers_xite", "Announcer list xite", "", "text"),
    (
        "Trackers",
        "trackers_proxy",
        "Tracker proxy",
        "disable",
        "soon:select:Custom=custom|Tor=tor|Disable=disable",
    ),
    ("Trackers", "tracker", "Act as a tracker", "enable", "select:Enable=enable|Disable=disable"),
    // --- Offline & Mesh
    ("Offline & Mesh", "local_discovery", "Local peer discovery", "false", "bool"),
    ("Offline & Mesh", "mesh", "Reticulum mesh", "disable", "select:Disable=disable|Enable=enable"),
    ("Offline & Mesh", "mesh_peers", "Mesh peers", "", "textarea"),
    ("Offline & Mesh", "mesh_listen", "Mesh listen address", "", "text"),
    // The first two only seed preferences on new xites. Full retention
    // applies to existing xites as well, regardless of publisher defaults.
    ("Storage", "download_optional_default", "Download optional files on demand", "true", "bool"),
    ("Storage", "autodownloadoptional_default", "Preload optional files", "false", "bool"),
    ("Storage", "user_sync_mirrors", "Mirror Xite user directories", "", "text"),
    ("Storage", "xid_directory_replica", "Mirror the xID directory", "false", "bool"),
    ("Storage", "full_retention", "Keep full copies", "false", "bool"),
    // --- Storage. `data_dir` is special: the value is the live data root and
    // the move is queued for restart (see `AppState::set_data_dir`),
    // not config.json - config.json lives inside the directory it would name.
    ("Storage", "data_dir", "Data directory", "", "text"),
    ("Storage", "volunteer_quota_bytes", "Donated storage (bytes)", DEFAULT_VOLUNTEER_QUOTA, "text"),
    // --- Epix Chain Config
    // The chain endpoint lists are one-URL-per-line textareas; the node
    // fails over to the next entry when one stops answering, and serves the
    // live choice (plus the full lists) to xites via serverInfo.
    (
        "Epix Chain",
        "chain_rpc_url",
        "Chain REST endpoints",
        epix_chain::DEFAULT_RPC_URL,
        "textarea",
    ),
    (
        "Epix Chain",
        "chain_evm_rpc_url",
        "EVM RPC endpoints",
        DEFAULT_CHAIN_EVM_RPC_URL,
        "textarea",
    ),
    ("Epix Chain", "chain_block_explorer_url", "Block explorer URL", DEFAULT_CHAIN_EXPLORER_URL, "text"),
    // Bootstrap sources for the xID finality light client: independent
    // CometBFT RPC endpoints that must agree before a cold-booting node adopts
    // a trust anchor. Add as many as you like (one per line); blank restores
    // the built-in list. The default string MUST equal
    // `epix_chain::DEFAULT_BOOTSTRAP_SOURCES` joined by newlines - a unit test
    // below pins that, so the Config page never advertises different defaults
    // than the node actually uses.
    (
        "Epix Chain",
        "xid_bootstrap_rpcs",
        "xID bootstrap RPCs",
        "https://rpc.epix.zone\nhttps://rpc-epix.onenov.xyz\nhttps://rpc-m.epix.vinjan-inc.com\nhttps://rpc-epix.dnsarz.net:443",
        "textarea",
    ),
    (
        "Epix Chain",
        "xid_bootstrap_quorum",
        "Required RPC agreement",
        "2",
        // How many of the RPC endpoints above must report the same chain
        // before a node with no saved validator set trusts it.
        // More is harder to fool and needs more endpoints online.
        "select:1 (any one endpoint, least safe)=1|2 (default)=2|3 (safer, needs 3 online)=3|4 (safest, needs 4 online)=4",
    ),
    ("Epix Chain", "xid_clear_cache", "Clear xID cache", "", "button:xidClearCache"),
    // --- Identities: the linked xIDs this node holds. The list is rendered
    // from users.json (not a stored config key); the buttons start the xID
    // xite's link flow, or record names the chain already links to one of
    // the node's addresses.
    ("Identities", "identities", "Linked xIDs", "", "identities"),
    ("Identities", "identity_link", "Link a new identity", "", "button:identityLinkStart"),
    (
        "Identities",
        "identity_discover",
        "Find identities already linked to my addresses",
        "",
        "button:identityDiscover",
    ),
    // --- Channels (metadata-private mail / DMs / forum over the envelope pool)
    // ON by default. Key bundles live in xID. Each channel xite owns
    // its own pool, and Epix Mail is optional. The default MUST match the
    // ChannelPlugin's code default (`config_bool("channel_enabled", true)`) -
    // a test in epix-plugins pins it.
    ("Channels", "channel_enabled", "Private channels", "true", "bool"),
    ("Channels", "channel_auto_verify_senders", "Automatically verify unknown senders", "true", "bool"),
    ("Channels", "channel_backfill_weeks", "History (weeks)", "4", "text"),
    ("Channels", "channel_send_jitter_max_secs", "Send delay (seconds)", "0", "text"),
    ("Channels", "channel_burst_jitter_max_secs", "Group send gap (seconds)", "60", "text"),
    ("Channels", "channel_feed_snippets", "Message snippets", "false", "bool"),
    // Badge each identity's unread messages separately on the dashboard. Off
    // collapses them into one badge, so a shared screen does not reveal which
    // personas this node holds.
    ("Channels", "channel_feed_per_identity", "Unread badges by identity", "true", "bool"),
    // Seal message content + ratchet state at rest under a seed-derived key.
    // Trade-off: full-text search falls back to a slower decrypt-then-scan. The
    // default here MUST match the code default in the channel plugin
    // (`config_bool("channel_encrypt_at_rest", false)`) so the UI never advertises
    // a state the node does not actually use.
    ("Channels", "channel_encrypt_at_rest", "Encrypt channel index", "false", "bool"),
];

/// True for schema entries that aren't stored config keys (action buttons, the
/// identity table), so `configList` / save loops can skip them.
pub fn is_config_action(kind: &str) -> bool {
    kind.starts_with("button:") || kind == "identities"
}

/// Config keys the node only reads while booting - changing one takes effect
/// on the next start. The Config page offers a restart when one of these has
/// changed since boot (`data_dir` is tracked separately off epixnet.conf).
pub const CONFIG_RESTART_KEYS: &[&str] = &[
    "ui_port",
    "offline",
    "fileserver_port",
    "tor",
    "i2p",
    "i2p_sam_port",
    "local_discovery",
    "mesh_peers",
    "mesh_listen",
    "trackers",
];

/// Accept both the Config page's text values and JSON integer values.
pub fn ui_port(value: &serde_json::Value) -> Option<u16> {
    let port = match value {
        serde_json::Value::String(text) => text.trim().parse::<u16>().ok(),
        _ => value.as_u64().and_then(|port| u16::try_from(port).ok()),
    }?;
    (port != 0).then_some(port)
}

/// Shared by the Config form, WebSocket commands and persisted preferences.
pub fn peer_limit(value: &serde_json::Value) -> Option<usize> {
    let limit = match value {
        serde_json::Value::String(text) if text.trim().bytes().all(|byte| byte.is_ascii_digit()) => {
            text.trim().parse().ok()?
        }
        _ => usize::try_from(value.as_u64()?).ok()?,
    };
    (1..=MAX_PEER_LIMIT).contains(&limit).then_some(limit)
}

/// Zero is the explicit off switch. Invalid persisted values also fail closed.
pub fn mobile_sync_minutes(value: &serde_json::Value) -> Option<u64> {
    let minutes = value.as_u64().or_else(|| value.as_str()?.trim().parse().ok())?;
    (minutes <= 10080).then_some(minutes)
}

pub const SYNC_INTERVAL_ERROR: &str = "Enter a whole number from 0 to 10080 minutes. Use 0 to turn off background sync.";

pub(crate) fn mirror_addresses(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{mobile_sync_minutes, CONFIG_SCHEMA};

    /// The Config page's advertised bootstrap defaults must be EXACTLY the
    /// built-in list the node falls back to, or a user who never touches the
    /// field sees endpoints the node does not actually use (and vice versa).
    #[test]
    fn bootstrap_rpc_default_matches_the_built_in_list() {
        let (_, _, _, default, kind) = CONFIG_SCHEMA
            .iter()
            .find(|(_, key, _, _, _)| *key == "xid_bootstrap_rpcs")
            .expect("xid_bootstrap_rpcs in schema");
        assert_eq!(*kind, "textarea");
        assert_eq!(
            *default,
            epix_chain::DEFAULT_BOOTSTRAP_SOURCES.join("\n"),
            "schema default drifted from epix_chain::DEFAULT_BOOTSTRAP_SOURCES"
        );
    }

    #[test]
    fn bootstrap_quorum_default_matches_the_built_in() {
        let (_, _, _, default, _) = CONFIG_SCHEMA
            .iter()
            .find(|(_, key, _, _, _)| *key == "xid_bootstrap_quorum")
            .expect("xid_bootstrap_quorum in schema");
        assert_eq!(
            default.parse::<usize>().unwrap(),
            epix_chain::DEFAULT_BOOTSTRAP_QUORUM
        );
    }

    #[test]
    fn sync_minutes_accept_form_and_json_values() {
        use serde_json::json;
        for (value, expected) in [(json!("0"), 0), (json!(1), 1), (json!(" 10080 "), 10080)] {
            assert_eq!(mobile_sync_minutes(&value), Some(expected));
        }
        for value in [json!(-1), json!(""), json!(true), json!("1.5"), json!(10081), json!(u64::MAX)] {
            assert_eq!(mobile_sync_minutes(&value), None);
        }
    }
}
