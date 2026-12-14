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

use crate::state::DEFAULT_VOLUNTEER_QUOTA;

/// Editable node config keys shown on the Config page:
/// `(section, key, label, default, kind)`, grouped into the same sections
/// EpixNet's Config page uses (Web Interface / Network / Performance / Epix
/// Chain Config). `kind` drives the input widget:
///   - `"text"` / `"textarea"` - free text
///   - `"bool"` - checkbox
///   - `"minutes"` - mobile background interval, zero disables
///   - `"select:Label=value|Label2=value2"` - dropdown (label defaults to value
///     when there's no `=`)
///   - `"button:actionName"` - an action button (not a stored config key)
///   - `"identities"` - the linked-identity table (rendered from users.json,
///     not a stored config key)
///   - `"soon:<inner>"` - render `<inner>` disabled with a "coming soon" note,
///     for keys whose backend (Tor transport, SOCKS proxy) isn't built yet.
pub const CONFIG_SCHEMA: &[(&str, &str, &str, &str, &str)] = &[
    // --- Web Interface
    ("Web Interface", "ui_port", "Desktop dashboard port (restart to apply; default increments when occupied)", "42222", "text"),
    ("Web Interface", "open_browser", "Open browser on standalone node startup (applies on next launch)", "true", "bool"),
    (
        "Web Interface",
        "browser",
        "Browser for standalone node startup (applies on next launch)",
        "epix",
        "select:EpixNet Browser=epix|System browser=system",
    ),
    ("Web Interface", "language", "Interface language", "en", "text"),
    #[cfg(any(target_os = "android", target_os = "ios"))]
    ("Background sync", "mobile_sync_interval_minutes", "Sync all active xites every (minutes)", "0", "minutes"),
    // --- Network
    ("Network", "offline", "Offline mode", "false", "bool"),
    (
        "Network",
        "fileserver_ip_type",
        "File server network",
        "ipv4",
        "select:IPv4=ipv4|IPv6=ipv6|Dual (IPv4 & IPv6)=dual",
    ),
    ("Network", "fileserver_port", "File server port (0 to disable seeding)", "26552", "text"),
    (
        "Network",
        "ip_external",
        "Public clearnet IP for the file server (blank = automatic port checks and UPnP; a manual value assumes an open port without testing it; Tor/I2P addresses are managed automatically)",
        "",
        "text",
    ),
    (
        "Network",
        "tor",
        // "Enable" is easy to read as "I am anonymous now" - it is not. It
        // routes .onion peers over Tor and dials every clearnet peer directly,
        // from the real IP, which the trackers also see. Say so in the option
        // itself: by the time someone reads a tooltip they have already chosen.
        "Tor (Enable still reveals your IP to clearnet peers and trackers; \
         Always private routes everything over Tor/I2P. Restart EpixNet to apply)",
        "enable",
        "select:Disable=disable|Enable (clearnet peers see your IP)=enable|\
         Always private (Tor/I2P only)=always",
    ),
    // Active only in a bridges-enabled build (Snowflake linked); otherwise shown
    // disabled with a coming-soon note, as before.
    #[cfg(feature = "bridges")]
    ("Network", "tor_use_bridges", "Use Tor bridges (Snowflake; for censored networks; also auto-enables if Tor is blocked)", "false", "bool"),
    #[cfg(not(feature = "bridges"))]
    ("Network", "tor_use_bridges", "Use Tor bridges", "false", "soon:bool"),
    (
        "Network",
        "i2p",
        "I2P (reach and host peers over I2P; the embedded router boots in the background)",
        "disable",
        "select:Disable=disable|Embedded router=embedded|External router=external",
    ),
    (
        "Network",
        "i2p_sam_port",
        "I2P external router SAM port (only used with External)",
        "7656",
        "text",
    ),
    ("Network", "trackers", "Trackers", "145.223.69.23:26959", "textarea"),
    ("Network", "trackers_file", "Tracker files (one user list path per line)", "", "textarea"),
    (
        "Network",
        "trackers_xite",
        "Announcer list xite (address/path, newest user list, or trusted xID list)",
        "",
        "text",
    ),
    (
        "Network",
        "trackers_proxy",
        "Proxy for tracker connections",
        "disable",
        "soon:select:Custom=custom|Tor=tor|Disable=disable",
    ),
    (
        "Network",
        "tracker",
        "Act as a tracker (answer other nodes' announces, incl. onion/i2p peers)",
        "enable",
        "select:Enable=enable|Disable=disable",
    ),
    // --- Offline & Mesh: the two transports that need no internet at all, kept
    // in their own section because they are the answer to one question ("can
    // this work with no connection?") and were previously lost among the Tor /
    // I2P / tracker keys. Both are compiled into every build and default to
    // off; the entries must stay CONTIGUOUS, since the Config page opens a new
    // block each time the section name changes (a split would render the
    // heading twice).
    (
        "Offline & Mesh",
        "local_discovery",
        "Find peers on the local network (UDP broadcast; needs no internet, tracker or DNS). Off by default: while on, this node answers anyone on the network with the list of xites it serves",
        "false",
        "bool",
    ),
    (
        "Offline & Mesh",
        "mesh",
        "Reticulum mesh (reach and host peers over mesh links)",
        "disable",
        "select:Disable=disable|Enable=enable",
    ),
    (
        "Offline & Mesh",
        "mesh_peers",
        "Mesh TCP interfaces to join (host:port, one per line) - only used when the mesh is enabled",
        "",
        "textarea",
    ),
    (
        "Offline & Mesh",
        "mesh_listen",
        "Mesh TCP listen address (blank = do not accept mesh links over IP)",
        "",
        "text",
    ),
    // --- Optional Files: node-wide DEFAULTS for newly downloaded xites. Each
    // xite's own sidebar toggles override these per xite afterwards; changing
    // a default never touches xites you already have.
    (
        "Optional Files",
        "download_optional_default",
        "Allow new xites to fetch optional files you open (images, video you play)",
        "true",
        "bool",
    ),
    (
        "Optional Files",
        "autodownloadoptional_default",
        "Pre-download every optional file for newly added xites, even files you never open (existing xites unchanged; publishers can opt out)",
        "false",
        "bool",
    ),
    (
        "Optional Files",
        "full_retention",
        "Keep a full copy of all active xites, including required and optional files (also covers existing xites; overrides publisher defaults; asks before exceeding a size limit unless already approved)",
        "false",
        "bool",
    ),
    // --- Storage. `data_dir` is special: the value is the live data root and
    // the move is queued for restart (see `AppState::set_data_dir`),
    // not config.json - config.json lives inside the directory it would name.
    (
        "Storage",
        "data_dir",
        "Data directory (node data is copied on restart; the old copy is kept)",
        "",
        "text",
    ),
    (
        "Storage",
        "volunteer_quota_bytes",
        "Donate disk to hold encrypted shards you cannot read (0 = off)",
        DEFAULT_VOLUNTEER_QUOTA,
        "text",
    ),
    // --- Performance
    (
        "Performance",
        "log_level",
        "Level of logging to file",
        "INFO",
        "select:Everything=DEBUG|Only important messages=INFO|Only errors=ERROR",
    ),
    // --- Epix Chain Config
    // The chain endpoint lists are one-URL-per-line textareas; the node
    // fails over to the next entry when one stops answering, and serves the
    // live choice (plus the full lists) to xites via serverInfo.
    (
        "Epix Chain Config",
        "chain_rpc_url",
        "Chain RPC URLs",
        "https://api.epix.zone",
        "textarea",
    ),
    (
        "Epix Chain Config",
        "chain_evm_rpc_url",
        "Chain EVM RPC URLs",
        "https://evmrpc.epix.zone",
        "textarea",
    ),
    ("Epix Chain Config", "chain_block_explorer_url", "Block Explorer URL", "https://scan.epix.zone", "text"),
    // Bootstrap sources for the xID finality light client: independent
    // CometBFT RPC endpoints that must agree before a cold-booting node adopts
    // a trust anchor. Add as many as you like (one per line); blank restores
    // the built-in list. The default string MUST equal
    // `epix_chain::DEFAULT_BOOTSTRAP_SOURCES` joined by newlines - a unit test
    // below pins that, so the Config page never advertises different defaults
    // than the node actually uses.
    (
        "Epix Chain Config",
        "xid_bootstrap_rpcs",
        "RPC Endpoints",
        "https://rpc.epix.zone\nhttps://rpc-epix.onenov.xyz\nhttps://rpc-m.epix.vinjan-inc.com\nhttps://rpc-epix.dnsarz.net:443",
        "textarea",
    ),
    (
        "Epix Chain Config",
        "xid_bootstrap_quorum",
        "RPC endpoints that must agree on first start",
        "2",
        // How many of the RPC endpoints above must report the same chain
        // before a node with no saved validator set trusts it.
        // More is harder to fool and needs more endpoints online.
        "select:1 (any one endpoint, least safe)=1|2 (default)=2|3 (safer, needs 3 online)=3|4 (safest, needs 4 online)=4",
    ),
    ("Epix Chain Config", "xid_clear_cache", "Clear xID Cache", "", "button:xidClearCache"),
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
    // ON by default. The hub that holds key bundles and the pool is the xID
    // xite (auto-added by the node), so encrypted channels work out of the box
    // for every linked identity. The defaults MUST match the ChannelPlugin's
    // code defaults (`config_bool("channel_enabled", true)`,
    // `DEFAULT_CHANNEL_XITE`, `EPIX_MAIL_XITE`) - a test in epix-plugins pins them.
    ("Channels", "channel_enabled", "Enable metadata-private channels", "true", "bool"),
    (
        "Channels",
        "channel_xite",
        "Channel hub xite address (blank = the xID xite; advanced, test networks only)",
        "epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c",
        "text",
    ),
    (
        "Channels",
        "channel_legacy_xites",
        "Legacy pool xites still indexed read-only during the hub cutover (one per line)",
        "epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa",
        "textarea",
    ),
    ("Channels", "channel_backfill_weeks", "Weeks of channel history to backfill at start (0 = all); a node away longer refetches everything since its last sync", "4", "text"),
    ("Channels", "channel_send_jitter_max_secs", "Max random send delay (metadata privacy)", "0", "text"),
    ("Channels", "channel_burst_jitter_max_secs", "Max per-record gap for >8-recipient sends (metadata privacy)", "60", "text"),
    ("Channels", "channel_feed_snippets", "Show message snippets in the dashboard feed", "false", "bool"),
    // Badge each identity's unread mail separately on the dashboard. Off
    // collapses them into one badge, so a shared screen does not reveal which
    // personas this node holds.
    ("Channels", "channel_feed_per_identity", "Badge unread mail per identity on the dashboard", "true", "bool"),
    // Seal message content + ratchet state at rest under a seed-derived key.
    // Trade-off: full-text search falls back to a slower decrypt-then-scan. The
    // default here MUST match the code default in the channel plugin
    // (`config_bool("channel_encrypt_at_rest", false)`) so the UI never advertises
    // a state the node does not actually use.
    ("Channels", "channel_encrypt_at_rest", "Encrypt the private channel index at rest", "false", "bool"),
    // Test/dev only: run mail on the INSECURE FakeEngine when no secure engine
    // is compiled in. Never enable for real mail — it provides no confidentiality.
    ("Channels", "channel_allow_insecure_engine", "DEV: allow the insecure test channel engine", "false", "bool"),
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
    "fileserver_ip_type",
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

/// Zero is the explicit off switch. Invalid persisted values also fail closed.
pub fn mobile_sync_minutes(value: &serde_json::Value) -> Option<u64> {
    let minutes = value.as_u64().or_else(|| value.as_str()?.trim().parse().ok())?;
    (minutes <= 10080).then_some(minutes)
}

pub const SYNC_INTERVAL_ERROR: &str = "Enter a whole number from 0 to 10080 minutes. Use 0 to turn off background sync.";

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
