//! Project the node's stored keys onto the Config form. The command API and
//! config.json keep their original keys, including preferences not in use.

use crate::config_schema::{
    is_config_action, mobile_sync_minutes, CONFIG_SCHEMA, SYNC_INTERVAL_ERROR,
};
use crate::AppState;
use serde_json::Value;
use std::collections::HashMap;

pub(super) struct Row {
    pub(super) section: &'static str,
    pub(super) key: &'static str,
    pub(super) label: &'static str,
    pub(super) kind: &'static str,
    pub(super) value: String,
    pub(super) default: String,
    pub(super) pending: bool,
}

const STARTUP: &str = "startup_browser";
const OPEN: &str = "open_browser";
const BROWSER: &str = "browser";
const OPTIONAL: &str = "optional_files";
const DOWNLOAD: &str = "download_optional_default";
const PREFETCH: &str = "autodownloadoptional_default";

// Even when prefetching, the download preference matters for publishers
// who opt out of prefetch. Keep both fallback choices reversible.
const OPTIONAL_MODES: [(&str, bool, bool); 4] = [
    ("off", false, false),
    ("on_demand", true, false),
    ("prefetch", true, true),
    ("prefetch_only", false, true),
];

fn checked(key: &str, entry: &Value) -> bool {
    match &entry["value"] {
        Value::Bool(value) => *value,
        Value::String(value) if matches!(key, OPEN | "offline") => {
            matches!(value.trim().to_ascii_lowercase().as_str(), "true" | "on")
        }
        Value::String(value) => matches!(value.as_str(), "true" | "on"),
        _ => entry["default"] == "true",
    }
}

// Show legacy spellings accepted by the runtime as the matching choice.
// In particular, "ALWAYS" must not fall back to the first Tor option.
fn text_value(key: &str, text: &str) -> String {
    match key {
        BROWSER | "ui_port" | "mobile_sync_interval_minutes" => text.trim().to_owned(),
        "tor" => match text.trim().to_ascii_lowercase().as_str() {
            "disabled" | "false" | "off" => "disable".into(),
            "enabled" | "true" | "on" => "enable".into(),
            mode => mode.to_owned(),
        },
        "i2p" => match text.trim().to_ascii_lowercase().as_str() {
            "embedded" | "enable" | "on" => "embedded".into(),
            "external" => "external".into(),
            _ => "disable".into(),
        },
        "tracker" if matches!(text, "false" | "0") => "disable".into(),
        "log_level" => text.to_ascii_uppercase(),
        _ => text.replace("\r\n", "\n"),
    }
}

// Older clients and configSet can store typed values. A form submission
// unrelated to those settings must not turn them into the schema defaults.
fn field_value(key: &str, kind: &str, entry: &Value) -> String {
    let value = &entry["value"];
    if key == "peer_limit" {
        return crate::config_schema::peer_limit(value)
            .unwrap_or(crate::config_schema::DEFAULT_PEER_LIMIT)
            .to_string();
    }
    if kind == "bool" || kind == "soon:bool" {
        return checked(key, entry).to_string();
    }
    match value {
        Value::String(text) => text_value(key, text),
        // A present but malformed choice leaves the router off at startup.
        _ if key == "i2p" => "disable".into(),
        Value::Number(n) => n.to_string(),
        Value::Array(items)
            if matches!(
                key,
                "chain_rpc_url" | "chain_evm_rpc_url" | "xid_bootstrap_rpcs" | "trackers_file"
            ) =>
        {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        }
        _ => entry["default"].as_str().unwrap_or_default().to_owned(),
    }
}

fn optional_mode(config: &Value) -> &'static str {
    let download = checked(DOWNLOAD, &config[DOWNLOAD]);
    let prefetch = checked(PREFETCH, &config[PREFETCH]);
    OPTIONAL_MODES
        .iter()
        .find(|(_, d, p)| (*d, *p) == (download, prefetch))
        .expect("all four optional file preferences are represented")
        .0
}

pub(super) async fn rows(state: &AppState) -> Vec<Row> {
    let config = state.config_list().await;
    let mut rows = Vec::new();
    for &(section, key, label, _, kind) in CONFIG_SCHEMA {
        let entry = &config[key];
        let mut row = Row {
            section,
            key,
            label,
            kind,
            value: field_value(key, kind, entry),
            default: entry["default"].as_str().unwrap_or_default().to_owned(),
            pending: entry["pending"] == true,
        };
        match key {
            // The file server doesn't read the IP type preference.
            "fileserver_ip_type" | OPEN | PREFETCH => continue,
            "data_dir" if !state.can_move_data_dir() => row.kind = "fixed",
            BROWSER => {
                row.key = STARTUP;
                row.kind = "select:EpixNet Browser=epix|System browser=system|No browser=none";
                if !checked(OPEN, &config[OPEN]) {
                    row.value = "none".to_owned();
                }
            }
            DOWNLOAD => {
                row.key = OPTIONAL;
                row.label = "Optional files for new xites";
                row.kind = "select:Off=off|On demand=on_demand|Preload or use on demand=prefetch|Preload or skip=prefetch_only";
                row.value = optional_mode(&config).to_owned();
                row.default = "on_demand".to_owned();
            }
            _ => {}
        }
        rows.push(row);
    }
    rows
}

pub(super) fn validate(params: &HashMap<String, String>) -> Result<(), &'static str> {
    if params
        .get("peer_limit")
        .is_some_and(|value| crate::config_schema::peer_limit(&Value::from(value.as_str())).is_none())
    {
        return Err(crate::config_schema::PEER_LIMIT_ERROR);
    }
    if params
        .get("ui_port")
        .is_some_and(|port| crate::config_schema::ui_port(&Value::from(port.as_str())).is_none())
    {
        return Err("Enter a dashboard port from 1 to 65535.");
    }
    if let Some(list) = params.get("user_sync_mirrors") {
        let invalid = crate::config_schema::mirror_addresses(list).any(|address| {
            address == crate::state::XID_XITE_ADDRESS || !address.starts_with("epix1")
                || !epix_crypt::is_xite_address(address)
        });
        if invalid {
            return Err("Enter valid epix1 Xite addresses. Use the separate xID setting to mirror xID.");
        }
    }
    if let Some(minutes) = params.get("mobile_sync_interval_minutes") {
        if mobile_sync_minutes(&Value::from(minutes.as_str())).is_none() {
            return Err(SYNC_INTERVAL_ERROR);
        }
    }
    if params
        .get(STARTUP)
        .is_some_and(|v| !matches!(v.as_str(), "none" | "system" | "epix"))
    {
        return Err("Choose a browser to open on startup or select No browser.");
    }
    if params
        .get(OPTIONAL)
        .is_some_and(|v| !OPTIONAL_MODES.iter().any(|(name, ..)| v == name))
    {
        return Err("Choose how new xites should download optional files.");
    }
    Ok(())
}

fn expanded(params: &HashMap<String, String>) -> HashMap<&str, &str> {
    let mut fields: HashMap<_, _> = params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if let Some(choice) = params.get(STARTUP) {
        if choice == "none" {
            fields.insert(OPEN, "false");
            fields.remove(BROWSER);
        } else {
            fields.insert(OPEN, "true");
            fields.insert(BROWSER, choice.as_str());
        }
    }
    if let Some(choice) = params.get(OPTIONAL) {
        if let Some((_, download, prefetch)) =
            OPTIONAL_MODES.iter().find(|(name, ..)| choice == name)
        {
            fields.insert(DOWNLOAD, if *download { "true" } else { "false" });
            fields.insert(PREFETCH, if *prefetch { "true" } else { "false" });
        }
    }
    fields
}

// A full, script-free submission omits unchecked checkboxes. Partial saves
// always send "false" explicitly and leave all absent fields untouched.
fn submitted(key: &str, kind: &str, fields: &HashMap<&str, &str>) -> Option<String> {
    let value = fields.get(key).copied();
    if kind != "bool" {
        return value.map(|s| s.replace("\r\n", "\n"));
    }
    match value {
        Some(s) => Some(matches!(s, "true" | "on").to_string()),
        None if fields.get("_full") == Some(&"1") && !matches!(key, OPEN | DOWNLOAD | PREFETCH) => {
            Some("false".into())
        }
        None => None,
    }
}

pub(super) async fn apply(state: &AppState, params: &HashMap<String, String>) {
    let fields = expanded(params);
    let config = state.config_list().await;
    for &(_, key, _, _, kind) in CONFIG_SCHEMA {
        if key == "data_dir" || kind.starts_with("soon:") || is_config_action(kind) {
            continue;
        }
        let Some(value) = submitted(key, kind, &fields) else {
            continue;
        };
        if value != field_value(key, kind, &config[key]) {
            state.config_set(key, Value::from(value)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn value(state: &AppState, key: &str) -> String {
        rows(state)
            .await
            .into_iter()
            .find(|row| row.key == key)
            .unwrap()
            .value
    }

    #[tokio::test]
    async fn page_groups_keys_once_and_keeps_the_api_compatible() {
        let state = AppState::new("test");
        let page = rows(&state).await;
        let keys: std::collections::HashSet<_> = page.iter().map(|row| row.key).collect();
        assert_eq!(page.len(), keys.len());
        let config = state.config_list().await;
        for key in [OPEN, BROWSER, DOWNLOAD, PREFETCH, "fileserver_ip_type"] {
            assert!(!keys.contains(key));
            assert!(config.get(key).is_some());
        }
        for key in [STARTUP, OPTIONAL] {
            assert!(keys.contains(key));
            assert!(config.get(key).is_none());
        }
        assert_eq!(value(&state, "trackers").await, "");
        assert_eq!(
            page.iter().find(|r| r.key == "data_dir").unwrap().kind,
            "fixed"
        );
    }

    #[tokio::test]
    async fn peer_limits_are_editable_and_invalid_stored_values_use_the_default() {
        let state = AppState::new("test");
        let key = "peer_limit";
        let default = crate::config_schema::DEFAULT_PEER_LIMIT.to_string();
        assert_eq!(state.config_list().await[key]["default"], default);
        state.config_set(key, json!(0)).await;
        assert_eq!(value(&state, key).await, default);
        for invalid in ["", "0", "-1", "1.1", "129"] {
            assert!(validate(&HashMap::from([(key.into(), invalid.into())])).is_err());
        }
        for valid in ["1", "12", "128"] {
            let params = HashMap::from([(key.into(), valid.into())]);
            validate(&params).unwrap();
            apply(&state, &params).await;
            assert_eq!(value(&state, key).await, valid);
        }
    }

    #[tokio::test]
    async fn startup_can_be_disabled_without_forgetting_the_browser() {
        let state = AppState::new("test");
        state.config_set(BROWSER, json!("system")).await;
        state.config_set(OPEN, json!(false)).await;
        assert_eq!(value(&state, STARTUP).await, "none");
        for choice in ["system", "none", "epix"] {
            let params = HashMap::from([(STARTUP.to_owned(), choice.to_owned())]);
            validate(&params).unwrap();
            apply(&state, &params).await;
            assert_eq!(value(&state, STARTUP).await, choice);
            if choice == "none" {
                assert_eq!(state.config_get(BROWSER).await, Some(json!("system")));
            }
        }
    }

    #[tokio::test]
    async fn optional_modes_round_trip_including_publisher_opt_out() {
        let state = AppState::new("test");
        assert_eq!(value(&state, OPTIONAL).await, "on_demand");
        for (choice, download, prefetch) in OPTIONAL_MODES {
            let params = HashMap::from([(OPTIONAL.to_owned(), choice.to_owned())]);
            validate(&params).unwrap();
            apply(&state, &params).await;
            assert_eq!(value(&state, OPTIONAL).await, choice);
            assert_eq!(state.config_bool(DOWNLOAD, true).await, download);
            assert_eq!(state.config_bool(PREFETCH, false).await, prefetch);
        }
    }

    #[tokio::test]
    async fn typed_values_survive_unrelated_edits_and_line_ending_changes() {
        let state = AppState::new("test");
        let urls = json!(["https://first.test", "https://second.test"]);
        state.config_set("chain_rpc_url", urls.clone()).await;
        state.config_set("offline", json!(true)).await;
        state.config_set("ui_port", json!(42225)).await;
        assert_eq!(value(&state, "offline").await, "true");
        assert_eq!(value(&state, "ui_port").await, "42225");
        assert_eq!(
            value(&state, "chain_rpc_url").await,
            "https://first.test\nhttps://second.test"
        );
        let params = HashMap::from([
            (
                "chain_rpc_url".into(),
                "https://first.test\r\nhttps://second.test".into(),
            ),
            ("ui_port".into(), "42225".into()),
            ("channel_enabled".into(), "false".into()),
        ]);
        apply(&state, &params).await;
        assert_eq!(state.config_get("chain_rpc_url").await, Some(urls));
        assert_eq!(state.config_get("ui_port").await, Some(json!(42225)));
        assert_eq!(state.config_get("offline").await, Some(json!(true)));
        assert!(!state.config_bool("channel_enabled", true).await);
    }

    #[tokio::test]
    async fn only_full_submissions_clear_omitted_checkboxes() {
        let state = AppState::new("test");
        state.config_set(PREFETCH, json!(true)).await;
        apply(&state, &HashMap::from([("_full".into(), "1".into())])).await;
        assert!(!state.config_bool("channel_enabled", true).await);
        assert_eq!(value(&state, OPTIONAL).await, "prefetch");
        assert_eq!(value(&state, STARTUP).await, "epix");
    }

    #[tokio::test]
    async fn i2p_form_respects_saved_modes_and_typed_opt_outs() {
        let state = AppState::new("test");
        let default = if cfg!(feature = "i2p-autostart") { "embedded" } else { "disable" };
        assert_eq!(value(&state, "i2p").await, default);
        for (saved, shown) in [
            (json!("disable"), "disable"),
            (json!("external"), "external"),
            (json!(false), "disable"),
            (json!("unknown"), "disable"),
        ] {
            state.config_set("i2p", saved.clone()).await;
            assert_eq!(value(&state, "i2p").await, shown);
            apply(&state, &HashMap::from([("i2p".into(), shown.into())])).await;
            assert_eq!(state.config_get("i2p").await, Some(saved));
        }
    }

    #[tokio::test]
    async fn legacy_modes_map_to_their_active_choices_without_being_rewritten() {
        let state = AppState::new("test");
        let mut form = HashMap::new();
        assert_eq!(value(&state, "tor").await, "always");
        for (key, stored, shown) in [
            ("tor", "ALWAYS", "always"),
            ("i2p", "on", "embedded"),
            ("tracker", "false", "disable"),
            ("log_level", "debug", "DEBUG"),
        ] {
            state.config_set(key, json!(stored)).await;
            assert_eq!(value(&state, key).await, shown);
            form.insert(key.to_string(), shown.to_string());
        }
        apply(&state, &form).await;
        assert_eq!(state.config_get("tor").await, Some(json!("ALWAYS")));
    }

    #[test]
    fn reject_invalid_choices_and_sync_intervals() {
        for key in [STARTUP, OPTIONAL, "mobile_sync_interval_minutes", "ui_port", "peer_limit"] {
            assert!(validate(&HashMap::from([(key.into(), "invalid".into())])).is_err());
        }
    }
}
