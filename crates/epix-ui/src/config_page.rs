//! The node's /Config form. All sections share a single edit session. Without
//! JavaScript the links jump to headings and a normal form saves all sections.
use crate::{
    attr_escape as esc,
    config_form::{self, Row},
    config_schema::CONFIG_RESTART_KEYS,
    page_frame, render_identities_item, AppState, PageHome,
};
use serde_json::Value;
use std::fmt::Write;

const CSS: &str = include_str!("config_page.css");
const JS: &str = include_str!("config_page.js");

pub(super) async fn render(state: &AppState, flash: Option<(bool, String)>) -> String {
    let rows = config_form::rows(state).await;
    let identities = state.identity_config_rows().await;
    let csrf = esc(state.ui_csrf_token());
    let homepage = state.homepage().await.unwrap_or_default();
    let theme = state.theme_class().await;
    let notice = match flash {
        Some((ok, message)) => format!(
            "<div role='status' class='notification notification-{}'>{}</div>",
            if ok { "done" } else { "error" },
            esc(&message)
        ),
        None => String::new(),
    };

    let mut links = String::new();
    let mut options = String::new();
    let mut sections = String::new();
    for group in rows.chunk_by(|a, b| a.section == b.section) {
        let name = group[0].section;
        let id = name
            .to_ascii_lowercase()
            .replace(" & ", "-")
            .replace(' ', "-");
        let title = esc(name);
        write!(
            links,
            "<a href='#{id}'>{icon}{title}<span aria-hidden='true'>{count}</span></a>",
            icon = icon(name),
            count = group.len()
        )
        .unwrap();
        write!(options, "<option value='{id}'>{title}</option>").unwrap();
        write!(
            sections,
            "<section id='{id}' aria-labelledby='{id}-title'><h2 id='{id}-title'>{title}</h2>"
        )
        .unwrap();
        for row in group {
            sections.push_str(&render_row(row, &identities));
        }
        sections.push_str("</section>");
    }
    let restart = if rows.iter().any(|r| r.pending) {
        restart_bar(&csrf, state.can_restart())
    } else {
        String::new()
    };
    // Put Save first in DOM order so Enter in a text field can never run
    // a cache or identity action. The search box is outside the form.
    let markup = format!(
        r#"
        <header><div class="wrap">
          <h1>Configuration</h1>
          <label class="search" hidden>{search}
            <input id="search" type="search" enterkeyhint="search" aria-label="Search all settings" placeholder="Search all settings" autocomplete="off" aria-keyshortcuts="/">
            <kbd aria-hidden="true">/</kbd>
          </label>
        </div></header>
        <main class="wrap">
          <nav aria-label="Settings categories">
            <strong>Settings</strong>{links}
          </nav>
          <select id="category" class="input-text" aria-label="Category" hidden>
            <option value="" disabled>All categories</option>{options}
          </select>
          <form id="settings" method="post" action="/Config">
            <input type="hidden" name="csrf" value="{csrf}">
            <input type="hidden" name="_full" value="1">
            <div class="bottom" id="bottom-save" hidden>
              <div class="bottom-content">
                <button type="button" id="review" aria-pressed="false"></button>
                <button type="button" id="discard">Discard</button>
                <button class="button" type="submit">Save settings</button>
              </div>
            </div>
            {notice}
            <div class="summary" hidden>
              <span role="status" id="results"></span>
              <button type="button" id="clear">Clear search</button>
            </div>
            {sections}
            <noscript><button class="button" type="submit">Save settings</button></noscript>
          </form>
        </main>
        {restart}<script>{JS}</script>"#,
        search = icon("Search")
    );
    page_frame("Configuration", &markup, PageHome::of(state, &homepage).await, &theme, CSS)
}

fn restart_bar(csrf: &str, can_restart: bool) -> String {
    let (message, button) = if can_restart {
        (
            "Restart to apply saved changes",
            format!(
                "<form method='post' action='/Config'>\
               <input type='hidden' name='csrf' value='{csrf}'>\
               <input type='hidden' name='action' value='restart'>\
               <button class='button' id='restart-btn' type='submit'>Restart EpixNet</button>\
             </form>"
            ),
        )
    } else {
        (
            "Close and reopen EpixNet to apply saved changes",
            String::new(),
        )
    };
    format!(
        "<div class='bottom visible' id='bottom-restart'><div class='bottom-content'>\
             <span>{message}</span><button id='pending' type='button' hidden>Review</button>\
             {button}</div></div>"
    )
}

fn render_row(row: &Row, identities: &[Value]) -> String {
    let label = esc(row.label);
    let key = row.key;
    if row.kind == "identities" {
        return render_identities_item(row.label, identities);
    }
    if let Some(action) = row.kind.strip_prefix("button:") {
        return format!(
            "<div class='setting action' data-key='{key}'>\
             <button class='button' type='submit' name='action' value='{action}'>{label}</button></div>"
        );
    }
    let disabled = row.kind == "fixed" || row.kind.starts_with("soon:");
    let kind = row.kind.trim_start_matches("soon:");
    let help = if row.kind == "fixed" {
        "This node’s data directory is fixed by the launcher or app."
    } else if disabled {
        "Unavailable in this build."
    } else {
        description(key)
    };
    let restart = if row.pending {
        "<span class='pending'>Waiting for restart</span>".to_owned()
    } else if !disabled && (CONFIG_RESTART_KEYS.contains(&key) || key == "data_dir") {
        format!("<span>{}Restart required</span>", icon("Restart"))
    } else {
        String::new()
    };
    let widget = widget(row, kind, disabled);
    let aliases = match key {
        "startup_browser" => "open_browser browser",
        "optional_files" => "download_optional_default autodownloadoptional_default prefetch",
        "log_level" => "performance logging",
        "channel_enabled" => "mail messaging private messages xites",
        "channel_auto_verify_senders" => "privacy manual verification xID first contact key lookup",
        "volunteer_quota_bytes" => "donate disk space",
        "full_retention" | "xid_directory_replica" => "download optional files",
        "data_dir" => "file location folder",
        "tor_use_bridges" => "snowflake",
        "local_discovery" => "lan udp",
        _ => "",
    };
    format!(
        "<div class='setting' data-key='{key}' data-aliases='{aliases}' data-default='{default}'>\
           <div class='copy'><label for='field-{key}'>{label}</label>\
             <div id='help-{key}'>{help}</div>\
             <div class='meta'>{restart}\
               <button class='reset' type='button' hidden>Reset to default</button>\
               <button class='undo' type='button' hidden>Undo change</button>\
             </div>\
           </div><div class='field'>{widget}</div>\
         </div>",
        default = esc(&row.default),
        help = esc(help)
    )
}

fn widget(row: &Row, kind: &str, disabled: bool) -> String {
    let key = row.key;
    let attrs = format!(
        "id='field-{key}' name='{key}' aria-describedby='help-{key}'{}",
        if disabled { " disabled" } else { "" }
    );
    let value = esc(&row.value);
    match kind {
        "fixed" => format!(
            "<textarea id='field-{key}' aria-describedby='help-{key}' class='input-text' rows='3' readonly spellcheck='false'>{value}</textarea>"
        ),
        "bool" => format!(
            "<input type='checkbox' {attrs}{}>",
            if row.value == "true" { " checked" } else { "" }
        ),
        _ if key == "ui_port" => format!(
            "<input class='input-text' type='number' min='1' max='65535' required inputmode='numeric' {attrs} value='{value}'>"
        ),
        _ if key == "peer_limit" => format!(
            "<input class='input-text' type='number' min='1' max='{}' step='1' required inputmode='numeric' {attrs} value='{value}'>",
            crate::config_schema::MAX_PEER_LIMIT
        ),
        "minutes" => format!(
            "<input class='input-text' type='number' min='0' max='10080' step='1' required inputmode='numeric' {attrs} value='{value}'>"
        ),
        "textarea" => format!(
            "<textarea class='input-text' {attrs} rows='{}' spellcheck='false'>{value}</textarea>",
            row.value.lines().count().clamp(2, 5)
        ),
        _ => match kind.strip_prefix("select:") {
            Some(spec) => select(&attrs, spec, &row.value),
            None => format!("<input class='input-text' {attrs} value='{value}' spellcheck='false'>"),
        },
    }
}

fn select(attrs: &str, spec: &str, value: &str) -> String {
    let mut html = format!("<select class='input-text' {attrs}>");
    let mut found = false;
    for option in spec.split('|') {
        let (label, option) = option.split_once('=').unwrap_or((option, option));
        let selected = option == value;
        found |= selected;
        write!(
            html,
            "<option value='{}'{}>{}</option>",
            esc(option),
            if selected { " selected" } else { "" },
            esc(label)
        )
        .unwrap();
    }
    // Preserve custom values, e.g. a larger quorum, on unrelated saves.
    if !found {
        let current = esc(value);
        write!(
            html,
            "<option value='{current}' selected>{current} (custom)</option>"
        )
        .unwrap();
    }
    html.push_str("</select>");
    html
}

fn description(key: &str) -> &'static str {
    match key {
        "language" => "Language code for the dashboard and xites, such as en or es.",
        "startup_browser" => "Applies the next time the standalone node starts.",
        "ui_port" => "If the default port is busy, EpixNet tries the next one.",
        "log_level" => "Choose which events to write to the log.",
        "mobile_sync_interval_minutes" => "Sync all active xites every 1 to 10080 minutes. Use 0 to turn sync off. Your phone schedules checks. Frequent checks can use more battery and data. Paused xites stay paused.",
        "offline" => "Stop network connections, including local discovery and mesh.",
        "peer_limit" => "A value of 8 allows each Xite up to 8 outbound peers over Tor and 8 over I2P. IP peers reached via Tor count toward the Tor limit. Override in Xite properties.",
        "fileserver_port" => "Use 0 to turn off seeding.",
        "ip_external" => "Leave blank for automatic port checks and UPnP. A manual address assumes an open port without testing it. EpixNet manages Tor and I2P addresses automatically.",
        "tor" => "Private only uses Tor or I2P as soon as either is ready. IP destinations require a Tor exit. Direct connections, LAN discovery and mesh stay off. Allowing direct IP exposes your address to peers and trackers.",
        "tor_use_bridges" => "Snowflake also starts automatically if Tor is blocked.",
        "i2p" => "Reach and host peers over I2P. The embedded router starts in the background.",
        "i2p_sam_port" => "Used only with an external I2P router.",
        "trackers" => "Enter one address per line or leave blank for the built-in list.",
        "trackers_file" => "Enter one tracker list file path per line.",
        "trackers_xite" => "Use a xite address and path, the newest user list or a trusted xID list.",
        "tracker" => "Answer announcements from other nodes, including Tor and I2P peers.",
        "local_discovery" => "Find peers on the local network using UDP broadcasts. Anyone on that network can ask which xites you serve.",
        "mesh" => "Reach and host peers over Reticulum mesh links.",
        "mesh_peers" => "TCP interfaces to join when mesh is enabled. Enter one host:port per line.",
        "mesh_listen" => "Leave blank to refuse incoming mesh links over IP.",
        "optional_files" => "Fetch files as you open them or preload everything. If a publisher blocks preloading, the fallback is on demand or off. Existing xites keep their settings.",
        "user_sync_mirrors" => "Enter comma-separated Xite addresses (epix1…) to mirror all their signed user directories. Applies to Xites using Selective User Sync. Leave blank for on-demand lookups. xID has a separate setting.",
        "xid_directory_replica" => "Download and serve all public xID key bundles. This can use substantial disk space and bandwidth. Leave off for lookups by name. Keep full copies also enables mirroring.",
        "full_retention" => "Keep all files for every active xite, including existing ones. This overrides publisher defaults. EpixNet asks before exceeding a size limit unless you already approved it.",
        "data_dir" => "On restart, copy identities, settings and xites to this folder. The original data, browser profiles and wallet extension storage stay in the old folder.",
        "volunteer_quota_bytes" => "Host encrypted shards you cannot read. Use 0 to turn this off.",
        "chain_rpc_url" => "Chain API addresses for the node, in order of preference. Enter one URL per line.",
        "chain_evm_rpc_url" => "EVM JSON-RPC addresses for xites. Enter one URL per line.",
        "chain_block_explorer_url" => "Open chain activity in this explorer.",
        "xid_bootstrap_rpcs" => "Independent CometBFT endpoints that verify the chain on first start. Enter one URL per line or leave blank for the built-in list.",
        "xid_bootstrap_quorum" => "Number of endpoints that must agree on first start. Higher values require more endpoints to be online.",
        "channel_enabled" => "Use private messages in compatible xites. Each xite has its own channel. Epix Mail is optional.",
        "channel_auto_verify_senders" => "Look up public keys for new senders. Directory peers can see which names you request. Turn off to approve missing key lookups under Identities. Messages stay hidden until verified.",
        "channel_backfill_weeks" => "How far back to sync at startup. Use 0 for all history. Longer absences sync everything since the last check.",
        "channel_send_jitter_max_secs" => "Maximum random delay before sending a message for metadata privacy.",
        "channel_burst_jitter_max_secs" => "Maximum random gap between records for sends to more than eight recipients.",
        "channel_feed_snippets" => "Show message previews in the dashboard feed.",
        "channel_feed_per_identity" => "Show a separate unread message count for each identity on the dashboard.",
        "channel_encrypt_at_rest" => "Encrypt the private message index at rest. Full-text search may take longer.",
        _ => "",
    }
}

fn icon(name: &str) -> String {
    let path = match name {
        "Search" => "M10 3a7 7 0 1 0 .01 0M15 15l6 6",
        "Restart" => "M3 10a9 9 0 1 1 2 8M3 4v6h6",
        "General" => "M3 7h4m4 0h10M3 17h10m4 0h4M7 5h4v4H7zM13 15h4v4h-4z",
        "Background sync" => "M3 10a9 9 0 1 1 2 8M3 4v6h6M12 7v5l3 2",
        "Network" => "M2 12h20M12 2a10 10 0 1 0 .01 0M12 2q-8 10 0 20q8-10 0-20",
        "Tor & I2P" => "M12 2l9 4v6q0 6-9 10-9-4-9-10V6zM8 12l3 3 5-6",
        "Trackers" => "M3 4h18v6H3zM3 14h18v6H3zM6 7h2M6 17h2",
        "Offline & Mesh" => "M12 2a3 3 0 1 0 .01 0M5 16a3 3 0 1 0 .01 0M19 16a3 3 0 1 0 .01 0M11 8l-5 8M13 8l5 8M8 19h8",
        "Storage" => "M3 13l3-9h12l3 9v7H3zM3 13h18M6 16.5h1m3 0h1",
        "Epix Chain" => "M10 13a5 5 0 0 0 7 0l4-4a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-4 4a5 5 0 0 0 7 7l2-2",
        "Identities" => "M12 3a4 4 0 1 0 .01 0M4 21v-3q0-4 8-4t8 4v3",
        "Channels" => "M3 4h18v13H9l-6 4zM7 9h10M7 12h5",
        _ => return String::new(),
    };
    format!("<svg viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-linecap='round' stroke-linejoin='round' stroke-width='1.8' aria-hidden='true'><path d='{path}'/></svg>")
}
