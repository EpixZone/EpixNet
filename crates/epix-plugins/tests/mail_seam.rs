//! `EPIX_LAB_MAIL_XITE` names another xite as Epix Mail (test networks only).
//! With it set, a page of the named xite uses channels with no grant, a page
//! of the real Epix Mail address is an ordinary xite again, and the node
//! reports the named xite as its mail client.
//!
//! This file holds ONE test on purpose. The variable is read once per process
//! and must be set before anything reads it; a second test in this binary
//! would race the first for it.

use epix_plugin::Plugin;
use epix_plugins::channel::{
    mail_xite, ChannelPlugin, ChannelState, EPIX_MAIL_XITE, MAIL_XITE_ENV,
};
use epix_ui::state::{AppState, XiteEntry};
use epix_ui::{WsCommand, WsSession};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// A local hub, so the plugin never looks for one on the network.
fn write_hub(hub_key: &str, hub: &str, storage: &XiteStorage) -> Value {
    let mut root = json!({
        "address": hub,
        "modified": 1.0,
        "files": {},
        "pool": { "channels": {
            "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16,
            "pow_bits": 6, "pad_buckets": [20480, 40960, 131072], "max_record_bytes": 200000,
            "max_shard_bytes": 6_000_000, "sync_order": "newest_first"
        }}
    });
    epix_content::sign(&mut root, hub_key).unwrap();
    storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    root
}

#[test]
fn the_mail_privilege_follows_the_named_xite() {
    // A lab's own copy of Mail: any well-formed address other than the real one.
    let lab_mail = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    assert_ne!(lab_mail, EPIX_MAIL_XITE);
    // Set before the runtime starts, so no other thread exists that could be
    // reading the environment. Upper case and padded, to show the node
    // compares the canonical form.
    std::env::set_var(
        MAIL_XITE_ENV,
        format!("  {}\n", lab_mail.to_ascii_uppercase()),
    );
    assert_eq!(mail_xite(), lab_mail);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(pages_and_operator(lab_mail));
}

async fn pages_and_operator(lab_mail: String) {
    let home = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", home.path());
    let hub_key = epix_crypt::new_seed();
    let hub = epix_crypt::privatekey_to_address(&hub_key).unwrap();
    let storage = XiteStorage::new(home.path().join("data").join(&hub));
    let root = write_hub(&hub_key, &hub, &storage);
    state
        .add_xite(
            &hub,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root),
            },
        )
        .await;
    state.config_set("channel_xite", json!(hub)).await;
    state.config_set("channel_legacy_xites", json!("")).await;

    let commands = ChannelPlugin.ws_commands();
    let cmd = |name: &str| -> Arc<dyn WsCommand> {
        commands
            .iter()
            .find(|c| c.name() == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name}"))
    };
    let info = cmd("channelSessionInfo");
    let threads = cmd("channelThreads");
    let operator = WsSession::new_trusted(state.clone(), Some(hub.clone()));
    ChannelPlugin.start(&state);
    let mut started = false;
    for _ in 0..600 {
        if threads.handle(&operator, &json!([{}])).await.is_ok() {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        started,
        "the channel plugin did not start within 30 seconds"
    );

    // Channel events go to the named xite without a subscription, and no
    // longer to the real Mail address.
    let channels = state
        .capability::<ChannelState>("channel")
        .expect("the plugin installed its state");
    let clients = channels.clients.read().await.clone();
    assert_eq!(clients.get(&lab_mail), Some(&None), "{clients:?}");
    assert!(!clients.contains_key(EPIX_MAIL_XITE), "{clients:?}");

    // A page of the named xite needs no grant.
    let lab_page = WsSession::new(state.clone(), Some(lab_mail.clone()));
    assert!(
        state.xite_permissions(&lab_mail).await.is_empty(),
        "no grant was given"
    );
    let seen = info
        .handle(&lab_page, &json!([{}]))
        .await
        .expect("the named xite is the mail client");
    assert_eq!(seen["client_xite"], lab_mail);
    assert_eq!(
        threads.handle(&lab_page, &json!([{}])).await.unwrap(),
        json!({ "threads": [] })
    );

    // The real Epix Mail address holds no privilege on this node any more,
    // and neither does any other xite.
    let real_mail_page = WsSession::new(state.clone(), Some(EPIX_MAIL_XITE.to_string()));
    let other_page = WsSession::new(state.clone(), Some(hub.clone()));
    for (page, who) in [
        (&real_mail_page, "the real Mail address"),
        (&other_page, "another xite"),
    ] {
        let refused = info.handle(page, &json!([{}])).await.unwrap_err();
        assert!(
            refused.contains("no channel permission"),
            "{who}: {refused}"
        );
        let refused = threads.handle(page, &json!([{}])).await.unwrap_err();
        assert!(
            refused.contains("no channel permission"),
            "{who}: {refused}"
        );
    }

    // The operator still sees everything, and is told which xite is the client.
    let seen = info.handle(&operator, &json!([{}])).await.unwrap();
    assert_eq!(seen["client_xite"], lab_mail);
}
