//! The per-identity channel setup, end to end on one node: the plugin boots
//! with no identity and answers reads with nothing; linking an identity makes
//! the node publish that identity's key bundle into the directory, signed as
//! that identity, and nowhere else; a second identity gets its own folder;
//! reads follow the xite's selected identity; xites without a channel grant
//! are refused; removing an identity drops its private rows.
//!
//! This file holds ONE test on purpose: the two lab variables are read once
//! per process.

mod common;

use epix_plugin::Plugin;
use epix_plugins::channel::ChannelPlugin;
use epix_ui::command::CommandRegistry;
use epix_ui::state::{AppState, XiteEntry};
use epix_ui::{WsCommand, WsSession};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

async fn wait_for<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..600 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn read_json(state: &AppState, hub: &str, path: &str) -> Option<Value> {
    let bytes = state.read_xite_file(hub, path).await?;
    serde_json::from_slice(&bytes).ok()
}

#[test]
fn linked_identities_get_their_bundles_published_to_the_directory() {
    let directory_key = epix_crypt::new_seed();
    let directory = epix_crypt::privatekey_to_address(&directory_key).unwrap();
    let mail_key = epix_crypt::new_seed();
    let mail_xite = epix_crypt::privatekey_to_address(&mail_key).unwrap();
    // Set before the runtime starts, so no other thread reads the environment.
    common::name_lab_xites(&mail_xite, &directory);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(setup_end_to_end(directory_key, directory, mail_key, mail_xite));
}

async fn setup_end_to_end(
    directory_key: String,
    directory: String,
    mail_key: String,
    mail_xite: String,
) {
    let home = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", home.path());
    let storage = XiteStorage::new(home.path().join("data").join(&directory));
    let root = common::write_directory(&directory_key, &directory, &storage);
    state.add_xite(&directory, XiteEntry { storage: storage.clone(), content: Some(root) }).await;
    let mail_storage = XiteStorage::new(home.path().join("data").join(&mail_xite));
    let mail_root = common::write_channel_xite(&mail_key, &mail_xite, &mail_storage);
    state
        .add_xite(&mail_xite, XiteEntry { storage: mail_storage.clone(), content: Some(mail_root) })
        .await;
    // The single-hub settings of earlier releases are ignored and removed.
    state.config_set("channel_xite", json!(mail_xite)).await;

    let commands = ChannelPlugin.ws_commands();
    let cmd = |name: &str| -> Arc<dyn WsCommand> {
        commands.iter().find(|c| c.name() == name).cloned().unwrap_or_else(|| panic!("{name}"))
    };
    let mail = WsSession::new_trusted(state.clone(), Some(mail_xite.clone()));

    // Boot with no identity at all: the plugin comes up, the hub is found, and
    // every read answers with nothing rather than an error.
    ChannelPlugin.start(&state);
    let threads = cmd("channelThreads");
    wait_for("the channel plugin", || async {
        threads.handle(&mail, &json!([{}])).await.is_ok()
    })
    .await;
    assert_eq!(threads.handle(&mail, &json!([{}])).await.unwrap(), json!({ "threads": [] }));
    let info_cmd = cmd("channelSessionInfo");
    wait_for("the directory and the channel", || async {
        let info = info_cmd.handle(&mail, &json!([{}])).await.unwrap();
        info["directory_ready"] == true && info["channel_state"] == "ready"
    })
    .await;
    let info = info_cmd.handle(&mail, &json!([{}])).await.unwrap();
    assert_eq!(info["channel"], mail_xite, "{info}");
    assert!(state.config_get("channel_xite").await.is_none_or(|v| v.is_null()));
    assert!(info["identity"].is_null(), "{info}");
    assert_eq!(info["identities"], json!([]));
    assert_eq!(info["key_bundle_published"], false);
    assert_eq!(cmd("channelContacts").handle(&mail, &json!([{}])).await.unwrap(), json!([]));
    assert!(cmd("channelIdentityStatus").handle(&mail, &json!([{}])).await.unwrap().is_null());
    let err = cmd("channelSend")
        .handle(&mail, &json!([["bob"], "hi", "body"]))
        .await
        .unwrap_err();
    assert_eq!(err, epix_user::XID_REQUIRED);

    // Link an identity: the node publishes its bundle into the hub, signed as
    // that identity, and reports it published.
    let alice = state.test_support_link_identity("alice").await;
    wait_for("alice's bundle in the hub", || async {
        state
            .identity_config_rows()
            .await
            .iter()
            .any(|r| r["xid"] == "alice.epix" && r["status"]["Channels"]["state"] == "published")
    })
    .await;
    let bundle = read_json(&state, &directory, "data/users/alice.epix/data.json").await.unwrap();
    assert_eq!(bundle["auth"], alice);
    assert!(bundle["auth_sig"].is_string(), "authenticated bundle: {bundle}");
    assert_eq!(bundle["v"], 6);
    assert!(bundle["dsa_pk"].is_string());
    assert!(bundle["dsa_sig"].is_string());
    assert!(epix_pairwise_engine::bundle::verify_bundle(&bundle));
    // The dedicated recipient credential is created without the identity
    // ever opening a client. Its key is independent of the message prekeys.
    let file = format!("data-key{alice}.json");
    let path = format!("data/users/alice.epix/{file}");
    let credential = read_json(&state, &directory, &path).await.unwrap();
    let seed = epix_envelope::IdentitySecret::new(
        state.derive_consumer_seed(epix_crypt::sealed::XID_RECIPIENT_DOMAIN, &alice).await,
    );
    assert_eq!(
        epix_pairwise_engine::bundle::recipient::verify(&bundle, &credential),
        Some(epix_crypt::sealed::public_key(&seed.seed).as_str())
    );
    assert!(read_json(&state, &mail_xite, &path).await.is_none());
    // A bundle names no xite and lives in the directory only.
    assert!(read_json(&state, &mail_xite, "data/users/alice.epix/data.json").await.is_none());
    assert!(mail_storage.list_files().unwrap().iter().all(|path| !path.starts_with("data/")));
    let content = read_json(&state, &directory, "data/users/alice.epix/content.json").await.unwrap();
    assert_eq!(content["cert_user_id"], "alice@xid.epix");
    assert_eq!(content["cert_auth_type"], "xid");
    assert!(content["signs"][&alice].is_string(), "signed as alice: {content}");
    assert!(content["files"]["data.json"]["sha512"].is_string());
    assert!(content["files"][&file]["sha512"].is_string());
    let info = info_cmd.handle(&mail, &json!([{}])).await.unwrap();
    assert_eq!(info["identity"]["xid"], "alice.epix");
    assert_eq!(info["identity"]["setup"]["state"], "published");
    assert_eq!(info["key_bundle_published"], true, "{info}");
    assert_eq!(info["identities"].as_array().unwrap().len(), 1);
    let status = cmd("channelIdentityStatus").handle(&mail, &json!([{}])).await.unwrap();
    assert_eq!(status["summary"], "channels: published");

    // A second identity gets its own directory; the first is untouched.
    let bob = state.test_support_link_identity("bob").await;
    wait_for("bob's bundle in the hub", || async {
        read_json(&state, &directory, "data/users/bob.epix/data.json").await.is_some()
            && state
                .identity_config_rows()
                .await
                .iter()
                .any(|r| r["xid"] == "bob.epix" && r["status"]["Channels"]["state"] == "published")
    })
    .await;
    let bob_bundle = read_json(&state, &directory, "data/users/bob.epix/data.json").await.unwrap();
    assert_eq!(bob_bundle["auth"], bob);
    let alice_again = read_json(&state, &directory, "data/users/alice.epix/data.json").await.unwrap();
    assert_eq!(alice_again["auth"], alice, "alice's slot was not clobbered");

    // Reads follow the xite's selected identity: Mail switched to bob sees bob.
    state.identity_select(&mail_xite, Some(&bob)).await.unwrap();
    let info = info_cmd.handle(&mail, &json!([{}])).await.unwrap();
    assert_eq!(info["identity"]["xid"], "bob.epix");
    assert_eq!(info["identities"].as_array().unwrap().len(), 2);
    // An explicit identity parameter overrides the xite's selection.
    let info = info_cmd.handle(&mail, &json!([{ "xid": "alice.epix" }])).await.unwrap();
    assert_eq!(info["identity"]["xid"], "alice.epix");

    // A Xite without a channel cannot use an old grant to read Mail.
    state
        .add_xite("epix1talk", XiteEntry {
            storage: XiteStorage::new(home.path().join("data/epix1talk")),
            content: Some(json!({ "address": "epix1talk", "files": {} })),
        })
        .await;
    let talk = WsSession::new(state.clone(), Some("epix1talk".into()));
    let err = threads.handle(&talk, &json!([{}])).await.unwrap_err();
    assert!(err.contains("permission"), "{err}");
    for grant in ["CHANNELS", "Channels:talk"] {
        state.add_permission("epix1talk", grant).await;
        let err = threads.handle(&talk, &json!([{}])).await.unwrap_err();
        assert!(err.contains("permission"), "{grant}: {err}");
    }
    assert!(
        !ChannelPlugin.ws_commands().iter().any(|c| c.name() == "channelSubscribe"),
        "a xite can still subscribe to channel events"
    );
    // The Mail page of the last release names its app on every call; the node
    // ignores it.
    assert!(threads.handle(&mail, &json!([{ "app": "mail" }])).await.is_ok());

    // How long the node keeps Mail's pool is the user's choice, made on Mail's
    // own page. It starts at "forever". Another xite cannot make it.
    let retention = cmd("channelSetRetention");
    let mail_page = WsSession::new(state.clone(), Some(mail_xite.clone()));
    let info = info_cmd.handle(&mail_page, &json!([{}])).await.unwrap();
    assert_eq!(info["retention"], "forever", "{info}");
    let set = retention.handle(&mail_page, &json!(["3m"])).await.unwrap();
    assert_eq!(set, json!({ "ok": true, "retention": "3m", "weeks": 15 }));
    let info = info_cmd.handle(&mail_page, &json!([{}])).await.unwrap();
    assert_eq!(info["retention"], "3m", "{info}");
    assert_eq!(state.pool_retention_weeks(&mail_xite).await, Some(15));
    assert_eq!(state.pool_retention_weeks(&directory).await, None, "only Mail's pool is set");
    for bad in [json!(["2 weeks"]), json!([15]), json!([]), json!([""])] {
        let err = retention.handle(&mail_page, &bad).await.unwrap_err();
        assert!(err.contains("channelSetRetention"), "{bad}: {err}");
    }
    assert_eq!(state.pool_retention_weeks(&mail_xite).await, Some(15), "a refused choice changed it");
    let err = retention.handle(&talk, &json!(["1m"])).await.unwrap_err();
    assert!(err.contains("permission"), "{err}");
    assert_eq!(state.pool_retention_weeks(&mail_xite).await, Some(15));
    let set = retention.handle(&mail_page, &json!([{ "retention": "forever" }])).await.unwrap();
    assert_eq!(set["weeks"], Value::Null, "{set}");
    assert_eq!(info_cmd.handle(&mail_page, &json!([{}])).await.unwrap()["retention"], "forever");

    // Turning channels on or off is an operator action: a page without ADMIN
    // (Mail included) is refused at dispatch.
    let mut registry = CommandRegistry::empty();
    for c in ChannelPlugin.ws_commands() {
        registry.register(c);
    }
    let err = registry
        .dispatch(&mail_page, "channelIdentitySetEnabled", &json!([bob, false]), 7)
        .await
        .unwrap_err();
    assert!(err.contains("permission"), "{err}");
    let err = registry
        .dispatch(&talk, "channelIdentitySetEnabled", &json!([bob, false]), 8)
        .await
        .unwrap_err();
    assert!(err.contains("permission"), "{err}");
    // Turning channels off for an identity stops indexing it (state "off");
    // turning them back on schedules the setup again.
    let off = cmd("channelIdentitySetEnabled")
        .handle(&mail, &json!([bob, false]))
        .await
        .unwrap();
    assert_eq!(off["state"], "off");
    let on = cmd("channelIdentitySetEnabled")
        .handle(&mail, &json!([bob, true]))
        .await
        .unwrap();
    assert_eq!(on["state"], "keys");
    wait_for("bob republished", || async {
        state
            .identity_config_rows()
            .await
            .iter()
            .any(|r| r["xid"] == "bob.epix" && r["status"]["Channels"]["state"] == "published")
    })
    .await;

    // Removing an identity drops its private index rows; the hub keeps the
    // bundle it already published (nothing can sign a removal).
    assert!(state.identity_remove(&bob).await);
    wait_for("bob forgotten", || async {
        let info = info_cmd.handle(&mail, &json!([{}])).await.unwrap();
        !info["identities"].as_array().unwrap().iter().any(|i| i["xid"] == "bob.epix")
    })
    .await;
    assert!(read_json(&state, &directory, "data/users/bob.epix/data.json").await.is_some());
    // Mail's override pointed at bob and was cleared with him: it inherits
    // the default (alice) again.
    let info = info_cmd.handle(&mail, &json!([{}])).await.unwrap();
    assert_eq!(info["identity"]["xid"], "alice.epix");

    // On a public gateway every page is refused, Epix Mail included, so no
    // visitor acts as the gateway node's identity; the operator socket is not.
    state.config_set("ui_restrict", json!(true)).await;
    let mail_page = WsSession::new(state.clone(), Some(mail_xite.clone()));
    for (session, who) in [(&mail_page, "mail"), (&talk, "talk")] {
        let err = info_cmd.handle(session, &json!([{}])).await.unwrap_err();
        assert!(err.contains("public gateways"), "{who}: {err}");
        let err = threads.handle(session, &json!([{}])).await.unwrap_err();
        assert!(err.contains("public gateways"), "{who}: {err}");
    }
    assert!(info_cmd.handle(&mail, &json!([{}])).await.is_ok());
}
