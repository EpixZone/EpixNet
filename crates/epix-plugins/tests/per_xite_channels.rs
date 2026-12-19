//! Two ordinary pages exchange messages through separate signed pools. Only
//! the directory is installed at boot. This binary names one lab directory
//! before starting the runtime, since the plugin reads that setting once.

mod common;

use epix_plugin::Plugin;
use epix_plugins::channel::{
    flush_mobile_channel, mail_xite, ChannelPlugin, ChannelState, CHANNEL_CAP, EPIX_MAIL_XITE,
};
use epix_ui::command::CommandRegistry;
use epix_ui::state::{AppState, OnDemandResolver, ResolvedHost, XiteEntry, PRIVATE_CHANNELS};
use epix_ui::WsSession;
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::time::{sleep, timeout, Duration, Instant};

const CONVERSATION: &str = "0123456789abcdef0123456789abcdef";

// A missing loader would conceal a regression that tried to install Mail.
#[derive(Default)]
struct CloneRequests(Mutex<Vec<String>>);

#[async_trait::async_trait]
impl OnDemandResolver for CloneRequests {
    async fn ensure(&self, host: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(host.to_owned());
        Err("offline test".into())
    }

    async fn resolve(&self, _: &str) -> Option<ResolvedHost> {
        None
    }
}

#[test]
fn private_channels_work_without_mail_and_keep_conversations_separate() {
    let key = epix_crypt::new_seed();
    let directory = epix_crypt::privatekey_to_address(&key).unwrap();
    let mail_key = epix_crypt::new_seed();
    let mail = epix_crypt::privatekey_to_address(&mail_key).unwrap();
    common::name_lab_xites(&mail, &directory);
    let home = tempfile::tempdir().unwrap();
    let (first, second) =
        runtime().block_on(exercise_channels(home.path(), &key, &directory, &mail_key));
    runtime().block_on(after_restart(home.path(), &directory, &first, &second));
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

async fn install_channel(state: &Arc<AppState>, data: &Path) -> WsSession {
    install_using(state, data, &epix_crypt::new_seed()).await
}

async fn install_using(state: &Arc<AppState>, data: &Path, key: &str) -> WsSession {
    let address = epix_crypt::privatekey_to_address(key).unwrap();
    let storage = XiteStorage::new(data.join(&address));
    let root = common::write_channel_xite(key, &address, &storage);
    state
        .add_xite(
            &address,
            XiteEntry {
                storage,
                content: Some(root),
            },
        )
        .await;
    WsSession::new(state.clone(), Some(address))
}

async fn wait_for_bundles(state: &AppState) {
    timeout(Duration::from_secs(60), async {
        loop {
            let rows = state.identity_config_rows().await;
            if ["alice.epix", "bob.epix"].iter().all(|xid| {
                rows.iter().any(|row| {
                    row["xid"] == *xid && row["status"]["Channels"]["state"] == "published"
                })
            }) {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("default channel setup must publish both identities without Mail");
}

async fn wait_for_channel(commands: &CommandRegistry, page: &WsSession) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let response = commands
            .dispatch(page, "channelSessionInfo", &json!([]), 2)
            .await;
        if let Ok(info) = &response {
            if info["channel_state"] == "ready" {
                return info.clone();
            }
        }
        assert!(
            Instant::now() < deadline,
            "granted channel did not start: {response:?}"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

async fn exercise_channels(
    home: &Path,
    directory_key: &str,
    directory: &str,
    mail_key: &str,
) -> (String, String) {
    let data = home.join("data");
    let state = AppState::with_data_dir("test", home);
    let storage = XiteStorage::new(data.join(directory));
    let root = common::write_directory(directory_key, directory, &storage);
    state
        .add_xite(
            directory,
            XiteEntry {
                storage,
                content: Some(root),
            },
        )
        .await;

    let mut commands = CommandRegistry::empty();
    for command in ChannelPlugin.ws_commands() {
        commands.register(command);
    }
    let clones = Arc::new(CloneRequests::default());
    state.set_on_demand(clones.clone()).await;
    ChannelPlugin.start(&state);
    let alice = state.test_support_link_identity("alice").await;
    let bob = state.test_support_link_identity("bob").await;
    wait_for_bundles(&state).await;
    assert!(!state.has_xite(EPIX_MAIL_XITE).await);

    let files = home.join("private/channels");
    assert!(files.join("identity.db").is_file());
    let mail_file = files.join(format!("{}.db", mail_xite()));
    assert!(!mail_file.exists());
    let first = install_channel(&state, &data).await;
    let second = install_channel(&state, &data).await;
    let operator = WsSession::new_trusted(state.clone(), None);
    let conversation = json!([{"conv_id": CONVERSATION}]);
    for page in [&first, &second] {
        let address = page.address().unwrap();
        assert!(commands
            .dispatch(page, "channelThreads", &json!([]), 1)
            .await
            .is_err());
        state.add_permission(address, PRIVATE_CHANNELS).await;
        state.identity_select(address, Some(&alice)).await.unwrap();
        let info = wait_for_channel(&commands, page).await;
        assert_eq!(info["channel"], address);
        assert_eq!(info["identity"]["xid"], "alice.epix");
        let visible = info.to_string();
        assert!(
            !visible.contains("bob.epix") && !visible.contains(&bob),
            "{info}"
        );
    }

    revoke_during_send(&commands, &first).await;
    check_client_boundaries(&commands, &first, &second, &alice, &bob).await;

    // Both pages use the same sender, recipient and conversation ID. The
    // second must start empty, even after the first has sent a message.
    let cases = [(&first, "first body"), (&second, "second body")];
    for (page, body) in cases {
        send_to_bob(&commands, page, body, &data).await;
    }

    // There is no peer in this fixture. Appending to the local shard still
    // wakes the normal indexer, which delivers to Bob under each Xite.
    for (page, body) in cases {
        check_delivery(&commands, page, &operator, &bob, body).await;
    }

    check_runtime_controls(&commands, &first).await;
    state
        .remove_permission(first.address().unwrap(), PRIVATE_CHANNELS)
        .await;
    assert!(commands
        .dispatch(&first, "channelConversation", &conversation, 9)
        .await
        .is_err());
    let stale = HashSet::from([first.address().unwrap().to_owned()]);
    let badges = state.notification_query_for(Some(&stale)).await;
    assert_eq!(badges["results"], json!([]), "revoked badge: {badges}");
    let revoked = json!([{"channel": first.address().unwrap(), "xid": "bob.epix"}]);
    assert!(commands
        .dispatch(&operator, "channelThreads", &revoked, 9)
        .await
        .is_err());
    let other = commands
        .dispatch(&second, "channelConversation", &conversation, 10)
        .await
        .unwrap();
    assert_eq!(other["messages"][0]["body"], "second body");
    assert!(!state.has_xite(EPIX_MAIL_XITE).await);
    // A first-party Mail install is optional and may come and go at runtime.
    assert!(!mail_file.exists());
    let page = install_using(&state, &data, mail_key).await;
    assert_eq!(
        wait_for_channel(&commands, &page).await["channel"],
        mail_xite()
    );
    assert!(mail_file.is_file());
    assert!(state.remove_xite(mail_xite()).await);
    assert!(commands
        .dispatch(&page, "channelThreads", &json!([]), 8)
        .await
        .is_err());
    assert!(mail_file.is_file());
    let requests = clones.0.lock().unwrap();
    assert!(
        requests.is_empty(),
        "unexpected automatic Xite downloads: {requests:?}"
    );
    (
        first.address().unwrap().to_owned(),
        second.address().unwrap().to_owned(),
    )
}

async fn check_runtime_controls(commands: &CommandRegistry, page: &WsSession) {
    let state = &page.state;
    let address = page.address().unwrap();
    let query = json!([{"conv_id":CONVERSATION}]);
    assert!(!state.local_feed_rows(10).await.is_empty());
    state.config_set("ui_restrict", json!(true)).await;
    assert!(state.local_feed_rows(10).await.is_empty());
    assert_eq!(state.notification_query().await["results"], json!([]));
    assert!(commands
        .dispatch(page, "channelConversation", &query, 11)
        .await
        .is_err());
    state.config_set("ui_restrict", json!(false)).await;

    for switch in ["channel_enabled", "plugin", "serving"] {
        for enabled in [false, true] {
            match switch {
                "serving" => assert!(state.set_serving(address, enabled).await),
                "plugin" => state.set_plugin_enabled("Channel", enabled).await,
                _ => state.config_set(switch, json!(enabled)).await,
            }
            let read = commands
                .dispatch(page, "channelConversation", &query, 12)
                .await;
            if enabled {
                assert_eq!(read.unwrap()["messages"][0]["body"], "first body");
            } else {
                assert!(read.is_err(), "{switch}");
                assert!(state
                    .local_feed_rows(10)
                    .await
                    .iter()
                    .all(|row| row["site"] != address));
            }
        }
    }
}

async fn after_restart(home: &Path, directory: &str, first: &str, second: &str) {
    let state = AppState::with_data_dir("test", home);
    for address in [directory, first, second] {
        let storage = XiteStorage::new(home.join("data").join(address));
        let root = serde_json::from_slice(
            &std::fs::read(home.join("data").join(address).join("content.json")).unwrap(),
        )
        .unwrap();
        state
            .add_xite(
                address,
                XiteEntry {
                    storage,
                    content: Some(root),
                },
            )
            .await;
    }
    let clones = Arc::new(CloneRequests::default());
    state.set_on_demand(clones.clone()).await;
    let mut commands = CommandRegistry::empty();
    for command in ChannelPlugin.ws_commands() {
        commands.register(command);
    }
    ChannelPlugin.start(&state);
    let live = WsSession::new(state.clone(), Some(second.to_owned()));
    wait_for_channel(&commands, &live).await;
    let query = json!([{"conv_id":CONVERSATION}]);
    let read = commands
        .dispatch(&live, "channelConversation", &query, 15)
        .await
        .unwrap();
    assert_eq!(read["messages"][0]["body"], "second body");
    let parked = WsSession::new(state.clone(), Some(first.to_owned()));
    assert!(commands
        .dispatch(&parked, "channelConversation", &query, 16)
        .await
        .is_err());
    state.add_permission(first, PRIVATE_CHANNELS).await;
    let read = commands
        .dispatch(&parked, "channelConversation", &query, 17)
        .await
        .unwrap();
    assert_eq!(read["messages"][0]["body"], "first body");
    assert!(!state.has_xite(mail_xite()).await);
    assert!(clones.0.lock().unwrap().is_empty());
}

// Hold the shared staging lock so the command really crosses a grant
// change after resolving its Xite and before committing any records.
async fn revoke_during_send(commands: &CommandRegistry, page: &WsSession) {
    let state = &page.state;
    let address = page.address().unwrap();
    let context = state.capability::<ChannelState>(CHANNEL_CAP).unwrap();
    let guard = context.outbox_lock.lock().await;
    let params = json!([["bob"], "never sent", "revoked"]);
    let send = commands.dispatch(page, "channelSend", &params, 22);
    tokio::pin!(send);
    assert!(timeout(Duration::from_millis(100), &mut send)
        .await
        .is_err());
    state.remove_permission(address, PRIVATE_CHANNELS).await;
    drop(guard);
    let error = timeout(Duration::from_secs(10), send)
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error.contains("inactive") || error.contains("permission"),
        "{error}"
    );
    state.add_permission(address, PRIVATE_CHANNELS).await;
    let session = wait_for_channel(commands, page).await;
    assert_eq!(session["outbox_pending"], 0);
    let sent = commands
        .dispatch(page, "channelSent", &json!([]), 23)
        .await
        .unwrap();
    assert_eq!(sent["messages"], json!([]));
}

async fn check_client_boundaries(
    commands: &CommandRegistry,
    first: &WsSession,
    second: &WsSession,
    alice: &str,
    bob: &str,
) {
    // A messaging grant cannot administer the node's identity setup.
    for (command, params) in [
        ("channelIdentitySetup", json!([])),
        ("channelKeyBundlePublish", json!([])),
        ("channelSetRetention", json!(["1m"])),
        ("channelIdentityStatus", json!([])),
        ("channelIdentityUseThisComputer", json!([])),
        ("channelIdentityRetire", json!([])),
        ("channelIdentitySetEnabled", json!([alice, false])),
    ] {
        let error = commands
            .dispatch(first, command, &params, 2)
            .await
            .unwrap_err();
        assert!(error.contains("permission"), "{command}: {error}");
    }

    for selector in [
        json!({"channel": second.address().unwrap()}),
        json!({"xid": "bob.epix"}),
        json!({"auth_address": bob}),
        json!({"auth": bob}),
    ] {
        let refused = commands
            .dispatch(first, "channelThreads", &json!([selector]), 5)
            .await;
        assert!(
            refused.is_err(),
            "ordinary page overrode {selector}: {refused:?}"
        );
    }

    let wrong_identity = json!([["bob"],"subject","body",{"xid":"bob.epix"}]);
    assert!(commands
        .dispatch(first, "channelSend", &wrong_identity, 5)
        .await
        .is_err());
    let wrong_pool = json!([["bob"], "subject", "body", {"channel": second.address().unwrap()}]);
    assert!(commands
        .dispatch(first, "channelSend", &wrong_pool, 5)
        .await
        .is_err());
}

async fn send_to_bob(commands: &CommandRegistry, page: &WsSession, body: &str, data: &Path) {
    let conversation = json!([{"conv_id": CONVERSATION}]);
    let before = commands
        .dispatch(page, "channelConversation", &conversation, 3)
        .await
        .unwrap();
    assert_eq!(before["messages"], json!([]));
    let mut deltas = page.state.subscribe_pool_deltas();
    let send = json!([["bob"], "shared subject", body, CONVERSATION]);
    let sent = commands
        .dispatch(page, "channelSend", &send, 4)
        .await
        .unwrap();
    assert_eq!(sent["envelopes"], 1, "{sent}");
    assert_eq!(sent["conv_id"], CONVERSATION);
    let delta = timeout(Duration::from_secs(30), deltas.recv())
        .await
        .expect("no local pool append")
        .unwrap();
    assert_eq!(delta.address, page.address().unwrap());
    assert_eq!(delta.records.len(), 1);
    let indexed = timeout(
        Duration::from_secs(30),
        flush_mobile_channel(&page.state, &delta.address),
    )
    .await;
    assert!(indexed.expect("mobile index did not drain"));

    let storage = XiteStorage::new(data.join(page.address().unwrap()));
    assert!(!common::pool_files(&storage).is_empty());
}

async fn check_delivery(
    commands: &CommandRegistry,
    page: &WsSession,
    operator: &WsSession,
    bob: &str,
    body: &str,
) {
    let conversation = json!([{"conv_id": CONVERSATION}]);
    let address = page.address().unwrap();
    let sent = commands
        .dispatch(page, "channelSent", &json!([]), 6)
        .await
        .unwrap();
    assert_eq!(sent["messages"].as_array().unwrap().len(), 1);
    assert_eq!(sent["messages"][0]["body"], body);
    page.state
        .identity_select(address, Some(bob))
        .await
        .unwrap();
    let rows = commands
        .dispatch(page, "channelConversation", &conversation, 7)
        .await
        .unwrap();
    let received = &rows["messages"];

    assert_eq!(received.as_array().unwrap().len(), 1);
    assert_eq!(received[0]["dir"], "in");
    assert_eq!(received[0]["sender_xid"], "alice.epix");
    assert_eq!(received[0]["body"], body);

    // A mobile wake samples only the Xites whose notifications the user
    // enabled. The other pool uses the very same conversation ID.
    let opted_in = HashSet::from([address.to_owned()]);
    let badges = page.state.notification_query_for(Some(&opted_in)).await;
    let entries = badges["results"].as_array().unwrap();
    assert!(entries.iter().all(|entry| entry["site"] == address));
    let unread: i64 = entries
        .iter()
        .map(|entry| entry["count"].as_i64().unwrap())
        .sum();
    assert_eq!(unread, 1, "{badges}");

    let query = json!([{"channel": address, "xid": "bob.epix", "conv_id": CONVERSATION}]);
    let selected = commands
        .dispatch(operator, "channelConversation", &query, 8)
        .await
        .unwrap();
    assert_eq!(&selected["messages"], received);
}
