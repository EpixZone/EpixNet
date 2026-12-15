//! A node of an earlier release, started with this one: on the first start,
//! with no prompt, its mail moves into Epix Mail's own private file, the old
//! pool in the xID xite is retired, and every identity publishes new keys.
//! The second start changes nothing.
//!
//! This file holds ONE test on purpose: the two lab variables are read once
//! per process.

mod common;

use epix_channel::{ChannelDb, CutoverStep, IdentityDb, IdentitySetup};
use epix_plugin::Plugin;
use epix_plugins::channel::ChannelPlugin;
use epix_ui::state::{AppState, XiteEntry};
use epix_ui::{WsCommand, WsSession};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const CONVERSATION: &str = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";

struct Xites {
    directory_key: String,
    directory: String,
    mail_key: String,
    mail: String,
}

#[test]
fn an_earlier_releases_node_is_moved_over_on_its_first_start() {
    let directory_key = epix_crypt::new_seed();
    let mail_key = epix_crypt::new_seed();
    let xites = Xites {
        directory: epix_crypt::privatekey_to_address(&directory_key).unwrap(),
        mail: epix_crypt::privatekey_to_address(&mail_key).unwrap(),
        directory_key,
        mail_key,
    };
    // Set before the runtime starts, so no other thread reads the environment.
    common::name_lab_xites(&xites.mail, &xites.directory);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(first_and_second_start(xites));
}

fn command(name: &str) -> Arc<dyn WsCommand> {
    ChannelPlugin
        .ws_commands()
        .into_iter()
        .find(|c| c.name() == name)
        .unwrap_or_else(|| panic!("{name}"))
}

/// A node on `home` holding both xites, with channels started.
async fn start_node(
    home: &Path,
    xites: &Xites,
    first: bool,
) -> (Arc<AppState>, XiteStorage, XiteStorage) {
    let state = AppState::with_data_dir("test", home);
    let directory_files = XiteStorage::new(home.join("data").join(&xites.directory));
    let directory_root = if first {
        // What a released node holds: the xID xite still declares the pool
        // and a shard of it is on disk.
        common::write_directory_with_old_pool(
            &xites.directory_key,
            &xites.directory,
            &directory_files,
        )
        .0
    } else {
        serde_json::from_slice(&directory_files.read("content.json").unwrap()).unwrap()
    };
    state
        .add_xite(
            &xites.directory,
            XiteEntry {
                storage: directory_files.clone(),
                content: Some(directory_root),
            },
        )
        .await;
    let mail_files = XiteStorage::new(home.join("data").join(&xites.mail));
    let mail_root = if first {
        // Weeks from before the pool's own start are left over in Mail's folder.
        mail_files.write("pool/w-1/00.json", b"{}").unwrap();
        common::write_channel_xite(&xites.mail_key, &xites.mail, &mail_files)
    } else {
        serde_json::from_slice(&mail_files.read("content.json").unwrap()).unwrap()
    };
    state
        .add_xite(
            &xites.mail,
            XiteEntry {
                storage: mail_files.clone(),
                content: Some(mail_root),
            },
        )
        .await;
    (state, directory_files, mail_files)
}

async fn wait_for<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..600 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn first_and_second_start(xites: Xites) {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let private = home.join("private");
    let (state, directory_files, mail_files) = start_node(home, &xites, true).await;
    let alice = state.test_support_link_identity("alice").await;

    // The single private file of the earlier release: alice's identity, set
    // up and published with a bundle this release cannot use, and her mail.
    {
        let old = ChannelDb::open(private.join("channels.db")).unwrap();
        let id = old
            .upsert_identity(
                "alice.epix",
                &alice,
                0,
                Some(r#"{"v":3,"xid":"alice.epix"}"#),
            )
            .unwrap();
        old.set_identity_setup(
            id,
            &IdentitySetup {
                state: "published".into(),
                published_path: Some("data/users/alice.epix/data.json".into()),
                published_ms: 5,
                published_peers: 3,
                ..IdentitySetup::default()
            },
        )
        .unwrap();
        let members = vec!["alice.epix".to_string(), "bob.epix".to_string()];
        old.insert_sent(
            id,
            CONVERSATION,
            Some("bob.epix"),
            &members,
            "alice.epix",
            "Plans",
            "sent before the upgrade",
            1_700_000_000_000,
        )
        .unwrap();
        old.import_legacy(
            id,
            CONVERSATION,
            "bob.epix",
            false,
            &members,
            "Plans",
            "received before the upgrade",
            1_700_000_100_000,
            &[9u8; 16],
        )
        .unwrap();
    }
    // The old bundle in the directory, in alice's own folder.
    let old_bundle =
        json!({ "v": 3, "xid": "alice.epix", "auth": alice, "ik": "old", "spk": "old" });
    directory_files
        .write(
            "data/users/alice.epix/data.json",
            &serde_json::to_vec(&old_bundle).unwrap(),
        )
        .unwrap();
    let old_shard = "pool/w2956/0a.json";
    assert!(directory_files.read(old_shard).is_ok());

    // First start. No command is given and no setting is changed.
    ChannelPlugin.start(&state);
    let mail_page = WsSession::new(state.clone(), Some(xites.mail.clone()));
    let conversation = command("channelConversation");
    wait_for("the channel plugin", || async {
        conversation
            .handle(&mail_page, &json!([{ "conv_id": CONVERSATION }]))
            .await
            .is_ok()
    })
    .await;

    // The mail is where Mail reads it, with direction and time kept.
    let shown = conversation
        .handle(&mail_page, &json!([{ "conv_id": CONVERSATION }]))
        .await
        .unwrap();
    let rows: Vec<(String, String, i64)> = shown["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["body"].as_str().unwrap().to_string(),
                m["dir"].as_str().unwrap().to_string(),
                m["sent_ms"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (
                "sent before the upgrade".to_string(),
                "out".to_string(),
                1_700_000_000_000
            ),
            (
                "received before the upgrade".to_string(),
                "in".to_string(),
                1_700_000_100_000
            ),
        ]
    );
    let threads = command("channelThreads")
        .handle(&mail_page, &json!([{}]))
        .await
        .unwrap();
    assert_eq!(threads["threads"].as_array().unwrap().len(), 1, "{threads}");

    // The private files are in their new place; the old one is kept as a copy.
    assert!(!private.join("channels.db").exists());
    assert!(private.join("channels.db.pre-split").is_file());
    assert!(private
        .join("channels")
        .join(format!("{}.db", xites.mail))
        .is_file());
    assert!(private.join("channels/identity.db").is_file());

    // The old pool is retired: parked where the node serves nothing from,
    // gone from the xID xite, and no pool of this node any more.
    assert!(directory_files.read(old_shard).is_err());
    assert!(!home
        .join("data")
        .join(&xites.directory)
        .join("pool")
        .exists());
    assert!(private
        .join("channels/old-pool/directory/w2956/0a.json")
        .is_file());
    assert!(state.pool_rules_for(&xites.directory).await.is_empty());
    assert!(!state.is_pool_shard(&xites.directory, old_shard).await);

    // Alice publishes a bundle of the new format without being asked.
    wait_for("alice's new bundle", || async {
        state
            .identity_config_rows()
            .await
            .iter()
            .any(|r| r["xid"] == "alice.epix" && r["status"]["Channels"]["state"] == "published")
    })
    .await;
    let bundle: Value = serde_json::from_slice(
        &directory_files
            .read("data/users/alice.epix/data.json")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bundle["v"], 5, "{bundle}");
    assert!(epix_pairwise_engine::bundle::verify_bundle(&bundle));
    assert_eq!(bundle["auth"], alice);
    assert!(
        bundle["pqk"].is_string(),
        "the bundle carries a post-quantum key: {bundle}"
    );

    // The cutover is recorded as finished, and Mail's own old weeks go once
    // its pool rule is known.
    {
        let identity_db = IdentityDb::open(private.join("channels/identity.db")).unwrap();
        assert_eq!(identity_db.cutover_step().unwrap(), Some(CutoverStep::Done));
        assert_eq!(identity_db.identities().unwrap().len(), 1);
    }
    wait_for("Mail's weeks from before its pool", || async {
        mail_files.read("pool/w-1/00.json").is_err()
    })
    .await;

    // A message alice writes now goes into Mail's pool, never the directory's.
    let info = command("channelSessionInfo")
        .handle(&mail_page, &json!([{}]))
        .await
        .unwrap();
    assert_eq!(info["channel"], xites.mail, "{info}");
    assert_eq!(info["channel_state"], "ready", "{info}");

    // Second start, on the same data: nothing is moved again and the mail is
    // still there.
    drop(mail_page);
    let before = std::fs::read(private.join("channels.db.pre-split")).unwrap();
    let (again, directory_files, _mail_files) = start_node(home, &xites, false).await;
    again.test_support_link_identity("alice").await;
    ChannelPlugin.start(&again);
    let page = WsSession::new(again.clone(), Some(xites.mail.clone()));
    wait_for("the channel plugin after a restart", || async {
        conversation
            .handle(&page, &json!([{ "conv_id": CONVERSATION }]))
            .await
            .is_ok()
    })
    .await;
    let shown = conversation
        .handle(&page, &json!([{ "conv_id": CONVERSATION }]))
        .await
        .unwrap();
    assert_eq!(shown["messages"].as_array().unwrap().len(), 2, "{shown}");
    assert_eq!(
        std::fs::read(private.join("channels.db.pre-split")).unwrap(),
        before
    );
    assert!(!private.join("channels.db").exists());
    assert!(again.pool_rules_for(&xites.directory).await.is_empty());
    assert!(directory_files.read(old_shard).is_err());
}
