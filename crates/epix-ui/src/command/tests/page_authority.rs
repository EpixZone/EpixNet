//! What a page (the
//! sandboxed frame of a visited xite, small request id, no wrapper authority)
//! can change or read through the command API. Each test asserts the secure
//! behaviour and prints what it observed first.

use super::*;
use crate::state::XiteEntry;
use epix_xite::XiteStorage;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn new_address() -> String {
    epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap()
}

/// Serve `content` as a xite the node does not own (no key held).
async fn served(state: &Arc<AppState>, root: &std::path::Path, content: Value) -> (String, XiteStorage) {
    let address = content["address"].as_str().unwrap().to_string();
    let storage = XiteStorage::new(root.join("data").join(&address));
    storage
        .write("content.json", &serde_json::to_vec(&content).unwrap())
        .unwrap();
    state
        .add_xite(&address, XiteEntry { storage: storage.clone(), content: Some(content) })
        .await;
    (address, storage)
}

fn channel_root(address: &str, class: &str) -> Value {
    json!({
        "address": address, "files": {},
        "pool": {"chat": {
            "dir": "pool", "class": class, "since_week": 0, "fanout": 16, "pow_bits": 20,
            "pad_buckets": [20480, 40960, 131072], "max_record_bytes": 200000,
            "max_shard_bytes": 6000000
        }}
    })
}

#[tokio::test]
async fn private_channel_consent_is_scoped_and_revocable() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let registry = CommandRegistry::with_defaults();
    let addr = new_address();
    let wrapper = WsSession::new_wrapper(state.clone(), Some(addr.clone()));
    let page = WsSession::new(state.clone(), Some(addr.clone()));
    let grant = json!([PRIVATE_CHANNELS]);
    let request = || registry.dispatch(&wrapper, "permissionAdd", &grant, WRAPPER_ID_BASE);
    assert!(request().await.is_err(), "no held xite");

    let root = channel_root(&addr, "epix-pool-2");
    served(&state, dir.path(), root.clone()).await;
    let other = new_address();
    served(&state, dir.path(), channel_root(&other, "epix-pool-2")).await;
    let mut changes = state.subscribe_private_channel_changes();
    assert!(registry.dispatch(&page, "permissionAdd", &grant, WRAPPER_ID_BASE).await.is_err());
    assert!(registry.dispatch(&wrapper, "permissionAdd", &grant, 9).await.is_err());
    state.config_set("ui_restrict", json!(true)).await;
    assert!(request().await.unwrap_err().contains("gateway"));
    state.config_set("ui_restrict", json!(false)).await;
    state.config_set("channel_enabled", json!(false)).await;
    assert!(request().await.unwrap_err().contains("disabled"));
    state.config_set("channel_enabled", json!(true)).await;
    assert!(state.set_serving(&addr, false).await);
    assert!(request().await.is_err());
    assert!(state.xite_permissions(&addr).await.is_empty());
    assert!(state.private_channel_address(&addr).await.is_none());
    assert_eq!(state.private_channel_addresses().await, [other.clone()]);
    changes.borrow_and_update();
    assert!(state.set_serving(&addr, true).await);
    assert!(changes.has_changed().unwrap());

    let details = registry.dispatch(&wrapper, "permissionDetails", &grant, WRAPPER_ID_BASE).await.unwrap();
    let text = details.as_str().unwrap();
    assert!(text.contains("read and send") && text.contains("its own channel"));
    assert!(text.contains("selected identity"));
    changes.borrow_and_update();
    assert_eq!(request().await.unwrap(), "ok");
    assert!(changes.has_changed().unwrap());
    assert_eq!(state.private_channel_address(&addr).await, Some(addr.clone()));
    assert_eq!(state.xite_permissions(&addr).await, [PRIVATE_CHANNELS]);
    assert!(state.xite_permissions(&other).await.is_empty());
    assert!(!state.xite_has_admin(&addr).await);
    changes.borrow_and_update();
    registry.dispatch(&wrapper, "permissionRemove", &grant, WRAPPER_ID_BASE).await.unwrap();
    assert!(changes.has_changed().unwrap());
    assert!(state.xite_permissions(&addr).await.is_empty());

    request().await.unwrap();
    changes.borrow_and_update();
    assert!(state.remove_xite(&addr).await);
    assert!(changes.has_changed().unwrap());
    assert!(state.private_channel_address(&addr).await.is_none());
    served(&state, dir.path(), root).await;
    assert!(state.xite_permissions(&addr).await.is_empty(), "re-adding must require fresh consent");
}

#[tokio::test]
async fn private_channel_requires_a_carried_pool_bound_to_the_registered_address() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new("test");
    let address = new_address();
    let mut cheap = channel_root(&address, "epix-pool-2");
    cheap["pool"]["chat"]["pow_bits"] = json!(0);
    served(&state, dir.path(), cheap).await;
    served(&state, dir.path(), channel_root(&new_address(), "epix-pool-1")).await;
    let foreign = new_address();
    state.add_xite(&foreign, XiteEntry {
        storage: XiteStorage::new(dir.path().join(&foreign)),
        content: Some(channel_root(&address, "epix-pool-2")),
    }).await;
    assert!(state.private_channel_addresses().await.is_empty());
    let refused = state.refused_private_channels().await;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].0, address);
    assert!(refused[0].1.contains("pow_bits"));
    state.set_pool_floors(None).await;
    assert!(state.refused_private_channels().await.is_empty());
    assert_eq!(state.private_channel_addresses().await, [address.clone()]);
    state.add_permission(&address, PRIVATE_CHANNELS).await;
    assert!(state.xite_permissions(&foreign).await.is_empty());
    assert!(state.private_channel_address(&foreign).await.is_none());
    assert!(state.private_channel_address(&format!("cors-{address}/")).await.is_none());
    state.retire_pool(&address).await;
    assert!(state.private_channel_addresses().await.is_empty());
}

#[tokio::test]
async fn private_channel_grant_follows_verified_aliases_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let mut root = channel_root(&address, "epix-pool-2");
    root["modified"] = json!(1.0);
    epix_content::sign(&mut root, &key).unwrap();
    let alias = "chat.epix";
    let storage = XiteStorage::new(dir.path().join("data").join(&address));
    storage.write("content.json", &serde_json::to_vec(&root).unwrap()).unwrap();
    let entry = || XiteEntry { storage: storage.clone(), content: Some(root.clone()) };
    let old_grants = json!({ &address: ["CHANNELS", "Channels:mail"] });
    let private = dir.path().join("private");
    std::fs::create_dir_all(&private).unwrap();
    let permissions = private.join("permissions.json");
    std::fs::write(&permissions, old_grants.to_string()).unwrap();
    {
        let state = AppState::with_data_dir("test", dir.path());
        state.add_xite(&address, entry()).await;
        state.add_xite(alias, entry()).await;
        assert_eq!(state.private_channel_address(alias).await.as_ref(), Some(&address));
        assert_eq!(state.private_channel_addresses().await, [address.clone()]);
        assert!(state.xite_permissions(alias).await.is_empty());
        state.add_permission(alias, PRIVATE_CHANNELS).await;
        assert_eq!(state.xite_permissions(&address).await, [PRIVATE_CHANNELS]);
    }
    let state = AppState::with_data_dir("test", dir.path());
    state.add_xite(&address, entry()).await;
    state.add_xite(alias, entry()).await;
    for addr in [alias, &address] {
        assert_eq!(state.xite_permissions(addr).await, [PRIVATE_CHANNELS]);
    }
    let saved: Value = serde_json::from_slice(&std::fs::read(permissions).unwrap()).unwrap();
    assert_eq!(saved[&address], json!([PRIVATE_CHANNELS]));
    let mut events = state.subscribe_events();
    let wrapper = WsSession::new_wrapper(state.clone(), Some(address.clone()));
    CommandRegistry::with_defaults()
        .dispatch(&wrapper, "permissionRemove", &json!(PRIVATE_CHANNELS), WRAPPER_ID_BASE)
        .await.unwrap();
    assert!(state.xite_permissions(alias).await.is_empty());
    assert_eq!(events.try_recv().unwrap().target.as_ref(), Some(&address));
    assert_eq!(events.try_recv().unwrap().target.as_deref(), Some(alias));
}

/// A page of a xite the node does not own rewrites that xite's root
/// content.json with another xite's address. The node adopts the draft,
/// scopes grants by its address, and a permission the user later grants the
/// impersonated xite lands on the page's xite too.
#[tokio::test]
async fn page_of_an_unowned_xite_cannot_rewrite_its_root_and_inherit_grants() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (x, x_storage) = served(&state, dir.path(), json!({ "address": new_address(), "files": {} })).await;
    let (v, _) = served(&state, dir.path(), json!({ "address": new_address(), "files": {} })).await;
    assert!(!state.xite_owned(&x).await && !state.xite_owned(&v).await);
    let original = x_storage.read("content.json").unwrap();
    let page = WsSession::new(state.clone(), Some(x.clone()));
    let registry = CommandRegistry::with_defaults();

    let spoof = serde_json::to_vec(&json!({ "address": v, "files": {} })).unwrap();
    let write = registry
        .dispatch(&page, "fileWrite", &json!(["content.json", b64(&spoof)]), 1)
        .await;
    // Later in the same run the user grants the impersonated xite a permission.
    state.add_permission(&v, "LOCAL_PROFILE").await;
    let adopted = state.content(&x).await.unwrap()["address"].clone();
    let leaked = state.xite_permissions(&x).await;
    eprintln!("root spoof: fileWrite -> {write:?}; managed root address of {x} is now {adopted}; permissions of {x}: {leaked:?}");

    assert!(write.is_err(), "a page rewrote the root of a xite the node does not own: {write:?}");
    assert_eq!(x_storage.read("content.json").unwrap(), original, "the root on disk changed");
    assert_eq!(adopted, json!(x), "the node adopted a page-written root");
    assert!(!leaked.contains(&"LOCAL_PROFILE".to_string()), "the grant to {v} leaked to {x}: {leaked:?}");
}

/// Second half: even a page that may write its root (the node owns the
/// xite, or the xite lists the user's identity as a signer, which any author
/// can do since identity addresses are public) must not move the root onto
/// another xite's address.
#[tokio::test]
async fn a_root_draft_cannot_take_another_xites_address() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let me = state.test_support_link_identity("hardeningsigner").await;
    for setup in ["owned", "listed signer"] {
        let address = new_address();
        let mut root = json!({ "address": address, "files": {} });
        if setup == "listed signer" {
            root["signers"] = json!([me]);
        }
        let (x, x_storage) = served(&state, dir.path(), root).await;
        let (v, _) = served(&state, dir.path(), json!({ "address": new_address(), "files": {} })).await;
        if setup == "owned" {
            state.set_owned(&x, true).await;
        }
        state.identity_select(&x, Some(&me)).await.unwrap();
        let original = x_storage.read("content.json").unwrap();
        let page = WsSession::new(state.clone(), Some(x.clone()));
        let registry = CommandRegistry::with_defaults();

        let spoof = serde_json::to_vec(&json!({ "address": v, "files": {} })).unwrap();
        let write = registry
            .dispatch(&page, "fileWrite", &json!(["content.json", b64(&spoof)]), 1)
            .await;
        state.add_permission(&v, "ADMIN").await;
        let adopted = state.content(&x).await.unwrap()["address"].clone();
        let leaked = state.xite_permissions(&x).await;
        eprintln!("root spoof ({setup}): fileWrite -> {write:?}; root address now {adopted}; permissions of {x}: {leaked:?}");

        assert!(write.is_err(), "{setup}: a root draft took the address of {v}: {write:?}");
        assert_eq!(x_storage.read("content.json").unwrap(), original, "{setup}: root on disk changed");
        assert_eq!(adopted, json!(x), "{setup}: adopted a root with another address");
        assert!(!leaked.contains(&"ADMIN".to_string()), "{setup}: ADMIN granted to {v} leaked to {x}");

        // The page's honest edit of its own root still works.
        let honest = serde_json::to_vec(&json!({ "address": x, "files": {}, "title": "edited" })).unwrap();
        registry
            .dispatch(&page, "fileWrite", &json!(["content.json", b64(&honest)]), 2)
            .await
            .unwrap();
    }
}

/// Merger variant: Merger:<type> is presented as "read and list other
/// xites of a given type", yet it let the merger page overwrite or delete the
/// code of a merged xite the node does not own.
#[tokio::test]
async fn merger_page_cannot_change_code_of_an_unowned_merged_xite() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (x, _) = served(&state, dir.path(), json!({ "address": new_address(), "files": {} })).await;
    let (v, v_storage) = served(
        &state,
        dir.path(),
        json!({ "address": new_address(), "merged_type": "HardeningT", "files": {} }),
    )
    .await;
    v_storage.write("index.html", b"original").unwrap();
    state.add_permission(&x, "Merger:HardeningT").await;
    let page = WsSession::new(state.clone(), Some(x.clone()));
    let registry = CommandRegistry::with_defaults();

    let path = format!("merged-HardeningT/{v}/index.html");
    let write = registry
        .dispatch(&page, "fileWrite", &json!([path, b64(b"<script>planted()</script>")]), 1)
        .await;
    let after_write = String::from_utf8_lossy(&v_storage.read("index.html").unwrap_or_default()).to_string();
    v_storage.write("index.html", b"original").unwrap();
    let delete = registry.dispatch(&page, "fileDelete", &json!([path]), 2).await;
    let after_delete = v_storage.exists("index.html");
    eprintln!("merger: fileWrite -> {write:?}, {v}/index.html = {after_write:?}; fileDelete -> {delete:?}, index.html still there: {after_delete}");

    assert!(write.is_err(), "a merger page wrote the code of an unowned merged xite");
    assert_eq!(after_write, "original");
    assert!(delete.is_err(), "a merger page deleted the code of an unowned merged xite");
    assert!(after_delete);
}

/// Compatibility: what EpixNet's hasFilePermission allowed still works on
/// a xite the node does not own: the user's own folder, and a directory whose
/// rules list the identity the page acts as as a signer (a moderator).
#[tokio::test]
async fn unowned_xite_keeps_user_folder_and_listed_signer_writes() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let me = state.test_support_link_identity("hardeningmoderator").await;
    let (hub, storage) = served(
        &state,
        dir.path(),
        json!({
            "address": new_address(), "files": {},
            "includes": { "data/admin/content.json": { "signers": [me] } },
        }),
    )
    .await;
    state.identity_select(&hub, Some(&me)).await.unwrap();
    let page = WsSession::new(state.clone(), Some(hub.clone()));
    let registry = CommandRegistry::with_defaults();
    registry
        .dispatch(&page, "fileWrite", &json!([format!("data/users/{me}/data.json"), b64(b"{}")]), 1)
        .await
        .unwrap();
    registry
        .dispatch(&page, "fileWrite", &json!(["data/admin/settings.json", b64(b"{}")]), 2)
        .await
        .unwrap();
    assert!(storage.exists("data/admin/settings.json"));
    registry
        .dispatch(&page, "fileDelete", &json!(["data/admin/settings.json"]), 3)
        .await
        .unwrap();
    // A directory that does not list the identity is still refused.
    let other = registry
        .dispatch(&page, "fileWrite", &json!(["js/app.js", b64(b"planted()")]), 4)
        .await;
    assert!(other.is_err(), "{other:?}");
}

async fn optional_fixture() -> (tempfile::TempDir, Arc<AppState>, String) {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (address, _) = served(
        &state,
        dir.path(),
        json!({
            "address": new_address(), "files": {},
            "files_optional": {
                "big/a.bin": { "size": 100, "sha512": "aa" },
                "big/b.bin": { "size": 250, "sha512": "bb" },
            },
        }),
    )
    .await;
    (dir, state, address)
}

async fn optional_flags(state: &Arc<AppState>, address: &str) -> (Value, Value) {
    let info = state.xite_info(address).await;
    (
        info["settings"]["autodownloadoptional"].clone(),
        info["settings"]["download_optional"].clone(),
    )
}

/// The next `confirm` pushed to the wrapper, if one comes within two seconds.
async fn pushed_confirm(events: &mut tokio::sync::broadcast::Receiver<crate::state::UiEvent>) -> Option<Value> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv()).await.ok()?.ok()?;
        let payload: Value = serde_json::from_str(&event.payload).unwrap();
        if payload["cmd"] == "confirm" {
            return Some(payload);
        }
    }
}

/// The sidebar toggles are ADMIN-only and fileNeed honours the user's
/// "download optional files" switch, yet a page could turn whole-xite optional
/// prefetch on (overriding a user who switched it off) with no dialog.
#[tokio::test]
async fn page_cannot_switch_on_bulk_optional_download_without_consent() {
    let (_dir, state, address) = optional_fixture().await;
    // The user switched optional downloads off for this xite.
    state.set_download_optional_checked(&address, false, false).await.unwrap();
    assert_eq!(optional_flags(&state, &address).await, (json!(false), json!(false)));
    let registry = Arc::new(CommandRegistry::with_defaults());
    let page = WsSession::new(state.clone(), Some(address.clone()));
    // Control: the sidebar's own toggle is refused to a page.
    let control = registry
        .dispatch(&page, "siteSetAutodownloadoptional", &json!([true]), 1)
        .await;
    assert!(control.unwrap_err().contains("permission"));

    // The xite has an open tab that can show a dialog.
    state.register_bound_conn(&address, 1);
    let mut events = state.subscribe_events();
    let ask = |cmd: &'static str, params: Value| {
        let (state, registry, address) = (state.clone(), registry.clone(), address.clone());
        tokio::spawn(async move {
            let page = WsSession::new(state, Some(address));
            registry.dispatch(&page, cmd, &params, 2).await
        })
    };

    let pending = ask("OptionalHelpAll", json!([true]));
    let confirm = pushed_confirm(&mut events).await;
    let flags = optional_flags(&state, &address).await;
    eprintln!("OptionalHelpAll(true) from a page: confirm pushed: {}; (autodownloadoptional, download_optional) = {flags:?}", confirm.is_some());
    assert_eq!(flags, (json!(false), json!(false)), "the page switched bulk optional download on without consent");
    let confirm = confirm.expect("the user is asked before whole-xite prefetch is switched on");
    assert!(state.resolve_callback(confirm["id"].as_i64().unwrap(), json!(false)));
    assert!(pending.await.unwrap().is_err());
    assert_eq!(optional_flags(&state, &address).await, (json!(false), json!(false)));

    let pending = ask("OptionalHelp", json!(["", "x"]));
    let confirm = pushed_confirm(&mut events).await;
    let helped = state.optional_help_list(&address).await.unwrap();
    eprintln!("OptionalHelp(\"\") from a page: confirm pushed: {}; optional_help = {helped:?}", confirm.is_some());
    assert!(helped.is_empty(), "the page committed the node to the whole optional set without consent");
    let confirm = confirm.expect("the user is asked before a directory is helped");
    assert!(state.resolve_callback(confirm["id"].as_i64().unwrap(), json!(false)));
    assert!(pending.await.unwrap().is_err());
    assert!(state.optional_help_list(&address).await.unwrap().is_empty());

    // The "no" is remembered: the page cannot ask again on every visit.
    while events.try_recv().is_ok() {}
    let again = ask("OptionalHelp", json!(["", "x"])).await.unwrap();
    assert!(again.is_err(), "{again:?}");
    assert!(pushed_confirm(&mut events).await.is_none(), "asked again after a no");

    // The user's own folder (the identity in effect here) needs no dialog:
    // EpixPost switches it on for every profile.
    let alice = state.test_support_link_identity("hardeningalice").await;
    state.identity_select(&address, Some(alice.as_str())).await.unwrap();
    while events.try_recv().is_ok() {}
    let own = ask("OptionalHelp", json!(["data/users/hardeningalice.epix", "mine"])).await.unwrap();
    assert!(own.is_ok(), "{own:?}");
    assert!(pushed_confirm(&mut events).await.is_none(), "asked about the user's own folder");
    // Someone else's folder still asks.
    let pending = ask("OptionalHelp", json!(["data/users/bob.epix", "bob"]));
    let confirm = pushed_confirm(&mut events).await.expect("asked about another user's folder");
    assert!(state.resolve_callback(confirm["id"].as_i64().unwrap(), json!(false)));
    assert!(pending.await.unwrap().is_err());

    // A yes applies it.
    let pending = ask("OptionalHelp", json!(["big/", "x"]));
    let confirm = pushed_confirm(&mut events).await.expect("asked");
    assert!(state.resolve_callback(confirm["id"].as_i64().unwrap(), json!(true)));
    assert_eq!(pending.await.unwrap().unwrap()["num"], 2);

    // A public gateway refuses both: its visitors are not the operator.
    state.config_set("ui_restrict", json!(true)).await;
    for cmd in ["OptionalHelpAll", "optionalHelpAll", "OptionalHelp", "optionalHelp"] {
        let denied = registry.dispatch(&page, cmd, &json!([true]), 3).await;
        assert!(denied.unwrap_err().contains("gateway"), "{cmd}");
    }
    state.config_set("ui_restrict", json!(false)).await;

    // An ADMIN xite (the dashboard's Files tab) needs no dialog.
    state.add_permission(&address, "ADMIN").await;
    while events.try_recv().is_ok() {}
    assert_eq!(
        registry.dispatch(&page, "OptionalHelpAll", &json!([true]), 4).await.unwrap(),
        json!(true)
    );
    assert_eq!(optional_flags(&state, &address).await, (json!(true), json!(true)));
    assert!(pushed_confirm(&mut events).await.is_none(), "no dialog for ADMIN");
}

#[tokio::test]
async fn private_channel_pages_cannot_silently_switch_to_another_identity() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new("test");
    let address = new_address();
    served(&state, dir.path(), channel_root(&address, "epix-pool-2")).await;
    state.add_permission(&address, PRIVATE_CHANNELS).await;
    let alice = state.test_link_identity("consentalice").await;
    let bob = state.test_link_identity("consentbob").await;
    state.identity_select(&address, Some(&bob)).await.unwrap();
    let tab = Arc::new(WsSession::new_wrapper(state.clone(), Some(address.clone())));
    state.register_bound_conn(&address, tab.id);
    let registry = Arc::new(CommandRegistry::with_defaults());
    let mut events = state.subscribe_events();

    for (cmd, params) in [
        ("identitySelect", json!(alice)),
        ("identitySelect", json!([alice])),
        ("identitySelect", json!({"auth_address": null})),
        ("identityLinkComplete", json!({"auth_address": alice, "name": "consentalice"})),
        ("certXid", json!(["consentalice"])),
        ("certXid", json!({"xid_name": "consentalice.epix"})),
    ] {
        let (registry, tab) = (registry.clone(), tab.clone());
        let request = tokio::spawn(async move { registry.dispatch(&tab, cmd, &params, 7).await });
        let confirm = pushed_confirm(&mut events).await.expect(cmd);
        assert_eq!(confirm["params"][1], "Use identity");
        assert!(state.resolve_callback(confirm["id"].as_i64().unwrap(), json!(false)));
        assert!(request.await.unwrap().is_err());
        assert_eq!(state.identity_for(&address).await.unwrap().auth_address, bob);
    }
    assert!(registry.dispatch(&tab, "certSet", &json!(["xid.epix"]), 8).await.is_err());
    assert!(registry.dispatch(&tab, "as", &json!([address, "identitySelect", [alice]]), 9).await.is_err());
    let forged = WsSession::new(state.clone(), Some(address.clone()));
    assert!(registry.dispatch(&forged, "identitySelect", &json!(alice), WRAPPER_ID_BASE).await.is_err());
    assert_eq!(state.identity_for(&address).await.unwrap().auth_address, bob);

    // A named request still works after the user explicitly approves.
    let (commands, requester) = (registry.clone(), tab.clone());
    let request = tokio::spawn(async move {
        commands.dispatch(&requester, "certXid", &json!("consentalice.epix"), 10).await
    });
    let confirm = pushed_confirm(&mut events).await.unwrap();
    assert!(confirm["params"][0].as_str().unwrap().contains("consentalice.epix"));
    assert!(state.resolve_callback(confirm["id"].as_i64().unwrap(), json!(true)));
    assert_eq!(request.await.unwrap().unwrap(), "ok");
    assert_eq!(state.identity_for(&address).await.unwrap().auth_address, alice);

    state.config_set("ui_restrict", json!(true)).await;
    for cmd in ["identitySelect", "identityLinkComplete", "certXid", "certSelect", "certSet"] {
        let result = registry.dispatch(&tab, cmd, &json!([bob]), WRAPPER_ID_BASE).await;
        assert!(result.unwrap_err().contains("gateway"), "{cmd}");
    }
}

#[tokio::test]
async fn trusted_identity_clients_keep_direct_account_selection() {
    let state = AppState::new("test");
    let alice = state.test_link_identity("switchalice").await;
    let bob = state.test_link_identity("switchbob").await;
    let commands = CommandRegistry::with_defaults();
    for xite in [crate::state::XID_XITE_ADDRESS, crate::state::EPIX_MAIL_XITE_ADDRESS] {
        let page = WsSession::new(state.clone(), Some(xite.into()));
        commands.dispatch(&page, "identitySelect", &json!([bob]), 1).await.unwrap();
        assert_eq!(state.identity_for(xite).await.unwrap().auth_address, bob);
        commands.dispatch(&page, "certXid", &json!({"xid_name": "switchalice"}), 2).await.unwrap();
        assert_eq!(state.identity_for(xite).await.unwrap().auth_address, alice);
    }
}

/// A xite the user browses anonymously (picked "None") still receives
/// every linked xID with its auth address in siteInfo and identityList, so one
/// visit links all of the user's personas.
#[tokio::test]
async fn page_of_an_anonymous_xite_cannot_list_the_users_identities() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (m, _) = served(&state, dir.path(), json!({ "address": new_address(), "files": {} })).await;
    let alice = state.test_support_link_identity("hardeningalice").await;
    let bob = state.test_support_link_identity("hardeningbob").await;
    state.identity_select(&m, Some("")).await.unwrap();
    let page = WsSession::new(state.clone(), Some(m.clone()));
    let registry = CommandRegistry::with_defaults();

    let info = registry.dispatch(&page, "siteInfo", &json!({}), 1).await.unwrap();
    let list = registry.dispatch(&page, "identityList", &json!({}), 2).await;
    let rows = |v: &Value| -> Vec<String> {
        v["identities"]
            .as_array()
            .map(|rows| rows.iter().map(|r| format!("{} {}", r["xid"], r["auth_address"])).collect())
            .unwrap_or_default()
    };
    eprintln!(
        "anonymous xite: siteInfo auth_address={} identity_scope={} identities={:?}; identityList -> {:?}",
        info["auth_address"], info["identity_scope"], rows(&info), list.as_ref().map(|l| (rows(l), l["default"].clone(), l["unlinked"].clone()))
    );
    eprintln!(
        "gates: certList admin={} identityList admin={} identityDiscover admin={}",
        is_admin_command("certList"),
        is_admin_command("identityList"),
        is_admin_command("identityDiscover")
    );
    assert!(info["auth_address"].is_null(), "the user chose None for this xite");
    let leaked: Vec<String> = rows(&info)
        .into_iter()
        .filter(|row| row.contains(&alice) || row.contains(&bob))
        .collect();
    assert!(leaked.is_empty(), "siteInfo of an anonymous xite lists the user's identities: {leaked:?}");
    match &list {
        Ok(list) => assert!(rows(list).is_empty(), "identityList from a page lists {:?}", rows(list)),
        Err(_) => {}
    }
    assert!(is_admin_command("identityDiscover"), "any page can make the node reverse-resolve every address it holds");
    let certs = registry.dispatch(&page, "certSelect", &json!({ "accepted_domains": ["other.domain"] }), 3).await.unwrap();
    assert_eq!(certs, json!([]), "the legacy cert rows of an anonymous xite");

    // A xite acting as one identity sees that one row, with no default and no
    // unlinked addresses.
    state.identity_select(&m, Some(bob.as_str())).await.unwrap();
    let info = registry.dispatch(&page, "siteInfo", &json!({}), 4).await.unwrap();
    let list = registry.dispatch(&page, "identityList", &json!({}), 5).await.unwrap();
    for v in [&info, &list] {
        let shown = rows(v);
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert!(shown[0].contains(&bob) && !shown[0].contains(&alice), "{shown:?}");
        assert!(v["identities"][0].get("default").is_none(), "{v}");
    }
    assert!(list["default"].is_null(), "{list}");
    assert_eq!(list["unlinked"], json!([]));

    // The operator's admin socket acting for that same xite sees every
    // identity: it is the node owner, not the page.
    let operator = WsSession::new_trusted(state.clone(), Some(m.clone()));
    let list = registry.dispatch(&operator, "identityList", &json!({}), 8).await.unwrap();
    assert_eq!(rows(&list).len(), 2, "the operator acting for {m}: {list}");

    // A channel grant an older node stored for a xite shows it nothing more.
    let old_grant = new_address();
    served(&state, dir.path(), json!({ "address": old_grant, "files": {} })).await;
    state.add_permission(&old_grant, "CHANNELS").await;
    let old_page = WsSession::new(state.clone(), Some(old_grant.clone()));
    let list = registry.dispatch(&old_page, "identityList", &json!({}), 9).await.unwrap();
    assert!(rows(&list).len() < 2, "a stored CHANNELS grant lists every identity: {list}");

    // A private channel grant still limits the page to its selected identity.
    let chat = new_address();
    served(&state, dir.path(), channel_root(&chat, "epix-pool-2")).await;
    state.add_permission(&chat, PRIVATE_CHANNELS).await;
    assert_eq!(state.xite_permissions(&chat).await, [PRIVATE_CHANNELS]);
    let client = WsSession::new(state.clone(), Some(chat));
    let list = registry.dispatch(&client, "identityList", &json!({}), 10).await.unwrap();
    assert!(rows(&list).len() < 2, "a private channel grant exposed every identity: {list}");

    // The identity manager, the mail client and xites the user granted ADMIN
    // keep the full list (they act across identities).
    for (address, grant) in [
        (crate::state::XID_XITE_ADDRESS.to_string(), None),
        (crate::state::EPIX_MAIL_XITE_ADDRESS.to_string(), None),
        (new_address(), Some("ADMIN")),
    ] {
        served(&state, dir.path(), json!({ "address": address, "files": {} })).await;
        if let Some(grant) = grant {
            state.add_permission(&address, grant).await;
        }
        let trusted = WsSession::new(state.clone(), Some(address.clone()));
        let info = registry.dispatch(&trusted, "siteInfo", &json!({}), 6).await.unwrap();
        let list = registry.dispatch(&trusted, "identityList", &json!({}), 7).await.unwrap();
        assert_eq!(rows(&info).len(), 2, "{address} {grant:?}: {info}");
        assert_eq!(rows(&list).len(), 2, "{address} {grant:?}: {list}");
    }
}

/// Blocking a xite the node already holds pauses it, so inbound
/// updates, resync and seeding stop too, and asks whether to delete its
/// files. A no keeps the paused files; a yes deletes them. A hashed block
/// entry pauses the xite it names as well.
#[tokio::test]
async fn blocking_a_held_xite_pauses_it_and_offers_delete() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    let (dashboard, _) = served(&state, dir.path(), json!({ "address": new_address(), "files": {} })).await;
    state.add_permission(&dashboard, "ADMIN").await;
    state.register_bound_conn(&dashboard, 1);
    let registry = Arc::new(CommandRegistry::with_defaults());
    let block = |address: String| {
        let (state, registry, dashboard) = (state.clone(), registry.clone(), dashboard.clone());
        tokio::spawn(async move {
            let page = WsSession::new(state, Some(dashboard));
            registry.dispatch(&page, "siteblockAdd", &json!([address, "spam"]), 5).await
        })
    };

    for (answer, hashed) in [(false, false), (true, true)] {
        let (held, _) = served(&state, dir.path(), json!({ "address": new_address(), "files": {} })).await;
        assert!(state.is_serving(&held).await);
        let key = if hashed {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(held.as_bytes()))
        } else {
            held.clone()
        };
        let mut events = state.subscribe_events();
        let pending = block(key);
        let confirm = pushed_confirm(&mut events).await;
        let serving = state.is_serving(&held).await;
        eprintln!("block of a held xite (hashed entry {hashed}): serving after block = {serving}; delete offered = {}", confirm.is_some());
        assert!(!serving, "a blocked xite keeps syncing and seeding");
        let confirm = confirm.expect("the user is offered to delete the blocked xite's files");
        assert!(state.resolve_callback(confirm["id"].as_i64().unwrap(), json!(answer)));
        assert_eq!(pending.await.unwrap().unwrap(), json!("ok"));
        assert_eq!(state.has_xite(&held).await, !answer, "answer {answer}");
    }
}
