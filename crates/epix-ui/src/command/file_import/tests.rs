use super::*;
use crate::{command::CommandRegistry, state::AppState};
use std::{fs, sync::Arc};

const INBOX: &str = "imports/0123456789abcdef0123456789abcdef";
const PUBLIC: &str = "data/public/Photos";

struct Client {
    page: WsSession,
    commands: CommandRegistry,
}

impl Client {
    fn for_site(state: Arc<AppState>, address: &str) -> Self {
        Self {
            page: WsSession::new_wrapper(state, Some(address.into())),
            commands: CommandRegistry::with_defaults(),
        }
    }

    async fn owner(temp: &tempfile::TempDir) -> Self {
        let state = AppState::with_data_dir("test", temp.path());
        let (address, _) = state.create_xite().await.unwrap();
        Self::for_site(state, &address)
    }

    async fn send(&self, params: Value) -> Result<Value, String> {
        self.commands
            .dispatch(&self.page, COMMAND, &params, 1)
            .await
    }

    async fn list(&self, source: &str, folder: &str) -> Result<Value, String> {
        self.send(json!({"action":"list","source":source,"inner_path":folder}))
            .await
    }

    async fn prepare(&self, source: &str, folder: &str) -> Value {
        self.send(json!({"action":"prepare","source":source,"inner_path":folder}))
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn public_scan_sees_explorer_changes_but_never_exposes_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let row = client.list("public", PUBLIC).await.unwrap();
    let folder = temp.path().join(row["directory"].as_str().unwrap());
    assert!(!folder.exists());
    assert_eq!(row["exists"], false);
    assert_eq!(row["files"], json!([]));
    let prepared = client.prepare("public", PUBLIC).await;
    assert_eq!(row["directory"], prepared["directory"]);
    fs::create_dir(folder.join("Nested")).unwrap();
    fs::write(folder.join("Nested/child.txt"), b"nested").unwrap();
    fs::write(folder.join("content.json"), b"{}").unwrap();
    fs::write(folder.join("test.png"), b"payload").unwrap();
    for name in [".DS_Store", "desktop.ini", "Thumbs.db", "cache-wal"] {
        fs::write(folder.join(name), b"private metadata").unwrap();
    }
    let current = client.list("public", PUBLIC).await.unwrap();
    assert!(current["manifest_modified"].is_number());
    let files = current["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["name"], "test.png");
    assert_eq!(files[0]["size"], 7);
    assert_eq!(files[0]["partial"], false);
    assert!(files[0]["modified"].is_number());
    let digest = json!({"action":"hash","source":"public","inner_path":PUBLIC,"name":"test.png","revision":files[0]["revision"]});
    assert_eq!(
        client.send(digest.clone()).await.unwrap()["sha512"],
        XiteStorage::hash_bytes(b"payload")
    );
    let mut read = digest.clone();
    read["action"] = json!("read");
    read["length"] = json!(1);
    read["offset"] = json!(0);
    assert!(client.send(read).await.is_err());
    fs::write(folder.join("test.png"), b"different").unwrap();
    assert!(client.send(digest).await.is_err());
    fs::remove_file(folder.join("test.png")).unwrap();
    assert_eq!(
        client.list("public", PUBLIC).await.unwrap()["files"],
        json!([])
    );
    fs::write(folder.join("script.js"), b"js").unwrap();
    let changed = client.list("public", PUBLIC).await.unwrap();
    let file = &changed["files"][0];
    assert_eq!(file["name"], "script.js");
    assert!(client.send(json!({"action":"hash","source":"public","inner_path":PUBLIC,"name":"script.js","revision":file["revision"]})).await.is_err());
}

#[tokio::test]
async fn inbox_reads_only_exact_windows_of_the_reviewed_revision() {
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let row = client.prepare("inbox", INBOX).await;
    let site = client.page.address().unwrap();
    let folder = temp.path().join(row["directory"].as_str().unwrap());
    assert!(folder.starts_with(temp.path().join("imports").join(site).join(site)));
    let path = folder.join("payroll.csv");
    let bytes = vec![2u8; WINDOW as usize + 13];
    fs::write(&path, &bytes).unwrap();
    let list = client.list("inbox", INBOX).await.unwrap();
    assert_eq!(list["directory_id"], row["directory_id"]);
    let rev = &list["files"][0]["revision"];
    assert!(lower_hex(rev.as_str().unwrap(), 64));
    let hash = json!({"action":"hash","source":"inbox","inner_path":INBOX,"name":"payroll.csv","revision":rev});
    assert_eq!(
        client.send(hash).await.unwrap()["sha512"],
        XiteStorage::hash_bytes(&bytes)
    );
    let read = json!({"action":"read","source":"inbox","inner_path":INBOX,"name":"payroll.csv",
        "revision":rev,"offset":WINDOW,"length":13});
    assert_eq!(
        client.send(read.clone()).await.unwrap(),
        b64_encode(&bytes[WINDOW as usize..])
    );
    for (key, value) in [
        ("length", json!(14)),
        ("offset", json!(u64::MAX)),
        ("length", json!(0)),
        ("length", json!(WINDOW + 1)),
        ("name", json!("../payroll.csv")),
        ("name", json!("report.xlsx:secret")),
        ("name", json!("a/b")),
        ("revision", json!("a".repeat(64))),
        ("action", json!("delete")),
    ] {
        let mut request = read.clone();
        request[key] = value;
        assert!(client.send(request).await.is_err(), "{key}");
    }
    fs::rename(&path, folder.join("original.csv")).unwrap();
    fs::write(&path, &bytes).unwrap();
    assert!(client.send(read).await.is_err());
    fs::rename(&folder, folder.with_extension("moved")).unwrap();
    assert_eq!(client.list("inbox", INBOX).await.unwrap()["exists"], false);
    let replacement = client.prepare("inbox", INBOX).await;
    assert_ne!(replacement["directory_id"], row["directory_id"]);
    assert_eq!(
        fs::read(folder.with_extension("moved").join("original.csv")).unwrap(),
        bytes
    );
}

#[tokio::test]
async fn merges_need_permission_and_cannot_see_each_others_inboxes() {
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let state = &client.page.state;
    let site = client.page.address().unwrap();
    let key = state.xite_privatekey(site).await.unwrap();
    let mut root = state.content(site).await.unwrap();
    root["merged_type"] = json!("Files");
    state
        .write_file(site, "content.json", &serde_json::to_vec(&root).unwrap())
        .await
        .unwrap();
    state.sign_xite(site, &key).await.unwrap();
    let (manager, _) = state.create_xite().await.unwrap();
    let merger = Client::for_site(state.clone(), &manager);
    let inner = format!("merged-Files/{site}/{INBOX}");
    assert!(merger.list("inbox", &inner).await.is_err());
    state.add_permission(&manager, "Merger:Files").await;
    let row = merger.prepare("inbox", &inner).await;
    let folder = temp.path().join(row["directory"].as_str().unwrap());
    fs::write(folder.join("notes.txt"), b"secret").unwrap();
    assert_eq!(
        merger.list("inbox", &inner).await.unwrap()["files"][0]["name"],
        "notes.txt"
    );
    assert_eq!(client.list("inbox", INBOX).await.unwrap()["exists"], false);
    let (other, _) = state.create_xite().await.unwrap();
    state.add_permission(&other, "Merger:Files").await;
    let second = Client::for_site(state.clone(), &other);
    assert_eq!(second.list("inbox", &inner).await.unwrap()["exists"], false);
    let public = format!("merged-Files/{site}/{PUBLIC}");
    assert_eq!(
        merger.prepare("public", &public).await,
        client.prepare("public", PUBLIC).await
    );
    state.set_xite_privatekey(site, "").await.unwrap();
    assert!(state.xite_owned(site).await);
    assert!(merger.list("inbox", &inner).await.is_err());
    assert!(client.list("inbox", INBOX).await.is_err());
    state.set_owned(site, false).await;
    assert!(merger.list("inbox", &inner).await.is_err());
    assert!(client.list("public", PUBLIC).await.is_err());
}

#[tokio::test]
async fn refuse_cross_origin_restricted_and_unbound_clients() {
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let state = &client.page.state;
    let site = client.page.address().unwrap();
    let list = json!({"action":"list","source":"inbox","inner_path":INBOX});
    let bare = WsSession::new(state.clone(), Some(site.into()));
    assert!(client
        .commands
        .dispatch(&bare, COMMAND, &list, 1)
        .await
        .is_err());
    assert!(client
        .list("inbox", &format!("cors-{site}/{INBOX}"))
        .await
        .is_err());
    assert!(client.list("inbox", "imports/../../private").await.is_err());
    for path in [
        "data/users",
        "DATA/users",
        "data/public/../users",
        "data//public",
        "data/public/.git",
        "data/public/content.json",
        "imports/../private",
        "/tmp",
        "priv:ate",
        "..",
    ] {
        assert!(client.list("public", path).await.is_err(), "{path}");
    }
    assert!(!temp.path().join("imports").exists());
    state.config_set("ui_restrict", json!(true)).await;
    assert!(client.send(list).await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn links_are_never_listed_or_followed_even_in_ancestor_directories() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let site = client.page.address().unwrap();
    let parent = temp.path().join("data").join(site);
    symlink(temp.path().join("private"), parent.join("Albums")).unwrap();
    assert!(client
        .send(json!({"action":"prepare","source":"public","inner_path":"Albums/new"}))
        .await
        .is_err());
    assert!(!temp.path().join("private/new").exists());
    let row = client.prepare("inbox", INBOX).await;
    let link = temp
        .path()
        .join(row["directory"].as_str().unwrap())
        .join("doc.txt");
    let secret = temp.path().join("private/users.json");
    symlink(&secret, &link).unwrap();
    assert!(client.list("inbox", INBOX).await.is_err());
    fs::remove_file(&link).unwrap();
    fs::hard_link(&secret, &link).unwrap();
    assert!(client.list("inbox", INBOX).await.is_err());
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[tokio::test]
async fn partial_previews_stay_visible_and_cannot_be_imported() {
    use rustix::fs::{fsetxattr, XattrFlags};
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let row = client.prepare("public", PUBLIC).await;
    let path = temp
        .path()
        .join(row["directory"].as_str().unwrap())
        .join("movie.mp4");
    let file = File::create(path).unwrap();
    file.set_len(4096).unwrap();
    if fsetxattr(&file, epix_blob::partial::MARKER, b"1", XattrFlags::CREATE).is_err() {
        return; // no extended attributes on this test volume
    }
    let result = client.list("public", PUBLIC).await.unwrap();
    let entry = &result["files"][0];
    assert_eq!(entry["partial"], true);
    assert_eq!(entry["name"], "movie.mp4");
    assert!(client.send(json!({"action":"hash","source":"public","inner_path":PUBLIC,"name":"movie.mp4","revision":entry["revision"]})).await.is_err());
}

const STORED: &str = "data/public/objects/sealed.bin";
const SEALED: &[u8] = b"ciphertext";
const PLAIN: &[u8] = b"local input";

impl Client {
    async fn signed_inbox(
        temp: &tempfile::TempDir,
    ) -> (Self, std::path::PathBuf, std::path::PathBuf) {
        let client = Self::owner(temp).await;
        let site = client.page.address().unwrap();
        let state = &client.page.state;
        let key = state.xite_privatekey(site).await.unwrap();
        let mut root = state.content(site).await.unwrap();
        root["optional"] = json!("^data/public/.*");
        state
            .write_file(site, "content.json", &serde_json::to_vec(&root).unwrap())
            .await
            .unwrap();
        state.write_file(site, STORED, SEALED).await.unwrap();
        state.sign_xite(site, &key).await.unwrap();
        let stored = state.xite_dir(site).unwrap().join(STORED);
        let inbox = client.prepare("inbox", INBOX).await;
        let input = temp
            .path()
            .join(inbox["directory"].as_str().unwrap())
            .join("input.txt");
        fs::write(&input, PLAIN).unwrap();
        (client, input, stored)
    }

    async fn publication(&self) {
        let site = self.page.address().unwrap();
        let bytes = self
            .page
            .state
            .read_file(site, "content.json")
            .await
            .unwrap();
        self.page.record_test_publication(site, &bytes).await;
    }

    async fn consume_request(&self) -> Value {
        let list = self.list("inbox", INBOX).await.unwrap();
        let file = &list["files"][0];
        json!({"source":"inbox", "action":"consume", "inner_path":INBOX,
            "directory_id":list["directory_id"], "name":file["name"], "revision":file["revision"],
            "sha512":XiteStorage::hash_bytes(PLAIN), "stored_path":STORED,
            "stored_sha512":XiteStorage::hash_bytes(SEALED)})
    }
}

#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
))]
#[tokio::test]
async fn consume_needs_the_current_publication_in_this_session() {
    let temp = tempfile::tempdir().unwrap();
    let (client, input, stored) = Client::signed_inbox(&temp).await;
    let request = client.consume_request().await;
    assert!(client.send(request.clone()).await.is_err());
    client.publication().await;
    let state = &client.page.state;
    let site = client.page.address().unwrap();
    let other = Client::for_site(state.clone(), site);
    assert!(other.send(request.clone()).await.is_err());
    let key = state.xite_privatekey(site).await.unwrap();
    state
        .write_file(site, "changed.txt", b"other changes")
        .await
        .unwrap();
    state.sign_xite(site, &key).await.unwrap();
    assert!(client.send(request.clone()).await.is_err());
    client.publication().await;
    let root = state.xite_dir(site).unwrap().join("content.json");
    let signed = fs::read(&root).unwrap();
    fs::write(&root, b"{}").unwrap();
    assert!(client.send(request.clone()).await.is_err());
    fs::write(&root, signed).unwrap();
    assert_eq!(fs::read(&input).unwrap(), PLAIN);
    assert_eq!(
        client.send(request.clone()).await.unwrap(),
        json!({"consumed":true})
    );
    assert!(!input.exists());
    assert_eq!(fs::read(&stored).unwrap(), SEALED);
    assert!(client.send(request).await.is_err());
    assert_eq!(fs::read_dir(input.parent().unwrap()).unwrap().count(), 0);
}

#[tokio::test]
async fn consume_rejects_wrong_source_content_and_missing_or_unsigned_copies() {
    let temp = tempfile::tempdir().unwrap();
    let (client, input, stored) = Client::signed_inbox(&temp).await;
    client.publication().await;
    for (field, value) in [
        ("source", json!("public")),
        ("inner_path", json!(PUBLIC)),
        ("name", json!("../input.txt")),
        ("name", json!("content.json")),
        ("revision", json!("a".repeat(64))),
        ("directory_id", json!("f".repeat(64))),
        ("sha512", json!("0".repeat(64))),
        ("stored_path", json!("cors-x/objects/copy.bin")),
        ("stored_path", json!("merged-x/objects/copy.bin")),
        ("stored_path", json!("data/users/secret.bin")),
        ("stored_path", json!("data/public/../private.bin")),
        ("stored_sha512", json!("0".repeat(64))),
        ("offset", json!(0)),
        ("unexpected", json!(true)),
    ] {
        let mut request = client.consume_request().await;
        request[field] = value;
        assert!(client.send(request).await.is_err(), "{field}");
        assert_eq!(fs::read(&input).unwrap(), PLAIN);
    }
    let request = client.consume_request().await;
    fs::remove_file(&stored).unwrap();
    assert!(client.send(request.clone()).await.is_err());
    fs::write(&stored, b"other data").unwrap();
    assert!(client.send(request.clone()).await.is_err());
    let mut unsigned = request;
    unsigned["stored_sha512"] = json!(XiteStorage::hash_bytes(b"other data"));
    assert!(client.send(unsigned).await.is_err());
    assert_eq!(fs::read(&input).unwrap(), PLAIN);
    fs::write(&stored, SEALED).unwrap();
    let request = client.consume_request().await;
    fs::rename(&input, temp.path().join("saved.txt")).unwrap();
    fs::write(&input, PLAIN).unwrap();
    assert!(client.send(request.clone()).await.is_err());
    let directory = input.parent().unwrap();
    fs::rename(directory, temp.path().join("moved")).unwrap();
    fs::create_dir(directory).unwrap();
    fs::write(&input, PLAIN).unwrap();
    assert!(client.send(request).await.is_err());
    assert_eq!(fs::read(&input).unwrap(), PLAIN);
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[test]
fn isolate_does_not_unlink_an_explorer_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let folder = temp.path().join("inbox");
    fs::create_dir(&folder).unwrap();
    let open = || Directory::open(temp.path(), "inbox", false).unwrap();
    let input = folder.join("input.txt");
    fs::write(&input, PLAIN).unwrap();
    let before = File::open(&input).unwrap();
    fs::rename(&input, temp.path().join("old")).unwrap();
    fs::write(&input, b"replacement").unwrap();
    assert!(directory::Isolation::begin(open(), "input.txt".into(), before).is_err());
    assert_eq!(fs::read(&input).unwrap(), b"replacement");
    let isolate = || {
        directory::Isolation::begin(open(), "input.txt".into(), File::open(&input).unwrap())
            .unwrap()
    };
    let pending = isolate();
    fs::write(&input, b"new input").unwrap();
    pending.remove().unwrap();
    assert_eq!(fs::read(&input).unwrap(), b"new input");
    let pending = isolate();
    fs::write(&input, b"arrived later").unwrap();
    drop(pending);
    assert_eq!(fs::read(&input).unwrap(), b"arrived later");
    assert!(open().names(true).is_err());
    assert_eq!(open().names(false).unwrap(), ["input.txt"]);
    let recovery = fs::read_dir(&folder)
        .unwrap()
        .flatten()
        .find(|e| e.path().is_dir())
        .unwrap();
    assert_eq!(
        fs::read(recovery.path().join("input.txt")).unwrap(),
        b"new input"
    );
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[tokio::test]
async fn consume_rejects_links_and_marked_partial_objects() {
    use rustix::fs::{fsetxattr, XattrFlags};
    let temp = tempfile::tempdir().unwrap();
    let (client, input, stored) = Client::signed_inbox(&temp).await;
    client.publication().await;
    let link = temp.path().join("linked");
    for path in [&stored, &input] {
        let request = client.consume_request().await;
        fs::hard_link(path, &link).unwrap();
        assert!(client.send(request).await.is_err());
        fs::remove_file(&link).unwrap();
        let file = File::open(path).unwrap();
        if fsetxattr(&file, epix_blob::partial::MARKER, b"1", XattrFlags::CREATE).is_ok() {
            assert!(client.send(client.consume_request().await).await.is_err());
            rustix::fs::fremovexattr(&file, epix_blob::partial::MARKER).unwrap();
        }
        assert_eq!(fs::read(&input).unwrap(), PLAIN);
    }
}

mod pagination;
