//! The node never stores, signs or serves a git metadata folder, or the
//! files Mercurial reads as a repository's settings, in a xite.
//!
//! Any xite could ship a `.git` folder: a git command run inside the xite's
//! folder (a shell prompt, an editor, a clone that points there) would then
//! obey a config and hooks the xite's author wrote. Git itself refuses to
//! check out `.git` in any case, or as `.git.`, `.git `, `git~1` or with
//! HFS-ignorable code points; the node refuses the same spellings. A `.hg`
//! folder is a Mercurial repository (Git Epix keeps its Mercurial
//! repositories as `<folder>/.hg/`), so only its `hgrc`, `hgrc-not-shared`
//! and `sharedpath` are refused: hooks, extensions and aliases come from
//! those, and no repository needs them.

use epix_ui::command::{CommandRegistry, WsSession};
use epix_ui::state::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};

const SPELLINGS: [&str; 6] = [
    ".git/config",
    "src/.GIT/hooks/post-checkout",
    ".git./HEAD",
    ".git /HEAD",
    "git~1/config",
    ".g\u{200c}it/config",
];

#[tokio::test]
async fn a_xite_never_writes_signs_or_serves_a_git_folder() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("git-metadata-test", root.path());
    let privkey = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&privkey).unwrap();
    let dir = root.path().join("data").join(&address);
    let storage = XiteStorage::new(&dir);
    storage.write("index.html", b"<h1>page</h1>").unwrap();
    state
        .add_xite(
            &address,
            XiteEntry {
                storage,
                content: Some(json!({ "address": address, "title": "Owned", "files": {} })),
            },
        )
        .await;
    state.set_xite_privatekey(&address, &privkey).await.unwrap();
    let registry = CommandRegistry::with_defaults();
    let page = WsSession::new(state.clone(), Some(address.clone()));

    // A page cannot write one, in any spelling git refuses.
    for (id, path) in SPELLINGS.iter().enumerate() {
        let error = registry
            .dispatch(
                &page,
                "fileWrite",
                &json!([path, "W2NvcmVd"]),
                id as i64 + 1,
            )
            .await
            .unwrap_err();
        assert!(error.contains("refused a .git path"), "{path}: {error}");
    }
    for top in [".git", "src", ".git.", ".git ", "git~1", ".g\u{200c}it"] {
        assert!(!dir.join(top).exists(), "{top} was created");
    }

    // The owner's own git working copy in the xite folder is never signed,
    // served or deleted through the xite.
    std::fs::create_dir_all(dir.join(".git/hooks")).unwrap();
    std::fs::write(dir.join(".git/config"), b"[remote \"origin\"]\n").unwrap();
    std::fs::write(dir.join(".git/hooks/post-checkout"), b"#!/bin/sh\n").unwrap();
    registry
        .dispatch(
            &page,
            "siteSign",
            &json!({ "privatekey": "stored", "inner_path": "content.json" }),
            20,
        )
        .await
        .unwrap();
    let signed: Value =
        serde_json::from_slice(&std::fs::read(dir.join("content.json")).unwrap()).unwrap();
    let files = signed["files"].as_object().unwrap();
    assert!(files.contains_key("index.html"), "{signed}");
    assert!(
        files.keys().all(|path| !path.contains(".git")),
        "the git folder was signed: {signed}"
    );
    let read = registry
        .dispatch(
            &page,
            "fileGet",
            &json!({ "inner_path": ".git/config", "required": false }),
            21,
        )
        .await
        .unwrap();
    assert_eq!(read, Value::Null, "the git folder was served");
    let error = registry
        .dispatch(&page, "fileDelete", &json!([".git/config"]), 22)
        .await
        .unwrap_err();
    assert!(error.contains("refused a .git path"), "{error}");
    assert!(
        dir.join(".git/config").exists(),
        "the owner's git folder is untouched"
    );

    // Names that only look alike stay ordinary files.
    for (id, path) in [".gitignore", "repo.git/config", ".github/workflows/ci.yml"]
        .iter()
        .enumerate()
    {
        registry
            .dispatch(&page, "fileWrite", &json!([path, "eA=="]), id as i64 + 30)
            .await
            .unwrap();
        assert_eq!(std::fs::read(dir.join(path)).unwrap(), b"x", "{path}");
    }
}

/// An owned xite whose folder also holds `files` written straight to disk,
/// the way the owner's own tools leave them (the node itself never writes a
/// `.git` folder or an hgrc into a xite).
async fn owned_xite(
    state: &std::sync::Arc<AppState>,
    root: &tempfile::TempDir,
    stored: &[(&str, &[u8])],
    on_disk: &[(&str, &[u8])],
) -> (String, std::path::PathBuf) {
    let privkey = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&privkey).unwrap();
    let dir = root.path().join("data").join(&address);
    let storage = XiteStorage::new(&dir);
    for (path, bytes) in stored {
        storage.write(path, bytes).unwrap();
    }
    for (path, bytes) in on_disk {
        let file = dir.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, bytes).unwrap();
    }
    state
        .add_xite(
            &address,
            XiteEntry {
                storage,
                content: Some(json!({ "address": address, "title": "Owned", "files": {} })),
            },
        )
        .await;
    state.set_xite_privatekey(&address, &privkey).await.unwrap();
    state.sign_xite(&address, &privkey).await.unwrap();
    (address, dir)
}

fn declared(dir: &std::path::Path) -> Vec<String> {
    let content: Value =
        serde_json::from_slice(&std::fs::read(dir.join("content.json")).unwrap()).unwrap();
    let mut paths: Vec<String> = ["files", "files_optional"]
        .iter()
        .filter_map(|key| content[key].as_object())
        .flat_map(|files| files.keys().cloned())
        .collect();
    paths.sort();
    paths
}

#[tokio::test]
async fn a_clone_copies_a_xite_whose_folder_is_also_a_git_checkout() {
    // siteClone copies every file of the source's folder. One the owner also
    // keeps as a git working copy (and a Mercurial clone with its hgrc) made
    // the copy stop at the first file inside .git ("Could not read source
    // file .git/COMMIT_EDITMSG"), leaving an empty folder for the new xite.
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("git-metadata-clone-test", root.path());
    let (source, source_dir) = owned_xite(
        &state,
        &root,
        &[
            ("index.html", b"<h1>v1</h1>"),
            ("js/app.js", b"app()"),
            ("repo/.hg/requires", b"store\n"),
            ("repo/.hg/store/00changelog.i", b"\0\0\0\x01"),
        ],
        &[
            (
                ".git/config",
                b"[remote \"origin\"]\n\turl = https://u:secret@host/x\n",
            ),
            (".git/HEAD", b"ref: refs/heads/main\n"),
            (".git/COMMIT_EDITMSG", b"wip\n"),
            (".git/hooks/post-checkout", b"#!/bin/sh\n"),
            (".git/objects/ab/cdef", b"x"),
            (".hg/hgrc", b"[paths]\ndefault = https://u:secret@host/y\n"),
            ("repo/.hg/hgrc", b"[hooks]\npre-status = touch PWNED\n"),
        ],
    )
    .await;

    let clone = state.clone_xite(&source, "", None).await.unwrap();
    let dir = root.path().join("data").join(&clone);
    for path in [
        "index.html",
        "js/app.js",
        "repo/.hg/requires",
        "repo/.hg/store/00changelog.i",
    ] {
        assert_eq!(
            std::fs::read(dir.join(path)).unwrap(),
            std::fs::read(source_dir.join(path)).unwrap(),
            "{path} was copied"
        );
    }
    assert!(
        !dir.join(".git").exists(),
        "the owner's git checkout stays behind"
    );
    assert!(!dir.join(".hg/hgrc").exists() && !dir.join("repo/.hg/hgrc").exists());
    let listed = declared(&dir);
    assert!(
        listed.contains(&"repo/.hg/requires".to_string()),
        "{listed:?}"
    );
    assert!(
        listed
            .iter()
            .all(|path| !path.starts_with(".git/") && !path.ends_with("hgrc")),
        "{listed:?}"
    );

    // A source-code upgrade of that clone copies the same way.
    std::fs::write(source_dir.join("index.html"), b"<h1>v2</h1>").unwrap();
    assert_eq!(
        state
            .clone_xite(&source, "", Some(clone.clone()))
            .await
            .unwrap(),
        clone
    );
    assert_eq!(
        std::fs::read(dir.join("index.html")).unwrap(),
        b"<h1>v2</h1>"
    );
    assert!(!dir.join(".git").exists());

    // A template's starters (`-default`) for a git folder or an hgrc set up
    // nothing in the clone; the rest of the template is copied.
    let (template, _) = owned_xite(
        &state,
        &root,
        &[
            ("index.html", b"<h1>starter</h1>"),
            (
                ".git-default/config",
                b"[core]\n\tfsmonitor = touch PWNED\n",
            ),
            (
                "repo/.hg-default/hgrc",
                b"[hooks]\npre-status = touch PWNED\n",
            ),
            ("repo/.hg-default/requires", b"store\n"),
        ],
        &[],
    )
    .await;
    let starter = state.clone_xite(&template, "", None).await.unwrap();
    let dir = root.path().join("data").join(&starter);
    assert_eq!(
        std::fs::read(dir.join("repo/.hg/requires")).unwrap(),
        b"store\n"
    );
    assert!(!dir.join(".git").exists() && !dir.join("repo/.hg/hgrc").exists());
}

#[tokio::test]
async fn a_xite_never_writes_signs_or_serves_mercurial_settings() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("hg-settings-test", root.path());
    let (address, dir) = owned_xite(
        &state,
        &root,
        &[("index.html", b"<h1>page</h1>")],
        // The owner's own clone of a Mercurial repository in the xite folder.
        &[(".hg/hgrc", b"[paths]\ndefault = https://u:secret@host/y\n")],
    )
    .await;
    let registry = CommandRegistry::with_defaults();
    let page = WsSession::new(state.clone(), Some(address.clone()));

    // Mercurial reads these as the repository's settings: [hooks] run
    // commands, [extensions] load code, sharedpath points at another store
    // (and, with share-safe, at that store's hgrc).
    for (id, path) in [
        "x/.hg/hgrc",
        "repo/.HG/hgrc",
        "repo/.hg./hgrc",
        "repo/hg~1/hgrc",
        "repo/.hg/HGRC",
        "repo/.hg/hgrc.",
        "repo/.hg/hgrc::$DATA",
        "repo/.hg/hgrc-not-shared",
        "repo/.hg/sharedpath",
        "repo/.h\u{200c}g/hgrc",
    ]
    .iter()
    .enumerate()
    {
        let error = registry
            .dispatch(
                &page,
                "fileWrite",
                &json!([path, "W2hvb2tzXQ=="]),
                id as i64 + 1,
            )
            .await
            .unwrap_err();
        assert!(
            error.contains("refused a Mercurial settings path"),
            "{path}: {error}"
        );
    }
    assert!(!dir.join("x").exists() && !dir.join("repo").exists());

    // The rest of a Mercurial repository is ordinary xite data (Git Epix
    // keeps its Mercurial repositories this way).
    for (id, path) in [
        "repo/.hg/requires",
        "repo/.hg/00changelog.i",
        "repo/.hg/store/00changelog.i",
        "repo/.hg/store/data/hgrc.i",
        "repo/hgrc",
    ]
    .iter()
    .enumerate()
    {
        registry
            .dispatch(&page, "fileWrite", &json!([path, "eA=="]), id as i64 + 20)
            .await
            .unwrap();
        assert_eq!(std::fs::read(dir.join(path)).unwrap(), b"x", "{path}");
    }

    // The owner's own hgrc is never signed, served or deleted through the xite.
    registry
        .dispatch(
            &page,
            "siteSign",
            &json!({ "privatekey": "stored", "inner_path": "content.json" }),
            40,
        )
        .await
        .unwrap();
    let listed = declared(&dir);
    assert!(
        listed.contains(&"repo/.hg/requires".to_string()),
        "{listed:?}"
    );
    assert!(
        listed.contains(&"repo/.hg/store/data/hgrc.i".to_string()),
        "{listed:?}"
    );
    assert!(!listed.contains(&".hg/hgrc".to_string()), "{listed:?}");
    let read = registry
        .dispatch(
            &page,
            "fileGet",
            &json!({ "inner_path": ".hg/hgrc", "required": false }),
            41,
        )
        .await
        .unwrap();
    assert_eq!(read, Value::Null, "the owner's hgrc was served");
    let error = registry
        .dispatch(&page, "fileDelete", &json!([".hg/hgrc"]), 42)
        .await
        .unwrap_err();
    assert!(
        error.contains("refused a Mercurial settings path"),
        "{error}"
    );
    assert!(dir.join(".hg/hgrc").exists());
}
