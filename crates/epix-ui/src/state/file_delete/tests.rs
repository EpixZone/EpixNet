use super::*;
use crate::state::XiteEntry;
use epix_content::{dumps_content, publisher};
use epix_xite::optional_tree::Descriptor;
use serde_json::json;

const CHILD: &str = "media/content.json";
const FIRST: &str = "item.txt";
const SECOND: &str = "other.txt";

fn install(storage: &XiteStorage) -> (Value, Value) {
    let key = epix_crypt::new_seed();
    let seed = [23; 32];
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let mut root = json!({"address":address,"inner_path":"content.json","files":{},"modified":1,
        "includes":{(CHILD):{"hybrid_owner":true,"optional_page":true,"includes_allowed":false,"files_allowed":"^$"}}});
    publisher::approve(&mut root, &key, &seed).unwrap();
    let mut pages = std::collections::BTreeMap::<String, Value>::new();
    for name in [FIRST, SECOND] {
        let path = format!("pages/files-{}.json", &file_tree::route(name)[..1]);
        let rows = pages.entry(path).or_insert_with(|| json!({}));
        rows[name] = json!(Descriptor::of(name.as_bytes()));
    }
    let mut child = json!({"address":address,"inner_path":CHILD,"modified":2,"files":{},
        "file_tree":1,"optional_tree":1,"files_optional":{},"epix_publisher":root["epix_publisher"]});
    for (path, rows) in pages {
        let raw = serde_json::to_vec(&rows).unwrap();
        storage.write(&format!("media/{path}"), &raw).unwrap();
        child["files_optional"][&path] = json!(Descriptor::of(&raw));
    }
    publisher::sign_include(&root, &mut child, &key, &seed).unwrap();
    let raw = dumps_content(&child);
    storage.write(CHILD, raw.as_bytes()).unwrap();
    root["includes"][CHILD]["page_sha512"] = json!(XiteStorage::hash_bytes(raw.as_bytes()));
    publisher::sign(&mut root, &key, &seed).unwrap();
    storage
        .write("content.json", dumps_content(&root).as_bytes())
        .unwrap();
    (root, child)
}

#[tokio::test]
async fn paged_removals_leave_authenticated_indexes_intact_and_never_unlink_restored_files() {
    let temp = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(temp.path().join("site"));
    let (root, original) = install(&storage);
    let address = root["address"].as_str().unwrap().to_owned();
    let state = AppState::new("test");
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root),
            },
        )
        .await;
    let target = "media/item.txt";
    storage.write(target, b"restored").unwrap();
    assert!(state
        .delete_optional_or_file(&address, target, None, &address, true)
        .await
        .is_err());
    assert_eq!(storage.read(target).unwrap(), b"restored");
    storage.delete(target).unwrap();
    state
        .delete_optional_or_file(&address, target, None, &address, true)
        .await
        .unwrap();
    storage.write("media/other.txt", SECOND.as_bytes()).unwrap();
    state
        .delete_file(&address, "media/other.txt", None)
        .await
        .unwrap();
    let mut draft: Value = serde_json::from_slice(&storage.read(CHILD).unwrap()).unwrap();
    assert_eq!(
        draft.as_object_mut().unwrap().remove(REMOVED),
        Some(json!({(FIRST):true,(SECOND):true}))
    );
    assert_eq!(draft, original);
    for page in original["files_optional"].as_object().unwrap().keys() {
        let path = format!("media/{page}");
        assert!(state.delete_file(&address, &path, None).await.is_err());
        assert!(storage.exists(&path));
    }
}
