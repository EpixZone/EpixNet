use super::*;
use epix_xite::optional_tree::{index, verify_staged, MAX_PAGE, MAX_ROWS};
use serde_json::json;

fn key(i: usize) -> String {
    format!("aa{i:062x}")
}

#[tokio::test]
async fn split_preserves_every_recipient_and_other_pages() {
    let app = AppState::new("recursive");
    let mut pages = Pages::default();
    let mut rows: Rows = (0..MAX_ROWS).map(|i| (key(i), json!(i))).collect();
    rows.insert("b".repeat(64), json!("unrelated"));
    pages.initialize(Kind::Grant, rows).unwrap();
    let other = "pages/g-b.json";
    let before = pages.0.writes[other].clone();
    pages
        .put(&app, "site", Kind::Grant, key(MAX_ROWS), json!(MAX_ROWS))
        .await
        .unwrap();
    assert_eq!(pages.0.writes[other], before);
    let root = json!({"optional_tree":1,"files_optional":pages.0.roots});
    assert_eq!(pages.0.roots.len(), 2);
    let top = Page::parse("pages/g-a.json").unwrap();
    assert!(index(&top, &pages.0.writes[&top.name()]).unwrap().is_some());
    let reopened = Pages::open(root.get("files_optional"), None).unwrap();
    for i in 0..=MAX_ROWS {
        let mut branch = reopened
            .0
            .seek(Kind::Grant, &key(i), |name, _| {
                std::future::ready(Ok(pages.0.writes[&name].clone()))
            })
            .await
            .unwrap();
        assert_eq!(branch.rows.remove(&key(i)), Some(json!(i)));
    }
    let target = pages
        .0
        .writes
        .keys()
        .max_by_key(|name| name.len())
        .unwrap()
        .clone();
    verify_staged(&root, &pages.0.writes, &target).unwrap();
    pages.0.writes.remove("pages/g-aa.json");
    assert!(verify_staged(&root, &pages.0.writes, &target).is_err());
}

#[test]
fn large_rows_split_on_bytes_before_count() {
    let mut pages = Pages::default();
    let rows = ["af", "ab"]
        .map(|p| (p.repeat(32), Value::String("a".repeat(MAX_PAGE / 2))))
        .into();
    pages.initialize(Kind::Grant, rows).unwrap();
    assert_eq!(pages.0.writes.len(), 3);
    assert!(pages.0.writes.values().all(|v| v.len() <= MAX_PAGE));
}

#[test]
fn bad_routes_corruption_and_oversized_inputs_fail_closed() {
    let d = Descriptor::of(b"{}");
    assert!(d.verify(b"[]").is_err());
    for name in [
        "ledger.json",
        "pages/o-.json",
        "pages/g-A.json",
        "pages/../g-a.json",
        "pages/g-a.txt",
        "pages/g-ff.json",
        "pages/other-f.json",
    ] {
        assert!(Pages::open(Some(&json!({name:d})), None).is_err());
    }
    let mut entry = json!(d);
    entry["size"] = json!(MAX_PAGE + 1);
    assert!(Pages::open(Some(&json!({"pages/g-a.json":entry})), None).is_err());
    let page = Page::parse("pages/g-a.json").unwrap();
    for invalid in ["g-a", "g-b1", "g-aaa", "o-aa"] {
        let data = serde_json::to_vec(
            &json!({"epix_index":1,"files_optional":{format!("pages/{invalid}.json"):d}}),
        )
        .unwrap();
        assert!(index(&page, &data).is_err());
    }
}

#[tokio::test]
async fn unrelated_edits_never_enter_a_signed_page() {
    let mut pages = Pages::default();
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    pages
        .initialize(Kind::Grant, [(key(0), json!("fresh"))].into())
        .unwrap();
    pages.unchanged(&storage).unwrap();
    let path = "data/purchases/pages/g-a.json";
    storage.write(path, b"local draft").unwrap();
    assert!(pages.unchanged(&storage).is_err());
    storage
        .write(path, &pages.0.writes["pages/g-a.json"])
        .unwrap();
    let mut update = Tree::open(pages.0.roots.clone(), false).unwrap();
    let mut branch = update
        .seek(Kind::Grant, &key(1), |name, _| {
            std::future::ready(Ok(pages.0.writes[&name].clone()))
        })
        .await
        .unwrap();
    branch.rows.insert(key(1), json!("new"));
    update.replace(Kind::Grant, branch).unwrap();
    update.unchanged(&storage, DIR).unwrap();
    storage.write(path, b"changed").unwrap();
    assert!(update.unchanged(&storage, DIR).is_err());
}

#[test]
fn flat_directories_upgrade_without_copying_leaves() {
    let d = Descriptor::of(b"{}");
    let mut entries = json!({"pages/o-abc.json":d,"pages/g-001.json":d,"pages/g-002.json":d});
    let legacy = json!({"version":2,"offers":["abc"]});
    let pages = Pages::open(Some(&entries), Some(&legacy)).unwrap();
    assert_eq!(pages.0.roots.len(), 2);
    assert_eq!(pages.0.writes.len(), 4);
    assert!(pages.offers().contains_key("a"));
    assert!(!pages.0.writes.contains_key("pages/o-abc.json"));
    entries["pages/g-00.json"] = json!(d);
    assert!(Pages::open(Some(&entries), Some(&legacy)).is_err());
}

#[tokio::test]
async fn sparse_offers_and_grants_resolve_without_unrelated_files() {
    let app = AppState::new("paging");
    let mut pages = Pages::default();
    let item = "invoice";
    let grant = grant_id("first", "buyer");
    pages
        .put(&app, "site", Kind::Offer, item.into(), json!("terms"))
        .await
        .unwrap();
    pages
        .put(&app, "site", Kind::Grant, grant.clone(), json!("packet"))
        .await
        .unwrap();
    let route = XiteStorage::hash_bytes(item.as_bytes());
    assert!(pages.offers().contains_key(&route[..1]));
    assert_eq!(
        pages.get(&app, "site", Kind::Offer, item).await.unwrap(),
        Some(json!("terms"))
    );
    assert_eq!(
        pages.get(&app, "site", Kind::Grant, &grant).await.unwrap(),
        Some(json!("packet"))
    );
    let different = grant_id("second", "buyer");
    assert_eq!(
        pages
            .get(&app, "site", Kind::Grant, &different)
            .await
            .unwrap(),
        None
    );
}

#[test]
fn grant_data_larger_than_the_old_ledger_limit_stays_bounded_per_page() {
    let mut pages = Pages::default();
    let rows = (0..256)
        .flat_map(|i| {
            (0..171).map(move |n| (format!("{i:02x}{n:062x}"), Value::String("x".repeat(1592))))
        })
        .collect();
    pages.initialize(Kind::Grant, rows).unwrap();
    assert!(pages.0.writes.values().map(Vec::len).sum::<usize>() > 64 * 1024 * 1024);
    assert!(pages.0.writes.values().all(|v| v.len() <= MAX_PAGE));
    assert_eq!(pages.0.roots.len(), 16);
    let resumed = Pages::open(Some(&json!(pages.0.roots)), None).unwrap();
    assert!(resumed.0.writes.is_empty());
}

#[test]
fn more_than_eight_mib_of_descriptors_fit_under_sixteen_root_entries() {
    let file = Descriptor::of(b"{}");
    let flat = (0..65536)
        .map(|i| (format!("pages/g-{i:04x}.json"), file.clone()))
        .collect();
    let tree = Tree::open(flat, true).unwrap();
    assert!(tree.writes.values().map(Vec::len).sum::<usize>() > 8 * 1024 * 1024);
    assert_eq!(tree.roots.len(), 16);
    assert!(serde_json::to_vec(&tree.roots).unwrap().len() < 4096);
}

#[tokio::test]
async fn stale_edits_cannot_revert_another_row() {
    let mut tree = Tree::default();
    let absent = |_, _| std::future::ready(Err("not needed".to_string()));
    let mut first = tree.seek(Kind::Grant, &key(1), absent).await.unwrap();
    let mut second = tree.seek(Kind::Grant, &key(2), absent).await.unwrap();
    first.rows.insert(key(1), json!(1));
    second.rows.insert(key(2), json!(2));
    tree.replace(Kind::Grant, first).unwrap();
    assert!(tree.replace(Kind::Grant, second).is_err());
    let branch = tree.seek(Kind::Grant, &key(1), absent).await.unwrap();
    assert_eq!(branch.rows[&key(1)], 1);
}
