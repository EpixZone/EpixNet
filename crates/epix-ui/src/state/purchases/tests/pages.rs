use super::*;
use serde_json::json;

fn key(i: usize) -> String {
    format!("aa{i:062x}")
}

#[test]
fn split_preserves_every_recipient_and_other_pages() {
    let mut pages = Pages::default();
    let mut rows: Rows = (0..MAX_ROWS).map(|i| (key(i), json!(i))).collect();
    let unrelated = "b".repeat(64);
    rows.insert(unrelated.clone(), json!("unrelated"));
    pages.replace(Kind::Grant, "", rows).unwrap();
    let other = Kind::Grant.name("b");
    let before = pages.writes[&other].clone();
    let mut rows: Rows = serde_json::from_slice(&pages.writes["pages/g-a.json"]).unwrap();
    assert_eq!(rows.len(), MAX_ROWS);
    rows.insert(key(MAX_ROWS), json!(MAX_ROWS));
    pages.replace(Kind::Grant, "a", rows).unwrap();
    assert!(!pages.files.contains_key("pages/g-a.json"));
    assert_eq!(pages.writes[&other], before);
    let reopened = Pages::open(Some(&pages.descriptors().unwrap())).unwrap();
    for i in 0..=MAX_ROWS {
        let prefix = reopened.locate(Kind::Grant, &key(i)).unwrap();
        let name = Kind::Grant.name(&prefix);
        let bytes = &pages.writes[&name];
        let rows = reopened.files[&name]
            .decode(bytes, Kind::Grant, &prefix)
            .unwrap();
        assert_eq!(rows[&key(i)], i);
    }
    assert_eq!(reopened.locate(Kind::Grant, &unrelated).unwrap(), "b");
    // A new sibling cannot shadow any existing descendant.
    assert_eq!(
        reopened.locate(Kind::Grant, &"ac".repeat(32)).unwrap(),
        "ac"
    );
}

#[test]
fn large_rows_split_on_bytes_before_count() {
    let mut pages = Pages::default();
    let rows = ["af", "ab"]
        .map(|prefix| (prefix.repeat(32), Value::String("a".repeat(MAX_BYTES / 2))))
        .into();
    pages.replace(Kind::Grant, "", rows).unwrap();
    assert_eq!(pages.writes.len(), 2);
    assert!(pages.writes.values().all(|v| v.len() <= MAX_BYTES));
}

#[test]
fn bad_routes_corruption_and_oversized_inputs_fail_closed() {
    let key = "f".repeat(64);
    let data = serde_json::to_vec(&json!({key:"test"})).unwrap();
    let descriptor = File::of(&data);
    assert!(descriptor.decode(b"{}", Kind::Grant, "f").is_err());
    assert!(descriptor.decode(&data, Kind::Grant, "1").is_err());
    let mut index = json!({"pages/g-f.json":descriptor,"pages/g-ff.json":descriptor});
    assert!(Pages::open(Some(&index)).is_err());
    for name in [
        "ledger.json",
        "pages/o-.json",
        "pages/g-A.json",
        "pages/../g-a.json",
        "pages/g-a.txt",
    ] {
        assert!(Pages::open(Some(&json!({name:descriptor}))).is_err());
    }
    index.as_object_mut().unwrap().remove("pages/g-ff.json");
    index["pages/g-f.json"]["size"] = json!(MAX_BYTES + 1);
    assert!(Pages::open(Some(&index)).is_err());
}

#[test]
fn unrelated_edits_never_enter_a_signed_page() {
    let mut pages = Pages::default();
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    pages
        .replace(Kind::Grant, "", [(key(0), json!("fresh"))].into())
        .unwrap();
    pages.unchanged(&storage).unwrap();
    let path = "data/purchases/pages/g-a.json";
    storage.write(path, b"local draft").unwrap();
    assert!(pages.unchanged(&storage).is_err());
    storage
        .write(path, &pages.writes["pages/g-a.json"])
        .unwrap();
    let mut update = Pages::open(Some(&pages.descriptors().unwrap())).unwrap();
    update
        .replace(Kind::Grant, "a", [(key(1), json!("new"))].into())
        .unwrap();
    update.unchanged(&storage).unwrap();
    storage.write(path, b"changed").unwrap();
    assert!(update.unchanged(&storage).is_err());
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
    assert_eq!(pages.offers(), [&route[..1]]);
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
    let mut total = 0;
    for i in 0..256 {
        let prefix = format!("{i:02x}");
        let rows = (0..171)
            .map(|n| (format!("{prefix}{n:062x}"), Value::String("x".repeat(1592))))
            .collect();
        pages.replace(Kind::Grant, &prefix, rows).unwrap();
        total += pages.writes[&Kind::Grant.name(&prefix)].len();
    }
    assert!(total > 64 * 1024 * 1024);
    assert!(pages.writes.values().all(|v| v.len() <= MAX_BYTES));
    let descriptors = pages.descriptors().unwrap();
    assert!(descriptors.to_string().len() < 128 * 1024);
    let resumed = Pages::open(Some(&descriptors)).unwrap();
    assert_eq!(resumed.locate(Kind::Grant, &"f".repeat(64)).unwrap(), "ff");
    assert!(resumed.writes.is_empty());
}
