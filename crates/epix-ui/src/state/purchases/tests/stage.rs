use super::{json, stage_plan, BTreeMap, Value, XiteStorage};

const CHILD: &str = "data/purchases/content.json";
const FILE: &str = "data/purchases/ledger.json";
const PAGE: &str = "pages/g-ab.json";
const BYTES: &[u8] = b"order";

fn entry(bytes: &[u8]) -> Value {
    json!({
        "size": bytes.len(),
        "sha512": XiteStorage::hash_bytes(bytes),
        "b3": epix_blob::ObjId::of(bytes).to_string()
    })
}

fn child() -> Value {
    json!({
        "inner_path": CHILD,
        "files": {"ledger.json": entry(b"{}")},
        "files_optional": {(PAGE): entry(BYTES), "pages/g-cd.json": entry(b"unchanged")}
    })
}

#[test]
fn stages_only_the_supplied_optional_pages_with_the_ledger() {
    let changes = BTreeMap::from([(PAGE.to_owned(), BYTES.to_vec())]);
    let plan = stage_plan(CHILD, &child(), FILE, b"{}", &changes).unwrap();
    assert_eq!(plan.len(), 2);
    assert_eq!(plan[0].0, FILE);
    assert_eq!(plan[1].0, "data/purchases/pages/g-ab.json");
    assert_eq!(plan[1].1, BYTES);
}

#[test]
fn rejects_unlisted_or_mismatched_contribution_bytes() {
    let changes = BTreeMap::from([(PAGE.to_owned(), BYTES.to_vec())]);
    for key in ["sha512", "size", "b3"] {
        let mut doc = child();
        doc["files_optional"][PAGE][key] = Value::Null;
        assert!(stage_plan(CHILD, &doc, FILE, b"{}", &changes).is_err());
    }
    let mut doc = child();
    doc["files_optional"] = json!({});
    assert!(stage_plan(CHILD, &doc, FILE, b"{}", &changes).is_err());
    assert!(stage_plan(CHILD, &child(), FILE, b"[]", &changes).is_err());
}

#[test]
fn signed_entries_cannot_stage_outside_their_child_or_replace_a_manifest() {
    for path in [
        "../outside",
        "/absolute",
        "a\\b",
        "pages/./file",
        "nested/Content.json",
        ".git/config",
    ] {
        let mut doc = child();
        doc["files_optional"][path] = entry(BYTES);
        let changes = BTreeMap::from([(path.to_owned(), BYTES.to_vec())]);
        assert!(
            stage_plan(CHILD, &doc, FILE, b"{}", &changes).is_err(),
            "{path}"
        );
    }
}

#[test]
fn descendant_writes_require_a_complete_authenticated_path_in_the_same_commit() {
    let top = "pages/g-a.json";
    let leaf = br#"{"order":"reference"}"#.to_vec();
    let parent =
        serde_json::to_vec(&json!({"epix_index":1,"files_optional":{(PAGE):entry(&leaf)}}))
            .unwrap();
    let mut doc = child();
    doc["optional_tree"] = json!(1);
    doc["files_optional"] = json!({(top):entry(&parent)});
    let mut writes = BTreeMap::from([(top.to_string(), parent), (PAGE.to_string(), leaf.clone())]);
    assert_eq!(
        stage_plan(CHILD, &doc, FILE, b"{}", &writes).unwrap().len(),
        3
    );
    writes.insert(PAGE.to_string(), b"{}".to_vec());
    assert!(stage_plan(CHILD, &doc, FILE, b"{}", &writes).is_err());
    writes.insert(PAGE.to_string(), leaf);
    writes.remove(top);
    assert!(stage_plan(CHILD, &doc, FILE, b"{}", &writes).is_err());
}
