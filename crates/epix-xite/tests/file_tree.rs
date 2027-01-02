use epix_blob::{store::Store, ObjId};
use epix_content::{publisher, VerifyContext};
use epix_core::Address;
use epix_xite::{
    file_tree,
    optional_tree::{Descriptor, Page, MAX_PAGE},
    xite::ChildSigner,
    PreparedChildSign, Xite, XiteStorage,
};
use serde_json::{json, Value};

const CHILD: &str = "media/content.json";
const SAMPLE: &[u8] = b"the one local payload";

struct Owner {
    root: Value,
    key: String,
    seed: [u8; 32],
}

impl VerifyContext for Owner {
    fn xite_address(&self) -> &str {
        self.root["address"].as_str().unwrap()
    }

    fn loaded_content(&self, path: &str) -> Option<Value> {
        (path == "content.json").then(|| self.root.clone())
    }
}

fn rules() -> Value {
    json!({
        "optional_page":true, "hybrid_owner":true, "includes_allowed":false,
        "files_allowed":"^$", "files_allowed_optional":"^[^/]+[.]bin$"
    })
}

impl Owner {
    fn new() -> Self {
        let master = "paged directory";
        let key = epix_crypt::new_private_key();
        let account = epix_crypt::privatekey_to_address(&key).unwrap();
        let seed = epix_crypt::pq_publisher_seed(master, &account);
        let address = epix_crypt::new_xite_address(master, &key).unwrap();
        let root = json!({
            "address":address, "inner_path":"content.json", "modified":1,
            "files":{}, "includes":{(CHILD):rules()}
        });
        Self {
            key,
            seed: *seed,
            root,
        }
    }

    fn publish_root(&mut self, site: &mut Xite) {
        publisher::sign(&mut self.root, &self.key, &self.seed).unwrap();
        site.set_content(&serde_json::to_vec(&self.root).unwrap())
            .unwrap();
    }

    fn prepare(&self, site: &Xite, time: f64) -> epix_core::Result<PreparedChildSign> {
        site.prepare_child_sign_with_staged_files(
            CHILD,
            ChildSigner {
                private_key: &self.key,
                publisher_seed: Some(&self.seed),
                user_seed: None,
            },
            time,
            &Default::default(),
            self,
            &Default::default(),
        )
    }
}

fn draft(count: usize) -> Vec<u8> {
    let mut draft = json!({"optional":"^[^/]+$", "files":{}, "files_optional":{}});
    let old = json!(Descriptor::of(b"remote"));
    for n in 0..count {
        draft["files_optional"][format!("{n}.bin")] = old.clone();
    }
    serde_json::to_vec(&draft).unwrap()
}

fn cached(storage: &XiteStorage, key: &str) -> Vec<u8> {
    storage
        .read_bounded(&format!("media/{key}"), MAX_PAGE as u64)
        .unwrap()
}

#[test]
fn owner_stages_a_small_signature_and_keeps_missing_files_across_edits() {
    let home = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(home.path());
    let mut owner = Owner::new();
    let address = Address::parse(owner.xite_address().to_owned()).unwrap();
    let mut site = Xite::new(address.clone(), storage.clone());
    owner.publish_root(&mut site);
    storage.write(CHILD, &draft(18000)).unwrap();
    storage.write("media/local.bin", SAMPLE).unwrap();
    storage.write("media/ignored.js", b"not allowed").unwrap();

    let prepared = owner.prepare(&site, 2.0).unwrap();
    let child = prepared.content();
    assert_eq!(child["file_tree"], 1);
    assert_eq!(child["files_optional"].as_object().unwrap().len(), 16);
    assert!(prepared.bytes().len() < 32 * 1024);
    assert!(prepared.pruned_files().len() > 16);
    assert!(!file_tree::enabled(&owner.root, CHILD, child));
    for (path, bytes) in prepared.pruned_files() {
        assert!(path.starts_with("media/pages/files-"));
        assert!(bytes.len() <= MAX_PAGE);
        assert!(!storage.exists(path));
        storage.write(path, bytes).unwrap();
    }
    storage.write(CHILD, prepared.bytes()).unwrap();
    owner.root["includes"][CHILD]["page_sha512"] = json!(XiteStorage::hash_bytes(prepared.bytes()));
    owner.root["modified"] = json!(3);
    owner.publish_root(&mut site);
    assert!(file_tree::enabled(&owner.root, CHILD, child));
    let rows = file_tree::list(&rules(), child, |name, _| Ok(cached(&storage, name))).unwrap();
    assert_eq!(rows.len(), 18001);
    assert_eq!(rows["local.bin"], json!(Descriptor::of(SAMPLE)));
    assert!(!rows.contains_key("ignored.js"));

    let mut branch = Vec::new();
    let hit = file_tree::lookup(&rules(), child, "local.bin", |name, _| {
        branch.push(name.to_owned());
        Ok(Some(cached(&storage, name)))
    })
    .unwrap();
    assert_eq!(hit.as_ref(), Some(&rows["local.bin"]));
    assert!((1..=3).contains(&branch.len()));
    assert_eq!(
        file_tree::lookup(&rules(), child, "local.bin", |_, _| Ok(None)).unwrap(),
        None
    );

    let restarted = Xite::new(address, storage.clone());
    let objects = tempfile::tempdir().unwrap();
    let store = Store::open(objects.path()).unwrap();
    restarted
        .edx_register_verified_manifest(&store, CHILD, child, 4)
        .unwrap();
    assert!(store.is_complete(ObjId::of(SAMPLE)).unwrap());
    let unchanged = owner.prepare(&site, 5.0).unwrap();
    assert!(unchanged.pruned_files().is_empty());

    // A missing remote payload survives, an explicit delete does not,
    // and a recreated file wins over a pending deletion.
    let mut edit = child.clone();
    edit["file_tree_removed"] = json!({"0.bin":true, "local.bin":true});
    storage
        .write(CHILD, &serde_json::to_vec(&edit).unwrap())
        .unwrap();
    let next = owner.prepare(&site, 6.0).unwrap();
    assert!(next.content().get("file_tree_removed").is_none());
    assert!((1..=3).contains(&next.pruned_files().len()));
    let revised = file_tree::list(&rules(), next.content(), |name, _| {
        Ok(next
            .pruned_files()
            .get(&format!("media/{name}"))
            .cloned()
            .unwrap_or_else(|| cached(&storage, name)))
    })
    .unwrap();
    assert_eq!(revised.len(), 18000);
    assert!(!revised.contains_key("0.bin"));
    assert!(revised.contains_key("1.bin") && revised.contains_key("local.bin"));
}

#[test]
fn invalid_cached_pages_fail_closed_and_do_not_hide_siblings() {
    let home = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(home.path());
    let mut owner = Owner::new();
    let mut site = Xite::new(
        Address::parse(owner.xite_address().to_owned()).unwrap(),
        storage.clone(),
    );
    owner.publish_root(&mut site);
    storage.write(CHILD, &draft(2050)).unwrap();
    let blocked = "media/pages/files-0.json";
    storage.write(blocked, b"unrelated existing file").unwrap();
    assert!(owner.prepare(&site, 2.0).is_err());
    assert_eq!(storage.read(blocked).unwrap(), b"unrelated existing file");
    storage.delete(blocked).unwrap();
    let prepared = owner.prepare(&site, 2.0).unwrap();
    for (path, bytes) in prepared.pruned_files() {
        storage.write(path, bytes).unwrap();
    }
    storage.write(CHILD, prepared.bytes()).unwrap();
    let child = prepared.content();
    let mut seen = Vec::new();
    let collect = |root: &Value, seen: &mut Vec<String>| {
        file_tree::visit_local(root, CHILD, child, &storage, |name, _| {
            seen.push(name.into())
        });
    };
    owner.root["includes"][CHILD]["page_sha512"] = json!("e".repeat(64));
    collect(&owner.root, &mut seen);
    assert!(seen.is_empty());

    owner.root["includes"][CHILD]["page_sha512"] = json!(XiteStorage::hash_bytes(prepared.bytes()));
    storage.write(blocked, b"{}").unwrap();
    collect(&owner.root, &mut seen);
    assert!(!seen.is_empty() && seen.len() < 2050);
    assert!(seen
        .iter()
        .all(|name| !file_tree::route(name).starts_with('0')));
    assert!(owner.prepare(&site, 3.0).is_err());
    assert!(file_tree::list(&rules(), child, |name, _| Ok(cached(&storage, name))).is_err());

    let mut conflicting = child.clone();
    conflicting["files_optional"]["x.bin"] = json!(Descriptor::of(SAMPLE));
    assert!(!file_tree::enabled(&owner.root, CHILD, &conflicting));
    for (name, denied) in [
        ("hybrid_owner", json!(false)),
        ("max_size_optional", json!(100)),
        ("optional_page", json!(false)),
    ] {
        let mut restricted = owner.root.clone();
        restricted["includes"][CHILD][name] = denied;
        assert!(!file_tree::enabled(&restricted, CHILD, child));
    }
}

fn routed(name: &str) -> Page {
    let route = file_tree::route(name);
    Page::parse(&format!("pages/files-{}.json", &route[..1])).unwrap()
}

#[test]
fn leaves_enforce_path_rules_portable_aliases_metadata_and_exact_routes() {
    let entry = json!(Descriptor::of(SAMPLE));
    for denied in [
        "../x.bin",
        "dir/x.bin",
        "CON.bin",
        ".secret.bin",
        "x.js",
        "content.json",
    ] {
        let bytes = serde_json::to_vec(&json!({(denied):entry})).unwrap();
        assert!(file_tree::leaf(&rules(), &routed(denied), &bytes).is_err());
    }
    assert_eq!(
        file_tree::route("straße.bin"),
        file_tree::route("STRASSE.bin")
    );
    let aliases = json!({"straße.bin":entry,"STRASSE.bin":entry});
    assert!(file_tree::leaf(
        &rules(),
        &routed("straße.bin"),
        &serde_json::to_vec(&aliases).unwrap()
    )
    .is_err());
    let mut rows = json!({"x.bin":entry});
    let correct = routed("x.bin");
    let wrong = if correct.prefix() == "0" { "1" } else { "0" };
    let other = Page::parse(&format!("pages/files-{wrong}.json")).unwrap();
    let bytes = serde_json::to_vec(&rows).unwrap();
    assert!(file_tree::leaf(&rules(), &correct, &bytes).is_ok());
    assert!(file_tree::leaf(&rules(), &other, &bytes).is_err());
    rows["x.bin"]["size"] = json!(-1);
    assert!(file_tree::leaf(&rules(), &correct, &serde_json::to_vec(&rows).unwrap()).is_err());
}
