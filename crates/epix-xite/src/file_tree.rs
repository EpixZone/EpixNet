//! Ordinary optional files remain at their original paths. A large,
//! owner-signed directory declares only the first 16 metadata pages.
//! Payload lookups authenticate one branch starting at that signature.
use crate::optional_tree::{self, Descriptor, Directory, Layout, Page, Rows, Tree};
use crate::{optional_page, XiteStorage};
use epix_content::{file_tree as policy, verify};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};

const INVALID: &str = "Invalid optional file tree";
const FLAT_ENTRIES: usize = 2048;

#[derive(Clone, Copy)]
struct Files;

impl Layout for Files {
    // Descriptors are small. Keep a 100,000-file directory at roughly
    // 256 leaves instead of opening a third level of 4,096 tiny pages.
    const ROW_LIMIT: usize = 1024;

    fn stem(self) -> &'static str {
        "files"
    }

    fn route(self, key: &str) -> Result<String, String> {
        Ok(route(key))
    }
}

/// Keep portable case aliases in the same leaf, including uppercase
/// expansions. An exact spelling is still required to retrieve a row.
pub fn route(name: &str) -> String {
    XiteStorage::hash_bytes(name.to_lowercase().to_uppercase().as_bytes())
}

/// The caller must already have verified the manifest signature.
pub fn enabled(root: &Value, path: &str, manifest: &Value) -> bool {
    manifest["file_tree"] == 1
        && policy::verify_header(root, path, manifest).is_ok()
        && optional_page::is_optional_page(root, path)
}

fn valid_name(name: &str) -> bool {
    !name.contains('/')
        && !policy::reserved(name)
        && verify::is_valid_relative_path(name)
        && !crate::xite::skip_hashing(name)
}

fn check_names<'a>(rules: &Value, names: impl Iterator<Item = &'a String>) -> Result<(), String> {
    let allowed = match rules.get("files_allowed_optional") {
        Some(value) => {
            Some(verify::full_match_pattern(value.as_str().ok_or(INVALID)?).ok_or(INVALID)?)
        }
        None => None,
    };
    let mut lower = HashSet::new();
    let mut upper = HashSet::new();
    for name in names {
        let (lo, hi) = verify::portable_path_case_keys(name);
        if !valid_name(name)
            || allowed.as_ref().is_some_and(|re| !re.is_match(name))
            || !lower.insert(lo)
            || !upper.insert(hi)
        {
            return Err(format!("Invalid or ambiguous paged file: {name}"));
        }
    }
    Ok(())
}

/// Decode a leaf after authenticating it against its parent descriptor.
/// Canonical encoding also rejects duplicate names and hidden fields.
pub fn leaf(rules: &Value, page: &Page, bytes: &[u8]) -> Result<Rows, String> {
    if !policy::permitted(rules)
        || page.stem() != Files.stem()
        || bytes.len() > optional_tree::MAX_PAGE
    {
        return Err(INVALID.into());
    }
    let rows: Rows = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if rows.len() > Files::ROW_LIMIT
        || serde_json::to_vec(&rows).map_err(|_| INVALID)? != bytes
        || rows
            .keys()
            .any(|name| !route(name).starts_with(page.prefix()))
    {
        return Err(INVALID.into());
    }
    check_names(rules, rows.keys())?;
    verify::verify_hashed_entries("files_optional", &rows).map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Parse the bounded starting directory from an authenticated child.
pub fn roots(rules: &Value, manifest: &Value) -> Result<Directory, String> {
    if !policy::permitted(rules) || manifest["file_tree"] != 1 || manifest["optional_tree"] != 1 {
        return Err(INVALID.into());
    }
    let mut roots = Directory::new();
    for (name, value) in manifest["files_optional"].as_object().ok_or(INVALID)? {
        let page = Page::parse(name).ok_or(INVALID)?;
        if page.depth() != 1 || page.stem() != Files.stem() {
            return Err(INVALID.into());
        }
        roots.insert(name.clone(), Descriptor::parse(value)?);
    }
    Ok(roots)
}

/// Resolve a file using a verified manifest. An uncached ancestor is a miss,
/// never an excuse to fall back to an older local declaration.
pub fn lookup(
    rules: &Value,
    manifest: &Value,
    name: &str,
    mut read: impl FnMut(&str, &Descriptor) -> Result<Option<Vec<u8>>, String>,
) -> Result<Option<Value>, String> {
    if !valid_name(name) {
        return Ok(None);
    }
    let target = Page::parse(&format!("pages/files-{}.json", route(name))).ok_or(INVALID)?;
    let mut directory = roots(rules, manifest)?;
    for depth in 1..=target.depth() {
        let page = target.ancestor(depth);
        let Some(expected) = directory.remove(&page.name()) else {
            return Ok(None);
        };
        let Some(bytes) = read(&page.name(), &expected)? else {
            return Ok(None);
        };
        expected.verify(&bytes)?;
        let Some(children) = optional_tree::index(&page, &bytes)? else {
            return Ok(leaf(rules, &page, &bytes)?.remove(name));
        };
        directory = children;
    }
    Err(INVALID.into())
}

pub enum Node {
    Index(Directory),
    Leaf(Rows),
}

/// Authenticate a cached or downloaded page against the signed branch.
pub fn decode(rules: &Value, name: &str, desc: &Descriptor, bytes: &[u8]) -> Result<Node, String> {
    desc.verify(bytes)?;
    let page = Page::parse(name).ok_or(INVALID)?;
    if page.stem() != Files.stem() || !policy::permitted(rules) {
        return Err(INVALID.into());
    }
    match optional_tree::index(&page, bytes)? {
        Some(children) => Ok(Node::Index(children)),
        None => leaf(rules, &page, bytes).map(Node::Leaf),
    }
}

/// The owner needs every declaration, including remote-only files, before
/// editing a directory. An incomplete or invalid index aborts the edit.
pub fn list(
    rules: &Value,
    manifest: &Value,
    mut read: impl FnMut(&str, &Descriptor) -> Result<Vec<u8>, String>,
) -> Result<Rows, String> {
    let mut entries = Rows::new();
    let mut pending = roots(rules, manifest)?;
    while let Some((name, desc)) = pending.pop_first() {
        let bytes = read(&name, &desc)?;
        match decode(rules, &name, &desc, &bytes)? {
            Node::Index(children) => pending.extend(children),
            Node::Leaf(rows) => entries.extend(rows),
        }
    }
    Ok(entries)
}

/// Visit only locally authenticated rows, never following pointers from a
/// different revision of a child or from a corrupt cached intermediate page.
pub fn visit_local(
    root: &Value,
    governing: &str,
    manifest: &Value,
    storage: &XiteStorage,
    mut visit: impl FnMut(&str, Value),
) {
    let _: Result<(), std::convert::Infallible> =
        visit_local_leaves(root, governing, manifest, storage, |rows| {
            for (key, entry) in rows {
                visit(&key, entry);
            }
            Ok(())
        });
}

pub(crate) fn visit_local_leaves<E>(
    root: &Value,
    governing: &str,
    manifest: &Value,
    storage: &XiteStorage,
    mut visit: impl FnMut(Rows) -> Result<(), E>,
) -> Result<(), E> {
    let Some(dir) = governing.strip_suffix("content.json") else {
        return Ok(());
    };
    if !enabled(root, governing, manifest) {
        return Ok(());
    }
    let Ok(raw) = storage.read_bounded(governing, optional_page::MAX_PAGE as u64) else {
        return Ok(());
    };
    if optional_page::verify_pin(root, governing, &raw).is_err()
        || serde_json::from_slice::<Value>(&raw).as_ref().ok() != Some(manifest)
    {
        return Ok(());
    }
    let rules = &root["includes"][governing];
    let Ok(mut pending) = roots(rules, manifest) else {
        return Ok(());
    };
    while let Some((name, desc)) = pending.pop_first() {
        let Ok(bytes) = storage.read_bounded(&format!("{dir}{name}"), desc.size) else {
            continue;
        };
        match decode(rules, &name, &desc, &bytes) {
            Ok(Node::Index(children)) => pending.extend(children),
            Ok(Node::Leaf(rows)) => visit(rows)?,
            Err(_) => continue,
        }
    }
    Ok(())
}

/// Restore a signed directory to the ordinary signing input in memory. The
/// only permitted draft mutation is a set of explicit optional deletions.
/// A locally restored file is rediscovered by the normal hash pass.
pub(crate) fn unpack(
    storage: &XiteStorage,
    path: &str,
    content: &mut Value,
    context: &dyn epix_content::VerifyContext,
) -> Result<Directory, String> {
    if content.get("file_tree").is_none() {
        return Ok(Directory::new());
    }
    let removed = content
        .as_object_mut()
        .ok_or(INVALID)?
        .remove("file_tree_removed");
    let size = epix_content::dumps_content(content).len();
    epix_content::verify_content_file(path, content, size as i64, context)
        .map_err(|error| error.to_string())?;
    let root = context.loaded_content("content.json").ok_or(INVALID)?;
    let prefix = path.strip_suffix("content.json").ok_or(INVALID)?;
    let mut previous = Directory::new();
    let mut rows = list(&root["includes"][path], content, |name, desc| {
        let path = format!("{prefix}{name}");
        let bytes = storage
            .read_bounded(&path, desc.size)
            .map_err(|error| format!("Missing signed directory page {path}: {error}"))?;
        previous.insert(name.to_owned(), desc.clone());
        Ok(bytes)
    })?;
    if let Some(removed) = removed {
        for (name, flag) in removed.as_object().ok_or(INVALID)? {
            if flag != true || rows.remove(name).is_none() {
                return Err("Expected a declared optional file to remove".into());
            }
        }
    }
    content["files_optional"] = Value::Object(rows.into_iter().collect());
    Ok(previous)
}

fn validate_destinations(
    storage: &XiteStorage,
    dir: &str,
    writes: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let pages = format!("{dir}/pages");
    if storage
        .regular_file_size(&format!("{pages}/content.json"))
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err("A nested signed directory already owns the file index path".into());
    }
    for path in storage
        .list_unit_files_checked(&pages, XiteStorage::MAX_WALK_ENTRIES)
        .map_err(|e| e.to_string())?
    {
        let name = &path[dir.len() + 1..];
        let lower = name.to_lowercase();
        if lower != name && writes.contains_key(&lower) {
            return Err(format!("File index would alias {path}"));
        }
    }
    Ok(())
}

/// Prepare only changed metadata pages. Existing unrelated files, including
/// pre-existing pages on a first promotion, are never silently overwritten.
pub(crate) fn stage(
    storage: &XiteStorage,
    dir: &str,
    rules: &Value,
    map: &mut Map<String, Value>,
    previous: &Directory,
    staged: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let Some(files) = map.get("files_optional").and_then(Value::as_object) else {
        return Ok(());
    };
    let managed = map.get("file_tree").is_some();
    if !managed
        && (files.len() <= FLAT_ENTRIES
            || !policy::permitted(rules)
            || map.get("optional_tree").is_some()
            || files.keys().any(|name| name.contains('/')))
    {
        return Ok(());
    }
    check_names(rules, files.keys())?;
    verify::verify_hashed_entries("files_optional", files).map_err(|error| error.to_string())?;
    let Some(Value::Object(entries)) = map.remove("files_optional") else {
        return Err(INVALID.into());
    };
    let mut tree = Tree::default();
    tree.rebuild(Files, entries.into_iter().collect(), previous)?;
    validate_destinations(storage, dir, &tree.writes)?;
    for (name, bytes) in tree.writes {
        let path = format!("{dir}/{name}");
        if let Some(old) = previous.get(&name) {
            if old == &Descriptor::of(&bytes) {
                continue;
            }
        } else if storage
            .regular_file_size(&path)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err(format!("File index would overwrite {path}"));
        }
        staged.insert(path, bytes);
    }
    map.insert("file_tree".into(), json!(1));
    map.insert("optional_tree".into(), json!(1));
    map.insert("files_optional".into(), json!(tree.roots));
    Ok(())
}
