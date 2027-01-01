//! Optional JSON collections authenticated by a tree of bounded indexes.
//! Only one-digit prefixes are direct entries of the signed manifest.
//! Every edge adds one hex digit, bounding depth and ruling out cycles.
use crate::XiteStorage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub use epix_content::file_tree::MAX_PAGE;
pub const MAX_ROWS: usize = 256;
const INVALID: &str = "Invalid recursive optional page";
pub type Directory = BTreeMap<String, Descriptor>;
pub type Rows = BTreeMap<String, Value>;

/// Delegated authors cannot introduce indirect declarations.
pub fn enabled(root: &Value, governing: &str, manifest: &Value) -> bool {
    use epix_content::publisher::{public_key, requires_owner};
    if manifest["optional_tree"] != 1 {
        return false;
    }
    if governing == "content.json" {
        return true;
    }
    requires_owner(root, governing)
        && public_key(root)
            .ok()
            .flatten()
            .is_some_and(|owner| public_key(manifest) == Ok(Some(owner)))
}

pub fn allowed(root: &Value, governing: &str, page: &Page) -> bool {
    if governing == "content.json" {
        return true;
    }
    let rules = &root["includes"][governing];
    if page.stem() == "files" && epix_content::file_tree::permitted(rules) {
        return true;
    }
    if rules.get("max_size_optional").is_some() || rules["includes_allowed"] != false {
        return false;
    }
    match rules.get("files_allowed_optional") {
        None => true,
        Some(pattern) => pattern
            .as_str()
            .is_some_and(|p| epix_content::verify::regex_full_match(p, &page.name())),
    }
}

fn hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    stem: String,
    prefix: String,
}

impl Page {
    pub fn parse(relative: &str) -> Option<Self> {
        let (stem, prefix) = relative
            .strip_prefix("pages/")?
            .strip_suffix(".json")?
            .split_once('-')?;
        if !(1..=24).contains(&stem.len())
            || !stem.bytes().all(|b| b.is_ascii_lowercase())
            || !(1..=64).contains(&prefix.len())
            || !hex(prefix)
        {
            return None;
        }
        Some(Self {
            stem: stem.into(),
            prefix: prefix.into(),
        })
    }

    pub fn name(&self) -> String {
        format!("pages/{}-{}.json", self.stem, self.prefix)
    }
    pub fn depth(&self) -> usize {
        self.prefix.len()
    }
    pub fn stem(&self) -> &str {
        &self.stem
    }
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn ancestor(&self, depth: usize) -> Self {
        Self {
            stem: self.stem.clone(),
            prefix: self.prefix[..depth].to_owned(),
        }
    }

    fn contains(&self, path: &str) -> bool {
        Page::parse(path).is_some_and(|next| {
            next.stem == self.stem
                && next.depth() == self.depth() + 1
                && next.prefix.starts_with(&self.prefix)
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub b3: String,
    pub sha512: String,
    pub size: u64,
}

impl Descriptor {
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            size: bytes.len() as u64,
            sha512: XiteStorage::hash_bytes(bytes),
            b3: epix_blob::ObjId::of(bytes).to_string(),
        }
    }

    pub fn parse(value: &Value) -> Result<Self, String> {
        let d: Self = serde_json::from_value(value.clone()).map_err(|_| INVALID)?;
        if !(1..=MAX_PAGE as u64).contains(&d.size)
            || [&d.sha512, &d.b3].iter().any(|s| s.len() != 64 || !hex(s))
        {
            return Err(INVALID.into());
        }
        Ok(d)
    }

    pub fn verify(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() || bytes.len() > MAX_PAGE || *self != Self::of(bytes) {
            return Err(INVALID.into());
        }
        Ok(())
    }
}

/// Canonical index encoding prevents duplicate paths and ambiguous interpretations.
pub fn encode(children: &Directory) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&json!({"epix_index":1,"files_optional":children}))
        .map_err(|_| INVALID.into())
}

pub fn index(parent: &Page, bytes: &[u8]) -> Result<Option<Directory>, String> {
    if bytes.len() > MAX_PAGE {
        return Err(INVALID.into());
    }
    let node: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if node["epix_index"] != 1 {
        return Ok(None);
    }
    let entries = node["files_optional"].as_object().ok_or(INVALID)?;
    if !(1..=16).contains(&entries.len()) {
        return Err(INVALID.into());
    }
    let mut children = Directory::new();
    for (name, entry) in entries {
        if !parent.contains(name) {
            return Err(INVALID.into());
        }
        children.insert(name.clone(), Descriptor::parse(entry)?);
    }
    if encode(&children)? != bytes {
        return Err(INVALID.into());
    }
    Ok(Some(children))
}

/// Changing any descendant requires staging all of its ancestors with it.
pub fn verify_staged(
    manifest: &Value,
    writes: &BTreeMap<String, Vec<u8>>,
    path: &str,
) -> Result<(), String> {
    verify_path(manifest, path, |name, _| {
        writes.get(name).ok_or_else(|| INVALID.to_owned())
    })
}

/// Apply the same authenticated lookup to the old revision during recovery.
pub fn verify_path<B: AsRef<[u8]>>(
    manifest: &Value,
    path: &str,
    read: impl Fn(&str, u64) -> Result<B, String>,
) -> Result<(), String> {
    let page = Page::parse(path).ok_or(INVALID)?;
    let mut expected = Descriptor::parse(&manifest["files_optional"][page.ancestor(1).name()])?;
    for depth in 1..=page.depth() {
        let node = page.ancestor(depth);
        let data = read(&node.name(), expected.size)?;
        let bytes = data.as_ref();
        expected.verify(bytes)?;
        let children = index(&node, bytes)?;
        if depth < page.depth() {
            expected = children
                .and_then(|mut entries| entries.remove(&page.ancestor(depth + 1).name()))
                .ok_or(INVALID)?;
        }
    }
    Ok(())
}

/// Group a collection by its routing key. A route is a 64-digit lowercase
/// hash chosen by the application. Only the caller defines row semantics.
pub trait Layout: Copy {
    const ROW_LIMIT: usize = MAX_ROWS;
    fn stem(self) -> &'static str;
    fn route(self, key: &str) -> Result<String, String>;
}

fn target(layout: impl Layout, key: &str) -> Result<Page, String> {
    let route = layout.route(key)?;
    if route.len() != 64 {
        return Err(INVALID.into());
    }
    Page::parse(&format!("pages/{}-{route}.json", layout.stem())).ok_or(INVALID.into())
}

#[derive(Default)]
pub struct Tree {
    pub roots: Directory,
    prior: BTreeMap<String, Option<Descriptor>>,
    pub writes: BTreeMap<String, Vec<u8>>,
}

/// Ancestors on one lookup path only, including their sibling references.
pub struct Branch {
    path: Vec<(Page, Directory, Descriptor)>,
    page: Page,
    old: Option<Descriptor>,
    pub rows: Rows,
}

impl Tree {
    pub fn open(entries: Directory, flat: bool) -> Result<Self, String> {
        let mut tree = Self::default();
        let mut leaves = Vec::new();
        for (name, d) in entries {
            let page = Page::parse(&name).ok_or(INVALID)?;
            if page.depth() != 1 && !flat {
                return Err(INVALID.into());
            }
            leaves.push((page, d));
        }
        tree.roots = tree.collect_indexes(leaves, 1)?;
        Ok(tree)
    }

    pub fn unchanged(&self, storage: &XiteStorage, dir: &str) -> Result<(), String> {
        for (name, prior) in &self.prior {
            let path = format!("{dir}{name}");
            if let Some(d) = prior {
                d.verify(&storage.read_bounded(&path, d.size).map_err(|_| INVALID)?)?;
            } else if storage
                .regular_file_size(&path)
                .map_err(|_| INVALID)?
                .is_some()
            {
                return Err(INVALID.into());
            }
        }
        Ok(())
    }

    pub async fn seek<F, Fut>(
        &self,
        layout: impl Layout,
        key: &str,
        load: F,
    ) -> Result<Branch, String>
    where
        F: Fn(String, Descriptor) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, String>>,
    {
        let route = target(layout, key)?;
        let mut path = Vec::new();
        let mut old = self.roots.get(&route.ancestor(1).name()).cloned();
        for depth in 1..=route.depth() {
            let page = route.ancestor(depth);
            let Some(d) = old else {
                return Ok(Branch {
                    page,
                    path,
                    old: None,
                    rows: Rows::new(),
                });
            };
            let bytes = match self.writes.get(&page.name()) {
                Some(bytes) => bytes.clone(),
                None => load(page.name(), d.clone()).await?,
            };
            d.verify(&bytes)?;
            let Some(children) = index(&page, &bytes)? else {
                let rows = decode_rows(layout, &page, &bytes)?;
                return Ok(Branch {
                    page,
                    path,
                    old: Some(d),
                    rows,
                });
            };
            old = children.get(&route.ancestor(depth + 1).name()).cloned();
            path.push((page, children, d));
        }
        Err(INVALID.into())
    }

    fn stage(&mut self, page: &Page, data: Vec<u8>, prior: Option<Descriptor>) -> Descriptor {
        let d = Descriptor::of(&data);
        self.prior.entry(page.name()).or_insert(prior);
        self.writes.insert(page.name(), data);
        d
    }

    /// Convert flat leaves into a bounded tree bottom-up. No payload reads
    /// are needed, even when upgrading an existing directory.
    fn collect_indexes(
        &mut self,
        leaves: Vec<(Page, Descriptor)>,
        base: usize,
    ) -> Result<Directory, String> {
        let mut levels = BTreeMap::<usize, Vec<(Page, Descriptor)>>::new();
        for (page, desc) in leaves {
            levels.entry(page.depth()).or_default().push((page, desc));
        }
        let mut roots = Directory::new();
        while let Some((depth, layer)) = levels.pop_last() {
            let mut groups = BTreeMap::<String, Directory>::new();
            for (page, desc) in layer {
                let group = if depth == base {
                    &mut roots
                } else {
                    groups.entry(page.ancestor(depth - 1).name()).or_default()
                };
                if group.insert(page.name(), desc).is_some() {
                    return Err(INVALID.into());
                }
            }
            for (name, children) in groups {
                let page = Page::parse(&name).ok_or(INVALID)?;
                let d = self.stage(&page, encode(&children)?, None);
                levels.entry(depth - 1).or_default().push((page, d));
            }
        }
        Ok(roots)
    }

    /// Build a newly populated namespace from rows, such as a legacy import.
    pub fn initialize(&mut self, layout: impl Layout, rows: Rows) -> Result<(), String> {
        self.rebuild(layout, rows, &Directory::new())
    }

    /// Preserve old branch paths for managed files. A delete can empty
    /// a leaf, but must not leave an unowned page in the payload folder
    /// which a later split might silently overwrite.
    pub(crate) fn rebuild(
        &mut self,
        layout: impl Layout,
        rows: Rows,
        previous: &Directory,
    ) -> Result<(), String> {
        let stem = format!("pages/{}-", layout.stem());
        if self.roots.keys().any(|name| name.starts_with(&stem)) {
            return Err("Optional tree already initialized".into());
        }
        let mut retained = BTreeMap::<String, Vec<String>>::new();
        for name in previous.keys() {
            let page = Page::parse(name).ok_or(INVALID)?;
            let parent = page.prefix()[..page.depth() - 1].to_owned();
            retained.entry(parent).or_default().push(name.clone());
        }
        let leaves = self.split(layout, rows, 1, retained)?;
        let roots = self.collect_indexes(leaves, 1)?;
        self.roots.extend(roots);
        Ok(())
    }

    fn split(
        &mut self,
        layout: impl Layout,
        rows: Rows,
        start: usize,
        mut retained: BTreeMap<String, Vec<String>>,
    ) -> Result<Vec<(Page, Descriptor)>, String> {
        let mut pending = vec![(start, rows, String::new())];
        let mut leaves = Vec::new();
        while let Some((depth, rows, parent)) = pending.pop() {
            if depth > 64 {
                return Err(INVALID.into());
            }
            let mut groups = BTreeMap::<String, Rows>::new();
            for name in retained.remove(&parent).unwrap_or_default() {
                groups.insert(name, Rows::new());
            }
            for (key, value) in rows {
                let page = target(layout, &key)?.ancestor(depth);
                groups.entry(page.name()).or_default().insert(key, value);
            }
            for (name, group) in groups {
                let page = Page::parse(&name).ok_or(INVALID)?;
                let bytes = if retained.contains_key(page.prefix()) {
                    None
                } else {
                    leaf_bytes(layout, &group)?
                };
                if let Some(data) = bytes {
                    let d = self.stage(&page, data, None);
                    leaves.push((page, d));
                } else {
                    pending.push((depth + 1, group, page.prefix));
                }
            }
        }
        Ok(leaves)
    }

    /// Write only this branch. A split replaces the old leaf in place with
    /// an index, so its siblings keep their existing paths and hashes.
    pub fn replace(&mut self, layout: impl Layout, branch: Branch) -> Result<(), String> {
        let Branch {
            path,
            mut page,
            old,
            rows,
        } = branch;
        // A second handle acquired before a sibling edit cannot put the
        // old ancestor back. Handles in different branches remain valid.
        let previous = path.first().map(|(_, _, d)| d).or(old.as_ref());
        if self.roots.get(&page.ancestor(1).name()) != previous {
            return Err("Optional tree changed during edit".into());
        }
        validate_routes(layout, &page, &rows)?;
        let data = if let Some(data) = leaf_bytes(layout, &rows)? {
            data
        } else {
            let depth = page.depth() + 1;
            let leaves = self.split(layout, rows, depth, BTreeMap::new())?;
            encode(&self.collect_indexes(leaves, depth)?)?
        };
        let mut d = self.stage(&page, data, old);
        for (parent, mut children, previous) in path.into_iter().rev() {
            children.insert(page.name(), d);
            d = self.stage(&parent, encode(&children)?, Some(previous));
            page = parent;
        }
        self.roots.insert(page.name(), d);
        Ok(())
    }
}

fn validate_routes(layout: impl Layout, page: &Page, rows: &Rows) -> Result<(), String> {
    if rows.is_empty() || rows.get("epix_index") == Some(&json!(1)) {
        return Err(INVALID.into());
    }
    for key in rows.keys() {
        if target(layout, key)?.ancestor(page.depth()) != *page {
            return Err(INVALID.into());
        }
    }
    Ok(())
}

fn decode_rows<L: Layout>(layout: L, page: &Page, bytes: &[u8]) -> Result<Rows, String> {
    let rows: Rows = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if rows.len() > L::ROW_LIMIT {
        return Err(INVALID.into());
    }
    validate_routes(layout, page, &rows)?;
    Ok(rows)
}

fn leaf_bytes<L: Layout>(_: L, rows: &Rows) -> Result<Option<Vec<u8>>, String> {
    if rows.len() > L::ROW_LIMIT {
        return Ok(None);
    }
    let data = serde_json::to_vec(rows).map_err(|_| INVALID)?;
    Ok((data.len() <= MAX_PAGE).then_some(data))
}
