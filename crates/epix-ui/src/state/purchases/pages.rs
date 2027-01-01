//! A sparse prefix tree. The signed optional-file map is the directory of
//! leaves. A lookup goes straight to its leaf, even after multiple splits.
use super::AppState;
use epix_xite::XiteStorage;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) const PATTERN: &str = r"^pages/[og]-[0-9a-f]{1,64}\.json$";
const BAD: &str = "The delivery page is missing, invalid or has changed";
const MAX_ROWS: usize = 256;
const MAX_BYTES: usize = 512 * 1024;
type Rows = BTreeMap<String, Value>;
type Files = BTreeMap<String, File>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Offer,
    Grant,
}
impl Kind {
    fn stem(self) -> &'static str {
        match self {
            Self::Offer => "pages/o-",
            Self::Grant => "pages/g-",
        }
    }
    fn route(self, key: &str) -> Result<String, String> {
        match self {
            Self::Offer => Ok(XiteStorage::hash_bytes(super::item_id(key)?.as_bytes())),
            Self::Grant if key.len() == 64 && hex_prefix(key) => Ok(key.to_owned()),
            _ => Err(BAD.into()),
        }
    }
    fn name(self, prefix: &str) -> String {
        format!("{}{prefix}.json", self.stem())
    }
}

pub(super) fn grant_id(sale: &str, key: &str) -> String {
    XiteStorage::hash_bytes(format!("{sale}/{key}").as_bytes())
}

fn hex_prefix(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn parse_path(path: &str) -> Result<(Kind, &str), String> {
    let stem = path.strip_suffix(".json").ok_or(BAD)?;
    for kind in [Kind::Offer, Kind::Grant] {
        if let Some(prefix) = stem.strip_prefix(kind.stem()).filter(|s| hex_prefix(s)) {
            return Ok((kind, prefix));
        }
    }
    Err(BAD.into())
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct File {
    size: u64,
    sha512: String,
    b3: String,
}
impl File {
    fn of(data: &[u8]) -> Self {
        Self {
            size: data.len() as u64,
            sha512: XiteStorage::hash_bytes(data),
            b3: epix_blob::ObjId::of(data).to_string(),
        }
    }
    fn decode(&self, data: &[u8], kind: Kind, prefix: &str) -> Result<Rows, String> {
        if data.len() > MAX_BYTES || *self != Self::of(data) {
            return Err(BAD.into());
        }
        let rows: Rows = serde_json::from_slice(data).map_err(|_| BAD)?;
        if rows.is_empty() || rows.len() > MAX_ROWS {
            return Err(BAD.into());
        }
        for key in rows.keys() {
            if !kind.route(key)?.starts_with(prefix) {
                return Err(BAD.into());
            }
        }
        Ok(rows)
    }
}

#[derive(Default)]
pub(super) struct Pages {
    files: Files,
    // Track only paths this transaction will remove or replace.
    prior: BTreeMap<String, Option<String>>,
    pub writes: BTreeMap<String, Vec<u8>>,
}

impl Pages {
    pub fn open(value: Option<&Value>) -> Result<Self, String> {
        let Some(value) = value else {
            return Ok(Self::default());
        };
        let files: Files = serde_json::from_value(value.clone()).map_err(|_| BAD)?;
        let mut prior = "";
        for (name, file) in &files {
            parse_path(name)?;
            if file.size == 0
                || file.size > MAX_BYTES as u64
                || file.sha512.len() != 64
                || !hex_prefix(&file.sha512)
            {
                return Err(BAD.into());
            }
            // '.' sorts before hex digits. Ancestors precede descendants.
            if !prior.is_empty() && name.starts_with(prior) {
                return Err(BAD.into());
            }
            prior = name.strip_suffix(".json").ok_or(BAD)?;
        }
        Ok(Self {
            files,
            ..Self::default()
        })
    }
    pub fn descriptors(&self) -> Result<Value, String> {
        serde_json::to_value(&self.files).map_err(|_| BAD.into())
    }
    pub fn offers(&self) -> Vec<&str> {
        self.files
            .keys()
            .filter_map(|n| n.strip_prefix(Kind::Offer.stem())?.strip_suffix(".json"))
            .collect()
    }
    fn locate(&self, kind: Kind, key: &str) -> Result<String, String> {
        let route = kind.route(key)?;
        for depth in 1..=route.len() {
            let prefix = &route[..depth];
            let start = format!("{}{prefix}", kind.stem());
            let next = self.files.range(start.clone()..).next();
            if next.is_none_or(|(n, _)| !n.starts_with(&start) || n == &kind.name(prefix)) {
                return Ok(prefix.to_owned());
            }
        }
        Err(BAD.into())
    }
    async fn rows(
        &self,
        app: &AppState,
        site: &str,
        kind: Kind,
        prefix: &str,
    ) -> Result<Rows, String> {
        let name = kind.name(prefix);
        let Some(file) = self.files.get(&name) else {
            return Ok(Rows::new());
        };
        if let Some(bytes) = self.writes.get(&name) {
            return file.decode(bytes, kind, prefix);
        }
        let path = format!("data/purchases/{name}");
        let storage = app.xite_storage(site).await.ok_or(BAD)?;
        if storage.regular_file_size(&path).map_err(|_| BAD)?.is_none() {
            if !app.optional_fetch_allowed(site).await || app.xite_owned(site).await {
                return Err(BAD.into());
            }
            if !app.file_need(site, &path).await? {
                return Err(BAD.into());
            }
        }
        let bytes = storage.read_bounded(&path, file.size).map_err(|_| BAD)?;
        file.decode(&bytes, kind, prefix)
    }
    pub async fn get(
        &self,
        app: &AppState,
        site: &str,
        kind: Kind,
        key: &str,
    ) -> Result<Option<Value>, String> {
        let prefix = self.locate(kind, key)?;
        Ok(self.rows(app, site, kind, &prefix).await?.remove(key))
    }
    pub async fn put(
        &mut self,
        app: &AppState,
        site: &str,
        kind: Kind,
        key: String,
        value: Value,
    ) -> Result<(), String> {
        let prefix = self.locate(kind, &key)?;
        let mut rows = self.rows(app, site, kind, &prefix).await?;
        rows.insert(key, value);
        self.replace(kind, &prefix, rows)
    }
    // Split only the overflowing leaf. Untouched leaves keep their object IDs.
    pub fn replace(&mut self, kind: Kind, prefix: &str, rows: Rows) -> Result<(), String> {
        if !prefix.is_empty() {
            let name = kind.name(prefix);
            let old = self.files.remove(&name);
            self.prior
                .entry(name.clone())
                .or_insert_with(|| old.map(|f| f.sha512));
            self.writes.remove(&name);
            if rows.len() <= MAX_ROWS {
                let data = serde_json::to_vec(&rows).map_err(|_| BAD)?;
                if data.len() <= MAX_BYTES {
                    self.files.insert(name.clone(), File::of(&data));
                    self.writes.insert(name, data);
                    return Ok(());
                }
            }
        }
        let depth = prefix.len() + 1;
        let mut children = BTreeMap::<String, Rows>::new();
        for (key, value) in rows {
            let route = kind.route(&key)?;
            let child = route.get(..depth).ok_or(BAD)?;
            children
                .entry(child.to_owned())
                .or_default()
                .insert(key, value);
        }
        for (name, group) in children {
            self.replace(kind, &name, group)?;
        }
        Ok(())
    }
    pub fn unchanged(&self, storage: &XiteStorage) -> Result<(), String> {
        for (name, prior) in &self.prior {
            let path = format!("data/purchases/{name}");
            let valid = match prior {
                Some(hash) => storage.verify(&path, hash),
                None => storage.regular_file_size(&path).map_err(|_| BAD)?.is_none(),
            };
            if !valid {
                return Err(BAD.into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/pages.rs"]
mod tests;
