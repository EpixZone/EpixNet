//! Purchase-specific routing on the generic optional tree. Both namespaces
//! fit in the signed child regardless of how many buyers or offers exist.
use super::AppState;
use epix_xite::{
    optional_tree::{Descriptor, Directory, Layout, Page, Rows, Tree},
    XiteStorage,
};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) const PATTERN: &str = r"^pages/[og]-[0-9a-f]{1,64}\.json$";
const DIR: &str = "data/purchases/";
const BAD: &str = "The delivery page is missing, invalid or has changed";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Offer,
    Grant,
}

impl Layout for Kind {
    fn stem(self) -> &'static str {
        match self {
            Self::Offer => "o",
            Self::Grant => "g",
        }
    }
    fn route(self, key: &str) -> Result<String, String> {
        match self {
            Self::Offer => Ok(XiteStorage::hash_bytes(super::item_id(key)?.as_bytes())),
            Self::Grant => Ok(key.to_owned()),
        }
    }
}

pub(super) fn grant_id(sale: &str, key: &str) -> String {
    XiteStorage::hash_bytes(format!("{sale}/{key}").as_bytes())
}

#[derive(Default)]
pub(super) struct Pages(pub Tree);

async fn load(app: &AppState, site: &str, name: String, d: Descriptor) -> Result<Vec<u8>, String> {
    let path = format!("{DIR}{name}");
    let storage = app.xite_storage(site).await.ok_or(BAD)?;
    let read = || {
        storage
            .read_bounded(&path, d.size)
            .map_err(|_| BAD.to_owned())
    };
    let local = read();
    if local.as_ref().is_ok_and(|bytes| d.verify(bytes).is_ok()) {
        return local;
    }
    if app.xite_owned(site).await
        || !app.optional_fetch_allowed(site).await
        || !app.file_need(site, &path).await?
    {
        return Err(BAD.into());
    }
    read()
}

impl Pages {
    pub fn open(value: Option<&Value>, legacy: Option<&Value>) -> Result<Self, String> {
        let mut files = Directory::new();
        let mut offers = Vec::new();
        if let Some(value) = value {
            for (name, file) in value.as_object().ok_or(BAD)? {
                let page = Page::parse(name).ok_or(BAD)?;
                match page.stem() {
                    "o" => offers.push(page.prefix().to_owned()),
                    "g" => (),
                    _ => return Err(BAD.into()),
                }
                files.insert(name.clone(), Descriptor::parse(file)?);
            }
        }
        offers.sort_unstable();
        if legacy.is_some_and(|doc| *doc != serde_json::json!({"version":2,"offers":offers})) {
            return Err(BAD.into());
        }
        Ok(Self(Tree::open(files, legacy.is_some())?))
    }

    pub fn offers(&self) -> BTreeMap<&str, &Descriptor> {
        self.0
            .roots
            .iter()
            .filter_map(|(name, d)| {
                Some((name.strip_prefix("pages/o-")?.strip_suffix(".json")?, d))
            })
            .collect()
    }
    pub async fn get(
        &self,
        app: &AppState,
        site: &str,
        kind: Kind,
        key: &str,
    ) -> Result<Option<Value>, String> {
        let mut branch = self
            .0
            .seek(kind, key, |name, d| load(app, site, name, d))
            .await?;
        Ok(branch.rows.remove(key))
    }
    pub async fn put(
        &mut self,
        app: &AppState,
        site: &str,
        kind: Kind,
        key: String,
        value: Value,
    ) -> Result<(), String> {
        let mut branch = self
            .0
            .seek(kind, &key, |name, d| load(app, site, name, d))
            .await?;
        branch.rows.insert(key, value);
        self.0.replace(kind, branch)
    }
    pub fn initialize(&mut self, kind: Kind, rows: Rows) -> Result<(), String> {
        self.0.initialize(kind, rows)
    }
    pub fn unchanged(&self, storage: &XiteStorage) -> Result<(), String> {
        self.0.unchanged(storage, DIR)
    }
}

#[cfg(test)]
#[path = "tests/pages.rs"]
mod tests;
