//! Resolve a regular optional file through its signed child, without treating
//! the payload as a JSON page. Only its declaration travels over GetSigned.
//! Full downloads and ranges continue to address the payload by its EDX ID.
use super::{
    AppState, ObjectDeclarationCandidate, ObjectDeclarationKind, VerifiedDeclarationSection,
    VerifiedSignedManifestAuthority, XiteStorage,
};
use epix_blob::ObjId;
use epix_xite::{
    file_tree,
    optional_tree::{Descriptor, Directory, Rows},
};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};

const MISSING: &str = "Signed file listing unavailable or changed";

/// The initial empty, signed directory is a valid upload destination
/// before its first pin. Only defer directories whose bytes still need
/// a new root signature. Use the same bootstrap rules as peer ingress.
pub(super) fn pending_pin(root: &Value, path: &str, bytes: &[u8]) -> bool {
    epix_content::file_tree::permitted(&root["includes"][path])
        && epix_xite::optional_page::verify_pin(root, path, bytes).is_err()
}

fn lookup(
    storage: &XiteStorage,
    root: &Value,
    governing: &str,
    manifest: &Value,
    name: &str,
) -> Option<Value> {
    if name.contains('/') || !file_tree::enabled(root, governing, manifest) {
        return None;
    }
    let prefix = governing.strip_suffix("content.json")?;
    file_tree::lookup(
        &root["includes"][governing],
        manifest,
        name,
        |page, file| {
            Ok(storage
                .read_bounded(&format!("{prefix}{page}"), file.size)
                .ok())
        },
    )
    .ok()?
}

// Used only alongside the existing signed-chain checks under the tree lock.
// Never trust an unsigned or modified descendant during final installation.
pub(super) fn object_id(
    storage: &XiteStorage,
    manifest: &Value,
    governing: &str,
    path: &str,
) -> Option<ObjId> {
    if manifest["file_tree"] != 1 {
        return None;
    }
    let name = path.strip_prefix(governing.strip_suffix("content.json")?)?;
    let bytes = storage
        .read_bounded("content.json", epix_xite::optional_page::MAX_PAGE as u64)
        .ok()?;
    let root: Value = serde_json::from_slice(&bytes).ok()?;
    let row = lookup(storage, &root, governing, manifest, name)?;
    ObjId::from_hex(row["b3"].as_str()?)
}

impl AppState {
    // The first level is an ordinary verified declaration and binds this
    // accepted manifest to its active storage, including aliased sites.
    pub(super) fn tree_entry(
        &self,
        canonical: &str,
        root: &Value,
        governing: &str,
        manifest: &Value,
        name: &str,
    ) -> Option<Value> {
        if manifest["file_tree"] != 1 || name.contains('/') {
            return None;
        }
        let (page, descriptor) = manifest["files_optional"].as_object()?.iter().next()?;
        let path = format!("{}{page}", governing.strip_suffix("content.json")?);
        let id = ObjId::from_hex(descriptor["b3"].as_str()?)?;
        let storage = self
            .edx_paths
            .read()
            .expect("edx_paths")
            .get(&id)?
            .iter()
            .find(|entry| {
                entry.canonical == canonical
                    && entry.governing == governing
                    && entry.inner_path == path
            })?
            .storage
            .clone();
        lookup(&storage, root, governing, manifest, name)
    }

    // A proof already indexed by startup or an earlier request only needs
    // its branch rechecked. Streaming must not redial the metadata peers.
    fn has_file_proof(&self, canonical: &str, path: &str, governing: &str) -> bool {
        let Some(file) =
            self.verified_file_declaration(canonical, path, VerifiedDeclarationSection::File)
        else {
            return false;
        };
        if file.governing != governing || !file.optional {
            return false;
        }
        let Some(id) = file.entry["b3"].as_str().and_then(ObjId::from_hex) else {
            return false;
        };
        self.edx_paths
            .read()
            .expect("edx_paths")
            .get(&id)
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry.canonical == canonical
                        && entry.inner_path == path
                        && entry.authority_chain == file.authority_chain
                })
            })
    }

    // Metadata probes are local by default. A caller choosing a file may
    // fetch its missing proof without starting a payload download.
    pub(crate) async fn need_file_proof(&self, address: &str, path: &str) -> Result<(), String> {
        let Some((dir, name)) = path.rsplit_once('/') else {
            return Ok(());
        };
        let governing = format!("{dir}/content.json");
        let canonical = {
            let sites = self.xites.read().await;
            let Some(site) = self.resolve_xite(&sites, address) else {
                return Ok(());
            };
            super::canonical_address(site.content.as_ref(), address)
        };
        if self.with_verified_manifest(&canonical, &governing, |unit| unit["file_tree"] == 1)
            != Some(true)
            || self.has_file_proof(&canonical, path, &governing)
        {
            return Ok(());
        }
        self.walk_file_tree(address, &governing, Scope::File(name))
            .await
            .map(|_| ())
    }

    pub(super) async fn sync_file_tree(
        &self,
        address: &str,
        governing: &str,
        directory: Option<&str>,
    ) -> usize {
        self.walk_file_tree(address, governing, Scope::All(directory))
            .await
            .unwrap_or(1)
    }

    async fn walk_file_tree(
        &self,
        address: &str,
        governing: &str,
        scope: Scope<'_>,
    ) -> Result<usize, String> {
        let authority = self
            .verified_signed_manifest_authority(address, governing)
            .await?;
        let root = authority
            .accepted_contents
            .get("content.json")
            .ok_or(MISSING)?;
        let unit = authority.accepted_contents.get(governing).ok_or(MISSING)?;
        if !file_tree::enabled(root, governing, unit) {
            return Err(MISSING.into());
        }
        let context = FilePages {
            state: self,
            authority: &authority,
            address,
            prefix: governing.strip_suffix("content.json").ok_or(MISSING)?,
            rules: &root["includes"][governing],
        };
        let roots = file_tree::roots(context.rules, unit)?;
        match scope {
            Scope::File(name) => context.fetch_one(roots, name).await.map(|_| 0),
            Scope::All(directory) => context.sync(roots, directory).await,
        }
    }
}

enum Scope<'a> {
    File(&'a str),
    All(Option<&'a str>),
}

struct FilePages<'a> {
    state: &'a AppState,
    authority: &'a VerifiedSignedManifestAuthority,
    address: &'a str,
    prefix: &'a str,
    rules: &'a Value,
}

impl FilePages<'_> {
    async fn fetch_one(&self, mut pending: Directory, name: &str) -> Result<(), String> {
        let hash = file_tree::route(name);
        let mut announce = false;
        for depth in 1..=hash.len() {
            let key = format!("pages/files-{}.json", &hash[..depth]);
            let expected = pending.remove(&key).ok_or(MISSING)?;
            match self.load(&key, &expected, &mut announce).await? {
                file_tree::Node::Index(children) => pending = children,
                file_tree::Node::Leaf(mut leaf) => {
                    let row = leaf.remove(name).ok_or(MISSING)?;
                    return self.register([(name.to_owned(), row)].into()).await;
                }
            }
        }
        Err(MISSING.into())
    }

    async fn sync(&self, mut pending: Directory, directory: Option<&str>) -> Result<usize, String> {
        let mut failed = 0;
        let mut rows = Rows::new();
        let mut announce = true;
        while let Some((key, expected)) = pending.pop_first() {
            if !self
                .state
                .optional_pass_should_continue(self.address, directory)
                .await
            {
                break;
            }
            match self.load(&key, &expected, &mut announce).await {
                Ok(file_tree::Node::Index(children)) => pending.extend(children),
                Ok(file_tree::Node::Leaf(leaf)) => rows.extend(leaf),
                Err(_) => failed += 1,
            }
            if rows.len() >= 1024 {
                self.register(std::mem::take(&mut rows)).await?;
            }
        }
        if !rows.is_empty() {
            self.register(rows).await?;
        }
        Ok(failed)
    }

    async fn load(
        &self,
        key: &str,
        expected: &Descriptor,
        announce: &mut bool,
    ) -> Result<file_tree::Node, String> {
        let path = format!("{}{key}", self.prefix);
        if let Ok(bytes) = self.authority.storage.read_bounded(&path, expected.size) {
            if let Ok(node) = file_tree::decode(self.rules, key, expected, &bytes) {
                return Ok(node);
            }
        }
        if *announce {
            self.state.ensure_optional_peers(self.address, false).await;
            *announce = false;
        }
        let request = self
            .state
            .tree_request(self.address, &path)
            .await
            .ok_or(MISSING)?;
        let bytes = request
            .fetch_bytes(self.state, self.authority, None)
            .await?;
        file_tree::decode(self.rules, key, expected, &bytes)
    }

    // Register batches against the same live proof used for the network
    // requests. No full Xite walk or payload read is needed per new leaf.
    async fn register(&self, rows: Rows) -> Result<(), String> {
        let authority = self.authority;
        let mut grouped = HashMap::<ObjId, BTreeSet<String>>::new();
        for (name, row) in rows {
            if let Some(id) = row["b3"].as_str().and_then(ObjId::from_hex) {
                grouped
                    .entry(id)
                    .or_default()
                    .insert(format!("{}{name}", self.prefix));
            }
        }
        self.state
            .with_live_signed_manifest(self.address, authority, |_, _| {
                let mut paths = self.state.edx_paths.write().expect("edx_paths");
                for (id, mut pending) in grouped {
                    let entries = paths.entry(id).or_default();
                    // Many names may share the same payload. Compare each
                    // existing path once per batch, not once per new row.
                    for existing in entries.iter().filter(|entry| {
                        entry.canonical == authority.canonical
                            && entry.authority_chain == authority.authority_chain
                    }) {
                        pending.remove(&existing.inner_path);
                    }
                    entries.extend(pending.into_iter().map(|inner_path| {
                        ObjectDeclarationCandidate {
                            id,
                            kind: ObjectDeclarationKind::File,
                            optional: true,
                            canonical: authority.canonical.clone(),
                            accounting_key: self.address.to_owned(),
                            storage: authority.storage.clone(),
                            governing: authority.governing.clone(),
                            authority_chain: authority.authority_chain.clone(),
                            inner_path,
                        }
                    }));
                }
                Some(())
            })
            .await
            .ok_or_else(|| MISSING.into())
    }
}

// Only validated, locally cached branches enter the EDX reverse index.
// Raw metadata never changes the accepted signed manifest snapshot.
pub(super) fn append_local(
    declarations: &mut Vec<ObjectDeclarationCandidate>,
    root: &Value,
    governing: &str,
    manifest: &Value,
) {
    if manifest["file_tree"] != 1 {
        return;
    }
    let Some(base) = declarations
        .last()
        .filter(|d| d.governing == governing)
        .cloned()
    else {
        return;
    };
    let Some(dir) = governing.strip_suffix("content.json") else {
        return;
    };
    file_tree::visit_local(root, governing, manifest, &base.storage, |name, row| {
        if let Some(id) = row["b3"].as_str().and_then(ObjId::from_hex) {
            declarations.push(ObjectDeclarationCandidate {
                id,
                inner_path: format!("{dir}{name}"),
                ..base.clone()
            });
        }
    });
}
