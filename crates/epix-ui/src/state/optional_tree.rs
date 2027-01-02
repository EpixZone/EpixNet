//! Only the first level of an optional tree has direct EDX object claims.
//! Descendants travel over GetSigned. Never serve a file based on a matching
//! name or on a formerly valid cached proof. Re-walk its one branch starting
//! at the current signed descriptor, including when installing a peer reply.
use super::{
    canonical_address, AppState, ManagedXite, VerifiedDeclarationSection,
    VerifiedSignedManifestAuthority,
};
use epix_blob::ObjId;
use epix_content::verify;
use epix_xite::optional_tree::{allowed, enabled, index, Descriptor, Page, MAX_PAGE};
use serde_json::Value;
use std::sync::Arc;

const ROOT: &str = "content.json";
const CHANGED: &str = "Optional page is missing or its signed index changed";
const DENIED: &str = "Optional page download is disabled";

pub(super) struct TreeRequest<'a> {
    address: &'a str,
    directory: &'a str,
    governing: String,
    page: Page,
}

enum Step {
    Ready(Vec<u8>),
    Missing {
        path: String,
        direct: bool,
        file: Descriptor,
    },
}

enum Access<'a> {
    Serve,
    Need,
    Cache(&'a str, &'a [u8]),
}

impl AppState {
    // fileGet never downloads a page. A cached path can outlive the
    // signature that originally authorized it, even after a successful fileNeed.
    pub(crate) async fn read_tree_page(
        &self,
        address: &str,
        path: &str,
        limit: Option<u64>,
    ) -> Option<Result<Option<Vec<u8>>, String>> {
        let request = self.tree_request(address, path).await?;
        Some(request.local(self, limit.unwrap_or(MAX_PAGE as u64)).await)
    }

    pub(super) async fn optional_tree_request<'a>(
        &self,
        address: &'a str,
        path: &'a str,
    ) -> Option<TreeRequest<'a>> {
        self.tree_request(address, path)
            .await
            .filter(|r| r.page.depth() > 1)
    }

    pub(super) async fn tree_request<'a>(
        &self,
        address: &'a str,
        path: &'a str,
    ) -> Option<TreeRequest<'a>> {
        let (parent, _) = path.rsplit_once('/')?;
        let directory = parent.strip_suffix("pages")?;
        if (!directory.is_empty() && !directory.ends_with('/'))
            || !verify::is_valid_relative_path(path)
            || verify::is_vcs_control_path(path)
        {
            return None;
        }
        let page = Page::parse(path.strip_prefix(directory)?)?;
        let governing = format!("{directory}{ROOT}");
        let sites = self.xites.read().await;
        let site = sites.get(address)?;
        let canonical = canonical_address(site.content.as_ref(), address);
        self.with_verified_manifest(&canonical, &governing, |m| m["optional_tree"] == 1)?
            .then_some(TreeRequest {
                address,
                directory,
                governing,
                page,
            })
    }

    pub(crate) async fn need_optional_tree_page(
        self: &Arc<Self>,
        address: &str,
        path: &str,
        limit: Option<u64>,
        asker: Option<u64>,
    ) -> Option<Result<(), String>> {
        let request = self.optional_tree_request(address, path).await?;
        let result = request.fetch(self, limit).await;
        if result.as_ref().err().map(String::as_str) == Some(DENIED) {
            self.prompt_optional_access(address, path, 0, asker, false);
            return Some(Err(self.optional_downloads_off(address, asker).await));
        }
        Some(result.map(|_| ()))
    }
}

impl TreeRequest<'_> {
    fn descriptor(
        &self,
        authority: &VerifiedSignedManifestAuthority,
        manifest: &Value,
    ) -> Option<Descriptor> {
        let root = authority.accepted_contents.get(ROOT)?;
        if !enabled(root, &self.governing, manifest) || !allowed(root, &self.governing, &self.page)
        {
            return None;
        }
        let first = self.page.ancestor(1).name();
        Descriptor::parse(&manifest["files_optional"][&first]).ok()
    }

    // A recursive page is confined to its own namespace. It can never replace
    // an independently declared required, optional, merge or shard file.
    fn indirect_allowed(
        &self,
        state: &AppState,
        authority: &VerifiedSignedManifestAuthority,
        path: &str,
        page: &Page,
    ) -> bool {
        use VerifiedDeclarationSection::{File, Merged, Shard};
        let root = &authority.accepted_contents[ROOT];
        allowed(root, &self.governing, page)
            && [File, Merged, Shard].into_iter().all(|section| {
                state
                    .verified_file_declaration(&authority.canonical, path, section)
                    .is_none()
            })
    }

    fn walk(
        &self,
        state: &AppState,
        authority: &VerifiedSignedManifestAuthority,
        mut file: Descriptor,
        limit: u64,
        mut access: Access<'_>,
    ) -> Option<Step> {
        for depth in 1..=self.page.depth() {
            let page = self.page.ancestor(depth);
            let path = format!("{}{}", self.directory, page.name());
            if depth > 1 && !self.indirect_allowed(state, authority, &path, &page) {
                return None;
            }
            if depth == self.page.depth() && file.size > limit {
                return None;
            }
            if !access.can_read(state, depth, &file) {
                return None;
            }
            access.install(&path, &file, authority)?;
            let Some(bytes) = cached(authority, &path, &file) else {
                return access.missing(path, depth, file);
            };
            if depth == self.page.depth() {
                return Some(Step::Ready(bytes));
            }
            let name = self.page.ancestor(depth + 1).name();
            file = index(&page, &bytes).ok()??.remove(&name)?;
        }
        None
    }

    async fn step(
        &self,
        state: &AppState,
        authority: &VerifiedSignedManifestAuthority,
        limit: u64,
        access: Access<'_>,
    ) -> Result<Step, String> {
        state
            .with_live_signed_manifest(self.address, authority, |manifest, site| {
                let file = self.descriptor(authority, manifest)?;
                if !permitted(site, &access) {
                    return Some(Err(DENIED.to_owned()));
                }
                let step = self.walk(state, authority, file, limit, access)?;
                if matches!(step, Step::Missing { .. }) && !can_download(site) {
                    return Some(Err(DENIED.to_owned()));
                }
                Some(Ok(step))
            })
            .await
            .ok_or(CHANGED)?
    }

    pub(super) async fn local(
        &self,
        state: &AppState,
        limit: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let authority = state
            .verified_signed_manifest_authority(self.address, &self.governing)
            .await?;
        state
            .with_live_signed_manifest(self.address, &authority, |manifest, _| {
                let file = self.descriptor(&authority, manifest)?;
                match self.walk(state, &authority, file, limit, Access::Need)? {
                    Step::Ready(bytes) => Some(Some(bytes)),
                    Step::Missing { .. } => Some(None),
                }
            })
            .await
            .ok_or_else(|| CHANGED.to_owned())
    }

    async fn download(
        &self,
        state: &AppState,
        canonical: &str,
        path: &str,
        file: &Descriptor,
    ) -> Result<Vec<u8>, String> {
        use futures_util::{stream, StreamExt};
        let peers = state.fetch_candidate_peers(self.address, 20).await;
        let first = state
            .edx_fetch_signed_many(canonical, vec![path.to_owned()], peers.clone(), None)
            .await
            .and_then(|mut entries| entries.remove(path));
        if let Some(bytes) = first.filter(|bytes| file.verify(bytes).is_ok()) {
            return Ok(bytes);
        }
        // An older peer can win the initial race. Try independent sessions
        // so it cannot mask an up-to-date copy held by a different peer.
        if peers.len() > 1 {
            let mut replies = stream::iter(peers)
                .map(|peer| async move { state.fetch_signed_from(&peer, canonical, path).await })
                .buffer_unordered(3);
            while let Some(reply) = replies.next().await {
                if let Some(bytes) = reply.filter(|bytes| file.verify(bytes).is_ok()) {
                    return Ok(bytes);
                }
            }
        }
        Err(CHANGED.into())
    }

    pub(super) async fn serve(&self, state: &AppState, limit: u64) -> Option<Vec<u8>> {
        let authority = state
            .verified_signed_manifest_authority(self.address, &self.governing)
            .await
            .ok()?;
        match self
            .step(state, &authority, limit, Access::Serve)
            .await
            .ok()?
        {
            Step::Ready(bytes) => Some(bytes),
            Step::Missing { .. } => None,
        }
    }

    pub(super) async fn fetch(&self, state: &AppState, limit: Option<u64>) -> Result<bool, String> {
        let authority = state
            .verified_signed_manifest_authority(self.address, &self.governing)
            .await?;
        self.fetch_bytes(state, &authority, limit)
            .await
            .map(|_| true)
    }

    /// A traversal can reuse one signed snapshot across several pages.
    /// Each installation still verifies its live authority under the lock.
    pub(super) async fn fetch_bytes(
        &self,
        state: &AppState,
        authority: &VerifiedSignedManifestAuthority,
        limit: Option<u64>,
    ) -> Result<Vec<u8>, String> {
        if self.governing != authority.governing {
            return Err(CHANGED.into());
        }
        let limit = limit.unwrap_or(MAX_PAGE as u64);
        let mut step = self.step(state, authority, limit, Access::Need).await?;
        for _ in 0..self.page.depth() {
            let Step::Missing { path, direct, file } = step else {
                break;
            };
            step = if direct {
                state
                    .file_need_at(self.address, &path, false, None, None)
                    .await?;
                self.step(state, authority, limit, Access::Need).await?
            } else {
                let bytes = self
                    .download(state, &authority.canonical, &path, &file)
                    .await?;
                self.step(state, authority, limit, Access::Cache(&path, &bytes))
                    .await?
            };
        }
        match step {
            Step::Ready(bytes) => Ok(bytes),
            Step::Missing { .. } => Err(CHANGED.into()),
        }
    }
}

fn can_download(site: &ManagedXite) -> bool {
    !site.settings.own && site.settings.download_optional
}

fn permitted(site: &ManagedXite, access: &Access<'_>) -> bool {
    match access {
        Access::Serve => site.settings.serving,
        Access::Need => true,
        Access::Cache(..) => can_download(site),
    }
}

impl Access<'_> {
    fn can_read(&self, state: &AppState, depth: usize, file: &Descriptor) -> bool {
        if !matches!(self, Self::Serve) {
            return true;
        }
        let Some(id) = ObjId::from_hex(&file.b3) else {
            return false;
        };
        if depth == 1 {
            state.object_sharing_allowed(&id)
        } else {
            state.sharing_policy_allows(&id)
        }
    }

    fn install(
        &mut self,
        path: &str,
        file: &Descriptor,
        authority: &VerifiedSignedManifestAuthority,
    ) -> Option<()> {
        let Self::Cache(name, bytes) = self else {
            return Some(());
        };
        if *name == path {
            file.verify(bytes).ok()?;
            authority.storage.write_atomic_durable(path, bytes).ok()?;
            *self = Self::Need;
        }
        Some(())
    }

    fn missing(&self, path: String, depth: usize, file: Descriptor) -> Option<Step> {
        // A missing ancestor during installation invalidates the response.
        // Never restart the walk with bytes from another revision.
        matches!(self, Self::Need).then_some(Step::Missing {
            path,
            direct: depth == 1,
            file,
        })
    }
}

fn cached(
    authority: &VerifiedSignedManifestAuthority,
    path: &str,
    file: &Descriptor,
) -> Option<Vec<u8>> {
    let bytes = authority.storage.read_bounded(path, file.size).ok()?;
    file.verify(&bytes).ok()?;
    Some(bytes)
}
