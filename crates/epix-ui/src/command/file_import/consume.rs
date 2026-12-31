//! The application verifies the decrypted bytes. The node independently
//! checks the accepted publication, the installed object and the reviewed
//! local input. No plaintext hash or inbox path enters the published tree.
use super::{
    directory::Isolation, file_upload, hash, lower_hex, require_file_permission, Directory, Entry,
    Request, WsSession, CHANGED, INVALID, UNAVAILABLE,
};
use serde_json::{json, Value};
use std::{
    fs::File,
    path::{Path, PathBuf},
};

const MISSING: &str = "Verify the installed file and publish the current Xite before cleanup.";
const ROOT: &str = "content.json";

fn digest(value: Option<&str>) -> Result<&str, &'static str> {
    value.filter(|s| lower_hex(s, 64)).ok_or(INVALID)
}

fn installed(root: &Path, path: &str) -> Result<File, &'static str> {
    let (directory, name) = path.rsplit_once('/').ok_or(INVALID)?;
    Directory::open(root, directory, false)
        .map_err(|_| MISSING)?
        .child(name)
}

// Keep both handles open across the final asynchronous authority checks.
// Dropping an uncommitted isolation restores the input without overwriting.
struct Pending {
    source: Isolation,
    revision: String,
    directory: String,
    directory_id: String,
    stored: File,
    stored_path: String,
    stored_revision: String,
    stored_size: u64,
}

impl Pending {
    fn verify(
        root: &Path,
        directory: String,
        request: Request,
        stored_path: String,
    ) -> Result<Self, &'static str> {
        let directory_id = digest(request.directory_id.as_deref())?.to_owned();
        let name = request.name.ok_or(INVALID)?;
        let revision = request.revision.ok_or(INVALID)?;
        let sha512 = digest(request.sha512.as_deref())?;
        let stored_sha512 = digest(request.stored_sha512.as_deref())?;

        let inbox = Directory::open(root, &directory, false).map_err(|_| CHANGED)?;
        if inbox.id(&directory)? != directory_id {
            return Err(CHANGED);
        }
        let file = inbox.child(&name)?;
        Entry::inspect(&file)?.matches(&revision)?;
        let mut stored = installed(root, &stored_path)?;
        let entry = Entry::inspect(&stored)?;
        if entry.partial || entry.size == 0 || hash(&mut stored, entry.size)? != stored_sha512 {
            return Err(MISSING);
        }
        Entry::inspect(&stored)?.matches(&entry.revision)?;

        #[cfg(any(windows, target_vendor = "apple"))]
        if !inbox.names(true).map_err(|_| CHANGED)?.contains(&name) {
            return Err(CHANGED);
        }
        Entry::inspect(&file)?.matches(&revision)?;
        let modified = file
            .metadata()
            .and_then(|m| m.modified())
            .map_err(|_| CHANGED)?;
        let mut source = Isolation::begin(inbox, name.clone(), file).map_err(|_| CHANGED)?;
        let held = Entry::inspect(&source.file)?;
        // A Unix rename changes ctime. The isolation checks the original
        // handle's inode, then we compare mtime and hash the isolated bytes.
        #[cfg(windows)]
        held.matches(&revision)?;
        if held.partial
            || source.file.metadata().and_then(|m| m.modified()).ok() != Some(modified)
            || hash(&mut source.file, held.size)? != sha512
        {
            return Err(CHANGED);
        }
        Entry::inspect(&source.file)?.matches(&held.revision)?;
        Ok(Self {
            source,
            revision: held.revision,
            directory,
            directory_id,
            stored,
            stored_path,
            stored_revision: entry.revision,
            stored_size: entry.size,
        })
    }

    fn commit(self, root: &Path) -> Result<Value, &'static str> {
        let directory = Directory::open(root, &self.directory, false).map_err(|_| CHANGED)?;
        if directory.id(&self.directory)? != self.directory_id {
            return Err(CHANGED);
        }
        let current = installed(root, &self.stored_path)?;
        for file in [&self.stored, &current] {
            Entry::inspect(file)?.matches(&self.stored_revision)?;
        }
        Entry::inspect(&self.source.file)?.matches(&self.revision)?;
        self.source.remove().map_err(|_| CHANGED)?;
        Ok(json!({"consumed":true}))
    }
}

impl Request {
    pub(super) async fn consume(
        self,
        session: &WsSession,
        root: PathBuf,
        directory: String,
        caller: &str,
        target: &str,
    ) -> Result<Value, String> {
        let state = &session.state;
        let path = self
            .stored_path
            .as_deref()
            .filter(|p| file_upload::destination(p))
            .ok_or(INVALID)?
            .to_owned();
        let stored_hash = digest(self.stored_sha512.as_deref())?.to_owned();
        require_file_permission(session, target, &path, caller).await?;
        let route = self.inner_path.clone();
        let generation = state
            .xite_membership_generation(target)
            .await
            .ok_or(CHANGED)?;
        let manifest = state
            .local_verified_manifest(target, ROOT, epix_edx::fetch::MAX_SIGNED_BYTES as u64)
            .await
            .map_err(|_| MISSING)?
            .ok_or(MISSING)?;
        // Check before touching the inbox, then reacquire under the current
        // session after streaming both inputs, which can take a long time.
        drop(
            session
                .publication_guard(target, manifest.as_bytes())
                .await?,
        );
        let full = format!("data/{target}/{path}");
        let base = root.clone();
        let pending =
            tokio::task::spawn_blocking(move || Pending::verify(&base, directory, self, full))
                .await
                .map_err(|_| UNAVAILABLE)??;

        let (site, inner, manager) = session.resolve_write_target(&route).await?;
        if state.canonical_key(&site).await != target
            || state.canonical_key(&manager).await != caller
        {
            return Err(CHANGED.into());
        }
        require_file_permission(session, target, &inner, caller).await?;
        let publication = session
            .publication_guard(target, manifest.as_bytes())
            .await?;
        let draft = state
            .lock_published_import(target, caller, &path, &stored_hash, pending.stored_size)
            .await?;
        if state.xite_membership_generation(target).await != Some(generation)
            || state.xite_root(target).await != state.xite_dir(target)
            || state.content(target).await
                != Some(serde_json::from_str(&manifest).map_err(|_| MISSING)?)
        {
            return Err(CHANGED.into());
        }
        let storage = state.xite_storage(target).await.ok_or(MISSING)?;
        tokio::task::spawn_blocking(move || {
            let _guards = (publication, draft);
            if storage
                .read_bounded(ROOT, manifest.len() as u64)
                .map_err(|_| MISSING)?
                != manifest.as_bytes()
            {
                return Err(MISSING);
            }
            pending.commit(&root)
        })
        .await
        .map_err(|_| UNAVAILABLE)?
        .map_err(String::from)
    }
}
