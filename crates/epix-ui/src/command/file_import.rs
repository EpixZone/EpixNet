//! Owner-only Explorer inputs. The page supplies an app-relative folder,
//! never a node directory. Plaintext inboxes are separate from every signed
//! tree and scoped to both the requesting Xite and the managed Xite.
use super::{
    b64_encode, file_join::lower_hex, file_upload, require_file_permission, WsCommand, WsSession,
};
use async_trait::async_trait;
use epix_core::Address;
use epix_xite::XiteStorage;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    time::UNIX_EPOCH,
};

mod consume;
mod directory;
use directory::Directory;

pub(super) const COMMAND: &str = "fileImport";
pub(super) struct FileImport;

const INVALID: &str = "Invalid fileImport request";
const CHANGED: &str = "The local file changed. Review the folder again.";
const UNAVAILABLE: &str =
    "Cannot open the local import folder. Check for links or unreadable files.";
const WINDOW: u64 = 1024 * 1024;

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Source {
    Inbox,
    Public,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Action {
    Prepare,
    List,
    Hash,
    Read,
    Consume,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    inner_path: String,
    source: Source,
    action: Action,
    name: Option<String>,
    revision: Option<String>,
    offset: Option<u64>,
    length: Option<u64>,
    directory_id: Option<String>,
    sha512: Option<String>,
    stored_path: Option<String>,
    stored_sha512: Option<String>,
}

fn valid_name(name: &str) -> bool {
    !name.contains('/')
        && name.len() <= 255
        && !epix_xite::xite::skip_hashing(name)
        && !crate::page_path::same_name(name, "content.json")
        && epix_content::verify::is_valid_relative_path(name)
        && !name.chars().any(|ch| {
            matches!(ch, '\u{061c}' | '\u{200c}'..='\u{200f}' |
            '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}' | '\u{feff}')
        })
}

impl Directory {
    fn id(&self, directory: &str) -> Result<String, &'static str> {
        let id = directory::identity(self.handle()).map_err(|_| UNAVAILABLE)?;
        Ok(XiteStorage::hash_bytes(
            format!("{directory}/{id}").as_bytes(),
        ))
    }

    fn child(&self, name: &str) -> Result<File, &'static str> {
        if !valid_name(name) && name != "content.json" {
            return Err(
                "A file has an unsupported name. Move it out or rename it before importing.",
            );
        }
        let file = self.open_child(name).map_err(|_| UNAVAILABLE)?;
        if !file.metadata().map_err(|_| UNAVAILABLE)?.is_file() {
            return Err(UNAVAILABLE);
        }
        Ok(file)
    }
}

struct Entry {
    size: u64,
    modified: u64,
    revision: String,
    partial: bool,
}

impl Entry {
    // Bind reads to the file that was reviewed. Never expose a device
    // number, inode or absolute filesystem path to a page.
    fn inspect(file: &File) -> Result<Self, &'static str> {
        let identity = directory::identity(file).map_err(|_| UNAVAILABLE)?;
        let meta = file.metadata().map_err(|_| CHANGED)?;
        let size = meta.len();
        if size > file_upload::MAX_EXACT_SIZE {
            return Err(INVALID);
        }
        let modified = meta
            .modified()
            .map_err(|_| CHANGED)?
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CHANGED)?;
        let stamp = format!("{identity}:{size}:{}", modified.as_nanos());
        Ok(Self {
            size,
            modified: modified.as_millis() as u64,
            revision: XiteStorage::hash_bytes(stamp.as_bytes()),
            partial: epix_blob::partial::require_complete(file).is_err(),
        })
    }

    fn matches(&self, revision: &str) -> Result<(), &'static str> {
        if self.partial || self.revision != revision {
            return Err(CHANGED);
        }
        Ok(())
    }
}

fn hash(file: &mut File, size: u64) -> Result<String, &'static str> {
    // A continuously growing file must not keep this worker indefinitely.
    let mut input = file.take(size + 1);
    let mut buffer = [0_u8; 64 * 1024];
    let mut digest = Sha512::new();
    loop {
        let count = input.read(&mut buffer).map_err(|_| CHANGED)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    if input.limit() != 1 {
        return Err(CHANGED);
    }
    Ok(hex::encode(&digest.finalize()[..32]))
}

impl Request {
    fn directory(&self, path: &str, caller: &str, target: &str) -> Result<String, &'static str> {
        if Address::parse(caller).is_err() || Address::parse(target).is_err() {
            return Err(INVALID);
        }
        let reading = self.action == Action::Read;
        let consuming = self.action == Action::Consume;
        if (reading || consuming) && self.source != Source::Inbox {
            return Err(INVALID);
        }
        if reading != self.offset.is_some() || reading != self.length.is_some() {
            return Err(INVALID);
        }
        if !consuming
            && (self.directory_id.is_some()
                || self.sha512.is_some()
                || self.stored_path.is_some()
                || self.stored_sha512.is_some())
        {
            return Err(INVALID);
        }
        if reading || consuming || self.action == Action::Hash {
            let name = self
                .name
                .as_deref()
                .filter(|n| valid_name(n))
                .ok_or(INVALID)?;
            if self.source == Source::Public && !file_upload::destination(&format!("{path}/{name}"))
            {
                return Err("Only supported public files can be imported here.");
            }
            if !self.revision.as_deref().is_some_and(|r| lower_hex(r, 64)) {
                return Err(INVALID);
            }
        } else if self.name.is_some() || self.revision.is_some() {
            return Err(INVALID);
        }
        match self.source {
            Source::Inbox => {
                let id = path
                    .strip_prefix("imports/")
                    .filter(|s| lower_hex(s, 32))
                    .ok_or(INVALID)?;
                Ok(format!("imports/{caller}/{target}/{id}"))
            }
            Source::Public if file_upload::destination(&format!("{path}/check.bin")) => {
                Ok(format!("data/{target}/{path}"))
            }
            Source::Public => Err(INVALID),
        }
    }

    fn execute(self, root: &Path, directory: &str) -> Result<Value, &'static str> {
        let mut result = json!({"directory":directory});
        let folder = match Directory::open(root, directory, self.action == Action::Prepare) {
            Ok(folder) => folder,
            Err(e) if self.action == Action::List && e.kind() == io::ErrorKind::NotFound => {
                return Ok(
                    json!({"directory":directory,"files":[],"exists":false,"manifest_modified":null}),
                );
            }
            Err(_) => return Err(UNAVAILABLE),
        };
        if self.source == Source::Inbox {
            result["directory_id"] = json!(folder.id(directory)?);
        }
        match self.action {
            Action::Prepare => Ok(result),
            Action::List => {
                let mut names = folder.names(self.source == Source::Inbox).map_err(|e| {
                    if e.kind() == io::ErrorKind::AlreadyExists {
                        "Inbox cleanup is pending. If it was interrupted, check hidden .epix-import- folders for originals."
                    } else {
                        UNAVAILABLE
                    }
                })?;
                names.sort_unstable();
                let mut rows = Vec::new();
                let mut manifest = None;
                for name in names {
                    // Ignore precisely the same desktop metadata and scratch
                    // files a sign leaves out, even in a new public folder.
                    if epix_xite::xite::skip_hashing(&name) {
                        continue;
                    }
                    let file = folder.child(&name)?;
                    let entry = Entry::inspect(&file)?;
                    if self.source == Source::Public && name == "content.json" {
                        if entry.partial {
                            return Err(CHANGED);
                        }
                        manifest = Some(entry.modified);
                        continue;
                    }
                    if !valid_name(&name) {
                        return Err(INVALID);
                    }
                    if rows.len() == 4096 {
                        return Err(
                            "The folder holds more than 4,096 files. Split it before importing.",
                        );
                    }
                    rows.push(
                        json!({"name":name,"size":entry.size,"revision":entry.revision,
                        "modified":entry.modified,"partial":entry.partial}),
                    );
                }
                result["files"] = Value::Array(rows);
                result["manifest_modified"] = json!(manifest);
                result["exists"] = json!(true);
                Ok(result)
            }
            Action::Hash | Action::Read => self.read(&folder),
            Action::Consume => Err(INVALID), // Requires a publication guard.
        }
    }

    fn read(&self, folder: &Directory) -> Result<Value, &'static str> {
        let name = self.name.as_deref().ok_or(INVALID)?;
        let revision = self.revision.as_deref().ok_or(INVALID)?;
        let mut file = folder.child(name)?;
        let entry = Entry::inspect(&file)?;
        entry.matches(revision)?;
        let result = if self.action == Action::Hash {
            json!({"sha512":hash(&mut file, entry.size)?})
        } else {
            let length = self
                .length
                .filter(|len| (1..=WINDOW).contains(len))
                .ok_or(INVALID)?;
            let offset = self
                .offset
                .filter(|start| {
                    start
                        .checked_add(length)
                        .is_some_and(|end| end <= entry.size)
                })
                .ok_or(INVALID)?;
            let mut bytes = vec![0; length as usize];
            file.seek(SeekFrom::Start(offset)).map_err(|_| CHANGED)?;
            file.read_exact(&mut bytes).map_err(|_| CHANGED)?;
            Value::String(b64_encode(&bytes))
        };
        // An in-place edit or atomic replacement during the read invalidates it.
        Entry::inspect(&file)?.matches(revision)?;
        Entry::inspect(&folder.child(name)?)?.matches(revision)?;
        Ok(result)
    }
}

#[async_trait]
impl WsCommand for FileImport {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, session: &WsSession, input: &Value) -> Result<Value, String> {
        let request = Request::deserialize(input).map_err(|_| INVALID)?;
        let route = &request.inner_path;
        if !input.is_object()
            || route.len() > 4096
            || route.starts_with("cors-")
            || crate::page_path::canonical(route)? != *route
        {
            return Err(INVALID.into());
        }
        let state = &session.state;
        let (target, path, caller) = session.resolve_write_target(route).await?;
        let caller = state.canonical_key(&caller).await;
        let target = state.canonical_key(&target).await;
        let directory = request.directory(&path, &caller, &target)?;
        let root = state.data_root_path().ok_or(UNAVAILABLE)?;
        // The node-level owner flag alone can survive a profile switch or
        // forgotten key. Only the active owner may read an inbox.
        let inbox = request.source == Source::Inbox;
        if !state.xite_owned(&target).await
            || (inbox && state.xite_privatekey(&target).await.is_none())
            || state.xite_root(&target).await != state.xite_dir(&target)
        {
            return Err(UNAVAILABLE.into());
        }
        require_file_permission(session, &target, &path, &caller).await?;
        if request.action == Action::Consume {
            return request
                .consume(session, root, directory, &caller, &target)
                .await;
        }
        let generation = state.xite_membership_generation(&target).await;
        let reply = tokio::task::spawn_blocking(move || request.execute(&root, &directory))
            .await
            .map_err(|_| UNAVAILABLE)??;
        if !state.xite_owned(&target).await
            || (inbox && state.xite_privatekey(&target).await.is_none())
            || state.xite_membership_generation(&target).await != generation
        {
            return Err(CHANGED.into());
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests;
