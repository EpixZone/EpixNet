//! Each cursor consumes one page from a single sorted snapshot. A caller
//! that has not opted into paging can never mistake a prefix for a listing.
use super::{
    lower_hex, valid_name, Action, Directory, Entry, Request, Source, CHANGED, INVALID, UNAVAILABLE,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::VecDeque, io, path::Path, sync::Mutex, time::SystemTime};

const PAGE_SIZE: usize = 4096;
const ACTIVE_SCANS: usize = 4;
const NEEDS_PAGING: &str = "Request a paginated listing with page_size to review this folder.";

impl Request {
    pub(super) fn validate_page(&self) -> Result<(), &'static str> {
        let Some(size) = self.page_size else {
            return if self.cursor.is_none() {
                Ok(())
            } else {
                Err(INVALID)
            };
        };
        if self.action != Action::List
            || !(1..=PAGE_SIZE).contains(&size)
            || self.cursor.as_deref().is_some_and(|s| !lower_hex(s, 64))
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct Scope {
    caller: String,
    generation: Option<u64>,
    // Opaque identity includes the target, path and local directory identity.
    directory_id: String,
    modified: SystemTime,
    size: usize,
    inbox: bool,
}

#[derive(Serialize)]
struct Row {
    name: String,
    #[serde(flatten)]
    entry: Entry,
}

struct Scan {
    scope: Scope,
    manifest: Option<Entry>,
    rows: Vec<Row>,
    offset: usize,
}

fn listing_error(error: io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::AlreadyExists {
        "Inbox cleanup is pending. If it was interrupted, check hidden .epix-import- folders for originals."
    } else {
        UNAVAILABLE
    }
}

fn modified(folder: &Directory) -> Result<SystemTime, &'static str> {
    folder
        .handle()
        .metadata()
        .and_then(|meta| meta.modified())
        .map_err(|_| CHANGED)
}

impl Scope {
    fn names(&self, folder: &Directory) -> Result<Vec<String>, &'static str> {
        let mut names = folder.names(self.inbox).map_err(listing_error)?;
        names.retain(|name| !epix_xite::xite::skip_hashing(name));
        Ok(names)
    }
}

impl Scan {
    fn start(request: &Request, folder: &Directory, scope: Scope) -> Result<Self, &'static str> {
        let mut names = scope.names(folder)?;
        names.sort_unstable();
        let mut rows = Vec::new();
        let mut manifest = None;
        for name in names {
            let entry = Entry::inspect(&folder.child(&name)?)?;
            if !scope.inbox && name == "content.json" {
                if entry.partial {
                    return Err(CHANGED);
                }
                manifest = Some(entry);
                continue;
            }
            if !valid_name(&name) {
                return Err(INVALID);
            }
            if request.page_size.is_none() && rows.len() == PAGE_SIZE {
                return Err(NEEDS_PAGING);
            }
            rows.push(Row { name, entry });
        }
        Ok(Self {
            scope,
            manifest,
            rows,
            offset: 0,
        })
    }

    fn verify(&self, root: &Path, directory: &str, last: bool) -> Result<(), &'static str> {
        let current = Directory::open(root, directory, false).map_err(|_| CHANGED)?;
        if current.id(directory)? != self.scope.directory_id {
            return Err(CHANGED);
        }
        // In-place edits need not touch the directory mtime. Recheck the
        // reviewed revisions once at completion, not once for every page.
        if last && self.offset > 0 {
            // Some filesystems coalesce directory timestamps. Count every
            // non-ignored name, then re-open each original by its exact path.
            let expected = self.rows.len() + usize::from(self.manifest.is_some());
            if self.scope.names(&current)?.len() != expected {
                return Err(CHANGED);
            }
            for row in &self.rows {
                if Entry::inspect(&current.child(&row.name)?)? != row.entry {
                    return Err(CHANGED);
                }
            }
        }
        if let Some(manifest) = &self.manifest {
            Entry::inspect(&current.child("content.json")?)?.matches(&manifest.revision)?;
        }
        if modified(&current)? != self.scope.modified {
            return Err(CHANGED);
        }
        Ok(())
    }
}

fn token() -> Result<String, &'static str> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| UNAVAILABLE)?;
    Ok(hex::encode(nonce))
}

// A socket owns a bounded number of unfinished scans. Nothing is persisted
// in the Xite. Hold the lock only to move a snapshot, never for filesystem IO.
#[derive(Default)]
pub(in crate::command) struct Pages(Mutex<VecDeque<(String, Scan)>>);

impl Pages {
    fn take(&self, cursor: &str, scope: &Scope) -> Result<Scan, &'static str> {
        let mut pages = self.0.lock().map_err(|_| UNAVAILABLE)?;
        let index = pages
            .iter()
            .position(|(key, scan)| key == cursor && &scan.scope == scope)
            .ok_or(CHANGED)?;
        Ok(pages.remove(index).ok_or(CHANGED)?.1)
    }

    fn save(&self, scan: Scan) -> Result<String, &'static str> {
        let cursor = token()?;
        let mut pages = self.0.lock().map_err(|_| UNAVAILABLE)?;
        if pages.len() >= ACTIVE_SCANS {
            pages.pop_front();
        }
        pages.push_back((cursor.clone(), scan));
        Ok(cursor)
    }

    pub(super) fn list(
        &self,
        request: &Request,
        root: &Path,
        directory: String,
        caller: String,
        generation: Option<u64>,
    ) -> Result<Value, &'static str> {
        let folder = match Directory::open(root, &directory, false) {
            Ok(folder) => folder,
            Err(e) if e.kind() == io::ErrorKind::NotFound && request.cursor.is_none() => {
                return Ok(
                    json!({"directory":directory,"files":[],"exists":false,"manifest_modified":null,
                    "total":0,"offset":0,"next":null}),
                );
            }
            Err(_) => return Err(UNAVAILABLE),
        };
        let scope = Scope {
            caller,
            generation,
            directory_id: folder.id(&directory)?,
            modified: modified(&folder)?,
            size: request.page_size.unwrap_or(PAGE_SIZE),
            inbox: request.source == Source::Inbox,
        };
        let mut scan = match &request.cursor {
            Some(cursor) => self.take(cursor, &scope)?,
            None => Scan::start(request, &folder, scope)?,
        };
        let end = (scan.offset + scan.scope.size).min(scan.rows.len());
        let last = end == scan.rows.len();
        scan.verify(root, &directory, last)?;
        let mut result = json!({"directory":directory, "directory_id":scan.scope.directory_id,
            "exists":true,"manifest_modified":scan.manifest.as_ref().map(|m|m.modified),
            "total":scan.rows.len(),"offset":scan.offset,"next":null,"files":&scan.rows[scan.offset..end]});
        if !last {
            scan.offset = end;
            result["next"] = json!(self.save(scan)?);
        }
        Ok(result)
    }
}
