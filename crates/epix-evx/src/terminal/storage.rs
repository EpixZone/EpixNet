//! One bounded snapshot for each program with approved persistent storage.
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

use super::Session;
use base64::{engine::general_purpose::STANDARD, Engine};
use evx_api::{broker::StorageOperation, Capability, Denied, Response};
use evx_workspace::sys::{file_privacy, Kind};
use evx_workspace::Dir;

const SNAPSHOT: &str = "snapshot";
const CHUNK: usize = 2048;

pub(super) struct Storage {
    directory: Dir,
    quota: u64,
    state: Mutex<State>,
}

struct State {
    saved: Vec<u8>,
    pending: Option<Vec<u8>>,
}

impl Storage {
    pub(super) fn open(root: &Path, xite: &str, program: &str, quota: u64) -> Result<Self, String> {
        fn private_child(parent: &Dir, name: &str) -> Result<Dir, Denied> {
            // EVX identifiers are case sensitive even on a volume where
            // opening "Calc" would otherwise reuse the snapshot of "calc".
            if !parent.create_private_dir(name)?
                && !parent.entries()?.iter().any(|entry| entry.name == name)
            {
                return Err(Denied::new("terminal storage name collision"));
            }
            let child = parent.open_dir(name)?;
            if !child.privacy()?.is_private() {
                return Err(Denied::new("unsafe terminal storage directory"));
            }
            Ok(child)
        }
        let open = || {
            evx_api::validate_identifier(xite)?;
            evx_api::validate_identifier(program)?;
            let root = Dir::open_root(root)?;
            let storage = private_child(&root, "terminal-storage")?;
            let xite = private_child(&storage, xite)?;
            let directory = private_child(&xite, program)?;
            let lease = directory.lease()?;
            let mut saved = Vec::new();
            if let Some((file, stat)) = directory.open_read(SNAPSHOT)? {
                if stat.kind != Kind::Regular
                    || stat.links != 1
                    || !file_privacy(&file)?.is_private()
                {
                    return Err(Denied::new("invalid terminal snapshot"));
                }
                if stat.size > quota {
                    return Err(Denied::new("Saved files exceed this quota. Increase persistent storage and boot again."));
                }
                file.take(quota + 1)
                    .read_to_end(&mut saved)
                    .map_err(|_| Denied::new("could not read terminal snapshot"))?;
                if saved.len() as u64 != stat.size {
                    return Err(Denied::new("terminal snapshot changed while reading"));
                }
            }
            drop(lease);
            Ok(Self {
                directory,
                quota,
                state: Mutex::new(State {
                    saved,
                    pending: None,
                }),
            })
        };
        open().map_err(|error: Denied| error.to_string())
    }

    pub(super) fn exchange(
        &self,
        operation: StorageOperation,
        deadline: Instant,
        session: &Session,
    ) -> Result<Response, String> {
        let quota = session.with_authority(Capability::TerminalStorage, |limits| {
            Ok(self.quota.min(limits.storage_bytes) as usize)
        })?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "terminal storage unavailable")?;
        match operation {
            StorageOperation::Status {} => Err("unexpected storage status request".into()),
            StorageOperation::Read { offset } => {
                if state.saved.len() > quota {
                    return Err("saved files exceed the current storage quota".into());
                }
                let remaining = state.saved.get(offset as usize..).unwrap_or_default();
                let bytes = &remaining[..remaining.len().min(CHUNK)];
                Ok(Response::Read {
                    ok: true,
                    data_b64: STANDARD.encode(bytes),
                    bytes: bytes.len(),
                })
            }
            StorageOperation::Begin {} => {
                state.pending = Some(Vec::new());
                Ok(Response::Write { ok: true, bytes: 0 })
            }
            StorageOperation::Append { offset, data_b64 } => {
                let pending = state
                    .pending
                    .as_mut()
                    .ok_or("terminal snapshot was not started")?;
                if offset as usize != pending.len() || pending.len() + data_b64.len() > quota {
                    return Err("terminal snapshot offset or quota exceeded".into());
                }
                pending.extend_from_slice(&data_b64);
                Ok(Response::Write {
                    ok: true,
                    bytes: data_b64.len(),
                })
            }
            StorageOperation::Commit { bytes } => {
                let pending = state
                    .pending
                    .take()
                    .ok_or("terminal snapshot was not started")?;
                if bytes as usize != pending.len() {
                    return Err("incomplete terminal snapshot".into());
                }
                self.replace(&pending, deadline, session)?;
                state.saved = pending;
                Ok(Response::Write {
                    ok: true,
                    bytes: bytes as usize,
                })
            }
        }
    }

    fn replace(&self, data: &[u8], deadline: Instant, session: &Session) -> Result<(), String> {
        let _lease = self.directory.lease().map_err(|error| error.to_string())?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| "terminal storage unavailable")?;
        let name = format!(".pending-{}", hex::encode(nonce));
        let mut file = self
            .directory
            .create_new(&name)
            .map_err(|error| error.to_string())?;
        let renamed = (|| {
            file.write_all(data)
                .and_then(|_| file.sync_all())
                .map_err(|_| "could not stage terminal snapshot".to_string())?;
            drop(file);
            // Stage outside the grant lock. Recheck the live quota and
            // authority before atomically publishing this exact snapshot.
            session.with_authority(Capability::TerminalStorage, |limits| {
                if Instant::now() >= deadline || data.len() as u64 > limits.storage_bytes {
                    return Err("terminal storage permission expired".into());
                }
                self.directory
                    .rename(&name, SNAPSHOT)
                    .map_err(|error| error.to_string())
            })
        })();
        if renamed.is_err() {
            let _ = self.directory.unlink(&name);
        }
        renamed?;
        self.directory.sync().map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_name_case_never_aliases_a_snapshot() {
        let root = tempfile::tempdir().unwrap();
        Storage::open(root.path(), "site", "calc", 128).unwrap();
        let alias = root.path().join("terminal-storage/site/Calc");
        let case_insensitive = alias.is_dir();
        let other = Storage::open(root.path(), "site", "Calc", 128);
        if case_insensitive {
            assert!(other.err().unwrap().contains("name collision"));
        } else {
            other.unwrap();
            assert!(alias.is_dir());
        }
        Storage::open(root.path(), "site", "calc", 128).unwrap();
    }
}
