//! Stream the pre-order proof index straight to a temporary sidecar.
//! At 64 bytes per 16 KiB group even the index can reach gigabytes.
//! Install only after the source and the destination have been verified.

use super::{replace_file_atomic, store_temp_path};
use crate::{verified, ObjId};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader},
    path::{Path, PathBuf},
};

pub(super) struct StagedOutboard {
    pub(super) root: ObjId,
    temporary: PathBuf,
    destination: PathBuf,
}

impl StagedOutboard {
    pub(super) fn new(destination: &Path, source: File, size: u64) -> io::Result<Self> {
        let temporary = store_temp_path(destination, "outboard")?;
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        let mut stage = Self {
            root: ObjId([0; 32]),
            destination: destination.to_owned(),
            temporary,
        };
        let reader = BufReader::with_capacity(64 * 1024, source);
        stage.root = verified::write_outboard(reader, size, &mut output)?;
        output.sync_all()?;
        Ok(stage)
    }

    pub(super) fn install(self) -> io::Result<()> {
        replace_file_atomic(&self.temporary, &self.destination)
    }
}

impl Drop for StagedOutboard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary);
    }
}
