//! A named sparse preview has the advertised length from its first byte.
//! The marker travels with its inode across restarts. Only the EDX store
//! supplies verified ranges until a complete inode replaces the preview.

use std::{fs::File, io, path::Path};

pub const MARKER: &str = "user.epix.partial";

/// Preserve the dense-file reservation budget. Larger logical files may
/// only use holes, never preallocation based on a publisher's claim.
pub(crate) const MAX_DENSE_RESERVATION: u64 = 64 << 30;

/// Set the length of a private transfer file. Call only while no other
/// writer can extend this handle or race the sparse capability check.
pub fn set_sparse_len(file: &File, size: u64) -> io::Result<()> {
    if size > i64::MAX as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid file length"));
    }
    if size > MAX_DENSE_RESERVATION && size > file.metadata()?.len() {
        require_sparse_growth(file, size)?;
    }
    file.set_len(size)
}

#[cfg(unix)]
fn require_sparse_growth(file: &File, size: u64) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    // Probe the actual inode. An unrelated mount may have different
    // allocation semantics. Never try a huge truncate to detect support.
    const PROBE: u64 = 1024 * 1024;
    let before = file.metadata()?;
    if size.saturating_sub(before.len()) < PROBE {
        return Ok(());
    }
    file.set_len(before.len() + PROBE)?;
    let blocks = file.metadata()?.blocks().saturating_sub(before.blocks());
    file.set_len(before.len())?;
    if blocks > 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "large streaming downloads require a sparse filesystem",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn require_sparse_growth(file: &File, _size: u64) -> io::Result<()> {
    epix_fs::mark_sparse(file)
}

#[cfg(not(any(unix, windows)))]
fn require_sparse_growth(_file: &File, _size: u64) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "large streaming downloads require sparse file support",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod platform {
    use super::{io, File, Path, MARKER};
    use rustix::{fs, io::Errno};

    fn marked_result(result: rustix::io::Result<usize>) -> bool {
        match result {
            Err(Errno::NODATA | Errno::NOTSUP) => false,
            #[cfg(target_vendor = "apple")]
            Err(Errno::NOATTR | Errno::OPNOTSUPP) => false,
            // An unreadable marker must not turn a partial file into a
            // valid external object or a downloadable local file.
            _ => true,
        }
    }

    pub fn marked(path: &Path) -> bool {
        marked_result(fs::getxattr_query(path, MARKER))
    }

    pub fn require_complete(file: &File) -> io::Result<()> {
        if marked_result(fs::fgetxattr_query(file, MARKER)) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "incomplete sparse file",
            ));
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
mod platform {
    use super::{io, File, Path};

    pub fn marked(_: &Path) -> bool {
        false
    }

    pub fn require_complete(_: &File) -> io::Result<()> {
        Ok(())
    }
}

pub use platform::{marked, require_complete};
