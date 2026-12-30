//! A named sparse preview has the advertised length from its first byte.
//! The marker travels with its inode across restarts. Only the EDX store
//! supplies verified ranges until a complete inode replaces the preview.

use std::{fs::File, io, path::Path};

pub const MARKER: &str = "user.epix.partial";

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod platform {
    use super::*;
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
    use super::*;

    pub fn marked(_: &Path) -> bool {
        false
    }

    pub fn require_complete(_: &File) -> io::Result<()> {
        Ok(())
    }
}

pub use platform::{marked, require_complete};
