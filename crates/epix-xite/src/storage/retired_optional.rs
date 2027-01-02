//! Remove a retired optional payload without deleting a local replacement.

use super::XiteStorage;
use std::io;
#[cfg(any(unix, windows))]
use std::{fs::File, io::Read, path::Path};

impl XiteStorage {
    /// The caller must hold the Xite mutation lock and check ownership and
    /// the current signed declarations first. Missing and changed files are
    /// left alone. Never create a directory while retiring a declaration.
    pub fn remove_retired_optional(&self, path: &str, sha512: &str, size: u64) -> io::Result<bool> {
        if !epix_content::verify::is_valid_relative_path(path)
            || epix_content::verify::is_vcs_control_path(path)
            || path
                .rsplit('/')
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("content.json"))
            || sha512.len() != 64
            || !sha512.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid optional file",
            ));
        }
        match self.remove_matching_optional(path, sha512, size) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            result => result,
        }
    }

    #[cfg(any(unix, windows))]
    fn matches_optional(
        &self,
        file: &File,
        path: &str,
        sha512: &str,
        size: u64,
    ) -> io::Result<bool> {
        if file.metadata()?.len() != size {
            return Ok(false);
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        if epix_blob::partial::require_complete(file).is_err() {
            // A copied or stale marker can never fall back to a byte match.
            return self.matches_partial(file, path, sha512, size);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        let _ = path;
        let (bytes, hash) = Self::hash_open_file(file.take(size.saturating_add(1)))?;
        Ok(bytes == size && hash == sha512)
    }

    #[cfg(unix)]
    fn remove_matching_optional(&self, path: &str, sha512: &str, size: u64) -> io::Result<bool> {
        use rustix::fs::{fstat, statat, unlinkat, AtFlags};
        use std::os::unix::fs::MetadataExt;

        let (parent, name, file) = super::open_regular_entry_beneath(self.root(), Path::new(path))?;
        let before = file.metadata()?;
        if before.nlink() != 1 || !self.matches_optional(&file, path, sha512, size)? {
            return Ok(false);
        }
        // A long hash can overlap a local edit outside the node. Confirm that
        // both the descriptor and its directory entry still name this version.
        let after = file.metadata()?;
        let opened = fstat(&file)?;
        let current = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if current.st_dev != opened.st_dev
            || current.st_ino != opened.st_ino
            || after.nlink() != 1
            || after.len() != size
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
        {
            return Ok(false);
        }
        unlinkat(&parent, name, AtFlags::empty())?;
        parent.sync_all()?;
        Ok(true)
    }

    #[cfg(windows)]
    fn remove_matching_optional(&self, path: &str, sha512: &str, size: u64) -> io::Result<bool> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, GetFileInformationByHandle, SetFileInformationByHandle,
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_SHARE_READ,
        };

        let mut directory = self.root().to_owned();
        let mut pinned = vec![epix_fs::pin_windows_directory(&directory)?];
        for component in Path::new(path)
            .parent()
            .unwrap_or(Path::new(""))
            .components()
        {
            directory.push(component);
            pinned.push(epix_fs::pin_windows_directory(&directory)?);
        }
        let file = File::options()
            .access_mode(FILE_GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.root().join(path))?;
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: file owns the handle throughout, and info is a writable
        // output buffer of the declared type.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || info.nNumberOfLinks != 1
            || !file.metadata()?.is_file()
            || !self.matches_optional(&file, path, sha512, size)?
        {
            return Ok(false);
        }
        // Delete the checked handle on close, without reopening its path.
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: this live handle has DELETE access. The class and size
        // describe the borrowed disposition value for the entire call.
        if unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfo,
                std::ptr::from_ref(&disposition).cast(),
                std::mem::size_of_val(&disposition) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }

    #[cfg(not(any(unix, windows)))]
    fn remove_matching_optional(&self, _: &str, _: &str, _: u64) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no safe file removal",
        ))
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use std::fs;

    const PAYLOAD: &str = "data/blobs/ae/7d/file.bin";
    const PUBLIC: &str = "data/public/Travel/video.mp4";

    #[test]
    fn retirement_only_removes_exact_payloads_and_never_creates_missing_parents() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let bytes = vec![17; 130_001];
        let hash = XiteStorage::hash_bytes(&bytes);
        let size = bytes.len() as u64;
        let retire = || {
            storage
                .remove_retired_optional(PAYLOAD, &hash, size)
                .unwrap()
        };

        assert!(!retire());
        assert!(!dir.path().join("data").exists());
        storage.write(PAYLOAD, &bytes).unwrap();
        assert!(!storage
            .remove_retired_optional(PAYLOAD, &hash, size + 1)
            .unwrap());
        assert!(retire());
        assert!(!dir.path().join(PAYLOAD).exists());
        assert!(!retire());

        let draft = vec![18; bytes.len()];
        storage.write(PAYLOAD, &draft).unwrap();
        assert!(!retire());
        assert_eq!(storage.read(PAYLOAD).unwrap(), draft);
    }

    #[test]
    fn retirement_rejects_unsafe_paths_and_preserves_linked_files() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let hash = XiteStorage::hash_bytes(b"exact");
        for path in [
            "../a",
            "dir/../a",
            "/a",
            ".git/config",
            "content.json",
            "data/content.json",
        ] {
            assert!(storage.remove_retired_optional(path, &hash, 5).is_err());
        }
        storage.write(PUBLIC, b"exact").unwrap();
        let target = dir.path().join(PUBLIC);
        let copy = dir.path().join("copy.mp4");
        fs::hard_link(&target, &copy).unwrap();
        assert!(!storage.remove_retired_optional(PUBLIC, &hash, 5).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"exact");
        assert_eq!(fs::read(&copy).unwrap(), b"exact");
    }

    #[cfg(unix)]
    #[test]
    fn retirement_refuses_symlinks_at_every_level() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("asset.bin");
        let storage = XiteStorage::new(dir.path());
        fs::write(&target, b"exact").unwrap();
        symlink(&target, dir.path().join("direct.bin")).unwrap();
        symlink(outside.path(), dir.path().join("parent")).unwrap();
        let hash = XiteStorage::hash_bytes(b"exact");
        for path in ["direct.bin", "parent/asset.bin"] {
            assert!(storage.remove_retired_optional(path, &hash, 5).is_err());
        }
        assert!(dir.path().join("direct.bin").is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"exact");
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    #[test]
    fn retirement_requires_the_sparse_stamp_for_this_path_inode_and_revision() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let hash = XiteStorage::hash_bytes(b"abcdefgh");
        let preview = b"ab\0\0\0\0\0\0";
        let target = dir.path().join(PUBLIC);
        let other = "data/public/Travel/renamed.mp4";
        storage
            .mirror_verified_range(PUBLIC, &hash, 8, 0, b"ab")
            .unwrap();
        // A stale marker cannot fall through to a hash of the holes.
        assert!(!storage
            .remove_retired_optional(PUBLIC, &XiteStorage::hash_bytes(preview), 8)
            .unwrap());
        assert!(!storage.remove_retired_optional(PUBLIC, &hash, 7).unwrap());
        fs::rename(&target, dir.path().join(other)).unwrap();
        assert!(!storage.remove_retired_optional(other, &hash, 8).unwrap());
        fs::rename(dir.path().join(other), &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), preview);
        assert!(storage.remove_retired_optional(PUBLIC, &hash, 8).unwrap());
        assert!(!target.exists());

        storage
            .mirror_verified_range(PUBLIC, &hash, 8, 0, b"ab")
            .unwrap();
        storage.write(PUBLIC, b"my draft").unwrap();
        assert!(!storage.remove_retired_optional(PUBLIC, &hash, 8).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"my draft");
    }
}
