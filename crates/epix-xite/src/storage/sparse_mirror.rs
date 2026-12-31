//! A user-visible sparse copy of verified ranges. Never use this file to
//! answer a read. The object store owns the proof and availability map.

use super::XiteStorage;
use std::io;

impl XiteStorage {
    /// Only write to a new inode or a private, single-link partial previously
    /// created for this location. The caller holds the Xite's mutation lock.
    /// Unsupported filesystems retain normal verified EDX streaming.
    pub fn mirror_verified_range(
        &self,
        path: &str,
        revision: &str,
        size: u64,
        offset: u64,
        bytes: &[u8],
    ) -> io::Result<()> {
        if !path.starts_with("data/public/")
            || !epix_content::verify::is_valid_relative_path(path)
            || epix_content::verify::is_vcs_control_path(path)
            || revision.len() != 64
            || !revision.bytes().all(|c| c.is_ascii_hexdigit())
            || bytes.is_empty()
            || offset
                .checked_add(bytes.len() as u64)
                .is_none_or(|end| end > size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid sparse range",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        return platform::mirror(self, path, revision, size, offset, bytes);
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod platform {
    use super::{io, XiteStorage};
    use epix_blob::partial::{require_complete, MARKER};
    use rustix::fs::{self, AtFlags, Mode, OFlags, XattrFlags};
    use std::fs::File;
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::sync::atomic::Ordering;

    struct Mirror<'a> {
        storage: &'a XiteStorage,
        path: &'a str,
        revision: &'a str,
        size: u64,
    }

    impl Mirror<'_> {
        fn marker(&self, meta: &std::fs::Metadata) -> (String, String) {
            // Do not follow a copied marker to another inode, Xite or name.
            let binding =
                XiteStorage::hash_bytes(self.storage.root().as_os_str().as_encoded_bytes());
            let location = XiteStorage::hash_bytes(self.path.as_bytes());
            let key = format!("v1:{binding}:{location}:{}:{}:", meta.dev(), meta.ino());
            let stamp = format!("{key}{}:{}", self.revision, self.size);
            (key, stamp)
        }

        fn prepare(&self, file: &File, new: bool) -> io::Result<()> {
            let meta = file.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                return Err(io::Error::other("unsafe sparse file"));
            }
            let (key, stamp) = self.marker(&meta);
            if !new {
                let mut current = [0_u8; 320];
                let len = fs::fgetxattr(file, MARKER, &mut current[..])?;
                if !current[..len].starts_with(key.as_bytes()) {
                    return Err(io::Error::other("sparse file identity changed"));
                }
                if &current[..len] == stamp.as_bytes() && meta.len() == self.size {
                    return Ok(());
                }
                // A new signed revision starts empty even at the same size.
                file.set_len(0)?;
            }
            epix_blob::partial::set_sparse_len(file, self.size)?;
            let flags = if new {
                XattrFlags::CREATE
            } else {
                XattrFlags::REPLACE
            };
            fs::fsetxattr(file, MARKER, stamp.as_bytes(), flags)?;
            file.sync_all()
        }

        fn create(
            &self,
            parent: &File,
            name: &std::ffi::OsStr,
            offset: u64,
            bytes: &[u8],
        ) -> io::Result<()> {
            let sequence = super::super::DURABLE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let temp = format!(".epix-partial-{}-{sequence}.tmp", std::process::id());
            let flags =
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let file = File::from(fs::openat(
                parent,
                temp.as_str(),
                flags,
                Mode::from_bits_truncate(0o600),
            )?);
            let result = (|| {
                match self.prepare(&file, true) {
                    Err(error) if error.kind() == io::ErrorKind::Unsupported => return Ok(()),
                    result => result?,
                }
                file.write_all_at(bytes, offset)?;
                file.sync_data()?;
                super::super::file_join::install_exclusive(parent, &temp, name)
            })();
            let _ = fs::unlinkat(parent, temp.as_str(), AtFlags::empty());
            result?;
            parent.sync_all()
        }
    }

    impl XiteStorage {
        pub(in crate::storage) fn matches_partial(
            &self,
            file: &File,
            path: &str,
            revision: &str,
            size: u64,
        ) -> io::Result<bool> {
            let meta = file.metadata()?;
            if !path.starts_with("data/public/") || meta.nlink() != 1 || meta.len() != size {
                return Ok(false);
            }
            let spec = Mirror { storage: self, path, revision, size };
            let (_, stamp) = spec.marker(&meta);
            let mut current = [0_u8; 320];
            let len = fs::fgetxattr(file, MARKER, &mut current[..])?;
            Ok(&current[..len] == stamp.as_bytes())
        }
    }

    pub(super) fn mirror(
        storage: &XiteStorage,
        path: &str,
        revision: &str,
        size: u64,
        offset: u64,
        bytes: &[u8],
    ) -> io::Result<()> {
        let spec = Mirror {
            storage,
            path,
            revision,
            size,
        };
        let (parent, name) = super::super::durable_parent(storage.root(), path)?;
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match fs::openat(&parent, name, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return spec.create(&parent, name, offset, bytes),
            Err(error) => return Err(error.into()),
        };
        if require_complete(&file).is_ok() {
            // The transfer completed concurrently or this is a local draft.
            return Ok(());
        }
        spec.prepare(&file, false)?;
        file.write_all_at(bytes, offset)?;
        file.sync_data()
    }
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
mod tests {
    use super::*;
    use epix_blob::{
        store::{Store, StoreConfig},
        Ns, ObjId,
    };
    use std::fs;

    const PATH: &str = "data/public/Documents/example.pdf";

    #[test]
    fn sparse_preview_persists_but_never_passes_as_complete_even_when_the_bytes_match() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("xite");
        let storage = XiteStorage::new(&root);
        let data = b"\0\0ABC\0\0\0";
        let hash = XiteStorage::hash_bytes(data);
        storage
            .mirror_verified_range(PATH, &hash, 8, 2, b"ABC")
            .unwrap();
        let named = root.join(PATH);
        assert_eq!(fs::read(&named).unwrap(), data);
        let reopened = XiteStorage::new(&root);
        assert!(!reopened.exists(PATH));
        assert!(!reopened.present_at_size(PATH, 8));
        assert_eq!(reopened.regular_file_size(PATH).unwrap(), None);
        assert!(reopened.read(PATH).is_err());
        assert!(reopened.read_range(PATH, 2, 3).is_err());
        assert!(reopened.hash_file(PATH).is_err());
        assert_eq!(
            reopened.read_verified_range(PATH, 8, &hash, 2..5).unwrap(),
            None
        );
        let config = StoreConfig {
            xite_root: Some(root),
            ..Default::default()
        };
        let store = Store::open_with(tmp.path().join("objects"), config).unwrap();
        let id = ObjId::of(data);
        let error = store.adopt_extern(id, Ns::Plain, &named, 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(!store.is_extern(id).unwrap());
        reopened.write(PATH, data).unwrap();
        assert!(reopened.present_at_size(PATH, 8));
        assert_eq!(reopened.read(PATH).unwrap(), data);
    }

    #[test]
    fn sparse_new_revision_clears_old_ranges_and_never_mutates_a_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(tmp.path());
        let old = XiteStorage::hash_bytes(b"abcdefgh");
        let new = XiteStorage::hash_bytes(b"ABCDEFGH");
        let named = tmp.path().join(PATH);
        storage
            .mirror_verified_range(PATH, &old, 8, 6, b"gh")
            .unwrap();
        storage
            .mirror_verified_range(PATH, &old, 8, 0, b"ab")
            .unwrap();
        assert_eq!(fs::read(&named).unwrap(), b"ab\0\0\0\0gh");
        storage
            .mirror_verified_range(PATH, &new, 8, 3, b"DE")
            .unwrap();
        assert_eq!(fs::read(&named).unwrap(), b"\0\0\0DE\0\0\0");
        storage.write(PATH, b"my draft").unwrap();
        storage
            .mirror_verified_range(PATH, &new, 8, 3, b"DE")
            .unwrap();
        assert_eq!(storage.read(PATH).unwrap(), b"my draft");
        assert!(storage
            .mirror_verified_range(PATH, &new, 8, u64::MAX, b"DE")
            .is_err());
    }

    #[test]
    fn sparse_writes_reject_link_aliases_and_a_renamed_mirror() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(tmp.path());
        let old = XiteStorage::hash_bytes(b"abcdefgh");
        let write = |path: &str| storage.mirror_verified_range(path, &old, 8, 3, b"de");
        let named = tmp.path().join(PATH);
        storage
            .mirror_verified_range(PATH, &old, 8, 0, b"ab")
            .unwrap();
        let alias = tmp.path().join("alias");
        fs::hard_link(&named, &alias).unwrap();
        assert!(write(PATH).is_err());
        fs::remove_file(&alias).unwrap();
        let other = "data/public/Documents/other.pdf";
        let target = tmp.path().join(other);
        fs::rename(&named, &target).unwrap();
        assert!(write(other).is_err());
        symlink(&target, &named).unwrap();
        assert!(write(PATH).is_err());
        symlink(
            named.parent().unwrap(),
            tmp.path().join("data/public/alias"),
        )
        .unwrap();
        assert!(write("data/public/alias/other.pdf").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"ab\0\0\0\0\0\0");
    }
}
