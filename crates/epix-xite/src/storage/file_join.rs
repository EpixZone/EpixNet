//! Stream checked sources into a new file. Never expose a partially copied
//! destination or replace a file another writer created while copying.

use super::XiteStorage;
use epix_core::{Error, Result};
use sha2::{Digest, Sha512};
use std::{
    fs::File,
    io::{self, Read, Write},
};

pub struct VerifiedPart {
    pub path: String,
    pub size: u64,
    pub sha512: String,
}

impl XiteStorage {
    fn stream_parts(&self, destination: &mut File, parts: &[VerifiedPart]) -> Result<String> {
        let mut buffer = vec![0; 64 * 1024];
        let mut whole = Sha512::new();
        for part in parts {
            let mut input = self.open_regular(&part.path)?;
            if input.metadata()?.len() != part.size {
                return Err(Error::Other("File part size changed".into()));
            }
            let mut digest = Sha512::new();
            let mut remaining = part.size;
            while remaining > 0 {
                let take = remaining.min(buffer.len() as u64) as usize;
                input.read_exact(&mut buffer[..take])?;
                digest.update(&buffer[..take]);
                if parts.len() > 1 {
                    whole.update(&buffer[..take]);
                }
                destination.write_all(&buffer[..take])?;
                remaining -= take as u64;
            }
            if input.read(&mut buffer[..1])? != 0
                || hex::encode(&digest.finalize()[..32]) != part.sha512
            {
                return Err(Error::Other("File part changed while joining".into()));
            }
        }
        destination.sync_all()?;
        Ok(if let [part] = parts {
            part.sha512.clone()
        } else {
            hex::encode(&whole.finalize()[..32])
        })
    }

    pub fn join_new_verified(&self, path: &str, parts: &[VerifiedPart]) -> Result<String> {
        super::refuse_vcs_control(path)?;
        self.path(path)?;
        if parts.is_empty() || !epix_content::verify::is_valid_relative_path(path) {
            return Err(Error::Other("Invalid file join".into()));
        }
        self.install_join(path, parts)
    }

    #[cfg(unix)]
    fn install_join(&self, path: &str, parts: &[VerifiedPart]) -> Result<String> {
        use rustix::fs::{openat, unlinkat, AtFlags, Mode, OFlags};
        use std::sync::atomic::Ordering;

        let (parent, name) = super::durable_parent(&self.root, path)?;
        let sequence = super::DURABLE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = format!(".epix-join-{}-{sequence}.tmp", std::process::id());
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(
            &parent,
            temp.as_str(),
            flags,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(io::Error::from)?;
        let result = self
            .stream_parts(&mut File::from(fd), parts)
            .and_then(|digest| {
                install_exclusive(&parent, &temp, name)?;
                Ok(digest)
            });
        // On systems using linkat the temporary link still exists on success.
        let _ = unlinkat(&parent, temp.as_str(), AtFlags::empty());
        let digest = result?;
        parent.sync_all()?;
        Ok(digest)
    }

    #[cfg(windows)]
    fn install_join(&self, path: &str, parts: &[VerifiedPart]) -> Result<String> {
        let destination = self.path(path)?;
        let parent = destination
            .parent()
            .ok_or_else(|| io::Error::other("Missing directory"))?;
        epix_fs::create_parent_directories_write_through(parent)?;
        let mut pinned = vec![epix_fs::pin_windows_directory(&self.root)?];
        let mut dir = self.root.clone();
        for component in parent.strip_prefix(&self.root).map_err(io::Error::other)? {
            dir.push(component);
            pinned.push(epix_fs::pin_windows_directory(&dir)?);
        }
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        let digest = self.stream_parts(temp.as_file_mut(), parts)?;
        epix_fs::install_file_write_through(temp.path(), &destination)?;
        Ok(digest)
    }

    #[cfg(not(any(unix, windows)))]
    fn install_join(&self, _: &str, _: &[VerifiedPart]) -> Result<String> {
        Err(Error::Other(
            "Joining files is unavailable on this platform".into(),
        ))
    }
}

#[cfg(unix)]
pub(super) fn install_exclusive(dir: &File, temp: &str, dest: &std::ffi::OsStr) -> io::Result<()> {
    use rustix::fs;
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        match fs::renameat_with(dir, temp, dir, dest, fs::RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(
                rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL | rustix::io::Errno::OPNOTSUPP,
            ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    fs::linkat(dir, temp, dir, dest, fs::AtFlags::empty()).map_err(io::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_preserves_sources_and_refuses_a_changed_part_or_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let parts = ["one", "two"].map(|name| {
            storage.write(name, name.as_bytes()).unwrap();
            VerifiedPart {
                path: name.into(),
                size: 3,
                sha512: XiteStorage::hash_bytes(name.as_bytes()),
            }
        });
        let path = "media/combined.txt";
        storage.write("two", b"bad").unwrap();
        assert!(storage.join_new_verified(path, &parts).is_err());
        assert!(!storage.exists(path));
        assert_eq!(storage.list_files().unwrap(), ["one", "two"]);
        storage.write("two", b"two").unwrap();
        assert_eq!(
            storage.join_new_verified(path, &parts).unwrap(),
            XiteStorage::hash_bytes(b"onetwo")
        );
        assert_eq!(storage.read(path).unwrap(), b"onetwo");
        assert!(storage.join_new_verified(path, &parts[..1]).is_err());
        assert_eq!(storage.read(path).unwrap(), b"onetwo");
        assert_eq!(storage.read("two").unwrap(), b"two");
    }
}
