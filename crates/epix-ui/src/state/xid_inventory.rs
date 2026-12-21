//! The xID directory has a fixed layout. Rebuild its verified index from
//! locally held slots without walking payloads or holding an open handle for
//! every sibling directory. Nothing here authenticates a manifest. The
//! ordinary parent-first verification walk still checks each candidate.

use super::{xid_directory::directory_address, XiteStorage, MAX_VERIFIED_DECLARATIONS_PER_XITE};
use epix_content::xid::{manifest_name, valid_name, DIRECTORY_BYTES, RULES, USERS};
use std::{io, path::Path};

const MAX_DIRECTORY_ENTRIES: usize = 4_000_000;
// Room for the signed root and both possible ancestors of a name.
pub(super) const MAX_MANIFESTS: usize = MAX_DIRECTORY_ENTRIES + 3;
const MAX_DIRECTORY_DECLARATIONS: usize = 8_000_000;

/// The progress counter and the durable removal pass must both accommodate
/// the same directory, including the Windows quarantine after a rename.
pub(super) fn removal_limit(root: &Path) -> usize {
    let name = root
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    let address = name
        .strip_prefix('.')
        .and_then(|value| value.strip_suffix(".epix-remove"))
        .unwrap_or(name);
    if directory_address(address) {
        // One folder and one manifest per name, plus files and static assets.
        MAX_DIRECTORY_ENTRIES * 2
            + MAX_DIRECTORY_DECLARATIONS
            + super::MAX_VERIFIED_WALK_ENTRIES_PER_XITE
    } else {
        1_000_000
    }
}

pub(super) fn declaration_limit(canonical: &str, governing: &str) -> usize {
    if directory_address(canonical) && manifest_name(governing).is_some() {
        MAX_DIRECTORY_DECLARATIONS
    } else {
        MAX_VERIFIED_DECLARATIONS_PER_XITE
    }
}

pub(super) fn manifest_paths(storage: &XiteStorage) -> Result<Vec<String>, String> {
    collect(storage, MAX_DIRECTORY_ENTRIES).map_err(|error| error.to_string())
}

fn collect(storage: &XiteStorage, limit: usize) -> io::Result<Vec<String>> {
    let mut paths = Vec::new();
    for path in ["data/content.json", RULES] {
        if storage
            .regular_file_size(path)
            .map_err(io::Error::other)?
            .is_some()
        {
            paths.push(path.to_owned());
        }
    }
    let ancestors = paths.len();
    let mut remaining = limit;
    let result = visit_users(storage.root(), |name| {
        remaining = remaining.checked_sub(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "xID directory inventory limit exceeded",
            )
        })?;
        if valid_name(name) {
            let path = format!("{USERS}{name}/content.json");
            let size = storage.regular_file_size(&path).map_err(io::Error::other)?;
            if size.is_some_and(|bytes| bytes <= DIRECTORY_BYTES) {
                paths.push(path);
            }
        }
        Ok(())
    });
    // A newly cloned directory may not have received the rules yet.
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        other => other?,
    }
    paths[ancestors..].sort_unstable();
    Ok(paths)
}

#[cfg(unix)]
fn visit_users(root: &Path, mut visit: impl FnMut(&str) -> io::Result<()>) -> io::Result<()> {
    use rustix::fs::{open, openat, Dir, Mode, OFlags};

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = open(root, flags, Mode::empty())?;
    let data = openat(&root, "data", flags, Mode::empty())?;
    let users = openat(&data, "users", flags, Mode::empty())?;
    for entry in Dir::read_from(&users)? {
        let entry = entry?;
        let name = entry.file_name().to_str().map_err(io::Error::other)?;
        if name != "." && name != ".." {
            visit(name)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn visit_users(root: &Path, mut visit: impl FnMut(&str) -> io::Result<()>) -> io::Result<()> {
    let data = root.join("data");
    let users = data.join("users");
    // Pin all three directories against replacement for the whole listing.
    #[cfg(windows)]
    let _pins = [
        epix_fs::pin_windows_directory(root)?,
        epix_fs::pin_windows_directory(&data)?,
        epix_fs::pin_windows_directory(&users)?,
    ];
    #[cfg(not(windows))]
    for path in [root, data.as_path(), users.as_path()] {
        if !std::fs::symlink_metadata(path)?.is_dir() {
            return Err(io::Error::other("invalid xID directory"));
        }
    }
    for entry in std::fs::read_dir(users)? {
        let name = entry?.file_name();
        visit(
            name.to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 xID directory"))?,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        collect, declaration_limit, manifest_paths, removal_limit, XiteStorage,
        MAX_VERIFIED_DECLARATIONS_PER_XITE, RULES,
    };
    use crate::state::XID_XITE_ADDRESS;

    #[test]
    fn xid_inventory_only_counts_immediate_slots_and_keeps_offline_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        assert!(manifest_paths(&storage).unwrap().is_empty());
        let alice = "data/users/alice.epix/content.json";
        let bob = "data/users/bob.epix/content.json";
        for path in [
            "data/content.json",
            RULES,
            bob,
            alice,
            "data/users/alice.epix/nested/content.json",
            "data/users/alice.epix/data.json",
            "data/users/bad.name.epix/content.json",
            "data/users/empty.epix/data.json",
        ] {
            storage.write(path, b"{}").unwrap();
        }
        assert_eq!(
            collect(&storage, 5).unwrap(),
            ["data/content.json", RULES, alice, bob]
        );
        assert!(
            collect(&storage, 4).is_err(),
            "even invalid names consume the budget"
        );
        assert!(
            storage.list_files_checked(5).is_err(),
            "generic walks still count payloads"
        );
    }

    #[test]
    fn higher_limits_only_apply_to_xid_slots() {
        let slot = "data/users/alice.epix/content.json";
        let ordinary = MAX_VERIFIED_DECLARATIONS_PER_XITE;
        assert_eq!(declaration_limit("forum.epix", slot), ordinary);
        assert_eq!(declaration_limit(XID_XITE_ADDRESS, RULES), ordinary);
        assert!(declaration_limit(XID_XITE_ADDRESS, slot) >= 1_000_000);
    }

    #[test]
    fn removal_limit_is_scoped_to_the_directory_and_its_quarantine() {
        use std::path::Path;
        let directory = removal_limit(Path::new(XID_XITE_ADDRESS));
        assert!(directory > 3_000_000);
        assert_eq!(
            directory,
            removal_limit(Path::new(&format!(".{XID_XITE_ADDRESS}.epix-remove")))
        );
        assert_eq!(removal_limit(Path::new("ordinary")), 1_000_000);
    }

    #[cfg(unix)]
    #[test]
    fn xid_inventory_refuses_linked_slots_and_user_directories() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("content.json"), b"{}").unwrap();
        let users = dir.path().join("data/users");
        std::fs::create_dir_all(&users).unwrap();
        std::os::unix::fs::symlink(outside.path(), users.join("alice.epix")).unwrap();
        assert!(manifest_paths(&storage).is_err());
        std::fs::remove_dir_all(&users).unwrap();
        std::os::unix::fs::symlink(outside.path(), &users).unwrap();
        assert!(manifest_paths(&storage).is_err());
    }
}
