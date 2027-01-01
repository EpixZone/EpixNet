//! Platform filesystem primitives shared by crates that cannot contain
//! platform `unsafe` code themselves.

use std::{io, path::Path};

/// Mark a writable handle sparse before extending it to a remote length.
/// Unsupported Windows filesystems must fail without preallocating the file.
#[cfg(windows)]
pub fn mark_sparse(file: &std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::{Ioctl::FSCTL_SET_SPARSE, IO::DeviceIoControl};

    let mut returned = 0;
    // SAFETY: The borrowed file holds a valid synchronous handle throughout
    // this call. FSCTL_SET_SPARSE takes no buffers. The result count points
    // to a writable u32 on this stack.
    let result = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn checked_relative_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a canonical relative path",
        ));
    }
    Ok(())
}

#[cfg(windows)]
static WINDOWS_TEMP_SEQUENCE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Encode `path` as a NUL-terminated verbatim (`\\?\`) wide string for raw
/// Win32 calls. std's own fs wrappers convert long paths to verbatim form
/// internally, but a path handed straight to e.g. `MoveFileExW` is subject to
/// the 260-char MAX_PATH limit and fails with `ERROR_PATH_NOT_FOUND` (3) —
/// the staged-promotion tree (three 64-char hash directories) crosses that
/// limit routinely. Verbatim paths skip separator normalization, so forward
/// slashes are rewritten here.
#[cfg(windows)]
pub fn verbatim_wide_null(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;

    const SEP: u16 = b'\\' as u16;
    let absolute = std::path::absolute(path)?;
    let mut wide: Vec<u16> = absolute.as_os_str().encode_wide().collect();
    for unit in &mut wide {
        if *unit == b'/' as u16 {
            *unit = SEP;
        }
    }
    let mut prefixed = if wide.starts_with(&[SEP, SEP, b'?' as u16, SEP])
        || wide.starts_with(&[SEP, b'?' as u16, b'?' as u16, SEP])
    {
        wide
    } else if wide.starts_with(&[SEP, SEP]) {
        // UNC share: \\server\share -> \\?\UNC\server\share
        let mut p: Vec<u16> = "\\\\?\\UNC\\".encode_utf16().collect();
        p.extend_from_slice(&wide[2..]);
        p
    } else {
        let mut p: Vec<u16> = "\\\\?\\".encode_utf16().collect();
        p.extend_from_slice(&wide);
        p
    };
    prefixed.push(0);
    Ok(prefixed)
}

/// Hold one directory against replacement and reject reparse points.
/// Callers pin each untrusted ancestor for the lifetime of the walk.
#[cfg(windows)]
pub fn pin_windows_directory(path: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let directory = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("durable operation crosses a reparse point: {}", path.display()),
        ));
    }
    Ok(directory)
}

#[cfg(windows)]
fn pin_windows_parent(path: &Path) -> io::Result<Vec<std::fs::File>> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let absolute_parent = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()?.join(parent)
    };
    let mut anchor = std::path::PathBuf::new();
    let mut names = Vec::new();
    for component in absolute_parent.components() {
        match component {
            std::path::Component::Prefix(_) | std::path::Component::RootDir if names.is_empty() => {
                anchor.push(component.as_os_str());
            }
            std::path::Component::Normal(name) => names.push(name.to_os_string()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "durable operation parent is not canonical",
                ));
            }
        }
    }
    let mut current = anchor;
    let mut pinned = vec![pin_windows_directory(&current)?];
    for name in names {
        current.push(name);
        pinned.push(pin_windows_directory(&current)?);
    }
    Ok(pinned)
}

/// Open one regular file below `root` while every ancestor is pinned against
/// replacement and every reparse point is rejected.
#[cfg(windows)]
pub fn open_regular_file_beneath(root: &Path, relative: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    };

    checked_relative_path(relative)?;
    let path = root.join(relative);
    let _pinned = pin_windows_parent(&path)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("xite file is not a regular non-reparse file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Read one regular file below `root` through a pinned, non-reparse handle.
#[cfg(windows)]
pub fn read_regular_file_beneath(root: &Path, relative: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;

    let mut file = open_regular_file_beneath(root, relative)?;
    let expected_len = file.metadata()?.len();
    let mut bytes = Vec::with_capacity(usize::try_from(expected_len).unwrap_or(0));
    file.read_to_end(&mut bytes)?;
    if bytes.len() as u64 != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("xite file changed while reading: {}", root.join(relative).display()),
        ));
    }
    Ok(bytes)
}

/// Walk regular files below `root` without following reparse points. Directory
/// handles omit delete sharing, so an enumerated branch cannot be swapped
/// while it is being classified.
#[cfg(windows)]
pub fn list_regular_files_beneath(root: &Path, max_entries: usize) -> io::Result<Vec<String>> {
    list_xite_files_beneath(root, max_entries, XiteWalk::All)
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum XiteWalk {
    All,
    SigningUnit,
    ChildManifests,
}

#[cfg(windows)]
fn has_manifest(directory: &Path) -> io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    match std::fs::symlink_metadata(directory.join("content.json")) {
        Ok(meta) => Ok(meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
impl XiteWalk {
    fn checked_metadata(
        self,
        path: &Path,
        index: usize,
        visited: &mut usize,
        limit: usize,
    ) -> io::Result<std::fs::Metadata> {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        let metadata = std::fs::symlink_metadata(path)?;
        if self != Self::ChildManifests || !metadata.is_file() || path.ends_with("content.json") {
            *visited = visited.saturating_add(1);
        }
        if index >= limit || *visited > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("xite walk exceeds {limit} entries"),
            ));
        }
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("xite walk crosses a reparse point: {}", path.display()),
            ));
        }
        if !metadata.is_dir() && !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("xite walk found a non-regular entry: {}", path.display()),
            ));
        }
        Ok(metadata)
    }

    fn record_file(self, relative: &Path, files: &mut Vec<String>) -> io::Result<()> {
        if self == Self::ChildManifests
            && (!relative.ends_with("content.json") || relative == Path::new("content.json"))
        {
            return Ok(());
        }
        let path = relative
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "xite path is not UTF-8"))?;
        files.push(path.replace('\\', "/"));
        Ok(())
    }
}

/// Keep the same scope and bounds as the Unix descriptor-based walk.
#[cfg(windows)]
pub fn list_xite_files_beneath(
    root: &Path,
    max_entries: usize,
    walk: XiteWalk,
) -> io::Result<Vec<String>> {
    let root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    let root_handle = pin_windows_directory(&root)?;
    let mut stack = vec![(root, std::path::PathBuf::new(), root_handle)];
    let mut files = Vec::new();
    let mut visited = 0usize;
    while let Some((absolute, relative, directory_handle)) = stack.pop() {
        let entries = std::fs::read_dir(&absolute)?;
        for (index, entry) in entries.enumerate() {
            let name = entry?.file_name();
            let child_absolute = absolute.join(&name);
            let child_relative = relative.join(&name);
            let metadata =
                walk.checked_metadata(&child_absolute, index, &mut visited, max_entries)?;
            if metadata.is_file() {
                walk.record_file(&child_relative, &mut files)?;
                continue;
            }
            let handle = pin_windows_directory(&child_absolute)?;
            if walk != XiteWalk::SigningUnit || !has_manifest(&child_absolute)? {
                stack.push((child_absolute, child_relative, handle));
            }
        }
        drop(directory_handle);
    }
    files.sort();
    Ok(files)
}

#[cfg(windows)]
fn move_file_write_through(source: &Path, destination: &Path, replace: bool) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let source_parent = source
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "source has no parent"))?;
    let destination_parent = destination.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent")
    })?;
    let pinned_source = pin_windows_parent(source)?;
    let pinned_destination = if source_parent == destination_parent {
        Vec::new()
    } else {
        pin_windows_parent(destination)?
    };

    let source = verbatim_wide_null(source)?;
    let destination = verbatim_wide_null(destination)?;
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            flags,
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    drop(pinned_destination);
    drop(pinned_source);
    Ok(())
}

/// Atomically replace `destination` with `source` and make the rename durable.
/// Both paths must be on the same filesystem.
#[cfg(windows)]
pub fn replace_file_write_through(source: &Path, destination: &Path) -> io::Result<()> {
    move_file_write_through(source, destination, true)
}

/// Atomically install `source` at an absent `destination` and make the rename
/// durable. An existing destination is never replaced.
#[cfg(windows)]
pub fn install_file_write_through(source: &Path, destination: &Path) -> io::Result<()> {
    move_file_write_through(source, destination, false)
}

/// Create every missing component in `directory`. Each new entry is installed
/// with a write-through rename while all existing non-reparse ancestors are
/// pinned against replacement.
#[cfg(windows)]
pub fn create_parent_directories_write_through(directory: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let absolute = if directory.is_absolute() {
        directory.to_path_buf()
    } else {
        std::env::current_dir()?.join(directory)
    };
    let mut anchor = std::path::PathBuf::new();
    let mut names = Vec::new();
    for component in absolute.components() {
        match component {
            std::path::Component::Prefix(_) | std::path::Component::RootDir if names.is_empty() => {
                anchor.push(component.as_os_str());
            }
            std::path::Component::Normal(name) => names.push(name.to_os_string()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "durable directory path is not canonical",
                ));
            }
        }
    }
    let mut current = anchor;
    let mut pinned = vec![pin_windows_directory(&current)?];
    for name in names {
        let next = current.join(&name);
        match std::fs::symlink_metadata(&next) {
            Ok(metadata) => {
                if !metadata.is_dir()
                    || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("durable directory crosses a reparse point: {}", next.display()),
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let sequence = WINDOWS_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
                let temporary = current.join(format!(
                    ".epix-directory-{}-{sequence}.tmp",
                    std::process::id()
                ));
                std::fs::create_dir(&temporary)?;
                if let Err(error) = install_file_write_through(&temporary, &next) {
                    let _ = std::fs::remove_dir(&temporary);
                    if error.kind() != io::ErrorKind::AlreadyExists {
                        return Err(error);
                    }
                }
                let metadata = std::fs::symlink_metadata(&next)?;
                if !metadata.is_dir()
                    || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("durable directory was replaced: {}", next.display()),
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        current = next;
        pinned.push(pin_windows_directory(&current)?);
    }
    Ok(())
}

/// Make `path` durably absent without following a reparse point. Windows has
/// no portable directory fsync. Moving the exact entry to a reserved sibling
/// with `MOVEFILE_WRITE_THROUGH` makes the authoritative name removal durable.
#[cfg(windows)]
pub fn remove_file_write_through(path: &Path) -> io::Result<()> {
    use std::io::Write;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let _pinned = pin_windows_parent(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let mut tombstone_name = std::ffi::OsString::from(".");
    tombstone_name.push(name);
    tombstone_name.push(".epix-delete.tmp");
    let tombstone = parent.join(tombstone_name);

    // An already-absent name still routes through the tombstone move: the
    // preceding unlink may not be durable yet, so a placeholder entry is
    // installed and durably removed in its place. The placeholder must never
    // survive this call — the caller asked for absence.
    let mut created_placeholder = false;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            created_placeholder = true;
            file.write_all(&[])?;
            file.sync_all()?;
            file.metadata()?
        }
        Err(error) => return Err(error),
    };
    let moved = (|| {
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !metadata.is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "durable delete target is not a regular file",
            ));
        }
        // Two attempts: a tombstone left by a crashed prior delete — or one
        // installed by a concurrent delete of the same name — is cleaned up
        // and the move retried once.
        for attempt in 0..2 {
            match std::fs::symlink_metadata(&tombstone) {
                Ok(metadata) => {
                    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                        || !metadata.is_file()
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "durable-delete tombstone is not a regular file",
                        ));
                    }
                    // Clear exactly FILE_ATTRIBUTE_READONLY rather than the
                    // POSIX-mode-shaped set_readonly(false), which asks for
                    // write for owner, group AND other.
                    clear_readonly_attribute(&tombstone)?;
                    std::fs::remove_file(&tombstone)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            match install_file_write_through(path, &tombstone) {
                Ok(()) => return Ok(()),
                Err(error)
                    if attempt == 0 && error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        unreachable!("second install attempt returns")
    })();
    if let Err(error) = moved {
        if created_placeholder {
            let _ = std::fs::remove_file(path);
        }
        return Err(error);
    }

    if let Ok(metadata) = std::fs::symlink_metadata(&tombstone) {
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 && metadata.is_file() {
            let _ = clear_readonly_attribute(&tombstone);
            let _ = std::fs::remove_file(&tombstone);
        }
    }
    Ok(())
}

/// Atomically replace `destination` with `source` and sync the parent entry.
#[cfg(unix)]
pub fn replace_file_write_through(source: &Path, destination: &Path) -> io::Result<()> {
    std::fs::rename(source, destination)?;
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent"))?;
    std::fs::File::open(parent)?.sync_all()
}

#[cfg(unix)]
pub fn install_file_write_through(source: &Path, destination: &Path) -> io::Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent"))?;
    match std::fs::hard_link(source, destination) {
        Ok(()) => {
            std::fs::File::open(parent)?.sync_all()?;
            std::fs::remove_file(source)?;
            std::fs::File::open(parent)?.sync_all()
        }
        // Android SELinux denies linkat for app domains outright, so the
        // link-then-unlink install can never work there. A rename with
        // NOREPLACE keeps the contract (an existing destination is never
        // replaced, surfacing AlreadyExists) without a hard link.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                source,
                rustix::fs::CWD,
                destination,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(io::Error::from)?;
            std::fs::File::open(parent)?.sync_all()
        }
        Err(error) => Err(error),
    }
}

#[cfg(not(any(unix, windows)))]
pub fn replace_file_write_through(source: &Path, destination: &Path) -> io::Result<()> {
    std::fs::rename(source, destination)
}


#[cfg(not(any(unix, windows)))]
pub fn install_file_write_through(source: &Path, destination: &Path) -> io::Result<()> {
    std::fs::hard_link(source, destination)?;
    std::fs::remove_file(source)
}

/// Clear the Windows read-only attribute on `path` so a delete can proceed.
///
/// The std route for this is `Permissions::set_readonly(false)` +
/// `fs::set_permissions`, but that API is defined in terms of the POSIX mode
/// word: it grants write to owner, group AND other. On Windows the extra bits
/// are meaningless (the call only clears `FILE_ATTRIBUTE_READONLY`), yet it
/// reads as a request for loose permissions - both to a human and to a scanner.
/// Clearing exactly the one attribute says what is meant and widens nothing.
///
/// Only the read-only bit is touched; every other attribute (hidden, system,
/// archive) is preserved. A verbatim path is used so the staged-promotion tree
/// does not trip MAX_PATH, exactly as [`verbatim_wide_null`] documents.
#[cfg(windows)]
pub fn clear_readonly_attribute(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_READONLY,
        INVALID_FILE_ATTRIBUTES,
    };

    let wide = verbatim_wide_null(path)?;
    let attributes = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    if attributes & FILE_ATTRIBUTE_READONLY == 0 {
        return Ok(()); // already writable: nothing to change
    }
    let cleared = attributes & !FILE_ATTRIBUTE_READONLY;
    if unsafe { SetFileAttributesW(wide.as_ptr(), cleared) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether `file` is on a network share. Only remote files answer
/// `FileRemoteProtocolInfo`; local volumes fail that query.
#[cfg(windows)]
pub fn is_remote(file: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileRemoteProtocolInfo, GetFileInformationByHandleEx, FILE_REMOTE_PROTOCOL_INFO,
    };
    // The struct itself is 4-byte aligned, but Windows fails this class with
    // ERROR_NOACCESS unless the buffer is 8-byte aligned.
    #[repr(C, align(8))]
    struct Aligned(FILE_REMOTE_PROTOCOL_INFO);
    let mut info = Aligned(FILE_REMOTE_PROTOCOL_INFO::default());
    // SAFETY: the handle is live and the aligned buffer is writable for the
    // passed size.
    let answered = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileRemoteProtocolInfo,
            (&mut info.0 as *mut FILE_REMOTE_PROTOCOL_INFO).cast(),
            std::mem::size_of::<FILE_REMOTE_PROTOCOL_INFO>() as u32,
        )
    };
    answered != 0
}

/// Whether `file` is on a network share. Only Windows shares are detected.
#[cfg(not(windows))]
pub fn is_remote(_file: &std::fs::File) -> bool {
    false
}

/// Whether `path`, or the nearest existing folder above it, is on a network
/// share. A file that does not exist yet is judged by its folder.
pub fn is_remote_path(path: &Path) -> bool {
    path.ancestors()
        .find_map(|candidate| open_for_query(candidate).ok())
        .is_some_and(|file| is_remote(&file))
}

/// Open a file or folder only to query its attributes.
#[cfg(windows)]
fn open_for_query(path: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Open a file or folder only to query its attributes.
#[cfg(not(windows))]
fn open_for_query(path: &Path) -> io::Result<std::fs::File> {
    std::fs::File::open(path)
}

#[cfg(test)]
mod remote_tests {
    use super::*;

    #[test]
    fn local_folders_and_new_files_are_not_remote() {
        let temp = tempfile::tempdir().unwrap();
        assert!(!is_remote_path(temp.path()));
        assert!(!is_remote_path(&temp.path().join("missing").join("data.db")));
        assert!(!is_remote(&open_for_query(temp.path()).unwrap()));
    }

    /// Set EPIX_TEST_SHARE to a writable network folder, such as
    /// `\server\share`, and run with `--ignored`.
    #[test]
    #[ignore = "needs EPIX_TEST_SHARE, a network folder"]
    fn network_share_paths_are_remote() {
        let share = std::path::PathBuf::from(std::env::var_os("EPIX_TEST_SHARE").unwrap());
        assert!(is_remote_path(&share));
        assert!(is_remote_path(&share.join("missing").join("data.db")));
    }
}
