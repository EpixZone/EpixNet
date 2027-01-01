//! On-disk storage for a single xite (its `data/<address>/` directory).

use epix_core::{Error, Result};
mod file_join;
mod retired_optional;
mod sparse_mirror;
pub use file_join::VerifiedPart;
use sha2::{Digest, Sha512};
use std::{
    io::{Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static DURABLE_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn read_open_file_bounded(
    file: std::fs::File,
    max_bytes: u64,
) -> std::io::Result<Vec<u8>> {
    let expected_len = file.metadata()?.len();
    if expected_len > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("xite file exceeds the {max_bytes}-byte limit"),
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(expected_len).unwrap_or(0));
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != expected_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "xite file changed while reading",
        ));
    }
    Ok(bytes)
}

/// Opens the operator-configured storage root. The root path is trusted
/// configuration, so symlinks in its own ancestry are followed (a data dir
/// under `/var` on macOS or relocated to another disk must keep working);
/// only the untrusted content BENEATH the root is walked with `NOFOLLOW`
/// by the callers. `DIRECTORY` still guarantees every resolved component
/// is a directory. With `create`, missing root components are created and
/// their parents synced, matching the durable-write requirements.
#[cfg(unix)]
fn open_xite_root(root: &Path, create: bool) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};

    let root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    if root
        .components()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "xite storage root is not a canonical absolute path",
        ));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    // Open the configured root directly instead of walking down from "/".
    // The root's ancestry is trusted configuration (see above), and sandboxed
    // platforms refuse to open their upper directories at all: on Android,
    // SELinux denies apps read on "/", so a walk from "/" made every storage
    // read and durable write fail with EACCES even though the data dir
    // itself was fully accessible.
    match rustix::fs::open(&root, flags, Mode::empty()) {
        Ok(directory) => return Ok(std::fs::File::from(directory)),
        Err(error)
            if create && std::io::Error::from(error).kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(std::io::Error::from(error)),
    }
    // A missing root component: durably create it under its nearest existing
    // ancestor. Recursing on the parent opens only the directories that are
    // actually being created into, never the ancestry above them.
    let parent = root.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "xite storage root has no parent")
    })?;
    let name = root.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "xite storage root is not a canonical absolute path",
        )
    })?;
    let directory = open_xite_root(parent, true)?;
    match rustix::fs::mkdirat(&directory, name, Mode::from_bits_truncate(0o755)) {
        Ok(()) => directory.sync_all()?,
        Err(error)
            if std::io::Error::from(error).kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(std::io::Error::from(error)),
    }
    rustix::fs::openat(&directory, name, flags, Mode::empty())
        .map(std::fs::File::from)
        .map_err(std::io::Error::from)
}

#[cfg(unix)]
fn open_regular_file_beneath(root: &Path, relative: &Path) -> std::io::Result<std::fs::File> {
    let (_, _, file) = open_regular_entry_beneath(root, relative)?;
    epix_blob::partial::require_complete(&file)?;
    Ok(file)
}

/// Keep the parent descriptor for an operation on this same directory entry.
/// Callers must check the partial marker before trusting the opened file.
#[cfg(unix)]
fn open_regular_entry_beneath<'a>(
    root: &Path,
    relative: &'a Path,
) -> std::io::Result<(std::fs::File, &'a std::ffi::OsStr, std::fs::File)> {
    use rustix::fs::{Mode, OFlags};

    let mut directory = open_xite_root(root, false)?;
    let mut components = relative.components().collect::<Vec<_>>();
    let Some(Component::Normal(final_name)) = components.pop() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "xite read has no final component",
        ));
    };
    for component in components {
        let Component::Normal(name) = component else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "xite read path is not canonical",
            ));
        };
        directory = rustix::fs::openat(
            &directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(std::fs::File::from)
        .map_err(std::io::Error::from)?;
    }
    let file = rustix::fs::openat(
        &directory,
        final_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(std::io::Error::from)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "xite read target is not a regular file",
        ));
    }
    Ok((directory, final_name, file))
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Walk {
    All,
    SigningUnit,
    ChildManifests,
}

/// Nested manifests own their entire directory. Only short-circuit a signing
/// walk at a regular file. A link or other special entry must fail closed.
#[cfg(unix)]
fn has_manifest(dir: &std::fs::File) -> std::io::Result<bool> {
    use rustix::fs::{statat, AtFlags, FileType};

    match statat(dir, "content.json", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(FileType::from_raw_mode(stat.st_mode).is_file()),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
impl Walk {
    // Count every entry locally. The manifest inventory only charges
    // directories and manifests against the global budget.
    fn checked_type(
        self,
        file: &std::fs::File,
        path: &Path,
        local: usize,
        visited: &mut usize,
        limit: usize,
    ) -> std::io::Result<rustix::fs::FileType> {
        let stat = rustix::fs::fstat(file).map_err(std::io::Error::from)?;
        let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
        if self != Self::ChildManifests || !kind.is_file() || path.ends_with("content.json") {
            *visited = visited.saturating_add(1);
        }
        if local > limit || *visited > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("xite walk exceeds {limit} entries"),
            ));
        }
        if !kind.is_dir() && !kind.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("xite walk found a non-regular entry: {}", path.display()),
            ));
        }
        Ok(kind)
    }

    fn record_file(self, child: &Path, files: &mut Vec<String>) -> std::io::Result<()> {
        let path = child.to_str().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "xite path is not UTF-8")
        })?;
        if self != Self::ChildManifests || path.ends_with("/content.json") {
            files.push(path.to_string());
        }
        Ok(())
    }
}

#[cfg(unix)]
fn list_regular_files_from(
    root: std::fs::File,
    prefix: &str,
    max_entries: usize,
    walk: Walk,
) -> std::io::Result<Vec<String>> {
    use rustix::fs::{Dir, Mode, OFlags};
    use std::os::unix::ffi::OsStrExt;

    // Resume each parent after its child. Entries across a wide layer of
    // buckets must never require one live descriptor per sibling.
    let mut stack = vec![(Dir::new(root)?, PathBuf::from(prefix), 0usize)];
    let mut files = Vec::new();
    let mut visited = 0usize;
    while let Some((directory, relative, local)) = stack.last_mut() {
        let Some(entry) = directory.next() else {
            stack.pop();
            continue;
        };
        let entry = entry.map_err(std::io::Error::from)?;
        let name_bytes = entry.file_name().to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        *local = local.saturating_add(1);
        let name = std::ffi::OsStr::from_bytes(name_bytes);
        let opened = rustix::fs::openat(
            directory.fd()?,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(std::fs::File::from)
        .map_err(std::io::Error::from)?;
        let child = relative.join(name);
        let kind = walk.checked_type(&opened, &child, *local, &mut visited, max_entries)?;
        if kind.is_file() {
            walk.record_file(&child, &mut files)?;
        } else if walk != Walk::SigningUnit || !has_manifest(&opened)? {
            stack.push((Dir::new(opened)?, child, 0));
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(windows)]
fn create_directory_durable(directory: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};

    if directory.is_dir() {
        return Ok(());
    }
    let parent = directory
        .parent()
        .ok_or_else(|| std::io::Error::other("directory has no parent"))?;
    let name = directory
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("directory");
    let sequence = DURABLE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(
        ".{name}.epix-durable-dir-{}-{sequence}.tmp",
        std::process::id()
    ));
    std::fs::create_dir(&temporary)?;
    // Raw MoveFileExW paths are MAX_PATH-limited; the verbatim form keeps
    // deep staging trees working.
    let source = epix_fs::verbatim_wide_null(&temporary)?;
    let destination = epix_fs::verbatim_wide_null(directory)?;
    let result = unsafe {
        MoveFileExW(source.as_ptr(), destination.as_ptr(), MOVEFILE_WRITE_THROUGH)
    };
    if result != 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    let _ = std::fs::remove_dir(&temporary);
    if directory.is_dir() {
        Ok(())
    } else {
        Err(error)
    }
}

#[cfg(not(windows))]
fn create_directory_durable(directory: &Path) -> std::io::Result<()> {
    match std::fs::create_dir(directory) {
        Ok(()) => {}
        Err(error)
            if error.kind() == std::io::ErrorKind::AlreadyExists && directory.is_dir() => {}
        Err(error) => return Err(error),
    }
    let parent = directory
        .parent()
        .ok_or_else(|| std::io::Error::other("directory has no parent"))?;
    std::fs::File::open(parent)?.sync_all()
}

/// Create every missing directory in `parent` and make each new directory
/// entry durable before returning.
pub fn create_parent_directories_durable(parent: &Path) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut current = Some(parent);
    while let Some(directory) = current {
        if directory.exists() {
            if !directory.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotADirectory,
                    format!("{} is not a directory", directory.display()),
                ));
            }
            break;
        }
        missing.push(directory.to_path_buf());
        current = directory.parent();
    }
    for directory in missing.iter().rev() {
        create_directory_durable(directory)?;
    }
    Ok(())
}

#[cfg(unix)]
fn durable_parent<'a>(root: &Path, inner_path: &'a str) -> std::io::Result<(std::fs::File, &'a std::ffi::OsStr)> {
    use rustix::fs::{Mode, OFlags};

    let mut directory = open_xite_root(root, true)?;

    let mut components = Path::new(inner_path).components().collect::<Vec<_>>();
    let Some(std::path::Component::Normal(final_name)) = components.pop() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "durable xite path has no final component",
        ));
    };
    for component in components {
        let std::path::Component::Normal(name) = component else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "durable xite path is not canonical",
            ));
        };
        match rustix::fs::openat(
            &directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(next) => directory = std::fs::File::from(next),
            Err(error)
                if std::io::Error::from(error).kind() == std::io::ErrorKind::NotFound =>
            {
                match rustix::fs::mkdirat(
                    &directory,
                    name,
                    Mode::from_bits_truncate(0o755),
                ) {
                    Ok(()) => directory.sync_all()?,
                    Err(error)
                        if std::io::Error::from(error).kind()
                            == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(std::io::Error::from(error)),
                }
                directory = rustix::fs::openat(
                    &directory,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map(std::fs::File::from)
                .map_err(std::io::Error::from)?;
            }
            Err(error) => return Err(std::io::Error::from(error)),
        }
    }

    Ok((directory, final_name))
}

#[cfg(unix)]
fn write_atomic_durable_beneath(root: &Path, inner_path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    let (directory, final_name) = durable_parent(root, inner_path)?;
    let display_name = final_name.to_string_lossy();
    let mut last_error = None;
    for _ in 0..32 {
        let sequence = DURABLE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = std::ffi::OsString::from(format!(
            ".{display_name}.epix-durable-{}-{sequence}.tmp",
            std::process::id()
        ));
        let opened = rustix::fs::openat(
            &directory,
            &temporary,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        );
        let mut file = match opened {
            Ok(file) => std::fs::File::from(file),
            Err(error)
                if std::io::Error::from(error).kind()
                    == std::io::ErrorKind::AlreadyExists =>
            {
                last_error = Some(std::io::Error::from(error));
                continue;
            }
            Err(error) => return Err(std::io::Error::from(error)),
        };
        if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            let _ = rustix::fs::unlinkat(&directory, &temporary, rustix::fs::AtFlags::empty());
            return Err(error);
        }
        let temporary_metadata = file.metadata()?;
        // SMB/CIFS (and some AV filters) refuse a rename transiently while a
        // reader holds a lease on the destination. A node once served a
        // four-day-old content.json because a commit gave up on the first
        // EBUSY, so sharing violations get a short retry ladder before the
        // commit fails.
        let mut renamed = Ok(());
        for wait_ms in [0u64, 100, 400, 1500] {
            if wait_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(wait_ms));
            }
            renamed = rustix::fs::renameat(&directory, &temporary, &directory, final_name);
            match renamed {
                Ok(()) => break,
                Err(errno) => {
                    let transient = matches!(
                        errno,
                        rustix::io::Errno::BUSY
                            | rustix::io::Errno::ACCESS
                            | rustix::io::Errno::TXTBSY
                    );
                    if !transient {
                        break;
                    }
                }
            }
        }
        if let Err(error) = renamed {
            let _ = rustix::fs::unlinkat(&directory, &temporary, rustix::fs::AtFlags::empty());
            return Err(std::io::Error::from(error));
        }
        directory.sync_all()?;
        let installed = rustix::fs::openat(
            &directory,
            final_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(std::fs::File::from)
        .map_err(std::io::Error::from)?;
        let installed_metadata = installed.metadata()?;
        if !installed_metadata.is_file()
            || installed_metadata.dev() != temporary_metadata.dev()
            || installed_metadata.ino() != temporary_metadata.ino()
            || installed_metadata.len() != bytes.len() as u64
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "durable xite destination was replaced",
            ));
        }
        if read_open_file_bounded(installed, bytes.len() as u64)? != bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "durable xite destination bytes changed during replacement",
            ));
        }
        return Ok(());
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::other("could not allocate durable xite temporary file")
    }))
}

#[cfg(windows)]
fn write_atomic_durable_beneath(root: &Path, inner_path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
        FILE_SHARE_DELETE, FILE_SHARE_READ,
    };

    fn open_pinned_directory(path: &Path) -> std::io::Result<std::fs::File> {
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
        if !metadata.is_dir()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("xite path crosses a reparse point: {}", path.display()),
            ));
        }
        Ok(directory)
    }

    let root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    epix_fs::create_parent_directories_write_through(&root)?;
    let relative = Path::new(inner_path);
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "durable xite path is not canonical",
        ));
    }
    let destination_parent = root
        .join(relative)
        .parent()
        .ok_or_else(|| std::io::Error::other("durable xite path has no parent"))?
        .to_path_buf();
    epix_fs::create_parent_directories_write_through(&destination_parent)?;
    let mut anchor = PathBuf::new();
    let mut descendants = Vec::new();
    for component in root.components() {
        match component {
            std::path::Component::Prefix(_) | std::path::Component::RootDir
                if descendants.is_empty() =>
            {
                anchor.push(component.as_os_str());
            }
            std::path::Component::Normal(name) => descendants.push(name.to_os_string()),
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "xite storage root is not canonical",
                ));
            }
        }
    }
    let mut current = anchor;
    let mut pinned = vec![open_pinned_directory(&current)?];
    for name in descendants {
        current.push(&name);
        pinned.push(open_pinned_directory(&current)?);
    }

    let mut components = Path::new(inner_path).components().collect::<Vec<_>>();
    let Some(std::path::Component::Normal(final_name)) = components.pop() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "durable xite path has no final component",
        ));
    };
    for component in components {
        let std::path::Component::Normal(name) = component else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "durable xite path is not canonical",
            ));
        };
        current.push(name);
        match std::fs::create_dir(&current) {
            Ok(()) => {
                let _ = pinned.last().and_then(|directory| directory.sync_all().ok());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        pinned.push(open_pinned_directory(&current)?);
    }
    let display_name = final_name.to_string_lossy();
    let mut last_error = None;
    for _ in 0..32 {
        let sequence = DURABLE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary_name = std::ffi::OsString::from(format!(
            ".{display_name}.epix-durable-{}-{sequence}.tmp",
            std::process::id()
        ));
        let temporary_path = current.join(&temporary_name);
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .create_new(true)
            .open(&temporary_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "durable xite temporary is a reparse point",
            ));
        }
        if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&temporary_path);
            return Err(error);
        }

        let destination_path = current.join(final_name);
        if let Err(error) = epix_fs::replace_file_write_through(
            &temporary_path,
            &destination_path,
        ) {
            drop(file);
            let _ = std::fs::remove_file(&temporary_path);
            return Err(error);
        }
        drop(file);
        let mut installed = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&destination_path)?;
        let installed_metadata = installed.metadata()?;
        if !installed_metadata.is_file()
            || installed_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || installed_metadata.len() != bytes.len() as u64
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "durable xite destination was replaced",
            ));
        }
        let mut installed_bytes = Vec::with_capacity(bytes.len());
        installed.read_to_end(&mut installed_bytes)?;
        if installed_bytes != bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "durable xite destination bytes changed during replacement",
            ));
        }
        return Ok(());
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::other("could not allocate durable xite temporary file")
    }))
}

#[cfg(not(any(unix, windows)))]
fn write_atomic_durable_beneath(root: &Path, inner_path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let destination = root.join(inner_path);
    let parent = destination
        .parent()
        .ok_or_else(|| std::io::Error::other("destination has no parent"))?;
    create_parent_directories_durable(parent)?;
    let temporary = destination.with_extension("epix-durable.tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, &destination)?;
    Ok(())
}

#[cfg(unix)]
fn delete_durable_beneath(root: &Path, inner_path: &str) -> std::io::Result<()> {
    use rustix::fs::{AtFlags, Mode, OFlags};

    let mut directory = open_xite_root(root, false)?;

    let mut components = Path::new(inner_path).components().collect::<Vec<_>>();
    let Some(Component::Normal(final_name)) = components.pop() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "durable xite path has no final component",
        ));
    };
    for component in components {
        let Component::Normal(name) = component else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "durable xite path is not canonical",
            ));
        };
        match rustix::fs::openat(
            &directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(next) => directory = std::fs::File::from(next),
            Err(error)
                if std::io::Error::from(error).kind() == std::io::ErrorKind::NotFound =>
            {
                // A prior interrupted delete may already have removed this
                // directory. Sync its nearest surviving parent before the
                // recovery receipt can be retired.
                directory.sync_all()?;
                return Ok(());
            }
            Err(error) => return Err(std::io::Error::from(error)),
        }
    }

    match rustix::fs::openat(
        &directory,
        final_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(file) => {
            let file = std::fs::File::from(file);
            if !file.metadata()?.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "durable delete target is not a regular file",
                ));
            }
        }
        Err(error)
            if std::io::Error::from(error).kind() == std::io::ErrorKind::NotFound =>
        {
            directory.sync_all()?;
            return Ok(());
        }
        Err(error) => return Err(std::io::Error::from(error)),
    }
    rustix::fs::unlinkat(&directory, final_name, AtFlags::empty())
        .map_err(std::io::Error::from)?;
    directory.sync_all()
}

#[cfg(windows)]
fn delete_durable_beneath(root: &Path, inner_path: &str) -> std::io::Result<()> {
    let destination = root.join(inner_path);
    epix_fs::remove_file_write_through(&destination)
}

#[cfg(not(any(unix, windows)))]
fn delete_durable_beneath(root: &Path, inner_path: &str) -> std::io::Result<()> {
    let destination = root.join(inner_path);
    match std::fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "durable delete target is not a regular file",
            ));
        }
        Ok(_) => std::fs::remove_file(&destination)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if let Some(parent) = destination.parent() {
        if parent.is_dir() {
            std::fs::File::open(parent)?.sync_all()?;
        } else if let Some(ancestor) = parent.ancestors().find(|path| path.is_dir()) {
            std::fs::File::open(ancestor)?.sync_all()?;
        }
    }
    Ok(())
}

/// Refuse a path with a git metadata folder in it, or one of the files
/// Mercurial reads as a repository's settings in a `.hg` folder
/// ([`epix_content::verify::vcs_control_refusal`]): the node never writes,
/// deletes, hashes or serves one, whoever asks (a download, a page, a sign).
/// Either would make a git or hg command run inside the xite's folder obey
/// a config and hooks the xite's author wrote.
fn refuse_vcs_control(inner_path: &str) -> Result<()> {
    if let Some(what) = epix_content::verify::vcs_control_refusal(inner_path) {
        return Err(Error::Other(format!("refused {what}: {inner_path}")));
    }
    Ok(())
}

/// Files for one xite live under `root`. Cheap to clone (just a path), so each
/// download worker can hold its own handle.
#[derive(Debug, Clone)]
pub struct XiteStorage {
    root: PathBuf,
}

impl XiteStorage {
    /// Counts both files and directories. Allow 100k objects, multiple
    /// chunks and a second generation during replacement, including the
    /// directories used to spread them over two byte prefixes.
    pub const MAX_WALK_ENTRIES: usize = 1_000_000;

    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve `inner_path` under the xite root, rejecting traversal/absolute paths.
    pub fn path(&self, inner_path: &str) -> Result<PathBuf> {
        let rel = Path::new(inner_path);
        for c in rel.components() {
            match c {
                Component::Normal(_) | Component::CurDir => {}
                _ => return Err(Error::Other(format!("unsafe inner_path: {inner_path}"))),
            }
        }
        Ok(self.root.join(rel))
    }

    pub fn exists(&self, inner_path: &str) -> bool {
        self.complete_metadata(inner_path).is_some()
    }

    /// Inventory check only. Reads must also check the opened descriptor.
    pub fn complete_metadata(&self, inner_path: &str) -> Option<std::fs::Metadata> {
        let path = self.path(inner_path).ok()?;
        let metadata = std::fs::metadata(&path).ok()?;
        (metadata.is_file() && !epix_blob::partial::marked(&path)).then_some(metadata)
    }

    pub fn read(&self, inner_path: &str) -> Result<Vec<u8>> {
        self.read_bounded(inner_path, u64::MAX)
    }

    /// Read one regular file without following links and reject it before
    /// allocation when its recorded size exceeds `max_bytes`.
    pub fn read_bounded(&self, inner_path: &str, max_bytes: u64) -> Result<Vec<u8>> {
        read_open_file_bounded(self.open_regular(inner_path)?, max_bytes).map_err(Error::Io)
    }

    /// Check a manifest candidate without loading it or following links.
    /// Only a missing path is absent. Unsafe entries remain hard errors.
    pub fn regular_file_size(&self, inner_path: &str) -> Result<Option<u64>> {
        match self.open_regular(inner_path) {
            Ok(file) => Ok(Some(file.metadata()?.len())),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn open_regular(&self, inner_path: &str) -> Result<std::fs::File> {
        refuse_vcs_control(inner_path)?;
        let relative = Path::new(inner_path);
        self.path(inner_path)?;
        #[cfg(unix)]
        {
            open_regular_file_beneath(&self.root, relative).map_err(Error::Io)
        }
        #[cfg(windows)]
        {
            epix_fs::open_regular_file_beneath(&self.root, relative).map_err(Error::Io)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let path = self.root.join(relative);
            let metadata = std::fs::symlink_metadata(&path).map_err(Error::Io)?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(Error::Other(format!(
                    "xite read target is not a regular file: {}",
                    path.display()
                )));
            }
            std::fs::File::open(path).map_err(Error::Io)
        }
    }

    /// A local file may predate the EDX store. Hash the opened file as we
    /// capture the range so replacing the path cannot swap in a draft
    /// between verification and reading. Memory stays bounded by the request.
    pub fn read_verified_range(
        &self,
        inner_path: &str,
        size: u64,
        sha512: &str,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        let mut file = match self.open_regular(inner_path) {
            Ok(file) => file,
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if range.is_empty() || range.end > size || file.metadata()?.len() != size {
            return Err(Error::Other("invalid signed file range".into()));
        }
        let mut bytes = Vec::new();
        let mut hash = Sha512::new();
        let mut buffer = [0u8; 16 * 1024];
        let mut offset = 0;
        while offset < size {
            let len = (size - offset).min(buffer.len() as u64);
            let block = &mut buffer[..len as usize];
            file.read_exact(block)?;
            hash.update(&*block);
            let start = range.start.max(offset);
            let end = range.end.min(offset + len);
            if start < end {
                bytes.extend_from_slice(&block[(start - offset) as usize..(end - offset) as usize]);
            }
            offset += len;
        }
        if hex::encode(&hash.finalize()[..32]) != sha512 {
            return Err(Error::Other("file differs from the signed version".into()));
        }
        Ok(Some(bytes))
    }

    /// Read one bounded byte range through the same no-link capability walk
    /// as full-file reads. The returned handle remains bound to the checked
    /// regular file even if an ancestor is concurrently renamed.
    pub fn read_range(
        &self,
        inner_path: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>> {
        refuse_vcs_control(inner_path)?;
        let relative = Path::new(inner_path);
        self.path(inner_path)?;
        #[cfg(unix)]
        let mut file = open_regular_file_beneath(&self.root, relative).map_err(Error::Io)?;
        #[cfg(windows)]
        let mut file = epix_fs::open_regular_file_beneath(&self.root, relative)
            .map_err(Error::Io)?;
        #[cfg(not(any(unix, windows)))]
        let mut file = {
            let path = self.root.join(relative);
            let metadata = std::fs::symlink_metadata(&path).map_err(Error::Io)?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(Error::Other(format!(
                    "xite range target is not a regular file: {}",
                    path.display()
                )));
            }
            std::fs::File::open(path).map_err(Error::Io)?
        };
        file.seek(SeekFrom::Start(offset)).map_err(Error::Io)?;
        let mut bytes = vec![0u8; length];
        let read = file.read(&mut bytes).map_err(Error::Io)?;
        bytes.truncate(read);
        Ok(bytes)
    }

    pub fn write(&self, inner_path: &str, bytes: &[u8]) -> Result<()> {
        self.write_atomic_durable(inner_path, bytes)
    }

    /// Write `inner_path` atomically. Now an alias for
    /// [`Self::write_atomic_durable`]: sibling temp file, fsync, one atomic
    /// rename over the target (retried briefly on transient sharing
    /// violations), parent directory synced. There is no in-place fallback -
    /// a replace that still fails after the retries fails the commit.
    pub fn write_atomic(&self, inner_path: &str, bytes: &[u8]) -> Result<()> {
        self.write_atomic_durable(inner_path, bytes)
    }

    /// Strict durable atomic replacement. The old file is never truncated in
    /// place. The new sibling is fully written and synced before one atomic
    /// replace, and the replace is made durable before success is returned.
    /// Callers whose transaction acknowledgement depends on the file surviving
    /// a crash, such as the anonymous channel outbox, use this seam; a
    /// transient rename failure is returned so the caller can retain and retry
    /// its durable source record.
    pub fn write_atomic_durable(&self, inner_path: &str, bytes: &[u8]) -> Result<()> {
        refuse_vcs_control(inner_path)?;
        self.path(inner_path)?;
        write_atomic_durable_beneath(&self.root, inner_path, bytes).map_err(Error::Io)
    }

    /// Delete a stored file, pruning any directories the removal left empty.
    pub fn delete(&self, inner_path: &str) -> Result<()> {
        self.delete_durable(inner_path)
    }

    /// Delete one recovery-critical file without following links or pruning
    /// its parent directory, then persist the parent entry change.
    pub fn delete_durable(&self, inner_path: &str) -> Result<()> {
        refuse_vcs_control(inner_path)?;
        self.path(inner_path)?;
        delete_durable_beneath(&self.root, inner_path).map_err(Error::Io)
    }

    /// content.json file hash: hex of the first 32 bytes of SHA-512
    /// (`sha512(bytes).hexdigest()[:64]`).
    pub fn hash_bytes(bytes: &[u8]) -> String {
        let digest = Sha512::digest(bytes);
        hex::encode(&digest[..32])
    }

    /// Stream a stored file into its truncated SHA-512 hash and exact size.
    /// Memory use stays fixed for multi-gigabyte files.
    pub fn hash_file(&self, inner_path: &str) -> Result<(u64, String)> {
        let relative = Path::new(inner_path);
        self.path(inner_path)?;
        #[cfg(unix)]
        let file = open_regular_file_beneath(&self.root, relative).map_err(Error::Io)?;
        #[cfg(windows)]
        let file = epix_fs::open_regular_file_beneath(&self.root, relative)
            .map_err(Error::Io)?;
        #[cfg(not(any(unix, windows)))]
        let file = {
            let path = self.root.join(relative);
            let metadata = std::fs::symlink_metadata(&path).map_err(Error::Io)?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(Error::Other(format!(
                    "xite hash target is not a regular file: {}",
                    path.display()
                )));
            }
            std::fs::File::open(path).map_err(Error::Io)?
        };
        Self::hash_open_file(file).map_err(Error::Io)
    }

    fn hash_open_file(mut file: impl Read) -> std::io::Result<(u64, String)> {
        let mut hasher = Sha512::new();
        let mut size = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            hasher.update(&buffer[..read]);
            size = size
                .checked_add(read as u64)
                .ok_or_else(|| std::io::Error::other("stored file size exceeds u64"))?;
        }
        let digest = hasher.finalize();
        Ok((size, hex::encode(&digest[..32])))
    }

    /// True if the stored file exists and matches `expected_sha512`.
    /// Display paths (the Files tab, the startup hashfield scan) use
    /// [`Self::present_at_size`] instead so one render never re-hashes files.
    pub fn verify(&self, inner_path: &str, expected_sha512: &str) -> bool {
        self.hash_file(inner_path)
            .map(|(_, digest)| digest == expected_sha512)
            .unwrap_or(false)
    }

    /// True if the stored file exists at exactly `size` bytes and is not
    /// a partial mirror. Check only metadata for display/inventory. A torn
    /// file at the right size is caught by the download path's hash verify
    /// and the explicit verify commands, not here.
    pub fn present_at_size(&self, inner_path: &str, size: u64) -> bool {
        self.complete_metadata(inner_path).is_some_and(|m| m.len() == size)
    }

    /// The signing unit's files as root-relative paths. A first publication
    /// can stage a file before the unit exists. Only a missing ancestor of
    /// the unit counts as empty. Walk failures still abort signing.
    pub(crate) fn list_unit_files_checked(&self, unit: &str, max_entries: usize) -> Result<Vec<String>> {
        if !unit.is_empty() && !epix_content::verify::is_valid_relative_path(unit) {
            return Err(Error::Other(format!("invalid signing directory: {unit}")));
        }
        #[cfg(unix)]
        {
            use rustix::fs::{openat, Mode, OFlags};

            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mut directory = open_xite_root(&self.root, false)?;
            for name in unit.split('/').filter(|name| !name.is_empty()) {
                directory = match openat(&directory, name, flags, Mode::empty()) {
                    Ok(child) => std::fs::File::from(child),
                    Err(rustix::io::Errno::NOENT) => return Ok(Vec::new()),
                    Err(error) => return Err(Error::Io(error.into())),
                };
            }
            list_regular_files_from(directory, unit, max_entries, Walk::SigningUnit).map_err(Error::Io)
        }
        #[cfg(not(any(unix, windows)))]
        if unit.is_empty() {
            return self.list_files_checked(max_entries);
        }
        #[cfg(windows)]
        {
            let mut path = self.root.clone();
            let mut pins = vec![epix_fs::pin_windows_directory(&path)?];
            for name in unit.split('/').filter(|name| !name.is_empty()) {
                path.push(name);
                match epix_fs::pin_windows_directory(&path) {
                    Ok(child) => pins.push(child),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                    Err(error) => return Err(Error::Io(error)),
                }
            }
            let files = epix_fs::list_xite_files_beneath(
                &path, max_entries, epix_fs::XiteWalk::SigningUnit,
            )?;
            if unit.is_empty() {
                return Ok(files);
            }
            Ok(files.into_iter().map(|name| format!("{unit}/{name}")).collect())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let prefix = format!("{unit}/");
            let mut files = self.list_files_checked(max_entries)?;
            files.retain(|file| file.starts_with(&prefix));
            Ok(files)
        }
    }

    /// Every file under the root as an `inner_path` (relative, forward slashes).
    pub fn list_files_checked(&self, max_entries: usize) -> Result<Vec<String>> {
        #[cfg(unix)]
        {
            let root = open_xite_root(&self.root, false)?;
            return list_regular_files_from(root, "", max_entries, Walk::All).map_err(Error::Io);
        }
        #[cfg(windows)]
        {
            return epix_fs::list_regular_files_beneath(&self.root, max_entries)
                .map_err(Error::Io);
        }
        #[cfg(not(any(unix, windows)))]
        {
            let mut out = Vec::new();
            let mut stack = vec![self.root.clone()];
            let mut visited = 0usize;
            while let Some(dir) = stack.pop() {
                for entry in std::fs::read_dir(&dir).map_err(Error::Io)? {
                    let entry = entry.map_err(Error::Io)?;
                    visited = visited.saturating_add(1);
                    if visited > max_entries {
                        return Err(Error::Other(format!(
                            "xite walk exceeds {max_entries} entries"
                        )));
                    }
                    let metadata = std::fs::symlink_metadata(entry.path()).map_err(Error::Io)?;
                    if metadata.file_type().is_symlink() {
                        return Err(Error::Other(format!(
                            "xite walk crosses a symlink: {}",
                            entry.path().display()
                        )));
                    }
                    if metadata.is_dir() {
                        stack.push(entry.path());
                    } else if metadata.is_file() {
                        let rel = entry
                            .path()
                            .strip_prefix(&self.root)
                            .map_err(|_| Error::Other("xite walk escaped storage".into()))?
                            .to_str()
                            .ok_or_else(|| Error::Other("xite path is not UTF-8".into()))?
                            .replace('\\', "/");
                        out.push(rel);
                    } else {
                        return Err(Error::Other(format!(
                            "xite walk found a non-regular entry: {}",
                            entry.path().display()
                        )));
                    }
                }
            }
            out.sort();
            Ok(out)
        }
    }

    /// Lists every regular file beneath the root. A walk error (an unsafe
    /// entry, a non-UTF-8 name, or an oversized tree) is surfaced to the
    /// caller rather than collapsed into an empty listing, which would
    /// present a populated xite as empty.
    pub fn list_files(&self) -> Result<Vec<String>> {
        self.list_files_checked(Self::MAX_WALK_ENTRIES)
    }

    /// Inventory signed units without retaining or sorting their payloads.
    /// The walk still checks every entry, including untrusted sibling paths.
    pub fn list_child_manifests(&self) -> Result<Vec<String>> {
        #[cfg(unix)]
        {
            let root = open_xite_root(&self.root, false)?;
            list_regular_files_from(root, "", Self::MAX_WALK_ENTRIES, Walk::ChildManifests)
                .map_err(Error::Io)
        }
        #[cfg(windows)]
        {
            epix_fs::list_xite_files_beneath(
                &self.root, Self::MAX_WALK_ENTRIES, epix_fs::XiteWalk::ChildManifests,
            ).map_err(Error::Io)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let mut paths = self.list_files()?;
            paths.retain(|path| path.ends_with("/content.json"));
            Ok(paths)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal() {
        let s = XiteStorage::new("/tmp/xite");
        assert!(s.path("ok/file.txt").is_ok());
        assert!(s.path("../escape").is_err());
        assert!(s.path("/etc/passwd").is_err());
        assert!(s.path("a/../../b").is_err());
    }

    #[test]
    fn hash_matches_known_vector() {
        // sha512("")[:32] hex
        let h = XiteStorage::hash_bytes(b"");
        assert_eq!(&h[..16], "cf83e1357eefb8bd");
        assert_eq!(h.len(), 64);
    }

    #[test]
    fn hash_file_streams_small_and_multiple_buffers() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        let small = b"streamed sha512";
        storage.write("small.bin", small).unwrap();
        assert_eq!(
            storage.hash_file("small.bin").unwrap(),
            (small.len() as u64, XiteStorage::hash_bytes(small))
        );

        let large: Vec<u8> = (0usize..(1024 * 1024 + 123))
            .map(|index| (index.wrapping_mul(37) % 251) as u8)
            .collect();
        storage.write("large.bin", &large).unwrap();
        assert_eq!(
            storage.hash_file("large.bin").unwrap(),
            (large.len() as u64, XiteStorage::hash_bytes(&large))
        );
        assert!(storage.verify("large.bin", &XiteStorage::hash_bytes(&large)));
    }

    #[test]
    fn git_metadata_is_never_written_read_or_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        for path in [
            ".git/config",
            "src/.GIT/hooks/post-checkout",
            "a/.git./HEAD",
            "git~1/config",
        ] {
            let error = storage.write(path, b"[core]\n").unwrap_err().to_string();
            assert!(error.contains("refused a .git path"), "{path}: {error}");
        }
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "nothing was created"
        );
        // One that is on disk already (an owner's working copy) is never
        // served or deleted through the xite.
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join(".git/config"), b"[remote]\n").unwrap();
        assert!(storage.read(".git/config").is_err());
        assert!(storage.read_range(".git/config", 0, 4).is_err());
        assert!(storage.delete(".git/config").is_err());
        assert!(dir.path().join(".git/config").exists());
        // Names that only look alike stay ordinary files.
        for path in [".gitignore", "repo.git/config", ".github/x.yml"] {
            storage.write(path, b"x").unwrap();
            assert_eq!(storage.read(path).unwrap(), b"x");
        }
    }

    #[test]
    fn mercurial_settings_are_never_written_read_or_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());
        for path in [
            ".hg/hgrc",
            "repo/.HG/hgrc",
            "repo/hg~1/hgrc-not-shared",
            "repo/.hg/sharedpath",
            "repo/.hg//hgrc",
        ] {
            let error = storage.write(path, b"[hooks]\n").unwrap_err().to_string();
            assert!(
                error.contains("refused a Mercurial settings path"),
                "{path}: {error}"
            );
        }
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "nothing was created"
        );
        // A Mercurial repository's data is ordinary xite data.
        for path in ["repo/.hg/requires", "repo/.hg/store/00changelog.i"] {
            storage.write(path, b"x").unwrap();
            assert_eq!(storage.read(path).unwrap(), b"x");
        }
        // The owner's own hgrc is never served or deleted through the xite.
        std::fs::write(dir.path().join("repo/.hg/hgrc"), b"[paths]\n").unwrap();
        assert!(storage.read("repo/.hg/hgrc").is_err());
        assert!(storage.read_range("repo/.hg/hgrc", 0, 4).is_err());
        assert!(storage.delete("repo/.hg/hgrc").is_err());
        assert!(dir.path().join("repo/.hg/hgrc").exists());
    }

    #[test]
    fn present_at_size_stats_files() {
        let dir = tempfile::tempdir().unwrap();
        let s = XiteStorage::new(dir.path());
        s.write("f.bin", b"abcd").unwrap();
        assert!(s.present_at_size("f.bin", 4));
        assert!(!s.present_at_size("f.bin", 5), "wrong size is not present");
        assert!(!s.present_at_size("missing.bin", 4));
        assert!(!s.present_at_size("../escape", 4), "unsafe paths refuse");
    }

    #[cfg(unix)]
    #[test]
    fn checked_walk_and_read_reject_symlinked_ancestors() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"outside").unwrap();
        symlink(outside.path(), root.path().join("leak")).unwrap();
        let storage = XiteStorage::new(root.path());

        assert!(storage.read("leak/secret.txt").is_err());
        assert!(storage.list_unit_files_checked("leak", 100).is_err());
        assert!(storage.list_files_checked(100).is_err());
        assert_eq!(std::fs::read(outside.path().join("secret.txt")).unwrap(), b"outside");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn signing_one_unit_does_not_enumerate_siblings() {
        let temp = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(temp.path());
        storage.write("users/alice/data.json", b"{}").unwrap();
        storage.write("users/bob/data.json", b"{}").unwrap();
        assert!(storage.list_files_checked(1).is_err());
        assert_eq!(storage.list_unit_files_checked("users/alice", 1).unwrap(), ["users/alice/data.json"]);
        assert!(storage.list_unit_files_checked("users/charlie", 1).unwrap().is_empty());
        assert!(storage.list_unit_files_checked("users/../alice", 1).is_err());
        assert!(storage.list_unit_files_checked("users/alice", 0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn signing_stops_at_nested_manifests_but_inventory_reaches_every_unit() {
        let temp = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(temp.path());
        storage.write("content.json", b"{}").unwrap();
        storage.write("index.html", b"index").unwrap();
        storage.write("objects/ab/content.json", b"{}").unwrap();
        storage.write("objects/ab/cd/abcd/0.bin", b"chunk").unwrap();
        storage.write("objects/ab/meta/content.json", b"{}").unwrap();
        storage.write("objects/ab/meta/file.json", b"{}").unwrap();

        // Four entries at the top level including the two directories.
        assert!(storage.list_files_checked(4).is_err());
        assert!(storage.list_unit_files_checked("", 3).is_err());
        assert_eq!(storage.list_unit_files_checked("", 4).unwrap(), ["content.json", "index.html"]);
        assert_eq!(
            storage.list_unit_files_checked("objects/ab", 5).unwrap(),
            ["objects/ab/cd/abcd/0.bin", "objects/ab/content.json"]
        );
        assert_eq!(storage.list_files().unwrap().len(), 6);
        assert_eq!(
            storage.list_child_manifests().unwrap(),
            ["objects/ab/content.json", "objects/ab/meta/content.json"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn manifest_inventory_budgets_payloads_by_directory() {
        let temp = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(temp.path());
        for dir in ["a", "b"] {
            for name in ["content.json", "1.bin", "2.bin", "3.bin"] {
                storage.write(&format!("{dir}/{name}"), b"payload").unwrap();
            }
        }
        let inventory = || list_regular_files_from(
            open_xite_root(temp.path(), false).unwrap(), "", 4, Walk::ChildManifests,
        );
        assert_eq!(inventory().unwrap(), ["a/content.json", "b/content.json"]);
        assert!(storage.list_files_checked(4).is_err());
        storage.write("b/4.bin", b"one too many").unwrap();
        assert!(inventory().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_is_never_a_signing_boundary() {
        let temp = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(temp.path());
        storage.write("objects/ab/0.bin", b"chunk").unwrap();
        std::os::unix::fs::symlink("0.bin", temp.path().join("objects/ab/content.json")).unwrap();
        assert!(storage.list_unit_files_checked("", 100).is_err());
        assert!(storage.list_child_manifests().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn writes_and_deletes_reject_symlinked_ancestors() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let sentinel = outside.path().join("secret.txt");
        std::fs::write(&sentinel, b"outside").unwrap();
        symlink(outside.path(), root.path().join("leak")).unwrap();
        let storage = XiteStorage::new(root.path());

        assert!(storage.write("leak/new.txt", b"attacker").is_err());
        assert!(storage.write_atomic("leak/secret.txt", b"attacker").is_err());
        assert!(storage.delete("leak/secret.txt").is_err());
        assert!(!outside.path().join("new.txt").exists());
        assert_eq!(std::fs::read(sentinel).unwrap(), b"outside");
    }

    #[cfg(unix)]
    #[test]
    fn checked_walk_rejects_a_symlink_loop_without_recursing() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        symlink(".", root.path().join("loop")).unwrap();
        let storage = XiteStorage::new(root.path());

        assert!(storage.list_files_checked(100).is_err());
    }

    #[test]
    fn write_atomic_replaces_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let s = XiteStorage::new(dir.path());

        // Creates missing parent dirs like plain write.
        s.write_atomic("sub/content.json", b"v1").unwrap();
        assert_eq!(s.read("sub/content.json").unwrap(), b"v1");

        // Replaces the previous version in place.
        s.write_atomic("sub/content.json", b"v2-longer-content").unwrap();
        assert_eq!(s.read("sub/content.json").unwrap(), b"v2-longer-content");

        // No temp file survives the rename.
        let leftovers: Vec<String> = s
            .list_files()
            .unwrap()
            .into_iter()
            .filter(|f| f.ends_with(".epixtmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
    }

    /// The staging tree nests three 64-char hash directories, which pushes
    /// absolute paths past Windows' 260-char MAX_PATH. Every durable
    /// operation must survive that depth (raw Win32 calls need verbatim
    /// paths; std converts its own).
    #[test]
    fn durable_write_survives_paths_past_max_path() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir
            .path()
            .join("a".repeat(64))
            .join("b".repeat(64))
            .join("c".repeat(64));
        let storage = XiteStorage::new(&deep);
        let inner = "backups/replaced/data/users/someone.epix/content.json";
        assert!(deep.join(inner).as_os_str().len() > 260, "test path must exceed MAX_PATH");

        storage.write_atomic_durable(inner, b"deep v1").unwrap();
        storage.write_atomic_durable(inner, b"deep v2").unwrap();
        assert_eq!(storage.read(inner).unwrap(), b"deep v2");
        storage.delete(inner).unwrap();
        assert!(!storage.exists(inner));
    }

    #[test]
    fn durable_atomic_write_replaces_without_leaving_a_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path());

        storage.write_atomic_durable("merge/posts.json", b"old union").unwrap();
        storage
            .write_atomic_durable("merge/posts.json", b"new durable union")
            .unwrap();

        assert_eq!(storage.read("merge/posts.json").unwrap(), b"new durable union");
        let leftovers = storage
            .list_files()
            .unwrap()
            .into_iter()
            .filter(|path| path.contains(".epix-durable-"))
            .collect::<Vec<_>>();
        assert!(leftovers.is_empty(), "durable temp files left behind: {leftovers:?}");
    }

    #[test]
    fn durable_atomic_write_replaces_and_syncs_pool_shard() {
        let dir = tempfile::tempdir().unwrap();
        let s = XiteStorage::new(dir.path());
        s.write_atomic_durable("pool/w1/00.json", b"first").unwrap();
        s.write_atomic_durable("pool/w1/00.json", b"second-complete")
            .unwrap();
        assert_eq!(s.read("pool/w1/00.json").unwrap(), b"second-complete");
        assert!(
            s.list_files().unwrap().iter().all(|path| !path.contains(".tmp")),
            "the rename leaves no temporary shard"
        );
    }
}
