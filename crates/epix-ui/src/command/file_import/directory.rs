//! Pin the selected import directory. Never follow links, including during
//! ancestor creation. A list must fail as a unit on unsafe entries so a
//! partial listing cannot be mistaken for a set of local deletions.
const INVALID: &str = "Unsupported file name";
use std::{fs::File, io, path::Path};

const MAX_ENTRIES: usize = 8192;
const UNSAFE: &str = "Check the folder for links, special files or unreadable entries";

#[cfg(unix)]
pub(super) struct Directory(File);

#[cfg(unix)]
impl Directory {
    pub(super) fn open(root: &Path, path: &str, create: bool) -> io::Result<Self> {
        use rustix::fs::{mkdirat, openat, Mode, OFlags};
        use rustix::io::Errno;

        // Only the configured data root is trusted. Its own ancestry can
        // include the operator's symlink to a data volume.
        let mut folder = File::open(root)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        for name in path.split('/') {
            let next = match openat(&folder, name, flags, Mode::empty()) {
                Err(Errno::NOENT) if create => {
                    match mkdirat(&folder, name, Mode::RWXU) {
                        Ok(()) | Err(Errno::EXIST) => (),
                        Err(e) => return Err(e.into()),
                    }
                    openat(&folder, name, flags, Mode::empty())?
                }
                result => result?,
            };
            folder = File::from(next);
        }
        Ok(Self(folder))
    }

    pub(super) fn handle(&self) -> &File {
        &self.0
    }

    pub(super) fn names(&self, inbox: bool) -> io::Result<Vec<String>> {
        use rustix::fs::{statat, AtFlags, Dir, FileType};
        let mut names = Vec::new();
        for (index, entry) in Dir::read_from(&self.0)?.enumerate() {
            if index >= MAX_ENTRIES + 2 {
                return Err(io::Error::other("Too many directory entries"));
            }
            let entry = entry?;
            let raw = entry.file_name();
            if matches!(raw.to_bytes(), b"." | b"..") {
                continue;
            }
            let stat = statat(&self.0, raw, AtFlags::SYMLINK_NOFOLLOW)?;
            let kind = FileType::from_raw_mode(stat.st_mode);
            if inbox && kind.is_dir() && raw.to_bytes().starts_with(b".epix-import-") {
                // A verification may have temporarily moved the file. Do
                // not report a removal, including after an interrupted move.
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            if kind.is_file() {
                names.push(
                    raw.to_str()
                        .map_err(|_| io::Error::other(INVALID))?
                        .to_owned(),
                );
            } else if !kind.is_dir() {
                return Err(io::Error::other(UNSAFE));
            }
        }
        Ok(names)
    }

    pub(super) fn open_child(&self, name: &str) -> io::Result<File> {
        use rustix::fs::{openat, Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(File::from(openat(&self.0, name, flags, Mode::empty())?))
    }
}

#[cfg(unix)]
pub(super) fn identity(file: &File) -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    if meta.is_file() {
        if meta.nlink() != 1 {
            return Err(io::Error::other(UNSAFE));
        }
        return Ok(format!(
            "{}:{}:{}:{}",
            meta.dev(),
            meta.ino(),
            meta.ctime(),
            meta.ctime_nsec()
        ));
    }
    // Directory ctime changes for every copy or removal. Birth time, where
    // available, distinguishes a newly created directory reusing the inode.
    Ok(format!(
        "{}:{}:{:?}",
        meta.dev(),
        meta.ino(),
        meta.created().ok()
    ))
}

#[cfg(windows)]
pub(super) struct Directory {
    path: std::path::PathBuf,
    pins: Vec<File>,
}

#[cfg(windows)]
impl Directory {
    pub(super) fn open(root: &Path, path: &str, create: bool) -> io::Result<Self> {
        let mut folder = root.to_owned();
        let mut pins = Vec::new();
        for name in path.split('/') {
            folder.push(name);
            if create {
                match std::fs::create_dir(&folder) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e),
                }
            }
            pins.push(epix_fs::pin_windows_directory(&folder)?);
        }
        Ok(Self { path: folder, pins })
    }

    pub(super) fn handle(&self) -> &File {
        self.pins.last().expect("nonempty import path")
    }

    pub(super) fn names(&self, _inbox: bool) -> io::Result<Vec<String>> {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        let mut names = Vec::new();
        for (index, entry) in std::fs::read_dir(&self.path)?.enumerate() {
            if index >= MAX_ENTRIES {
                return Err(io::Error::other("Too many directory entries"));
            }
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::other(UNSAFE));
            }
            if meta.is_file() {
                names.push(
                    entry
                        .file_name()
                        .into_string()
                        .map_err(|_| io::Error::other(INVALID))?,
                );
            } else if !meta.is_dir() {
                return Err(io::Error::other(UNSAFE));
            }
        }
        Ok(names)
    }

    pub(super) fn open_child(&self, name: &str) -> io::Result<File> {
        epix_fs::open_regular_file_beneath(&self.path, Path::new(name))
    }
}

#[cfg(windows)]
pub(super) fn identity(file: &File) -> io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: The file handle stays open across the call. Only use the
    // output structure after GetFileInformationByHandle reports success.
    let info = unsafe {
        if GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) == 0 {
            return Err(io::Error::last_os_error());
        }
        info.assume_init()
    };
    if file.metadata()?.is_file() && info.nNumberOfLinks != 1 {
        return Err(io::Error::other(UNSAFE));
    }
    Ok(format!(
        "{}:{}:{}:{}:{}",
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        info.ftCreationTime.dwHighDateTime,
        info.ftCreationTime.dwLowDateTime
    ))
}

/// A private holding directory prevents a second Explorer copy to the
/// original name from being unlinked. Keep the original handle alive and
/// compare inodes after the rename, which itself changes ctime.
#[cfg(unix)]
pub(super) struct Isolation {
    pub(super) file: File,
    inbox: Directory,
    name: String,
    private: File,
    private_name: String,
    pending: bool,
}

#[cfg(unix)]
fn move_exclusive(from: &File, to: &File, name: &str) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{renameat_with, RenameFlags};
        renameat_with(from, name, to, name, RenameFlags::NOREPLACE)?;
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = (from, to, name);
        Err(io::Error::other("Exclusive rename unavailable"))
    }
}

#[cfg(unix)]
impl Isolation {
    pub(super) fn begin(inbox: Directory, name: String, file: File) -> io::Result<Self> {
        use rustix::fs::{mkdirat, openat, Mode, OFlags};
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| io::Error::other(UNSAFE))?;
        let private_name = format!(".epix-import-{}", hex::encode(nonce));
        mkdirat(inbox.handle(), private_name.as_str(), Mode::RWXU)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let private = openat(inbox.handle(), private_name.as_str(), flags, Mode::empty())?;
        let private = File::from(private);
        use std::os::unix::fs::MetadataExt;
        if private.metadata()?.mode() & 0o077 != 0 {
            return Err(io::Error::other(UNSAFE));
        }
        let mut held = Self {
            inbox,
            name,
            file,
            private,
            private_name,
            pending: false,
        };
        if !held.owns_directory()? {
            return Err(io::Error::other(UNSAFE));
        }
        move_exclusive(held.inbox.handle(), &held.private, &held.name)?;
        held.pending = true;
        held.check()?;
        Ok(held)
    }

    fn owns_directory(&self) -> io::Result<bool> {
        use rustix::fs::{fstat, statat, AtFlags};
        let held = fstat(&self.private)?;
        let current = statat(
            self.inbox.handle(),
            self.private_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        Ok((held.st_dev, held.st_ino) == (current.st_dev, current.st_ino))
    }

    fn check(&self) -> io::Result<()> {
        use rustix::fs::{fstat, statat, AtFlags};
        let opened = fstat(&self.file)?;
        let moved = statat(&self.private, self.name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        if !self.owns_directory()?
            || opened.st_dev != moved.st_dev
            || opened.st_ino != moved.st_ino
            || opened.st_nlink != 1
        {
            return Err(io::Error::other(UNSAFE));
        }
        Ok(())
    }

    pub(super) fn remove(mut self) -> io::Result<()> {
        use rustix::fs::{unlinkat, AtFlags};
        self.check()?;
        unlinkat(&self.private, self.name.as_str(), AtFlags::empty())?;
        self.pending = false;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for Isolation {
    fn drop(&mut self) {
        use rustix::fs::{unlinkat, AtFlags};
        // On error, including cancellation, restore without overwriting a
        // concurrent copy. If the name is taken, preserve both for review.
        if self.pending && move_exclusive(&self.private, self.inbox.handle(), &self.name).is_err() {
            return;
        }
        if !self.owns_directory().unwrap_or(false) {
            return;
        }
        let _ = unlinkat(
            self.inbox.handle(),
            self.private_name.as_str(),
            AtFlags::REMOVEDIR,
        );
    }
}

#[cfg(windows)]
pub(super) struct Isolation {
    pub(super) file: File,
    _inbox: Directory,
}

#[cfg(windows)]
impl Isolation {
    pub(super) fn begin(inbox: Directory, name: String, original: File) -> io::Result<Self> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_SHARE_READ,
        };
        // The read-only opener denies DELETE sharing. Reopen for disposition
        // and require the caller to check the revision again on this handle.
        drop(original);
        let file = File::options()
            .access_mode(FILE_GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(inbox.path.join(name))?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other(UNSAFE));
        }
        Ok(Self {
            file,
            _inbox: inbox,
        })
    }

    pub(super) fn remove(self) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
        };
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: The verified handle has DELETE access and stays open for
        // the call. The information class, pointer and byte count agree.
        let ok = unsafe {
            SetFileInformationByHandle(
                self.file.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&disposition).cast(),
                std::mem::size_of_val(&disposition) as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
