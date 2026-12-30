//! Create relocation directories with private permissions before any bytes exist.

use std::ffi::{c_void, OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut, NonNull};
use std::time::Duration;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileFsDeviceInformation, NtCreateFile, NtQueryVolumeInformationFile,
};
use windows_sys::Win32::Foundation::{
    LocalFree, RtlNtStatusToDosError, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NO_MORE_FILES, HANDLE, NTSTATUS, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAclInformation, GetSecurityDescriptorControl, GetTokenInformation,
    IsValidAcl, IsValidSecurityDescriptor, SetKernelObjectSecurity, TokenUser, ACL,
    ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, INHERITED_ACE,
    OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetVolumeInformationByHandleW, BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ALL_ACCESS,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FULL_DIR_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, READ_CONTROL, SYNCHRONIZE, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, FILE_PERSISTENT_ACLS, SID_MAX_SUB_AUTHORITIES, SID_REVISION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: these buffers are allocated by the documented LocalFree APIs.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// The permissions were read, and they are not the owner-only ones private
/// storage is created with. Only this result may be repaired. A failure to
/// read the permissions stays a plain error.
#[derive(Debug)]
struct NotPrivate(&'static str);

impl fmt::Display for NotPrivate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for NotPrivate {}

fn not_private(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, NotPrivate(message))
}

pub(super) fn is_not_private(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(inner) if inner.is::<NotPrivate>())
}

/// Copy a string a Windows API allocated, and free it.
fn local_string(text: *mut u16) -> io::Result<String> {
    let _allocation = LocalAllocation(text.cast());
    let mut length = 0;
    // SAFETY: the successful API returned a terminated UTF-16 string.
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(text, length))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: SID pointers come from a live token/security-descriptor buffer.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    local_string(text)
}

fn current_user_sid() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the pseudo process handle is valid; token is an output handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken transferred this handle to us.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0;
    // SAFETY: a null buffer and zero length query the required allocation size.
    let result =
        unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut size) };
    if result != 0
        || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        || size < std::mem::size_of::<TOKEN_USER>() as u32
        || size > 64 * 1024
    {
        return Err(denied(
            "Cannot determine the current Windows user for private storage",
        ));
    }
    // usize storage preserves the alignment of TOKEN_USER and its embedded SID.
    let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: buffer is aligned and has at least size writable bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful TokenUser output begins with TOKEN_USER.
    sid_string(unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid })
}

fn parse_descriptor(descriptor: &str) -> io::Result<LocalAllocation> {
    let descriptor: Vec<u16> = descriptor.encode_utf16().chain(Some(0)).collect();
    let mut security: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the input is a terminated UTF-16 descriptor; the output is
    // owned by the returned allocation.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            SDDL_REVISION_1,
            &mut security,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(security))
}

fn create_with_descriptor(path: &Path, descriptor: &str) -> io::Result<()> {
    let security = parse_descriptor(descriptor)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.0,
        bInheritHandle: 0,
    };
    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both buffers live through CreateDirectoryW. Existing paths fail.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_directory(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

// Parse only bounded bytes. In an ACCESS_ALLOWED_ACE the header and access mask
// occupy eight bytes, followed by a variable-length SID. Checking the complete
// SID extent here makes the subsequent Windows SID conversion safe.
fn private_ace_sid(ace: &[u8], flags: u8, mask: u32) -> io::Result<&[u8]> {
    if ace.len() < 16
        || ace[0] != ACCESS_ALLOWED_ACE_TYPE as u8
        || ace[1] != flags
        || usize::from(u16::from_le_bytes([ace[2], ace[3]])) != ace.len()
        || u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]) != mask
    {
        return Err(not_private(
            "Private storage has an unexpected access entry",
        ));
    }
    let sid = &ace[8..];
    if sid[0] != SID_REVISION as u8
        || u32::from(sid[1]) > SID_MAX_SUB_AUTHORITIES
        || sid.len() != 8 + usize::from(sid[1]) * 4
    {
        return Err(not_private(
            "Private storage has an invalid access-entry SID",
        ));
    }
    Ok(sid)
}

fn verify_private_acl(file: &File, expected_sid: &str, directory: bool) -> io::Result<()> {
    let mut owner = null_mut();
    let mut acl: *mut ACL = null_mut();
    let mut security: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: handle is live and output pointers are writable. Only the returned
    // descriptor owns memory; owner and ACL point inside it.
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut security,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let security = NonNull::new(security)
        .ok_or_else(|| denied("Private storage has no security descriptor"))?;
    let _security = LocalAllocation(security.as_ptr());
    let owner = NonNull::new(owner).ok_or_else(|| denied("Private storage has no owner"))?;
    let acl = NonNull::new(acl)
        .ok_or_else(|| not_private("Private storage has no restrictive DACL"))?;
    // SAFETY: these non-null pointers refer to the live GetSecurityInfo buffer.
    if unsafe { IsValidSecurityDescriptor(security.as_ptr()) } == 0
        || unsafe { IsValidAcl(acl.as_ptr()) } == 0
    {
        return Err(denied("Private storage has an invalid security descriptor"));
    }
    if directory && sid_string(owner.as_ptr())? != expected_sid {
        return Err(not_private(
            "Private storage did not retain the current user's owner and DACL",
        ));
    }
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: security is the live descriptor returned above.
    if unsafe { GetSecurityDescriptorControl(security.as_ptr(), &mut control, &mut revision) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut information = ACL_SIZE_INFORMATION::default();
    // SAFETY: the ACL is validated above and information is a writable struct.
    if unsafe {
        GetAclInformation(
            acl.as_ptr(),
            (&mut information as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // Directories must block future broad ACL propagation from the target.
    if directory && control & SE_DACL_PROTECTED == 0 {
        return Err(not_private(
            "Private storage inherited permissions from its destination",
        ));
    }
    // A single current-user allow ACE excludes inherited Everyone/Users access.
    if information.AceCount != 1 {
        return Err(not_private(
            "Private storage does not hold exactly one access entry",
        ));
    }
    let used = information.AclBytesInUse as usize;
    if !(std::mem::size_of::<ACL>()..=u16::MAX as usize).contains(&used) {
        return Err(denied("Private storage has an invalid ACL extent"));
    }
    // SAFETY: GetAclInformation reports the bytes occupied by the validated ACL
    // and its ACEs. The descriptor allocation remains owned until this function
    // returns. Only this bounded slice is inspected, with no typed pointer reads.
    let bytes = unsafe { std::slice::from_raw_parts(acl.as_ptr().cast::<u8>(), used) };
    let flags = if directory {
        (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8
    } else {
        INHERITED_ACE as u8
    };
    let sid = private_ace_sid(&bytes[std::mem::size_of::<ACL>()..], flags, FILE_ALL_ACCESS)?;
    if sid_string(sid.as_ptr().cast_mut().cast())? != expected_sid {
        return Err(not_private(
            "Private storage grants access beyond the current Windows user",
        ));
    }
    Ok(())
}

/// The account a volume records for this process, and whether the volume is a
/// network share.
struct VolumeUser {
    sid: String,
    remote: bool,
}

/// The owner recorded for `file`.
fn owner_sid(file: &File) -> io::Result<String> {
    let mut owner = null_mut();
    let mut security: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: handle is live and output pointers are writable. Only the returned
    // descriptor owns memory; owner points inside it.
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut security,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let security = NonNull::new(security)
        .ok_or_else(|| denied("Private storage has no security descriptor"))?;
    let _security = LocalAllocation(security.as_ptr());
    let owner = NonNull::new(owner).ok_or_else(|| denied("Private storage has no owner"))?;
    sid_string(owner.as_ptr())
}

/// Who owns what this process creates in `directory` at `path`. A local
/// volume records the process token's user. A network server maps the
/// connection to an account of its own, unknown to this PC, so ask the server:
/// create a file there, read its owner, and let it be deleted on close.
fn volume_user(directory: &File, path: &Path) -> io::Result<VolumeUser> {
    if !epix_fs::is_remote(directory) {
        return Ok(VolumeUser {
            sid: current_user_sid()?,
            remote: false,
        });
    }
    let probe = File::options()
        .write(true)
        .access_mode(READ_CONTROL | DELETE)
        .create_new(true)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path.join(super::random_name(".epix-owner-")?))?;
    Ok(VolumeUser {
        sid: owner_sid(&probe)?,
        remote: true,
    })
}

/// Return the verified handle without delete sharing so the caller can retain
/// it without a path-reopen gap. Existing paths and unsupported ACL storage fail.
pub(super) fn verify_private_directory(file: &File, path: &Path) -> io::Result<()> {
    verify_private_acl(file, &volume_user(file, path)?.sid, true)
}

/// The most entries, and the deepest nesting, a private folder may hold and
/// still be repaired. EpixNet keeps these folders far smaller.
const REPAIR_ENTRIES: usize = 4096;
const REPAIR_DEPTH: usize = 4;
/// How often, and how long each time, one repair waits for an entry that is
/// being deleted. Whatever looked at a file just before it was deleted lets
/// go within moments.
const REPAIR_WAITS: usize = 20;
const REPAIR_WAIT: Duration = Duration::from_millis(50);

/// What one repair may still spend, over every level of the folder.
struct Limits {
    entries: usize,
    waits: usize,
}

const ADMINISTRATORS: &str = "S-1-5-32-544";
const LOCAL_SYSTEM: &str = "S-1-5-18";

/// Who owns an entry of a folder that lost its permissions.
#[derive(Debug, PartialEq)]
enum OwnerClass {
    /// The account that runs EpixNet, as this volume records it.
    Account,
    /// Administrators or SYSTEM on a local drive. They own what an elevated
    /// copy or a restore creates, and they control this account's files
    /// anyway. On a network share these names mean the server's own.
    Machine,
    /// Any other account. Its folder is never taken over.
    Other,
}

fn owner_class(owner: &str, user: &VolumeUser) -> OwnerClass {
    if owner == user.sid {
        OwnerClass::Account
    } else if !user.remote && (owner == ADMINISTRATORS || owner == LOCAL_SYSTEM) {
        OwnerClass::Machine
    } else {
        OwnerClass::Other
    }
}

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Open an entry to read and change its permissions. The data is not opened,
/// so a file another program holds open is no obstacle, and a link is opened
/// itself, never followed.
fn open_security(path: &Path, access: u32) -> io::Result<File> {
    File::options()
        .access_mode(READ_CONTROL | access)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

// NtCreateFile dispositions, options and results (wdm.h, ntstatus.h).
const FILE_OPEN: u32 = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const STATUS_DELETE_PENDING: NTSTATUS = 0xC000_0056_u32 as NTSTATUS;
const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC000_0034_u32 as NTSTATUS;

/// `open_security` for an entry of `folder`. The name is looked up in the
/// folder this handle holds, not by path. A path is resolved again on every
/// use, and leads elsewhere once a folder on it is turned into a link.
///
/// That is so on a local drive, and only there. See `on_a_local_drive`.
///
/// The kernel call adds no right of its own. CreateFileW always adds the
/// right to wait on the file, which an entry's own permissions can withhold
/// from its owner, who may still read and change those permissions.
fn open_beneath(folder: &File, name: &OsStr, access: u32) -> io::Result<File> {
    let mut name: Vec<u16> = name.encode_wide().collect();
    let length = u16::try_from(name.len() * 2)
        .map_err(|_| super::invalid("Private storage holds a name that is too long"))?;
    let unicode = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: folder.as_raw_handle(),
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut options = FILE_OPEN_REPARSE_POINT | FILE_OPEN_FOR_BACKUP_INTENT;
    if access & SYNCHRONIZE != 0 {
        options |= FILE_SYNCHRONOUS_IO_NONALERT;
    }
    // SAFETY: an all-zero status block is a valid output value.
    let mut status_block: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut handle: HANDLE = null_mut();
    // SAFETY: every pointer refers to a live local, the name buffer outlives
    // the call, and the kernel writes only the handle and the status block.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            READ_CONTROL | FILE_READ_ATTRIBUTES | access,
            &attributes,
            &mut status_block,
            null(),
            0,
            SHARE_ALL,
            FILE_OPEN,
            options,
            null(),
            0,
        )
    };
    if status == STATUS_DELETE_PENDING {
        // Not gone: whoever holds it open can still call the deletion off,
        // and the entry would stay as it is inside a folder that passed.
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "Private storage holds an entry that is being deleted",
        ));
    }
    if status < 0 {
        // SAFETY: a pure conversion of the status to a Win32 error code.
        let code = unsafe { RtlNtStatusToDosError(status) };
        let error = io::Error::from_raw_os_error(code as i32);
        // The walk skips an entry that is gone, and only this status says
        // so. Others read as "not found" as well, a missing path among them.
        if error.kind() == io::ErrorKind::NotFound && status != STATUS_OBJECT_NAME_NOT_FOUND {
            return Err(io::Error::other(format!("{error} (status {status:#010x})")));
        }
        return Err(error);
    }
    // SAFETY: a successful NtCreateFile returned a handle this process owns.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

const FILE_FULL_DIRECTORY_INFO: i32 = 14;
const FILE_FULL_DIRECTORY_RESTART_INFO: i32 = 15;
const LISTING_BUFFER: usize = 64 * 1024;

fn too_many_entries() -> io::Error {
    denied("Private storage holds too many entries to repair")
}

/// The names in `folder`, at most `limit` of them, read through its handle.
/// A handle lists the folder it holds, wherever its path leads by now.
fn entry_names(folder: &File, limit: usize) -> io::Result<Vec<OsString>> {
    let malformed = || super::invalid("Private storage returned a malformed folder listing");
    let name_at = offset_of!(FILE_FULL_DIR_INFO, FileName);
    // u64 storage keeps every record aligned.
    let mut buffer = vec![0u64; LISTING_BUFFER / 8];
    let mut names = Vec::new();
    let mut class = FILE_FULL_DIRECTORY_RESTART_INFO;
    loop {
        // SAFETY: the handle is live, and the buffer's length is passed with it.
        let filled = unsafe {
            GetFileInformationByHandleEx(
                folder.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                LISTING_BUFFER as u32,
            )
        };
        if filled == 0 {
            let error = io::Error::last_os_error();
            let code = error.raw_os_error().unwrap_or_default() as u32;
            let first = class == FILE_FULL_DIRECTORY_RESTART_INFO;
            if code == ERROR_NO_MORE_FILES || (first && code == ERROR_FILE_NOT_FOUND) {
                return Ok(names);
            }
            return Err(error);
        }
        class = FILE_FULL_DIRECTORY_INFO;
        // SAFETY: the buffer is initialized, LISTING_BUFFER bytes long, and
        // not written while this view of it is alive.
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), LISTING_BUFFER) };
        let mut offset = 0usize;
        loop {
            let record = bytes
                .get(offset..)
                .filter(|record| record.len() >= name_at)
                .ok_or_else(malformed)?;
            let field = |at: usize| {
                u32::from_le_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
                    as usize
            };
            let next = field(offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset));
            let length = field(offset_of!(FILE_FULL_DIR_INFO, FileNameLength));
            let name: Vec<u16> = record
                .get(name_at..name_at.saturating_add(length))
                .filter(|name| name.len() % 2 == 0)
                .ok_or_else(malformed)?
                .chunks_exact(2)
                .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                .collect();
            let dot = u16::from(b'.');
            if name != [dot] && name != [dot, dot] {
                if names.len() == limit {
                    return Err(too_many_entries());
                }
                names.push(OsString::from_wide(&name));
            }
            if next == 0 {
                break;
            }
            offset = offset.saturating_add(next);
        }
    }
}

/// Store `descriptor` on this one object. Unlike SetSecurityInfo, the kernel
/// call consults no parent and changes no child, so every entry ends up with
/// exactly what a new private folder or file gets.
fn store_descriptor(file: &File, information: u32, descriptor: &str) -> io::Result<()> {
    let security = parse_descriptor(descriptor)?;
    // SAFETY: the handle is live and the descriptor outlives the call.
    if unsafe { SetKernelObjectSecurity(file.as_raw_handle(), information, security.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn link_count(file: &File) -> io::Result<u32> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is live and information is a writable struct.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(information.nNumberOfLinks)
}

/// An entry Administrators or SYSTEM own, on which this account holds too
/// little to repair it. That is what an elevated copy onto a data drive
/// leaves behind.
fn held_by_the_machine(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        denied(
            "Private storage belongs to Administrators or SYSTEM, and this account may not \
             change it. Move or copy the EpixNet data folder again as this account, without \
             administrator rights.",
        )
    } else {
        error
    }
}

fn same_entry(first: &File, second: &File) -> io::Result<()> {
    if super::file_identity(first)? != super::file_identity(second)? {
        return Err(denied("Private storage was replaced during repair"));
    }
    Ok(())
}

/// Opens one entry again with more access: the folder under repair by its
/// path, an entry of it beneath that folder's handle.
type Reopen<'a> = &'a dyn Fn(u32) -> io::Result<File>;

/// Open one entry of a folder under repair and decide whether it may be kept.
/// Returns the handle to change its permissions through, and whether it is a
/// folder. A link, a device or another account's entry is refused.
fn claim(open: Reopen, user: &VolumeUser) -> io::Result<(File, bool)> {
    let checked = open(0)?;
    let metadata = checked.metadata()?;
    let directory = metadata.is_dir();
    super::regular_metadata(&metadata, directory)?;
    let class = owner_class(&owner_sid(&checked)?, user);
    if class == OwnerClass::Other {
        return Err(denied(
            "Private storage belongs to another Windows account",
        ));
    }
    // A file made by an elevated run stays with Administrators, as a new one
    // does. A folder is handed to the account, as a new private folder is:
    // the check requires it.
    if class == OwnerClass::Machine && directory {
        let owner = open(WRITE_OWNER).map_err(held_by_the_machine)?;
        same_entry(&owner, &checked)?;
        store_descriptor(
            &owner,
            OWNER_SECURITY_INFORMATION,
            &format!("O:{}", user.sid),
        )?;
    }
    // Each handle is opened by name. Require the entry that was checked.
    let file = open(WRITE_DAC).map_err(|error| match class {
        OwnerClass::Machine => held_by_the_machine(error),
        _ => error,
    })?;
    same_entry(&file, &checked)?;
    Ok((file, directory))
}

/// What a private folder is created with, and what the check accepts.
fn private_folder(sid: &str) -> String {
    format!("D:P(A;OICI;FA;;;{sid})")
}

/// A folder under repair: open to the account alone, and not what the check
/// accepts, because its one entry is not handed on to what is created inside.
fn folder_under_repair(sid: &str) -> String {
    format!("D:P(A;;FA;;;{sid})")
}

/// What listing a folder and opening its entries beneath it takes.
const LIST: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | SYNCHRONIZE;

const FILE_REMOTE_DEVICE: u32 = 0x10;

/// The rule of `on_a_local_drive`. `status` and `characteristics` are what
/// asking the device returned, `protocol` is whether the remote protocol
/// query was answered.
fn judged_local(status: NTSTATUS, characteristics: u32, protocol: bool) -> bool {
    status >= 0 && characteristics & FILE_REMOTE_DEVICE == 0 && !protocol
}

/// Whether `file` is on a drive this PC reads itself, and not on a network
/// share. A share's device carries the remote flag, and only a share answers
/// the protocol query. If the device cannot be asked, the folder counts as
/// on a share.
///
/// The repair depends on it. A share's server looks an entry up by path even
/// when it is named from a folder's handle, so a folder that is turned into
/// a link during the repair leads elsewhere there. And Windows answers which
/// file a handle on a share is open on from what it remembers of the name, so
/// the repair could not tell that it was led elsewhere.
fn on_a_local_drive(file: &File) -> bool {
    // FILE_FS_DEVICE_INFORMATION: the device type, then its characteristics.
    let mut device = [0u32; 2];
    // SAFETY: an all-zero status block is a valid output value.
    let mut status_block: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is live, and the buffer's size is passed with it.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            file.as_raw_handle(),
            &mut status_block,
            device.as_mut_ptr().cast(),
            std::mem::size_of_val(&device) as u32,
            FileFsDeviceInformation,
        )
    };
    judged_local(status, device[1], epix_fs::is_remote(file))
}

/// `found` is what the check said about the folder.
fn not_repaired_on_a_share(found: &io::Error) -> io::Error {
    denied(&format!(
        "Private storage on a network share is not owner-only any more, as happens when the \
         data folder is moved or copied by hand. EpixNet does not change permissions on a \
         share. On this folder and on each folder inside it, turn inheritance off and leave \
         one entry: full control for the account you connect to the share with, applying to \
         this folder, subfolders and files. That account must own them. Or keep the EpixNet \
         data folder on a local drive. The check found: {found}"
    ))
}

/// Give `folder` and everything in it the permissions they would have had if
/// they had been created here: a folder like a new private folder, a file
/// like a new file in one. `folder` is the handle the folder was claimed
/// through, `open` opens it again, and `path` only names it in errors.
///
/// The folder is closed to other accounts before its contents are listed, so
/// they can add nothing to it, by path or through a handle they opened
/// earlier. Its entries are listed through its handle and opened beneath that
/// handle, never by path, so a folder that is turned into a link meanwhile
/// leads nowhere. It gets the permissions the check accepts only after every
/// entry it lists has them. A repair that stops anywhere leaves it failing
/// the check, and the next open repeats it.
fn make_private(
    folder: &File,
    open: Reopen,
    path: &Path,
    user: &VolumeUser,
    limits: &mut Limits,
    depth: usize,
) -> io::Result<()> {
    let sid = &user.sid;
    let named = |error| super::context(error, "Make private", path);
    store_descriptor(folder, DACL_SECURITY_INFORMATION, &folder_under_repair(sid))
        .map_err(named)?;
    // The account may list the folder now, whatever its permissions were.
    let listing = open(LIST).map_err(named)?;
    same_entry(&listing, folder).map_err(named)?;
    let names = entry_names(&listing, limits.entries).map_err(named)?;
    limits.entries -= names.len();
    'entries: for name in names {
        let entry = path.join(&name);
        let named = |error| super::context(error, "Make private", &entry);
        let beneath = |access| open_beneath(&listing, &name, access);
        let (file, is_directory) = loop {
            match claim(&beneath, user) {
                Ok(claimed) => break claimed,
                // Gone for good since the listing. Nobody else can put it back.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue 'entries,
                // On its way out, while whatever looked at it last still
                // has it open. Wait, never skip: it is gone the next time,
                // or it stops the repair.
                Err(error) if error.kind() == io::ErrorKind::ResourceBusy && limits.waits > 0 => {
                    limits.waits -= 1;
                    std::thread::sleep(REPAIR_WAIT);
                }
                Err(error) => return Err(named(error)),
            }
        };
        if is_directory {
            let depth = depth.checked_sub(1).ok_or_else(|| {
                named(denied(
                    "Private storage is nested too deeply to repair",
                ))
            })?;
            make_private(&file, &beneath, &entry, user, limits, depth)?;
        } else {
            // A second name for this file elsewhere shares its permissions.
            // Changing them here would change them there.
            if link_count(&file).map_err(named)? > 1 {
                return Err(named(denied(
                    "Private storage holds a file that is linked from another folder",
                )));
            }
            store_descriptor(
                &file,
                DACL_SECURITY_INFORMATION,
                &format!("D:(A;;FA;;;{sid})"),
            )
            .map_err(named)?;
        }
    }
    // A folder that became a link during the walk is not accepted.
    folder
        .metadata()
        .and_then(|metadata| super::regular_metadata(&metadata, true))
        .map_err(named)?;
    store_descriptor(folder, DACL_SECURITY_INFORMATION, &private_folder(sid)).map_err(named)
}

/// Make an existing folder owner-only again, in place. A folder that is moved
/// or copied by hand, to another drive or out of a backup, is created anew
/// and takes the permissions of wherever it lands. Nothing is lost in that:
/// the files are intact, and this account still owns them.
///
/// `pinned` is the handle the folder failed the check through, and `found`
/// is what the check said. The repair reopens the path for the permission
/// change and requires the same folder.
///
/// Only a folder on a local drive is repaired. One on a network share is
/// refused as it is, with what to do about it: see `on_a_local_drive`.
///
/// What this cannot do is undo the time the folder was open to others. What
/// they read or changed then stays read or changed. Two things from that time
/// outlast the repair, and only a new folder would shed them. A handle another
/// account opened on the folder stays valid: it still lists the folder, it can
/// turn the folder into a link once it is empty, and where the landing place
/// gave that account full control, it can change the folder's permissions
/// again. And an entry created in a file system transaction that is still
/// open shows up only when the transaction commits, as it was created. The
/// rest of the data folder was never private and is no different.
pub(super) fn repair_private_directory(
    pinned: &File,
    path: &Path,
    found: &io::Error,
) -> io::Result<()> {
    let named = |error| super::context(error, "Make private", path);
    require_private_acls(pinned)?;
    if !on_a_local_drive(pinned) {
        return Err(super::context(
            not_repaired_on_a_share(found),
            "Open",
            path,
        ));
    }
    let user = volume_user(pinned, path)?;
    let open = |access| open_security(path, access);
    let (root, directory) = claim(&open, &user).map_err(named)?;
    if !directory {
        return Err(named(denied("Private storage was replaced during repair")));
    }
    same_entry(&root, pinned).map_err(named)?;
    let mut limits = Limits {
        entries: REPAIR_ENTRIES,
        waits: REPAIR_WAITS,
    };
    make_private(&root, &open, path, &user, &mut limits, REPAIR_DEPTH)?;
    verify_private_acl(pinned, &user.sid, true).map_err(named)
}

/// Refuse a drive whose file system cannot store the owner-only permissions
/// that keep keys private. exFAT and FAT32, common on USB sticks, have none.
pub(super) fn require_private_acls(directory: &File) -> io::Result<()> {
    let mut flags = 0;
    let mut name = [0u16; 261];
    // SAFETY: directory is an open handle, the name buffer's length is passed
    // with it, and the other optional outputs are null.
    if unsafe {
        GetVolumeInformationByHandleW(
            directory.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    } == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "Cannot check the drive's file system: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        let length = name.iter().position(|&unit| unit == 0).unwrap_or(name.len());
        return Err(no_private_acls(&String::from_utf16_lossy(&name[..length])));
    }
    Ok(())
}

fn no_private_acls(file_system: &str) -> io::Error {
    let file_system = if file_system.is_empty() {
        "a file system"
    } else {
        file_system
    };
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "EpixNet needs an NTFS drive for its data folder. This drive uses {file_system}, \
             which has no Windows file permissions, so EpixNet cannot keep your keys private. \
             Use a folder on an NTFS drive, or format this drive as NTFS."
        ),
    )
}

pub(super) fn create_private_directory(path: &Path, parent: &File) -> io::Result<File> {
    require_private_acls(parent)?;
    let parent_path = path
        .parent()
        .ok_or_else(|| super::invalid("Private storage needs a parent folder"))?;
    let user = volume_user(parent, parent_path)?;
    let sid = &user.sid;
    // A network server makes its own account for us the owner, so name the
    // owner only on a local volume. verify_private_acl checks it either way.
    let owner = if user.remote {
        String::new()
    } else {
        format!("O:{sid}")
    };
    create_with_descriptor(path, &format!("{owner}{}", private_folder(sid)))?;
    let directory = open_directory(path)?;
    super::regular_metadata(&directory.metadata()?, true)?;
    verify_private_acl(&directory, sid, true)?;
    Ok(directory)
}

#[cfg(test)]
mod ace_bounds_tests {
    use super::*;

    fn fixture(flags: u8) -> Vec<u8> {
        // A single allow ACE for S-1-5-21-42, in the Windows wire layout.
        let mut bytes = vec![0, flags, 24, 0];
        bytes.extend(FILE_ALL_ACCESS.to_le_bytes());
        bytes.extend([1, 2, 0, 0, 0, 0, 0, 5]);
        bytes.extend(21u32.to_le_bytes());
        bytes.extend(42u32.to_le_bytes());
        bytes
    }

    #[test]
    fn accepts_only_the_complete_bounded_sid() {
        for flags in [3, 16] {
            let bytes = fixture(flags);
            assert_eq!(
                private_ace_sid(&bytes, flags, FILE_ALL_ACCESS).unwrap(),
                &bytes[8..]
            );
            for length in 0..bytes.len() {
                assert!(private_ace_sid(&bytes[..length], flags, FILE_ALL_ACCESS).is_err());
            }
        }
    }

    #[test]
    fn rejects_mismatched_ace_and_sid_lengths() {
        for size in [0u16, 8, 16, 23, 25, u16::MAX] {
            let mut bytes = fixture(3);
            bytes[2..4].copy_from_slice(&size.to_le_bytes());
            assert!(private_ace_sid(&bytes, 3, FILE_ALL_ACCESS).is_err());
        }
        for count in [0u8, 1, 3, 15, 16, 255] {
            let mut bytes = fixture(3);
            bytes[9] = count;
            assert!(private_ace_sid(&bytes, 3, FILE_ALL_ACCESS).is_err());
        }
        let mut trailing = fixture(3);
        trailing.extend([0; 4]);
        trailing[2] = 28;
        assert!(private_ace_sid(&trailing, 3, FILE_ALL_ACCESS).is_err());
    }

    #[test]
    fn rejects_other_entry_types_flags_masks_and_sid_revisions() {
        for kind in 1..=u8::MAX {
            let mut bytes = fixture(3);
            bytes[0] = kind;
            assert!(private_ace_sid(&bytes, 3, FILE_ALL_ACCESS).is_err());
        }
        for flags in [0, 1, 2, 7, 16, 255] {
            let bytes = fixture(flags);
            assert!(private_ace_sid(&bytes, 3, FILE_ALL_ACCESS).is_err());
        }
        for mask in [0, FILE_ALL_ACCESS ^ 1, u32::MAX] {
            let mut bytes = fixture(3);
            bytes[4..8].copy_from_slice(&mask.to_le_bytes());
            assert!(private_ace_sid(&bytes, 3, FILE_ALL_ACCESS).is_err());
        }
        let mut revision = fixture(3);
        revision[8] = 2;
        assert!(private_ace_sid(&revision, 3, FILE_ALL_ACCESS).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntfs_folders_pass_the_private_permission_check() {
        let temp = tempfile::tempdir().unwrap();
        require_private_acls(&open_directory(temp.path()).unwrap()).unwrap();
    }

    #[test]
    fn local_folders_belong_to_the_token_user() {
        let temp = tempfile::tempdir().unwrap();
        let directory = open_directory(temp.path()).unwrap();
        assert!(!epix_fs::is_remote(&directory));
        assert!(on_a_local_drive(&directory));
        let user = volume_user(&directory, temp.path()).unwrap();
        assert!(!user.remote);
        assert_eq!(user.sid, current_user_sid().unwrap());
        assert_eq!(
            std::fs::read_dir(temp.path()).unwrap().count(),
            0,
            "a local volume needs no probe file"
        );
    }

    /// Set EPIX_TEST_SHARE to a writable network folder, such as
    /// `\\server\share`, and run with `--ignored`.
    #[test]
    #[ignore = "needs EPIX_TEST_SHARE, a writable network folder"]
    fn private_folders_on_a_network_share_belong_to_the_server_account() {
        let share = std::path::PathBuf::from(std::env::var_os("EPIX_TEST_SHARE").unwrap());
        let root = share.join(super::super::random_name("epix-share-test-").unwrap());
        std::fs::create_dir(&root).unwrap();
        let result = std::panic::catch_unwind(|| {
            let parent = open_directory(&root).unwrap();
            assert!(epix_fs::is_remote(&parent));
            assert!(!on_a_local_drive(&parent));
            let private_path = root.join("private");
            let private = create_private_directory(&private_path, &parent).unwrap();
            let user = volume_user(&private, &private_path).unwrap();
            assert!(user.remote);
            assert_eq!(owner_sid(&private).unwrap(), user.sid);
            verify_private_directory(&private, &private_path).unwrap();
            std::fs::write(private_path.join("keys.json"), b"fixture").unwrap();
            assert_eq!(std::fs::read(private_path.join("keys.json")).unwrap(), b"fixture");
            assert_eq!(
                std::fs::read_dir(&private_path).unwrap().count(),
                1,
                "owner probes are deleted on close"
            );

            // A folder that lost its permissions is not repaired on a share.
            // It is refused as it is, and nothing in it is changed.
            let nested = private_path.join("nested");
            std::fs::create_dir(&nested).unwrap();
            std::fs::write(nested.join("receipts.json"), b"fixture").unwrap();
            let files = [private_path.join("keys.json"), nested.join("receipts.json")];
            let set = |path: &Path, descriptor: &str| {
                let entry = open_security(path, WRITE_DAC).unwrap();
                store_descriptor(&entry, DACL_SECURITY_INFORMATION, descriptor).unwrap();
            };
            for file in &files {
                set(file, "D:(A;;FA;;;WD)");
            }
            set(&nested, "D:(A;OICI;FA;;;WD)");
            set(&private_path, "D:(A;OICI;FA;;;WD)");
            let error = verify_private_directory(&private, &private_path).unwrap_err();
            assert!(is_not_private(&error), "{error}");
            let read = || {
                [&private_path, &nested, &files[0], &files[1]].map(|path| stored_dacl(path))
            };
            let loose = read();
            let error = repair_private_directory(&private, &private_path, &error).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("on a network share"), "{message}");
            assert!(message.contains("The check found: Private storage"), "{message}");
            assert_eq!(read(), loose);
            let error = verify_private_directory(&private, &private_path).unwrap_err();
            assert!(is_not_private(&error), "{error}");
            assert_eq!(
                std::fs::read_dir(&private_path).unwrap().count(),
                2,
                "the refusal leaves the two entries, and no owner probe"
            );
        });
        std::fs::remove_dir_all(&root).unwrap();
        result.unwrap();
    }

    #[test]
    fn only_a_device_that_is_not_remote_counts_as_a_local_drive() {
        const LOCAL_DISK: u32 = 0x0022_0020;
        const STATUS_INVALID_HANDLE: NTSTATUS = 0xC000_0008_u32 as NTSTATUS;
        assert_eq!(FILE_REMOTE_DEVICE, 0x10);
        assert!(judged_local(0, LOCAL_DISK, false));
        assert!(judged_local(0, 0, false));
        // A share says so twice. Either answer alone is enough.
        assert!(!judged_local(0, FILE_REMOTE_DEVICE, true));
        assert!(!judged_local(0, FILE_REMOTE_DEVICE, false));
        assert!(!judged_local(0, LOCAL_DISK | FILE_REMOTE_DEVICE, false));
        assert!(!judged_local(0, LOCAL_DISK, true));
        // A device that cannot be asked is not known to be local.
        assert!(!judged_local(STATUS_INVALID_HANDLE, LOCAL_DISK, false));
        assert!(!judged_local(STATUS_INVALID_HANDLE, 0, false));
    }

    #[test]
    fn a_folder_on_a_share_is_told_what_the_check_requires() {
        let message = not_repaired_on_a_share(&not_private("fixture reason")).to_string();
        assert!(message.contains("on a network share"), "{message}");
        assert!(message.contains("turn inheritance off"), "{message}");
        assert!(message.contains("must own them"), "{message}");
        assert!(message.ends_with("The check found: fixture reason"), "{message}");
    }

    #[test]
    fn drives_without_permissions_are_named_with_the_fix() {
        let error = no_private_acls("exFAT");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let message = error.to_string();
        assert!(message.contains("This drive uses exFAT"), "{message}");
        assert!(message.contains("format this drive as NTFS"), "{message}");
        assert!(no_private_acls("").to_string().contains("uses a file system,"));
    }

    /// The permissions stored on an entry, as SDDL. The check reads them
    /// through GetSecurityInfo, which works the inherited and protected
    /// flags out from the parent folder. This is what the disk holds.
    fn stored_dacl(path: &Path) -> String {
        use windows_sys::Win32::Security::GetKernelObjectSecurity;
        let file = open_security(path, 0).unwrap();
        let handle = file.as_raw_handle();
        let mut size = 0;
        // SAFETY: a null buffer and zero length query the required size.
        unsafe {
            GetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, null_mut(), 0, &mut size)
        };
        // usize storage keeps the descriptor aligned.
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        let descriptor: PSECURITY_DESCRIPTOR = buffer.as_mut_ptr().cast();
        // SAFETY: the buffer has at least size writable bytes.
        let read = unsafe {
            GetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, descriptor, size, &mut size)
        };
        assert_ne!(read, 0, "{}", io::Error::last_os_error());
        dacl_text(descriptor)
    }

    fn dacl_text(descriptor: PSECURITY_DESCRIPTOR) -> String {
        use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
        let mut text = null_mut();
        // SAFETY: the caller holds a valid descriptor; text is an output.
        let converted = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                null_mut(),
            )
        };
        assert_ne!(converted, 0, "{}", io::Error::last_os_error());
        local_string(text).unwrap()
    }

    /// `descriptor` as Windows writes it back. It abbreviates some accounts,
    /// such as the built-in Administrator that CI runs as, so stored
    /// permissions are compared with text that went the same way.
    fn as_stored(descriptor: &str) -> String {
        dacl_text(parse_descriptor(descriptor).unwrap().0)
    }

    /// The root of a data drive: every signed-in account may change files,
    /// and the account that runs EpixNet has no entry of its own.
    const DATA_DRIVE: &str =
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)(A;OICI;0x1200a9;;;BU)";

    /// A private folder as a file manager leaves it after a move to another
    /// drive: every entry is created anew there and takes the permissions of
    /// the folder it lands in.
    struct Moved {
        _temp: tempfile::TempDir,
        landing: std::path::PathBuf,
        folder: std::path::PathBuf,
        sid: String,
    }

    impl Moved {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let landing = temp.path().canonicalize().unwrap().join("landing");
            create_with_descriptor(&landing, DATA_DRIVE).unwrap();
            let folder = landing.join("epix-addons");
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join("profile.json"), b"profile").unwrap();
            std::fs::write(folder.join("mirror.json"), b"mirror").unwrap();
            std::fs::create_dir(folder.join("nested")).unwrap();
            std::fs::write(folder.join("nested").join("receipts.json"), b"receipts").unwrap();
            Self {
                _temp: temp,
                landing,
                folder,
                sid: current_user_sid().unwrap(),
            }
        }

        fn pinned(&self) -> File {
            open_directory(&self.folder).unwrap()
        }

        fn repair(&self) -> io::Result<()> {
            repair_private_directory(&self.pinned(), &self.folder, &not_private("fixture"))
        }

        /// Name `owner` as the owner of the moved folder and of everything
        /// in it. An elevated run, such as CI, creates entries that
        /// Administrators own, and only such a run may name Administrators.
        /// False where this run may not change owners.
        fn owned_by(&self, owner: &str) -> bool {
            let entries = ["profile.json", "mirror.json", "nested", "nested/receipts.json"];
            let paths = entries.iter().map(|name| self.folder.join(name));
            std::iter::once(self.folder.clone()).chain(paths).all(|path| {
                open_security(&path, WRITE_OWNER)
                    .and_then(|entry| {
                        store_descriptor(&entry, OWNER_SECURITY_INFORMATION, &format!("O:{owner}"))
                    })
                    .is_ok()
            })
        }

        fn reopen(&self) -> impl Fn(u32) -> io::Result<File> + '_ {
            move |access| open_security(&self.folder, access)
        }

        fn assert_fails_the_check(&self) {
            let error = verify_private_directory(&self.pinned(), &self.folder).unwrap_err();
            assert!(is_not_private(&error), "{error}");
        }

        /// A repair that was refused leaves the folder closed to other
        /// accounts, and failing the check, so the next open repairs again.
        fn assert_left_under_repair(&self) {
            self.assert_fails_the_check();
            assert_eq!(
                stored_dacl(&self.folder),
                as_stored(&folder_under_repair(&self.sid))
            );
        }

        /// Every entry holds exactly what a new private folder, or a new file
        /// in one, is created with.
        fn assert_private(&self) {
            let folder = as_stored(&private_folder(&self.sid));
            let file = as_stored(&format!("D:(A;;FA;;;{})", self.sid));
            for path in [self.folder.clone(), self.folder.join("nested")] {
                assert_eq!(stored_dacl(&path), folder, "{}", path.display());
                let directory = open_directory(&path).unwrap();
                verify_private_acl(&directory, &self.sid, true).unwrap();
                assert_eq!(owner_sid(&directory).unwrap(), self.sid);
            }
            for name in ["profile.json", "mirror.json", "nested/receipts.json"] {
                let path = self.folder.join(name);
                assert_eq!(stored_dacl(&path), file, "{}", path.display());
                verify_private_acl(&File::open(&path).unwrap(), &self.sid, false).unwrap();
            }
        }
    }

    #[test]
    fn a_folder_that_lost_its_permissions_in_a_move_is_made_private_again() {
        let moved = Moved::new();
        // The account owns what it moved, wherever this test runs.
        let _ = moved.owned_by(&moved.sid);
        let pinned = moved.pinned();
        let identity = super::super::file_identity(&pinned).unwrap();
        let landing = stored_dacl(&moved.landing);
        moved.assert_fails_the_check();

        repair_private_directory(&pinned, &moved.folder, &not_private("fixture")).unwrap();
        verify_private_directory(&pinned, &moved.folder).unwrap();
        moved.assert_private();
        // In place: the same folder with the same bytes, and the folder it
        // sits in is left alone.
        assert_eq!(
            super::super::file_identity(&moved.pinned()).unwrap(),
            identity
        );
        assert_eq!(std::fs::read(moved.folder.join("profile.json")).unwrap(), b"profile");
        assert_eq!(
            std::fs::read(moved.folder.join("nested").join("receipts.json")).unwrap(),
            b"receipts"
        );
        assert_eq!(stored_dacl(&moved.landing), landing);

        // The repaired folder is what a new one is: a file and a private
        // folder made in it now are stored like the repaired ones.
        std::fs::write(moved.folder.join("new.json"), b"new").unwrap();
        assert_eq!(
            stored_dacl(&moved.folder.join("new.json")),
            stored_dacl(&moved.folder.join("mirror.json"))
        );
        drop(create_private_directory(&moved.folder.join("fresh"), &pinned).unwrap());
        assert_eq!(
            stored_dacl(&moved.folder.join("fresh")),
            stored_dacl(&moved.folder.join("nested"))
        );

        // A second repair finds nothing to change.
        moved.repair().unwrap();
        moved.assert_private();
    }

    #[test]
    fn a_file_another_program_holds_open_does_not_block_the_repair() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        // Held with no sharing, as a scanner may right after a large copy.
        let held = File::options()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(moved.folder.join("mirror.json"))
            .unwrap();
        assert!(File::open(moved.folder.join("mirror.json")).is_err());
        moved.repair().unwrap();
        drop(held);
        moved.assert_private();
    }

    #[test]
    fn entries_with_permissions_of_their_own_are_reset() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let set = |name: &str, descriptor: &str| {
            let entry = open_security(&moved.folder.join(name), WRITE_DAC).unwrap();
            store_descriptor(&entry, DACL_SECURITY_INFORMATION, descriptor).unwrap();
        };
        // Windows' own propagation keeps an explicit grant, and it skips an
        // entry that is closed to inheritance.
        set(
            "profile.json",
            &format!("D:(A;;FR;;;WD)(A;;FA;;;{})", moved.sid),
        );
        set("mirror.json", "D:P(A;;FA;;;WD)");
        set("nested", "D:P(A;OICI;FA;;;WD)");
        moved.repair().unwrap();
        moved.assert_private();
    }

    #[test]
    fn an_entry_that_shuts_its_owner_out_is_reset() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let set = |name: &str, descriptor: &str| {
            let entry = open_security(&moved.folder.join(name), WRITE_DAC).unwrap();
            store_descriptor(&entry, DACL_SECURITY_INFORMATION, descriptor).unwrap();
        };
        // The account owns these, and their permissions name everyone but it.
        // An owner may always read and change the permissions of what it owns.
        set("profile.json", "D:P(A;;FA;;;SY)");
        set("mirror.json", "D:P");
        set("nested", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        moved.repair().unwrap();
        moved.assert_private();
    }

    #[test]
    fn the_check_names_what_is_wrong_with_the_permissions() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let found = || {
            let error = verify_private_directory(&moved.pinned(), &moved.folder).unwrap_err();
            assert!(is_not_private(&error), "{error}");
            error.to_string()
        };
        let found_with = |descriptor: &str| {
            let folder = open_security(&moved.folder, WRITE_DAC).unwrap();
            store_descriptor(&folder, DACL_SECURITY_INFORMATION, descriptor).unwrap();
            found()
        };
        let sid = &moved.sid;
        // Open to what the folder above hands down, as a move leaves it.
        let message = found();
        assert!(message.contains("inherited permissions"), "{message}");
        // Inheritance is off, and there is an entry too many.
        let message = found_with(&format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;WD)"));
        assert!(message.contains("exactly one access entry"), "{message}");
        // One entry that is not handed on to what is created inside.
        let message = found_with(&format!("D:P(A;;FA;;;{sid})"));
        assert!(message.contains("unexpected access entry"), "{message}");
        // One entry, for everyone.
        let message = found_with("D:P(A;OICI;FA;;;WD)");
        assert!(message.contains("beyond the current Windows user"), "{message}");
    }

    /// A repair with `entries` to spend and no patience.
    fn limits(entries: usize) -> Limits {
        Limits { entries, waits: 0 }
    }

    #[test]
    fn an_entry_that_is_being_deleted_stops_the_repair() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let going = moved.folder.join("going.json");
        // Marked for deletion, and kept by a handle that can call it off.
        // Skipped as gone, it could come back with the permissions it has.
        let mark = || {
            std::fs::write(&going, b"going").unwrap();
            let held = File::options()
                .read(true)
                .share_mode(SHARE_ALL)
                .open(&going)
                .unwrap();
            let marked = File::options()
                .access_mode(DELETE)
                .share_mode(SHARE_ALL)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
                .open(&going)
                .unwrap();
            drop(marked);
            assert!(std::fs::read_dir(&moved.folder)
                .unwrap()
                .any(|entry| entry.unwrap().file_name() == "going.json"));
            held
        };

        let held = mark();
        let started = std::time::Instant::now();
        let error = moved.repair().unwrap_err();
        assert!(error.to_string().contains("being deleted"), "{error}");
        // A repair waits for such an entry before it gives up.
        assert!(started.elapsed() >= Duration::from_millis(500));
        moved.assert_left_under_repair();
        drop(held);

        // One that is gone while the repair still waits does not stop it.
        // What a scanner looked at just before it was deleted ends like this.
        // The repair gets patience to spare here: a busy machine may start
        // the other thread late.
        let held = mark();
        let released = std::thread::spawn(move || {
            std::thread::sleep(REPAIR_WAIT * 3);
            drop(held);
        });
        let user = volume_user(&moved.pinned(), &moved.folder).unwrap();
        let open = moved.reopen();
        let (root, _) = claim(&open, &user).unwrap();
        let mut patient = Limits {
            entries: 64,
            waits: 1200,
        };
        make_private(&root, &open, &moved.folder, &user, &mut patient, REPAIR_DEPTH).unwrap();
        released.join().unwrap();
        moved.assert_private();
    }

    /// Turn the empty folder `folder` is open on into a junction to `target`.
    /// It stays the same folder, and its path now leads to `target`.
    fn turn_into_junction(folder: &File, target: &Path) {
        use windows_sys::Win32::System::IO::DeviceIoControl;
        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        // The kernel's spelling of a \\?\ path.
        let target = target.to_str().unwrap().replacen(r"\\?\", r"\??\", 1);
        let name: Vec<u16> = target.encode_utf16().collect();
        let length = (name.len() * 2) as u16;
        let mut buffer = Vec::new();
        buffer.extend(IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        // Four name fields, the target, its terminator, and an empty
        // display name with its terminator.
        buffer.extend((length + 12).to_le_bytes());
        buffer.extend(0u16.to_le_bytes());
        buffer.extend(0u16.to_le_bytes());
        buffer.extend(length.to_le_bytes());
        buffer.extend((length + 2).to_le_bytes());
        buffer.extend(0u16.to_le_bytes());
        for unit in name.iter().chain(&[0, 0]) {
            buffer.extend(unit.to_le_bytes());
        }
        let mut returned = 0;
        // SAFETY: the handle is live and the input buffer's length is passed.
        let set = unsafe {
            DeviceIoControl(
                folder.as_raw_handle(),
                FSCTL_SET_REPARSE_POINT,
                buffer.as_ptr().cast(),
                buffer.len() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        assert_ne!(set, 0, "{}", io::Error::last_os_error());
    }

    #[test]
    fn a_folder_turned_into_a_link_during_the_repair_leads_nowhere() {
        use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let outside = moved.landing.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("other.json"), b"other").unwrap();
        let read = || [stored_dacl(&outside), stored_dacl(&outside.join("other.json"))];
        let before = read();
        let empty = moved.folder.join("empty");
        std::fs::create_dir(&empty).unwrap();
        // A handle another account may have opened while the folder was open
        // to it. It keeps working after the folder is closed.
        let old = File::options()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&empty)
            .unwrap();
        let user = volume_user(&moved.pinned(), &moved.folder).unwrap();
        let open = |access| open_security(&empty, access);
        let (claimed, _) = claim(&open, &user).unwrap();

        // Checked and claimed. From here on its path leads out of the folder.
        turn_into_junction(&old, &outside);
        assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 1);

        let error = make_private(&claimed, &open, &empty, &user, &mut limits(64), REPAIR_DEPTH)
            .unwrap_err();
        assert!(error.to_string().contains("non-reparse"), "{error}");
        assert_eq!(read(), before);
        // The repair of the whole folder refuses the link it now finds.
        let error = moved.repair().unwrap_err();
        assert!(error.to_string().contains("non-reparse"), "{error}");
        assert_eq!(read(), before);
        moved.assert_left_under_repair();
    }

    #[test]
    fn a_folder_swapped_for_another_during_the_repair_is_not_walked() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let user = volume_user(&moved.pinned(), &moved.folder).unwrap();
        let open = moved.reopen();
        let (claimed, _) = claim(&open, &user).unwrap();
        // Another folder takes the name after the check.
        std::fs::rename(&moved.folder, moved.landing.join("aside")).unwrap();
        std::fs::create_dir(&moved.folder).unwrap();
        std::fs::write(moved.folder.join("other.json"), b"other").unwrap();
        let before = stored_dacl(&moved.folder.join("other.json"));

        let spend = &mut limits(64);
        let error = make_private(&claimed, &open, &moved.folder, &user, spend, REPAIR_DEPTH)
            .unwrap_err();
        assert!(error.to_string().contains("replaced during repair"), "{error}");
        assert_eq!(stored_dacl(&moved.folder.join("other.json")), before);
    }

    #[test]
    fn a_link_inside_is_refused_and_never_followed() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let outside = moved.landing.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("other.json"), b"other").unwrap();
        let before = stored_dacl(&outside.join("other.json"));
        // A junction needs no privilege. mklink does not take \\?\ paths.
        let plain = |path: &Path| path.to_str().unwrap().trim_start_matches(r"\\?\").to_string();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(plain(&moved.folder.join("a-link")))
            .arg(plain(&outside))
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");

        let error = moved.repair().unwrap_err();
        assert!(error.to_string().contains("a-link"), "{error}");
        assert_eq!(stored_dacl(&outside.join("other.json")), before);
        moved.assert_left_under_repair();
    }

    #[test]
    fn a_file_linked_from_another_folder_is_refused() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let outside = moved.landing.join("outside.json");
        std::fs::write(&outside, b"outside").unwrap();
        std::fs::hard_link(&outside, moved.folder.join("a-linked.json")).unwrap();
        let before = stored_dacl(&outside);

        let error = moved.repair().unwrap_err();
        assert!(
            error.to_string().contains("linked from another folder"),
            "{error}"
        );
        assert_eq!(stored_dacl(&outside), before);
        moved.assert_left_under_repair();

        // Once the cause is gone, the next open finishes the repair.
        std::fs::remove_file(moved.folder.join("a-linked.json")).unwrap();
        moved.repair().unwrap();
        moved.assert_private();
    }

    #[test]
    fn a_folder_administrators_own_is_handed_to_the_account() {
        let moved = Moved::new();
        if !moved.owned_by(ADMINISTRATORS) {
            // Not an elevated run: this account may not name Administrators.
            return;
        }
        let pinned = moved.pinned();
        assert_eq!(owner_sid(&pinned).unwrap(), ADMINISTRATORS);
        moved.assert_fails_the_check();
        repair_private_directory(&pinned, &moved.folder, &not_private("fixture")).unwrap();
        moved.assert_private();
    }

    #[test]
    fn only_the_account_and_the_machine_itself_count_as_owners() {
        let account = "S-1-5-21-1-2-3-1001";
        let user = |remote| VolumeUser {
            sid: account.into(),
            remote,
        };
        assert_eq!(owner_class(account, &user(false)), OwnerClass::Account);
        assert_eq!(owner_class(ADMINISTRATORS, &user(false)), OwnerClass::Machine);
        assert_eq!(owner_class(LOCAL_SYSTEM, &user(false)), OwnerClass::Machine);
        assert_eq!(
            owner_class("S-1-5-21-1-2-3-1002", &user(false)),
            OwnerClass::Other
        );
        // On a share those two names are the server's, not this PC's.
        assert_eq!(owner_class(account, &user(true)), OwnerClass::Account);
        assert_eq!(owner_class(ADMINISTRATORS, &user(true)), OwnerClass::Other);
        assert_eq!(owner_class(LOCAL_SYSTEM, &user(true)), OwnerClass::Other);
    }

    #[test]
    fn a_folder_too_large_or_too_deep_is_left_failing_the_check() {
        let moved = Moved::new();
        let _ = moved.owned_by(&moved.sid);
        let user = volume_user(&moved.pinned(), &moved.folder).unwrap();
        let open = moved.reopen();
        let (root, _) = claim(&open, &user).unwrap();
        // Three entries at the top, one of them a folder.
        let repair = |entries, depth| {
            make_private(&root, &open, &moved.folder, &user, &mut limits(entries), depth)
        };
        let error = repair(2, REPAIR_DEPTH)
            .unwrap_err();
        assert!(error.to_string().contains("too many entries"), "{error}");
        moved.assert_left_under_repair();
        let error = repair(64, 0).unwrap_err();
        assert!(error.to_string().contains("nested too deeply"), "{error}");
        moved.assert_left_under_repair();
        // The limit counts every level: one entry inside the nested folder.
        let error = repair(3, REPAIR_DEPTH)
            .unwrap_err();
        assert!(error.to_string().contains("too many entries"), "{error}");
        moved.assert_left_under_repair();

        // Within the limits, the same folder is repaired.
        moved.repair().unwrap();
        moved.assert_private();
    }

    #[test]
    fn a_failure_to_read_permissions_is_not_a_reason_to_repair() {
        assert!(is_not_private(&not_private("fixture")));
        assert!(!is_not_private(&denied("fixture")));
        assert!(!is_not_private(&io::Error::from_raw_os_error(5)));
        assert_eq!(
            not_private("fixture").kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(not_private("fixture").to_string(), "fixture");
    }

    #[test]
    fn shared_parent_cannot_grant_other_users_access_to_staged_or_promoted_private_files() {
        let temp = tempfile::tempdir().unwrap();
        let shared = temp.path().canonicalize().unwrap().join("shared");
        create_with_descriptor(&shared, "D:P(A;OICI;FA;;;WD)").unwrap();
        let parent = open_directory(&shared).unwrap();
        let stage_path = shared.join("stage");
        let stage = create_private_directory(&stage_path, &parent).unwrap();
        let private_path = stage_path.join("private");
        let private = create_private_directory(&private_path, &stage).unwrap();
        let sid = current_user_sid().unwrap();
        std::fs::write(private_path.join("users.json"), b"public fixture identity").unwrap();
        verify_private_acl(&stage, &sid, true).unwrap();
        verify_private_acl(&private, &sid, true).unwrap();
        verify_private_acl(
            &File::open(private_path.join("users.json")).unwrap(),
            &sid,
            false,
        )
        .unwrap();
        assert!(
            create_private_directory(&private_path, &stage).is_err(),
            "existing directories cannot have their ACL rewritten"
        );
        drop(private);
        let promoted = shared.join("private");
        epix_fs::install_file_write_through(&private_path, &promoted).unwrap();
        verify_private_acl(&open_directory(&promoted).unwrap(), &sid, true).unwrap();
        verify_private_acl(
            &File::open(promoted.join("users.json")).unwrap(),
            &sid,
            false,
        )
        .unwrap();
        drop(stage);
        drop(parent);
    }
}
