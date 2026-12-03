use quick_support_guard::WorkstationKey;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, PathBuf},
};
use windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::{LocalFree, HANDLE, HLOCAL},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            EqualSid, GetAce, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION,
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
            TOKEN_USER,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, GetDriveTypeW, GetFileInformationByHandle,
            BY_HANDLE_FILE_INFORMATION, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        },
    },
};

/// Retains the current user's owner-only directory and key handles. Explicit
/// setup supplies and wipes any new seed.
pub struct WorkstationStore {
    root: PathBuf,
    directory: File,
    _ancestors: Vec<File>,
    key: Option<File>,
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unqualified workstation key storage",
    )
}

impl WorkstationStore {
    pub fn open(root: &Path) -> io::Result<Self> {
        let mut ancestors = pin_directories(root)?;
        let directory = ancestors.pop().ok_or_else(denied)?;
        super::owner_only(HANDLE(directory.as_raw_handle())).map_err(|_| denied())?;
        Ok(Self {
            root: root.into(),
            directory,
            _ancestors: ancestors,
            key: None,
        })
    }

    /// Explicit setup may create a single private directory under an existing
    /// pinned parent. It never changes an existing directory's permissions.
    pub fn open_or_create(root: &Path) -> io::Result<Self> {
        match Self::open(root) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let parent = root.parent().ok_or_else(denied)?;
                let _parent = pin_directories(parent)?;
                match create_owner_directory(root) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                Self::open(root)
            }
            result => result,
        }
    }

    pub fn load(&mut self) -> io::Result<Option<WorkstationKey>> {
        super::owner_only(HANDLE(self.directory.as_raw_handle())).map_err(|_| denied())?;
        if self.key.is_none() {
            let file = match OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ.0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .open(self.root.join("workstation.key"))
            {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            self.key = Some(file);
        }
        let file = self.key.as_ref().ok_or_else(denied)?;
        qualify_file(&self.directory, file)?;
        if file.metadata()?.len() != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid workstation key length",
            ));
        }
        // The retained file handle denies write/delete sharing, so the existing
        // primitive's path open cannot observe a replacement or partial write.
        WorkstationKey::load(&self.root.join("workstation.key")).map(Some)
    }

    /// Atomic create-new under the qualified inheritable ACL, before any seed
    /// bytes are written. Failed/uncertain writes remain for reconciliation.
    pub fn create_seed(&mut self, seed: &[u8; 32]) -> io::Result<WorkstationKey> {
        super::owner_only(HANDLE(self.directory.as_raw_handle())).map_err(|_| denied())?;
        if self.key.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        // Explicitly carry the qualified owner and protected ACL into creation:
        // an elevated token's default owner can be Administrators instead.
        let descriptor = Descriptor::read(&self.directory)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.value.0,
            bInheritHandle: false.into(),
        };
        let path: Vec<u16> = self
            .root
            .join("workstation.key")
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                windows::core::PCWSTR(path.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_READ,
                Some(&attributes),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|error| io::Error::from_raw_os_error(error.code().0 & 0xffff))?;
        let file = unsafe { File::from_raw_handle(handle.0) };
        self.key = Some(file);
        let file = self.key.as_mut().ok_or_else(denied)?;
        qualify_file(&self.directory, file)?;
        file.write_all(seed)?;
        file.sync_all()?;
        self.load()?.ok_or_else(denied)
    }
}

fn pin_directories(root: &Path) -> io::Result<Vec<File>> {
    if root.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(denied());
    }
    let drive = super::super::origin::drive_root(root).map_err(|_| denied())?;
    if unsafe { GetDriveTypeW(PCWSTR(drive.as_ptr())) } != 3 {
        return Err(denied());
    }
    let paths: Vec<_> = root.ancestors().collect();
    if paths.len() > 64 {
        return Err(denied());
    }
    let mut ancestors = Vec::new();
    for path in paths.into_iter().rev() {
        let file = OpenOptions::new()
            .read(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(path)?;
        super::information(HANDLE(file.as_raw_handle())).map_err(|_| denied())?;
        ancestors.push(file);
    }
    Ok(ancestors)
}

pub(super) fn create_owner_directory(root: &Path) -> io::Result<()> {
    let buffer = super::current_user().map_err(|_| denied())?;
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = PWSTR::null();
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid) }.map_err(|_| denied())?;
    let sid_string = unsafe { sid.to_string() };
    unsafe { LocalFree(Some(HLOCAL(sid.0.cast()))) };
    let sid_string = sid_string.map_err(|_| denied())?;
    let sddl: Vec<u16> = format!("O:{sid_string}D:P(A;OICI;FA;;;{sid_string})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .map_err(|_| denied())?;
    let descriptor = super::Descriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0 .0,
        bInheritHandle: false.into(),
    };
    let path: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&attributes)) }
        .map_err(|error| io::Error::from_raw_os_error(error.code().0 & 0xffff))
}

struct Descriptor {
    value: PSECURITY_DESCRIPTOR,
    owner: PSID,
    acl: *mut ACL,
}
impl Descriptor {
    fn read(file: &File) -> io::Result<Self> {
        let mut result = Self {
            value: PSECURITY_DESCRIPTOR::default(),
            owner: PSID::default(),
            acl: std::ptr::null_mut(),
        };
        unsafe {
            GetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut result.owner),
                None,
                Some(&mut result.acl),
                None,
                Some(&mut result.value),
            )
        }
        .ok()
        .map_err(|_| denied())?;
        Ok(result)
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.value.0.is_null() {
            unsafe { LocalFree(Some(HLOCAL(self.value.0))) };
        }
    }
}
fn qualify_file(directory: &File, file: &File) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(|_| denied())?;
    if info.dwFileAttributes & (0x10 | 0x400) != 0 || info.nNumberOfLinks != 1 {
        return Err(denied());
    }
    let root = Descriptor::read(directory)?;
    let key = Descriptor::read(file)?;
    unsafe { EqualSid(root.owner, key.owner) }.map_err(|_| denied())?;
    if key.acl.is_null() || unsafe { (*key.acl).AceCount } != 1 {
        return Err(denied());
    }
    let mut ace = std::ptr::null_mut();
    unsafe { GetAce(key.acl, 0, &mut ace) }.map_err(|_| denied())?;
    let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
    if ace.Header.AceType != 0 {
        return Err(denied());
    }
    unsafe {
        EqualSid(
            PSID(std::ptr::addr_of!(ace.SidStart).cast_mut().cast()),
            root.owner,
        )
    }
    .map_err(|_| denied())
}
