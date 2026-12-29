//! Desktop journals are read by both the current daemon and its elevated
//! recovery tool. Create with the final permissions, and verify the open handle.
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{
    ffi::OsStrExt,
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::path::Path;
use std::ptr::{addr_of, null_mut};
use windows_sys::Win32::{
    Foundation::{LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
        },
        EqualSid, GetAce, GetSecurityDescriptorControl, GetTokenInformation, IsWellKnownSid,
        TokenUser, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
        ACCESS_ALLOWED_ACE, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, TOKEN_QUERY,
        TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: both security APIs return a single LocalAlloc buffer.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn machine_dir(path: &Path) -> bool {
    std::env::var_os("SystemRoot").is_some_and(|root| path.parent() == Some(Path::new(&root)))
}

/// The machine recovery record must remain readable by LocalSystem after a
/// portable administrator process exits, and vice versa.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let sddl = if machine_dir(path) {
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
    } else {
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"
    };
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    if wide[..wide.len() - 1].contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let sddl: Vec<_> = sddl.encode_utf16().chain([0]).collect();
    let mut raw = null_mut();
    // SAFETY: the SDDL buffer is NUL terminated, and raw is an output pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut raw, null_mut())
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let sd = Descriptor(raw);
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: wide and the converted security descriptor outlive this call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful CREATE_NEW returned a uniquely owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn current_user(owner: PSID) -> io::Result<bool> {
    let mut raw = null_mut();
    // SAFETY: GetCurrentProcess provides a valid pseudo handle. The output is
    // transferred exactly once to OwnedHandle on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken just returned ownership of raw.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    // TOKEN_USER followed by a SID (at most SECURITY_MAX_SID_SIZE bytes).
    let mut storage = [0usize; 32];
    let mut returned = 0;
    // SAFETY: storage is pointer aligned and the provided size is in bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            size_of_val(&storage) as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful query populated the SID and the descriptor is alive.
    Ok(unsafe { EqualSid(owner, (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid) } != 0)
}

pub fn open_private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let deny = || io::Error::new(io::ErrorKind::PermissionDenied, "untrusted local record");
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file is held until the entire verification has completed.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.nNumberOfLinks != 1 || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(deny());
    }
    let (mut owner, mut acl, mut raw) = (null_mut(), null_mut(), null_mut());
    // SAFETY: requested output pointers refer into the returned descriptor.
    let err = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut raw,
        )
    };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    let sd = Descriptor(raw);
    let (mut control, mut revision) = (0, 0);
    // SAFETY: sd owns the security descriptor throughout the owner and ACE checks.
    if owner.is_null()
        || acl.is_null()
        || unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) } == 0
        || control & SE_DACL_PROTECTED == 0
    {
        return Err(deny());
    }
    // SAFETY: valid SIDs from the OS security descriptor, never from JSON.
    let system = |sid| unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
    };
    if !system(owner) && (machine_dir(path) || !current_user(owner)?) {
        return Err(deny());
    }
    // SAFETY: acl is non-null and owned by sd. GetAce bounds-checks each entry.
    for index in 0..u32::from(unsafe { (*acl).AceCount }) {
        let mut raw = null_mut();
        // SAFETY: the ACE remains valid until sd drops.
        if unsafe { GetAce(acl, index, &mut raw) } == 0 {
            return Err(deny());
        }
        let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: only a standard ACCESS_ALLOWED_ACE (type 0) has this SID layout.
        if unsafe { (*ace).Header.AceType } != 0 {
            return Err(deny());
        }
        // SAFETY: this is an OS validated, standard access-allowed ACE.
        let sid = unsafe { addr_of!((*ace).SidStart).cast_mut().cast() };
        // SAFETY: the SID is in the same validated ACL.
        if !system(sid)
            && (machine_dir(path) || unsafe { IsWellKnownSid(sid, WinCreatorOwnerRightsSid) } == 0)
        {
            return Err(deny());
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_records_reject_added_aliases_and_inherited_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record");
        drop(create_private_file(&path).unwrap());
        assert!(open_private_file(&path).is_ok());
        assert!(create_private_file(&path).is_err());
        let alias = dir.path().join("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(open_private_file(&path).is_err());
        let normal = dir.path().join("inherited");
        std::fs::write(&normal, b"x").unwrap();
        assert!(open_private_file(&normal).is_err());
    }
}
