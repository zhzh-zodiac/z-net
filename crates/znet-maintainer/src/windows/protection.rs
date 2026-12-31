//! Reject linked directories and ACL drift before reading registration or
//! accepting package bytes. The outer install directory additionally permits
//! read/execute access for the user who manages the daemon.
use super::wide;
use std::{ffi::c_void, fs, os::windows::fs::MetadataExt, path::Path, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_SUCCESS},
    Security::{Authorization::*, *},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, READ_CONTROL,
        SYNCHRONIZE,
    },
};

pub(super) struct Local(pub *mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: Local wraps an allocation returned by a Windows security API.
        unsafe {
            LocalFree(self.0);
        }
    }
}

pub(super) fn verify_dir(path: &Path, private: bool) -> Result<(), String> {
    let info = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !info.is_dir() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("Unexpected maintenance directory or reparse point".into());
    }
    let mut sd = null_mut();
    let mut owner = null_mut();
    let mut acl = null_mut();
    // SAFETY: the UTF-16 name and out pointers are valid; owner and acl are
    // views into sd and used only before the Local guard releases it.
    let code = unsafe {
        GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut sd,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(format!("Cannot inspect maintenance ACL ({code})"));
    }
    let descriptor = Local(sd);
    let mut flags = 0;
    let mut revision = 0;
    // SAFETY: GetNamedSecurityInfoW returned these identities and DACL. Only
    // ordinary ACCESS_ALLOWED_ACE entries from a validated ACL are inspected.
    unsafe {
        if owner.is_null()
            || acl.is_null()
            || IsValidAcl(acl) == 0
            || GetSecurityDescriptorControl(descriptor.0, &mut flags, &mut revision) == 0
            || flags & SE_DACL_PROTECTED == 0
            || (IsWellKnownSid(owner, WinLocalSystemSid) == 0
                && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0)
        {
            return Err("Untrusted maintenance directory owner or ACL".into());
        }
        for index in 0..u32::from((*acl).AceCount) {
            let mut entry = null_mut();
            if GetAce(acl, index, &mut entry) == 0
                || entry.is_null()
                || (*entry.cast::<ACE_HEADER>()).AceType != 0
                || usize::from((*entry.cast::<ACE_HEADER>()).AceSize)
                    < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err("Unexpected maintenance ACL entry".into());
            }
            let ace = &*entry.cast::<ACCESS_ALLOWED_ACE>();
            let sid = std::ptr::addr_of!(ace.SidStart).cast_mut().cast();
            if IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || (IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != 0
                    && ace.Mask & !SYNCHRONIZE == READ_CONTROL)
                || (!private && ace.Mask & !(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE) == 0)
            {
                continue;
            }
            return Err("Unexpected maintenance directory permission".into());
        }
    }
    Ok(())
}
