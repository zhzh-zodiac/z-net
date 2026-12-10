use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null_mut, NonNull};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::{
    Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

/// A temporary directory with a protected DACL for the owner, SYSTEM and administrators.
pub struct PrivateTempDir(PathBuf);

impl PrivateTempDir {
    pub fn new() -> io::Result<Self> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|error| io::Error::other(error.to_string()))?;
        let path =
            std::env::temp_dir().join(format!("znet-easytier-{:032x}", u128::from_ne_bytes(nonce)));
        let path_wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let sddl: Vec<_> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
            .encode_utf16()
            .chain([0])
            .collect();

        let mut descriptor = null_mut();
        // SAFETY: SDDL and path are NUL-terminated and the descriptor out pointer is valid.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: the security descriptor remains valid until CreateDirectoryW returns.
        let result = unsafe { CreateDirectoryW(path_wide.as_ptr(), &attributes) };
        let error = (result == 0).then(io::Error::last_os_error);
        // SAFETY: the successful conversion allocated the descriptor with LocalAlloc.
        unsafe {
            LocalFree(
                NonNull::new(descriptor)
                    .expect("converted descriptor")
                    .as_ptr(),
            )
        };
        if let Some(error) = error {
            return Err(error);
        }
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
