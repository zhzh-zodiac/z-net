//! Local SCM registration is the client's trust anchor for the pipe server.
use super::{install_dir, pipe, wide};
use std::{ffi::c_void, io, ptr::null};
use windows_sys::Win32::{Foundation::*, System::Services::*};

pub(super) struct Service(SC_HANDLE);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: only successful OpenSCManager / OpenService handles are owned.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

const NAME: &str = "ZNetMaintenance";

impl Service {
    fn for_name(name: &str, access: u32) -> Result<Self, String> {
        // SAFETY: opened on local SCM only; pointers live throughout each call.
        unsafe {
            let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return Err(io::Error::last_os_error().to_string());
            }
            let manager = Service(manager);
            let handle = OpenServiceW(
                manager.0,
                wide(name).as_ptr(),
                SERVICE_QUERY_CONFIG | access,
            );
            if handle.is_null() {
                let err = io::Error::last_os_error();
                return Err(
                    if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                        "not_registered".into()
                    } else {
                        err.to_string()
                    },
                );
            }
            Ok(Service(handle))
        }
    }

    fn config(&self) -> Result<(String, u32), String> {
        // SAFETY: QueryServiceConfigW has an 8 KiB maximum. Keep the backing
        // buffer aligned and bound both string reads to the returned storage.
        unsafe {
            let mut data = [0u64; 1024];
            let config = data.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            let mut needed = 0;
            if QueryServiceConfigW(self.0, config, size_of_val(&data) as u32, &mut needed) == 0 {
                return Err(io::Error::last_os_error().to_string());
            }
            let field = |p: *const u16| -> Result<String, String> {
                let start = data.as_ptr() as usize;
                let end = start + size_of_val(&data);
                if !p.is_aligned() || !(start..end).contains(&(p as usize)) {
                    return Err("Invalid SCM field".into());
                }
                let buf = std::slice::from_raw_parts(p, (end - p as usize) / 2);
                let len = buf
                    .iter()
                    .position(|&c| c == 0)
                    .ok_or("Unterminated SCM field")?;
                String::from_utf16(&buf[..len]).map_err(|e| e.to_string())
            };
            if (*config).dwServiceType != SERVICE_WIN32_OWN_PROCESS
                || field((*config).lpServiceStartName)? != "LocalSystem"
            {
                return Err("Unexpected Windows service account or service type".into());
            }
            Ok((field((*config).lpBinaryPathName)?, (*config).dwStartType))
        }
    }

    pub(super) fn daemon_path() -> Result<String, String> {
        let (image, start) = Self::for_name("ZNetDaemon", 0)?.config()?;
        if !matches!(start, SERVICE_DEMAND_START | SERVICE_AUTO_START) {
            return Err("Windows daemon startup policy changed".into());
        }
        Ok(image)
    }

    pub(super) fn open() -> Result<Self, String> {
        let service = Self::for_name(NAME, SERVICE_QUERY_STATUS | SERVICE_START)?;
        let (image, start) = service.config()?;
        let exe = install_dir()?.join(r"maintenance\znet-maintainer.exe");
        let expected = format!("\"{}\" --serve", exe.display());
        if start != SERVICE_DEMAND_START || image != expected {
            return Err("Unexpected Windows maintenance registration or service policy".into());
        }
        Ok(service)
    }

    pub(super) fn status(&self) -> Result<SERVICE_STATUS_PROCESS, String> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        // SAFETY: status has the layout and size required by SC_STATUS_PROCESS_INFO.
        if unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                size_of_val(&status) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().to_string());
        }
        Ok(status)
    }

    pub(super) fn start(&self) -> Result<(), String> {
        // SAFETY: SCM handle is open and no service arguments are supplied.
        if unsafe { StartServiceW(self.0, 0, null()) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                return Err(err.to_string());
            }
        }
        Ok(())
    }
}

unsafe extern "system" fn control(_: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    // No user stop control. The service exits on idle and at the end of work.
    0
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    // SAFETY: the callback and terminated service name match the SCM ABI.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let report = |state, code| {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwWin32ExitCode: code,
            ..Default::default()
        };
        // SAFETY: SCM supplied this handle; status is valid until the call returns.
        unsafe { SetServiceStatus(handle, &status) != 0 }
    };
    if report(SERVICE_RUNNING, 0) {
        let result = std::panic::catch_unwind(pipe::listen);
        report(
            SERVICE_STOPPED,
            if matches!(result, Ok(Ok(()))) {
                0
            } else {
                ERROR_GEN_FAILURE
            },
        );
    }
}

pub(crate) fn serve() -> Result<(), String> {
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: name and the null-terminated table live through dispatcher exit.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}
