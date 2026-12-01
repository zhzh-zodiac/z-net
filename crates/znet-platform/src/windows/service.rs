//! Minimal Windows Service Control Manager (SCM) entry point for `ZNetDaemon`.
//!
//! Kept inside `znet-platform` so `znet-daemon` remains `#![forbid(unsafe_code)]`.

use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

type Handle = *mut c_void;
const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
const SERVICE_STOPPED: u32 = 1;
const SERVICE_START_PENDING: u32 = 2;
const SERVICE_STOP_PENDING: u32 = 3;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_ACCEPT_STOP: u32 = 1;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 4;
const SERVICE_CONTROL_STOP: u32 = 1;
const SERVICE_CONTROL_SHUTDOWN: u32 = 5;

#[repr(C)]
struct ServiceTable {
    name: *const u16,
    main: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const ServiceTable) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        name: *const u16,
        handler: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32,
        context: *mut c_void,
    ) -> Handle;
    fn SetServiceStatus(handle: Handle, status: *const ServiceStatus) -> i32;
}

type WorkerFn = Box<dyn FnOnce() -> Result<(), String> + Send>;
type StopFn = Box<dyn Fn() + Send + Sync>;

const NAME: [u16; 11] = [90, 78, 101, 116, 68, 97, 101, 109, 111, 110, 0];
static WORKER: OnceLock<Mutex<Option<WorkerFn>>> = OnceLock::new();
static ON_STOP: OnceLock<StopFn> = OnceLock::new();
static STATUS: OnceLock<usize> = OnceLock::new();

fn report(state: u32, exit_code: u32) {
    if let Some(handle) = STATUS.get() {
        let status = ServiceStatus {
            service_type: SERVICE_WIN32_OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            win32_exit_code: exit_code,
            service_specific_exit_code: 0,
            check_point: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
                1
            } else {
                0
            },
            wait_hint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
                30_000
            } else {
                0
            },
        };
        // SAFETY: SCM supplied the status handle; `status` stays alive for the call.
        unsafe {
            SetServiceStatus(*handle as Handle, &status);
        }
    }
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        report(SERVICE_STOP_PENDING, 0);
        if let Some(on_stop) = ON_STOP.get() {
            on_stop();
        }
    }
    0
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    // SAFETY: `NAME` is a NUL-terminated UTF-16 string and `control` matches SCM ABI.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(NAME.as_ptr(), control, std::ptr::null_mut()) };
    if handle.is_null() {
        return;
    }
    let _ = STATUS.set(handle as usize);
    report(SERVICE_START_PENDING, 0);
    let worker = WORKER
        .get()
        .and_then(|cell| cell.lock().ok().and_then(|mut guard| guard.take()));
    let Some(worker_fn) = worker else {
        report(SERVICE_STOPPED, 1);
        return;
    };
    let handle_thread = std::thread::spawn(worker_fn);
    report(SERVICE_RUNNING, 0);
    let failed = match handle_thread.join() {
        Ok(Ok(())) => false,
        Ok(Err(err)) => {
            eprintln!("znetd: service worker failed: {err}");
            true
        }
        Err(_) => {
            eprintln!("znetd: service worker panicked");
            true
        }
    };
    report(SERVICE_STOPPED, if failed { 1 } else { 0 });
}

/// Runs `ZNetDaemon` under the Windows Service Control Manager.
pub fn run_windows_service(on_stop: StopFn, worker: WorkerFn) -> Result<(), String> {
    ON_STOP
        .set(on_stop)
        .map_err(|_| "service stop handler already registered".to_owned())?;
    WORKER
        .set(Mutex::new(Some(worker)))
        .map_err(|_| "service worker already registered".to_owned())?;
    let table = [
        ServiceTable {
            name: NAME.as_ptr(),
            main: Some(service_main),
        },
        ServiceTable {
            name: std::ptr::null(),
            main: None,
        },
    ];
    // SAFETY: `table` and `NAME` remain alive until `StartServiceCtrlDispatcherW` returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(format!(
            "SCM dispatcher: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}
