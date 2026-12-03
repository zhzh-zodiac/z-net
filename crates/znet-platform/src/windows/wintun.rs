//! Wintun 0.14.1 ABI and ownership. All Wintun FFI stays in this module.
use super::device::PacketIo;
use crate::{PlatformError, MAX_PACKET_LEN};
use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, WAIT_OBJECT_0};
use windows_sys::Win32::NetworkManagement::{
    IpHelper::ConvertInterfaceLuidToIndex, Ndis::NET_LUID_LH,
};
use windows_sys::Win32::System::{
    LibraryLoader::{GetProcAddress, LoadLibraryW},
    Threading::WaitForSingleObject,
};

type Create = unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> *mut c_void;
type Close = unsafe extern "system" fn(*mut c_void);
type GetLuid = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
type Start = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
type End = unsafe extern "system" fn(*mut c_void);
type ReadEvent = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
type Receive = unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8;
type Release = unsafe extern "system" fn(*mut c_void, *mut u8);
type Allocate = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
type SendPacket = unsafe extern "system" fn(*mut c_void, *mut u8);

struct Api {
    module: HMODULE,
    create: Create,
    close: Close,
    get_luid: GetLuid,
    start: Start,
    end: End,
    read_event: ReadEvent,
    receive: Receive,
    release: Release,
    allocate: Allocate,
    send: SendPacket,
}
// SAFETY: The module remains loaded for all function calls; its handle is owned and closed once.
unsafe impl Send for Api {}
// SAFETY: Wintun's exported functions support concurrent session I/O.
unsafe impl Sync for Api {}
impl Api {
    fn load(path: &Path) -> Result<Self, PlatformError> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL terminated and lives through LoadLibraryW.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let load = || -> Result<Self, PlatformError> {
            macro_rules! symbol {
                ($name:literal, $ty:ty) => {{
                    // SAFETY: Module is live; the named export has the Wintun 0.14.1 C ABI.
                    let ptr = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) }
                        .ok_or_else(io::Error::last_os_error)?;
                    // SAFETY: The export's signature is defined by Wintun's public C header.
                    unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(ptr) }
                }};
            }
            Ok(Self {
                module,
                create: symbol!("WintunCreateAdapter", Create),
                close: symbol!("WintunCloseAdapter", Close),
                get_luid: symbol!("WintunGetAdapterLUID", GetLuid),
                start: symbol!("WintunStartSession", Start),
                end: symbol!("WintunEndSession", End),
                read_event: symbol!("WintunGetReadWaitEvent", ReadEvent),
                receive: symbol!("WintunReceivePacket", Receive),
                release: symbol!("WintunReleaseReceivePacket", Release),
                allocate: symbol!("WintunAllocateSendPacket", Allocate),
                send: symbol!("WintunSendPacket", SendPacket),
            })
        };
        match load() {
            Ok(api) => Ok(api),
            Err(err) => {
                // SAFETY: `module` was returned by LoadLibraryW and has no owner on this path.
                unsafe { FreeLibrary(module) };
                Err(err)
            }
        }
    }
}
impl Drop for Api {
    fn drop(&mut self) {
        // SAFETY: The last owner is dropping after the session and adapter have closed.
        unsafe { FreeLibrary(self.module) };
    }
}

pub struct WintunAdapter {
    api: Api,
    handle: usize,
    name: String,
    index: u32,
}
impl WintunAdapter {
    pub fn open(
        name: &str,
        tunnel_type: &str,
        dll_path: Option<&Path>,
    ) -> Result<Self, PlatformError> {
        let path = match dll_path {
            Some(path) => path.to_path_buf(),
            None => std::env::current_exe()?
                .parent()
                .ok_or_else(|| PlatformError::Tun("executable has no directory".into()))?
                .join("wintun.dll"),
        };
        let api = Api::load(&path)?;
        let wide_name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let wide_type: Vec<u16> = tunnel_type.encode_utf16().chain(Some(0)).collect();
        // SAFETY: UTF-16 buffers are NUL terminated; null GUID requests Wintun's default GUID.
        let handle =
            unsafe { (api.create)(wide_name.as_ptr(), wide_type.as_ptr(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let mut adapter = Self {
            api,
            handle: handle as usize,
            name: name.to_owned(),
            index: 0,
        };
        let mut luid = NET_LUID_LH::default();
        // SAFETY: Adapter is live and `luid` is writable for the duration of this call.
        unsafe { (adapter.api.get_luid)(handle, &mut luid) };
        // SAFETY: `luid` was initialized by Wintun and `index` is a valid output pointer.
        let rc = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut adapter.index) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
        Ok(adapter)
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn interface_index(&self) -> u32 {
        self.index
    }
}
impl Drop for WintunAdapter {
    fn drop(&mut self) {
        // SAFETY: This handle was created by this API and no session remains when it drops.
        unsafe { (self.api.close)(self.handle as *mut c_void) };
    }
}

pub struct WintunSession {
    adapter: WintunAdapter,
    handle: usize,
    closed: AtomicBool,
}
// SAFETY: Wintun permits concurrent reads and writes on a live session.
unsafe impl Send for WintunSession {}
// SAFETY: The adapter and DLL stay alive until the session is dropped.
unsafe impl Sync for WintunSession {}
impl WintunSession {
    pub fn open(
        name: &str,
        tunnel_type: &str,
        dll_path: Option<&Path>,
    ) -> Result<Self, PlatformError> {
        let adapter = WintunAdapter::open(name, tunnel_type, dll_path)?;
        // SAFETY: Adapter is live and capacity is within Wintun's documented 1–64 MiB range.
        let handle = unsafe { (adapter.api.start)(adapter.handle as *mut c_void, 0x400000) };
        if handle.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self {
            adapter,
            handle: handle as usize,
            closed: AtomicBool::new(false),
        })
    }
    /// Signal any reader blocked in [`Self::read_packet`] to exit; idempotent.
    /// The underlying Wintun session is ended in [`Drop`] once all readers release `Arc`.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
    pub fn name(&self) -> &str {
        self.adapter.name()
    }
    pub fn interface_index(&self) -> u32 {
        self.adapter.interface_index()
    }
    pub fn read_packet(&self, buf: &mut [u8]) -> Result<usize, PlatformError> {
        const WAIT_TIMEOUT: u32 = 258;
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(PlatformError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "wintun session closed",
                )));
            }
            let mut len = 0;
            // SAFETY: Session remains live until `Drop`, which only runs after all `Arc` clones end.
            let ptr = unsafe { (self.adapter.api.receive)(self.handle as *mut c_void, &mut len) };
            if ptr.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(259) {
                    return Err(err.into());
                }
                // SAFETY: A live session owns the returned wait event; Wintun retains it.
                let event = unsafe { (self.adapter.api.read_event)(self.handle as *mut c_void) };
                if event.is_null() {
                    return Err(io::Error::last_os_error().into());
                }
                // SAFETY: The event remains valid while this session is live.
                let wait = unsafe { WaitForSingleObject(event, 50) };
                if wait != WAIT_OBJECT_0 && wait != WAIT_TIMEOUT {
                    return Err(io::Error::last_os_error().into());
                }
                continue;
            }
            let result = if len as usize > buf.len() || len as usize > MAX_PACKET_LEN {
                Err(PlatformError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "packet buffer too small",
                )))
            } else {
                // SAFETY: Wintun guarantees `ptr` points to `len` readable bytes until release.
                unsafe { std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), len as usize) };
                super::device::decode_packet(&buf[..len as usize])
                    .map(|_| len as usize)
                    .map_err(Into::into)
            };
            // SAFETY: `ptr` was obtained by receive on this session and is released exactly once.
            unsafe { (self.adapter.api.release)(self.handle as *mut c_void, ptr) };
            return result;
        }
    }
    pub fn write_packet(&self, packet: &[u8]) -> Result<(), PlatformError> {
        super::device::decode_packet(packet)?;
        // SAFETY: The session is live; packet length fits u32 due to decode_packet's limit.
        let ptr =
            unsafe { (self.adapter.api.allocate)(self.handle as *mut c_void, packet.len() as u32) };
        if ptr.is_null() {
            return super::device::send_allocation_error(io::Error::last_os_error());
        }
        // SAFETY: Allocation owns `packet.len()` writable bytes and send consumes it.
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), ptr, packet.len());
            (self.adapter.api.send)(self.handle as *mut c_void, ptr)
        };
        Ok(())
    }
}
impl PacketIo for WintunSession {
    fn read_packet_into(&self, buf: &mut [u8]) -> Result<usize, PlatformError> {
        self.read_packet(buf)
    }
    fn read_packet(&self) -> Result<Vec<u8>, PlatformError> {
        let mut buf = vec![0; MAX_PACKET_LEN];
        let len = self.read_packet(&mut buf)?;
        buf.truncate(len);
        Ok(buf)
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), PlatformError> {
        self.write_packet(packet)
    }
    fn close(&self) {
        WintunSession::close(self);
    }
}
impl Drop for WintunSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        // SAFETY: Drop runs only after the last Arc<WintunDevice> (including reader thread) exits.
        unsafe { (self.adapter.api.end)(self.handle as *mut c_void) };
    }
}
