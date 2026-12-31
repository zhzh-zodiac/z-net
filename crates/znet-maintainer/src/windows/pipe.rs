//! Single local pipe instance. DACL restricts opening the endpoint; the
//! effective SID of the writer is checked again after the first byte. Clients
//! require the pipe PID to match the running, registered SCM service.
use super::{owner, protection::Local, root, scm::Service, wide};
use std::{
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{
        Pipes::*,
        Services::{SERVICE_RUNNING, SERVICE_STOPPED},
        Threading::*,
    },
};

const ENDPOINT: &str = r"\\.\pipe\z-net.maintenance.v1";
const HELLO: u8 = 1;
const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES;

fn last() -> String {
    io::Error::last_os_error().to_string()
}

struct Pipe {
    file: OwnedHandle,
    idle: Duration,
    limit: Instant,
}

impl Pipe {
    fn raw(&self) -> HANDLE {
        self.file.as_raw_handle()
    }

    // Nonblocking byte pipes avoid an unbounded Connect/Read/Write even when
    // the other process crashes, leaves the connection idle or stops reading.
    fn transfer(&self, len: usize, run: impl Fn(u32, &mut u32) -> i32) -> io::Result<usize> {
        if len == 0 {
            return Ok(0);
        }
        let until = self.limit.min(Instant::now() + self.idle);
        while Instant::now() < until {
            let mut done = 0;
            if run(len.min(64 * 1024) as u32, &mut done) == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_NO_DATA as i32) {
                    return Err(err);
                }
            } else if done != 0 {
                return Ok(done as usize);
            }
            thread::sleep(Duration::from_millis(2));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "maintenance pipe timeout",
        ))
    }

    fn server(endpoint: &str, sid: &str) -> Result<Self, String> {
        // Do not give the user FILE_CREATE_PIPE_INSTANCE (part of GENERIC_WRITE).
        let sddl = wide(format!("D:P(A;;GA;;;SY)(A;;0x{CLIENT_ACCESS:x};;;{sid})"));
        let mut descriptor = null_mut();
        // SAFETY: security descriptor is allocated by Windows, kept alive
        // during creation and freed with LocalFree. Name ends in NUL.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            ) == 0
            {
                return Err(last());
            }
            let descriptor = Local(descriptor);
            let security = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: 0,
            };
            let handle = CreateNamedPipeW(
                wide(endpoint).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
                1,
                65536,
                262144,
                0,
                &security,
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(last());
            }
            Ok(Self {
                file: OwnedHandle::from_raw_handle(handle),
                idle: Duration::from_secs(10),
                limit: Instant::now() + Duration::from_secs(480),
            })
        }
    }

    fn open(endpoint: &str) -> io::Result<Self> {
        // SAFETY: no overlapped operations, security context allows identity
        // inspection only. New handle is immediately put under RAII.
        unsafe {
            let raw = CreateFileW(
                wide(endpoint).as_ptr(),
                CLIENT_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            );
            if raw == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let file = OwnedHandle::from_raw_handle(raw);
            if SetNamedPipeHandleState(raw, &PIPE_NOWAIT, null(), null()) == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                file,
                idle: Duration::from_secs(420),
                limit: Instant::now() + Duration::from_secs(480),
            })
        }
    }

    fn server_pid(&self) -> Result<u32, String> {
        let mut pid = 0;
        // SAFETY: the handle is open and the PID out pointer is writable.
        if unsafe { GetNamedPipeServerProcessId(self.raw(), &mut pid) } == 0 || pid == 0 {
            return Err("Cannot verify maintenance pipe server".into());
        }
        Ok(pid)
    }

    fn authenticate(&mut self, expected: PSID) -> bool {
        let mut hello = [0u8];
        if self.read_exact(&mut hello).is_err() || hello != [HELLO] {
            return false;
        }
        let mut token = null_mut();
        // SAFETY: impersonation is used only to open a query handle to the
        // effective writer token. Always revert before any other work.
        unsafe {
            if ImpersonateNamedPipeClient(self.raw()) == 0 {
                return false;
            }
            let ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
            if RevertToSelf() == 0 {
                std::process::abort();
            }
            if ok == 0 {
                return false;
            }
            let token = OwnedHandle::from_raw_handle(token);
            let mut user = [0u64; 128];
            let mut size = 0;
            if GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                size_of_val(&user) as u32,
                &mut size,
            ) == 0
            {
                return false;
            }
            // TOKEN_USER and its SID are both in the aligned user buffer.
            EqualSid((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, expected) != 0
        }
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let ptr = buf.as_mut_ptr();
        // SAFETY: synchronous call bounded by buf.len(), no retained pointers.
        self.transfer(buf.len(), |n, done| unsafe {
            ReadFile(self.raw(), ptr, n, done, null_mut())
        })
    }
}
impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: synchronous call bounded by buf.len(), no retained pointers.
        self.transfer(buf.len(), |n, done| unsafe {
            WriteFile(self.raw(), buf.as_ptr(), n, done, null_mut())
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn connect() -> Result<impl Read + Write, String> {
    let registration = Service::open()?;
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut started = false;
    while Instant::now() < deadline {
        let status = registration.status()?;
        match status.dwCurrentState {
            SERVICE_STOPPED if !started => {
                registration.start()?;
                started = true;
            }
            SERVICE_RUNNING => match Pipe::open(ENDPOINT) {
                Ok(mut pipe) => {
                    let pid = pipe.server_pid()?;
                    let now = registration.status()?;
                    if pid != status.dwProcessId
                        || now.dwCurrentState != SERVICE_RUNNING
                        || now.dwProcessId != pid
                    {
                        return Err(
                            "Maintenance pipe server does not own the registered service".into(),
                        );
                    }
                    pipe.write_all(&[HELLO]).map_err(|e| e.to_string())?;
                    return Ok(pipe);
                }
                Err(e)
                    if matches!(
                        e.raw_os_error().map(|n| n as u32),
                        Some(ERROR_PIPE_BUSY | ERROR_FILE_NOT_FOUND)
                    ) => {}
                Err(e) => return Err(e.to_string()),
            },
            _ => {}
        }
        thread::sleep(Duration::from_millis(80));
    }
    Err("Windows maintenance service busy or failed to start".into())
}

pub(super) fn listen() -> Result<(), String> {
    let sid = owner(&root()?)?;
    let mut expected = null_mut();
    // SAFETY: the returned SID remains valid until the Local guard drops.
    if unsafe { ConvertStringSidToSidW(wide(&sid).as_ptr(), &mut expected) } == 0 {
        return Err(last());
    }
    let expected = Local(expected);
    let mut pipe = Pipe::server(ENDPOINT, &sid)?;
    let mut idle = Instant::now() + Duration::from_secs(12);
    while Instant::now() < idle {
        // SAFETY: the server owns the only pipe instance; PIPE_NOWAIT mode.
        let connected = unsafe { ConnectNamedPipe(pipe.raw(), null_mut()) };
        if connected == 0 {
            // SAFETY: check the error immediately after ConnectNamedPipe.
            match unsafe { GetLastError() } {
                ERROR_PIPE_CONNECTED => {}
                ERROR_PIPE_LISTENING => {
                    thread::sleep(Duration::from_millis(35));
                    continue;
                }
                ERROR_NO_DATA => {
                    // SAFETY: release the peer that exited before authentication.
                    unsafe {
                        DisconnectNamedPipe(pipe.raw());
                    }
                    continue;
                }
                code => return Err(format!("Windows maintenance pipe error {code}")),
            }
        }
        pipe.limit = Instant::now() + Duration::from_secs(5);
        pipe.idle = Duration::from_secs(5);
        if pipe.authenticate(expected.0) {
            pipe.limit = Instant::now() + Duration::from_secs(480);
            pipe.idle = Duration::from_secs(30);
            crate::handle(&mut pipe);
            // Don't discard a buffered receipt on disconnect. The client
            // closes its handle once it has read the final framed reply.
            pipe.idle = Duration::from_secs(2);
            let _ = pipe.read(&mut [0]);
            idle = Instant::now() + Duration::from_secs(12);
        }
        // SAFETY: previous request is complete, no I/O pending.
        unsafe {
            DisconnectNamedPipe(pipe.raw());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_cannot_create_a_second_server_instance() {
        assert_eq!(CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        let name = format!(r"\\.\pipe\znet-transport-test-{}", std::process::id());
        // Authenticated Users only for this isolated local test endpoint.
        let mut server = Pipe::server(&name, "S-1-5-11").unwrap();
        assert!(Pipe::server(&name, "S-1-5-11").is_err());
        let mut client = Pipe::open(&name).unwrap();
        assert_eq!(client.server_pid().unwrap(), std::process::id());
        client.write_all(&[HELLO]).unwrap();
        let mut other = null_mut();
        // SAFETY: valid pointer for a LocalFree-managed SID.
        assert_ne!(
            unsafe { ConvertStringSidToSidW(wide("S-1-5-7").as_ptr(), &mut other) },
            0
        );
        let anonymous = Local(other);
        assert!(!server.authenticate(anonymous.0));
        client.write_all(&[HELLO]).unwrap();
        let mut token = null_mut();
        let mut size = 0;
        let mut user = [0u64; 128];
        // SAFETY: retrieve the calling process SID into an aligned buffer,
        // which remains live while the server checks the actual client.
        unsafe {
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
                0
            );
            let token = OwnedHandle::from_raw_handle(token);
            assert_ne!(
                GetTokenInformation(
                    token.as_raw_handle(),
                    TokenUser,
                    user.as_mut_ptr().cast(),
                    size_of_val(&user) as u32,
                    &mut size
                ),
                0
            );
            assert!(server.authenticate((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid));
        }
        server.write_all(b"ok").unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, *b"ok");
    }
}
