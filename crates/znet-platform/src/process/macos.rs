use std::ffi::OsStr;
use std::io;
use std::net::Ipv6Addr;
use std::os::unix::ffi::OsStrExt;
use std::ptr;

use super::*;

unsafe extern "C" {
    fn znet_proc_is_inet_socket(pid: libc::c_int, fd: libc::c_int) -> libc::c_int;

    fn znet_proc_socket(
        pid: libc::c_int,
        fd: libc::c_int,
        protocol: libc::c_int,
        family: libc::c_int,
        local: *mut u8,
        remote: *mut u8,
        ports: *mut u16,
    ) -> libc::c_int;
}

#[derive(Default)]
pub(super) struct LibprocResolver;

impl ProcessResolver for LibprocResolver {
    fn resolve(&self, key: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
        let mut fds = Vec::new();
        let mut error = None;
        let mut candidate = None;
        for pid in pids()? {
            let descriptors = match socket_fds(pid, &mut fds) {
                Ok(descriptors) => descriptors,
                Err(err) => {
                    remember_error(&mut error, err);
                    continue;
                }
            };
            for fd in descriptors {
                let endpoints = match endpoints(pid, fd, key) {
                    Ok(Some(endpoints)) => endpoints,
                    Ok(None) => continue,
                    Err(err) => {
                        remember_error(&mut error, err);
                        continue;
                    }
                };
                let Some(rank) = match_rank(key, endpoints) else {
                    continue;
                };
                if candidate.as_ref().is_some_and(|(best, _)| *best >= rank) {
                    continue;
                }
                match executable(pid) {
                    Ok(process) if rank == 3 => return Ok(Some(process)),
                    Ok(process) => candidate = Some((rank, process)),
                    Err(err) => remember_error(&mut error, err),
                }
            }
        }
        if let Some((_, process)) = candidate {
            return Ok(Some(process));
        }
        // Without a match, an incomplete scan is a lookup failure.
        error.map_or(Ok(None), |err| Err(err.into()))
    }
}

fn remember_error(error: &mut Option<io::Error>, err: io::Error) {
    // PIDs and descriptors can disappear or be reused during enumeration.
    if !matches!(
        err.raw_os_error(),
        Some(libc::ESRCH | libc::EBADF | libc::ENOTSOCK | libc::ENOENT)
    ) {
        error.get_or_insert(err);
    }
}

fn invalid_size() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected libproc buffer size")
}

fn buffer_bytes<T>(count: usize) -> io::Result<i32> {
    count
        .checked_mul(size_of::<T>())
        .and_then(|bytes| i32::try_from(bytes).ok())
        .ok_or_else(invalid_size)
}

fn pids() -> io::Result<Vec<i32>> {
    // SAFETY: libproc accepts NULL with size zero to obtain the process count.
    let estimate = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
    if estimate <= 0 {
        return Err(io::Error::last_os_error());
    }
    let mut count = estimate as usize + 32;
    loop {
        let bytes = buffer_bytes::<i32>(count)?;
        let mut pids = vec![0i32; count];
        // SAFETY: pids is writable for bytes (count * sizeof(pid_t)).
        let read = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if read <= 0 {
            return Err(io::Error::last_os_error());
        }
        let read = read as usize;
        if read > count {
            return Err(invalid_size());
        }
        if read < count {
            pids.truncate(read);
            pids.retain(|pid| *pid > 0);
            // Scan older/parent PIDs first so a transient forked child holding an
            // inherited CLOEXEC fd before execve does not shadow the owning process.
            pids.sort_unstable();
            return Ok(pids);
        }
        count *= 2;
    }
}

fn list_fds(pid: i32, buffer: &mut [libc::proc_fdinfo]) -> io::Result<usize> {
    let bytes = buffer_bytes::<libc::proc_fdinfo>(buffer.len())?;
    let data = if buffer.is_empty() {
        ptr::null_mut()
    } else {
        buffer.as_mut_ptr().cast()
    };
    // SAFETY: data is writable for bytes, or NULL with a zero length to query the
    // size. errno is thread-local and must be cleared because zero FDs is valid.
    let read = unsafe {
        *libc::__error() = 0;
        libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, data, bytes)
    };
    if read <= 0 {
        let err = io::Error::last_os_error();
        if read < 0 || err.raw_os_error() != Some(0) {
            return Err(err);
        }
    }
    Ok(read as usize)
}

fn socket_fds(
    pid: i32,
    fds: &mut Vec<libc::proc_fdinfo>,
) -> io::Result<impl Iterator<Item = i32> + '_> {
    let estimate = list_fds(pid, &mut [])?;
    if estimate == 0 {
        fds.clear();
    }
    let entry_size = size_of::<libc::proc_fdinfo>();
    if estimate > 0 {
        let mut count = estimate.div_ceil(entry_size) + 16;
        loop {
            let bytes = buffer_bytes::<libc::proc_fdinfo>(count)? as usize;
            fds.resize(
                count,
                libc::proc_fdinfo {
                    proc_fd: -1,
                    proc_fdtype: 0,
                },
            );
            let read = list_fds(pid, fds)?;
            if read > bytes || read % entry_size != 0 {
                return Err(invalid_size());
            }
            if read < bytes {
                fds.truncate(read / entry_size);
                break;
            }
            count *= 2;
        }
    }
    // PROX_FDTYPE_SOCKET from sys/proc_info.h.
    Ok(fds
        .iter()
        .filter(|fd| fd.proc_fdtype == 2 && fd.proc_fd >= 0)
        .map(|fd| fd.proc_fd))
}

fn endpoints(pid: i32, fd: i32, key: &SocketKey) -> io::Result<Option<(SocketAddr, SocketAddr)>> {
    let protocol = match key.proto {
        SocketProto::Tcp => libc::IPPROTO_TCP,
        SocketProto::Udp => libc::IPPROTO_UDP,
    };
    let family = match key.local.ip().to_canonical() {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    };
    let mut local = [0; 16];
    let mut remote = [0; 16];
    let mut ports = [0; 2];
    // SAFETY: the shim writes at most 16 bytes per address and exactly two u16 ports.
    let family = unsafe {
        znet_proc_socket(
            pid,
            fd,
            protocol,
            family,
            local.as_mut_ptr(),
            remote.as_mut_ptr(),
            ports.as_mut_ptr(),
        )
    };
    let address = |bytes: [u8; 16]| match family {
        libc::AF_INET => IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]),
        _ => IpAddr::from(Ipv6Addr::from(bytes)).to_canonical(),
    };
    match family {
        libc::AF_INET | libc::AF_INET6 => Ok(Some((
            SocketAddr::new(address(local), ports[0]),
            SocketAddr::new(address(remote), ports[1]),
        ))),
        0 => Ok(None),
        err if err < 0 => Err(io::Error::from_raw_os_error(-err)),
        _ => Err(invalid_size()),
    }
}

fn match_rank(key: &SocketKey, (local, remote): (SocketAddr, SocketAddr)) -> Option<u8> {
    let wanted = key.local.ip().to_canonical();
    if local.port() == 0 || local.port() != key.port() {
        return None;
    }
    let exact = local.ip() == wanted || wanted.is_unspecified();
    if !exact && !(local.ip().is_unspecified() && local.is_ipv4() == wanted.is_ipv4()) {
        return None;
    }
    match key.remote {
        Some(peer) if peer.port() == remote.port() && peer.ip().to_canonical() == remote.ip() => {
            Some(if exact { 3 } else { 2 })
        }
        Some(_) if key.proto == SocketProto::Udp && remote.port() == 0 => Some(u8::from(exact)),
        Some(_) => None,
        None => Some(if exact { 3 } else { 2 }),
    }
}

fn executable(pid: i32) -> io::Result<ProcessMatch> {
    let mut bytes = [0; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: bytes is writable for the supplied length.
    let read = unsafe { libc::proc_pidpath(pid, bytes.as_mut_ptr().cast(), bytes.len() as u32) };
    if read <= 0 {
        return Err(io::Error::last_os_error());
    }
    if read as usize >= bytes.len() || bytes[read as usize] != 0 {
        return Err(invalid_size());
    }
    let path = PathBuf::from(OsStr::from_bytes(&bytes[..read as usize]));
    let command = path
        .file_name()
        .ok_or_else(invalid_size)?
        .to_string_lossy()
        .into_owned();
    Ok(ProcessMatch::new(pid as u32, command, path))
}

fn is_inet_socket(pid: i32, fd: i32) -> bool {
    unsafe { znet_proc_is_inet_socket(pid, fd) == 1 }
}

/// 枚举当前拥有 Internet socket 文件描述符的本机进程（按应用展示名去重）。
pub(super) fn list_active_network_processes() -> Vec<ProcessMatch> {
    let Ok(all_pids) = pids() else {
        return Vec::new();
    };
    let mut fds = Vec::new();
    let mut by_name: HashMap<String, ProcessMatch> = HashMap::new();
    for pid in all_pids {
        let has_socket = match socket_fds(pid, &mut fds) {
            Ok(mut iter) => iter.any(|fd| is_inet_socket(pid, fd)),
            Err(_) => false,
        };
        if !has_socket {
            continue;
        }
        let Ok(process) = executable(pid) else {
            continue;
        };
        let key = process.display_name().to_ascii_lowercase();
        let replace = match by_name.get(&key) {
            None => true,
            Some(existing) => existing.app_bundle().is_none() && process.app_bundle().is_some(),
        };
        if replace {
            by_name.insert(key, process);
        }
    }
    let mut result: Vec<ProcessMatch> = by_name.into_values().collect();
    result.sort_by(|a, b| {
        a.display_name()
            .to_ascii_lowercase()
            .cmp(&b.display_name().to_ascii_lowercase())
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn distinguishes_inet_sockets_from_unix_sockets() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::{UnixDatagram, UnixStream};

        let pid = std::process::id() as i32;
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let tcp = TcpListener::bind(bind).unwrap();
            let udp = UdpSocket::bind(bind).unwrap();
            assert!(is_inet_socket(pid, tcp.as_raw_fd()));
            assert!(is_inet_socket(pid, udp.as_raw_fd()));
        }
        let (datagram, _) = UnixDatagram::pair().unwrap();
        let (stream, _) = UnixStream::pair().unwrap();
        assert!(!is_inet_socket(pid, datagram.as_raw_fd()));
        assert!(!is_inet_socket(pid, stream.as_raw_fd()));
    }

    #[test]
    fn resolves_real_tcp_and_udp_sockets() {
        let resolver = MacProcessResolver::new();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(bind).unwrap();
            let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let udp_peer = UdpSocket::bind(bind).unwrap();
            let udp = UdpSocket::bind(bind).unwrap();
            let peer = udp_peer.local_addr().unwrap();
            udp.connect(peer).unwrap();
            for key in [
                SocketKey::connection(
                    SocketProto::Tcp,
                    tcp.local_addr().unwrap(),
                    tcp.peer_addr().unwrap(),
                ),
                SocketKey::connection(SocketProto::Udp, udp.local_addr().unwrap(), peer),
                SocketKey {
                    proto: SocketProto::Udp,
                    local: peer,
                    remote: None,
                },
                SocketKey::connection(SocketProto::Udp, peer, udp.local_addr().unwrap()),
            ] {
                let process = resolver.resolve(&key).unwrap().unwrap();
                assert_eq!(process.pid, std::process::id());
                assert_eq!(
                    process.executable,
                    std::env::current_exe().unwrap().canonicalize().unwrap()
                );
            }
        }
    }
}
