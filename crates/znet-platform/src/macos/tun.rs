//! macOS `utun` 设备。
//!
//! `utun` 是 macOS 上唯一无需内核扩展的 TUN 形态：通过
//! `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` + `connect(sockaddr_ctl)` 创建。
//! z-net 在桌面端由特权 helper 创建后把 fd 交给主进程，主进程用
//! [`TunDevice::from_fd`] 接管（`ARCHITECTURE.md` §4）。
//!
//! ## 为什么这个文件允许 unsafe
//!
//! 上述系统调用没有 std 封装，只能走 `libc`。按 `znet-platform/Cargo.toml` 的局部
//! lint 策略：`unsafe_code = "allow"` 但 **所有 unsafe 只出现在本文件**，且每处都写
//! SAFETY 注释说明参数布局来源与失败时的资源回收方式。
//!
//! ## 读写语义
//!
//! 读一次 = 读一整帧（4 字节地址族头 + 一个 IP 报文）；写同理。
//! 帧编解码在 [`crate::frame`]，本文件只负责 fd I/O。

#[cfg(target_os = "macos")]
pub use macos::{is_transient_write_error, TunDevice};

#[cfg(not(target_os = "macos"))]
pub use other::TunDevice;

#[cfg(target_os = "macos")]
mod macos {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use libc;

    use crate::error::PlatformError;
    use crate::frame::{decode_frame, FrameError, IpFamily, FRAME_HEADER_LEN, MAX_PACKET_LEN};

    pub fn is_transient_write_error(err: &PlatformError) -> bool {
        match err {
            PlatformError::Frame(_) => true,
            PlatformError::Io(e) => match e.raw_os_error() {
                Some(libc::ENOBUFS | libc::EMSGSIZE | libc::EWOULDBLOCK | libc::EINTR) => true,
                Some(
                    libc::EBADF
                    | libc::ENODEV
                    | libc::ENXIO
                    | libc::EIO
                    | libc::ENOTCONN
                    | libc::EPIPE
                    | libc::ECONNRESET
                    | libc::ENETDOWN,
                ) => false,
                _ => !matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::WriteZero
                ),
            },
            _ => false,
        }
    }

    fn retry_interrupted(
        mut write: impl FnMut() -> Result<(), PlatformError>,
    ) -> Result<(), PlatformError> {
        for _ in 0..3 {
            match write() {
                Err(PlatformError::Io(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => return result,
            }
        }
        write()
    }

    /// utun 内核控制名。
    const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";
    /// `PF_SYSTEM`（与 `AF_SYSTEM` 同值）。
    const PF_SYSTEM: libc::c_int = 32;
    /// `SYSPROTO_CONTROL`：system domain 下的 kernel control 协议。
    const SYSPROTO_CONTROL: libc::c_int = 2;
    /// `sockaddr_ctl.ss_sysaddr` 的取值。
    const AF_SYS_CONTROL: u16 = 2;
    /// `CTLIOCGINFO`：按名字取内核控制 id。
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
    /// `UTUN_OPT_IFNAME`：取内核分配的接口名。
    const UTUN_OPT_IFNAME: libc::c_int = 2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    /// 一个已打开的 utun 设备。
    pub struct TunDevice {
        fd: OwnedFd,
        name: String,
    }

    impl std::fmt::Debug for TunDevice {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TunDevice")
                .field("name", &self.name)
                .field("fd", &self.fd.as_raw_fd())
                .finish()
        }
    }

    fn open_utun_socket() -> Result<OwnedFd, PlatformError> {
        // SAFETY: the socket arguments identify the macOS kernel control domain.
        let raw = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if raw < 0 {
            return Err(PlatformError::Tun(format!(
                "socket(PF_SYSTEM) failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: raw is a newly opened descriptor and ownership is transferred once.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_close_on_exec(&fd)
            .map_err(|error| PlatformError::Tun(format!("set utun FD_CLOEXEC: {error}")))?;
        Ok(fd)
    }

    fn set_close_on_exec(fd: &OwnedFd) -> io::Result<()> {
        let raw = fd.as_raw_fd();
        // SAFETY: OwnedFd keeps the descriptor valid and these fcntl commands use integer flags.
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFD);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            let flags = libc::fcntl(raw, libc::F_GETFD);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if flags & libc::FD_CLOEXEC == 0 {
                return Err(io::Error::other("FD_CLOEXEC was not set"));
            }
        }
        Ok(())
    }

    impl TunDevice {
        /// 包装一个由特权 helper 交付的 fd。
        pub fn from_fd(fd: OwnedFd, name: impl Into<String>) -> Self {
            Self {
                fd,
                name: name.into(),
            }
        }

        /// 接口名（`utun7`）。
        pub fn name(&self) -> &str {
            &self.name
        }

        /// 裸 fd，供 `AsyncFd` / `poll` 注册。
        pub fn as_raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        /// 直接创建 utun（**需要 root**）。
        ///
        /// 生产路径应优先走特权 helper + [`Self::from_fd`]；这个入口用于
        /// 单机调试与集成测试。
        pub fn open(unit: Option<u32>) -> Result<Self, PlatformError> {
            let fd = open_utun_socket()?;
            // SAFETY: CtlInfo and SockaddrCtl match the macOS kernel control ABI.
            unsafe {
                let mut info: CtlInfo = std::mem::zeroed();
                info.ctl_name[..UTUN_CONTROL_NAME.len()]
                    .copy_from_slice(UTUN_CONTROL_NAME.as_bytes());
                if libc::ioctl(fd.as_raw_fd(), CTLIOCGINFO, &mut info) < 0 {
                    return Err(PlatformError::Tun(format!(
                        "ioctl(CTLIOCGINFO) failed: {}",
                        io::Error::last_os_error()
                    )));
                }

                let mut sc: SockaddrCtl = std::mem::zeroed();
                sc.sc_len = std::mem::size_of::<SockaddrCtl>() as u8;
                sc.sc_family = libc::AF_SYSTEM as u8;
                sc.ss_sysaddr = AF_SYS_CONTROL;
                sc.sc_id = info.ctl_id;
                // utun 的 sc_unit 从 1 起；0 表示由内核分配。
                sc.sc_unit = match unit {
                    Some(unit) => unit + 1,
                    None => 0,
                };

                let rc = libc::connect(
                    fd.as_raw_fd(),
                    &sc as *const SockaddrCtl as *const libc::sockaddr,
                    std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
                );
                if rc < 0 {
                    return Err(PlatformError::Tun(format!(
                        "connect(utun) failed (root required?): {}",
                        io::Error::last_os_error()
                    )));
                }

                let mut name_buf = [0u8; 32];
                let mut len = name_buf.len() as libc::socklen_t;
                let rc = libc::getsockopt(
                    fd.as_raw_fd(),
                    SYSPROTO_CONTROL,
                    UTUN_OPT_IFNAME,
                    name_buf.as_mut_ptr() as *mut libc::c_void,
                    &mut len,
                );
                let name = if rc == 0 {
                    let end = name_buf
                        .iter()
                        .position(|byte| *byte == 0)
                        .unwrap_or(name_buf.len());
                    String::from_utf8_lossy(&name_buf[..end]).into_owned()
                } else {
                    String::new()
                };

                Ok(Self { fd, name })
            }
        }

        /// 从 fd 读一次，并把「对端关闭」类 errno 归一成设备关闭错误。
        ///
        /// `utun` 正常关闭时 `read` 返回 0；但用 socket 模拟（测试）时可能是
        /// `ECONNRESET` / `ENOTCONN`。两者对上层是同一件事：设备没了。
        fn read_raw(&self, buf: &mut [u8]) -> Result<usize, PlatformError> {
            // SAFETY: buf 指针与长度来自调用方持有的可写切片，读取后立即按实际
            // 字节数收窄；libc::read 不会写越界。
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n > 0 {
                return Ok(n as usize);
            }
            if n == 0 {
                return Err(PlatformError::Tun(
                    "utun read returned 0 bytes (device closed)".into(),
                ));
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::NotConnected
                | io::ErrorKind::BrokenPipe => {
                    Err(PlatformError::Tun(format!("utun closed: {error}")))
                }
                _ => Err(PlatformError::Io(error)),
            }
        }

        /// Bound blocking reads so a dedicated reader can observe its stop flag.
        pub fn set_read_timeout(&self, timeout: std::time::Duration) -> io::Result<()> {
            let time = libc::timeval {
                tv_sec: timeout.as_secs() as libc::time_t,
                tv_usec: timeout.subsec_micros() as libc::suseconds_t,
            };
            // SAFETY: time is an initialized timeval and remains live for setsockopt.
            let result = unsafe {
                libc::setsockopt(
                    self.fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&time as *const libc::timeval).cast(),
                    std::mem::size_of_val(&time) as libc::socklen_t,
                )
            };
            if result == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        /// 读一帧，返回 `(地址族, 报文长度)`。
        ///
        /// `buf` 至少 `FRAME_HEADER_LEN` 字节；建议给足 `MAX_PACKET_LEN + 4`。
        pub fn read_frame(&self, buf: &mut [u8]) -> Result<(IpFamily, usize), PlatformError> {
            if buf.len() < FRAME_HEADER_LEN {
                return Err(PlatformError::Frame(FrameError::TooShort(buf.len())));
            }
            let n = self.read_raw(buf)?;
            let (family, payload) = decode_frame(&buf[..n])?;
            Ok((family, payload.len()))
        }

        /// 读一帧并返回其中 IP 报文的只读切片。
        pub fn read_packet<'a>(
            &self,
            buf: &'a mut [u8],
        ) -> Result<(IpFamily, &'a [u8]), PlatformError> {
            if buf.len() < FRAME_HEADER_LEN {
                return Err(PlatformError::Frame(FrameError::TooShort(buf.len())));
            }
            let n = self.read_raw(buf)?;
            let (family, payload) = decode_frame(&buf[..n])?;
            Ok((family, payload))
        }

        /// 写一个 IP 报文；地址族由报文首字节推断。
        pub fn write_packet(&self, packet: &[u8]) -> Result<(), PlatformError> {
            retry_interrupted(|| self.write_once(packet))
        }

        fn write_once(&self, packet: &[u8]) -> Result<(), PlatformError> {
            if packet.is_empty() {
                return Err(PlatformError::Frame(FrameError::EmptyPacket));
            }
            if packet.len() > MAX_PACKET_LEN {
                return Err(PlatformError::Frame(FrameError::TooLarge(packet.len())));
            }
            let family = IpFamily::from_packet(packet)?;
            let header = family.frame_header();

            // SAFETY: 两个 iovec 都指向调用方存活的数据（栈上 header 与 packet 切片），
            // 长度与指针一一对应；writev 只读取这些字节。
            let iov = [
                libc::iovec {
                    iov_base: header.as_ptr() as *mut libc::c_void,
                    iov_len: header.len(),
                },
                libc::iovec {
                    iov_base: packet.as_ptr() as *mut libc::c_void,
                    iov_len: packet.len(),
                },
            ];
            let n = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), 2) };
            if n < 0 {
                return Err(PlatformError::Io(io::Error::last_os_error()));
            }
            let expected = (header.len() + packet.len()) as isize;
            if n != expected {
                return Err(PlatformError::Tun(format!(
                    "writev wrote {n} bytes, expected {expected}"
                )));
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::fd::{FromRawFd, IntoRawFd};
        use std::os::unix::net::UnixDatagram;

        use crate::frame::encode_frame;

        const IPV4_PACKET: [u8; 20] = [
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        const IPV6_PACKET: [u8; 40] = {
            let mut packet = [0u8; 40];
            packet[0] = 0x60;
            packet
        };

        /// 用 `UnixDatagram::pair` 模拟内核侧的 utun char device。
        fn pair() -> (TunDevice, UnixDatagram) {
            let (a, b) = UnixDatagram::pair().unwrap();
            // SAFETY: a 的原生 fd 交给 OwnedFd 独占持有；`into_raw_fd` 放弃 a 的所有权，
            // 因此不会出现双重 close。
            let fd = unsafe { OwnedFd::from_raw_fd(a.into_raw_fd()) };
            (TunDevice::from_fd(fd, "utun-test"), b)
        }

        fn read_buf() -> Vec<u8> {
            vec![0u8; FRAME_HEADER_LEN + MAX_PACKET_LEN]
        }

        #[test]
        fn newly_created_utun_socket_is_close_on_exec() {
            let fd = open_utun_socket().unwrap();
            // SAFETY: fd is still owned and F_GETFD only reads descriptor flags.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }

        #[test]
        fn frame_round_trip_both_directions() {
            let (device, peer) = pair();
            peer.send(&encode_frame(&IPV4_PACKET).unwrap()).unwrap();
            let mut buf = read_buf();
            let (family, len) = device.read_frame(&mut buf).unwrap();
            assert_eq!(family, IpFamily::V4);
            assert_eq!(&buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len], &IPV4_PACKET);

            device.write_packet(&IPV6_PACKET).unwrap();
            let mut out = [0u8; 64];
            let n = peer.recv(&mut out).unwrap();
            assert_eq!(&out[..4], &[0, 0, 0, 30]);
            assert_eq!(&out[4..n], &IPV6_PACKET);
        }

        #[test]
        fn transient_write_failures_are_packet_local_and_interrupt_retries_bounded() {
            let error = |code| PlatformError::Io(io::Error::from_raw_os_error(code));
            for code in [
                libc::EINTR,
                libc::EWOULDBLOCK,
                libc::ENOBUFS,
                libc::EMSGSIZE,
            ] {
                assert!(is_transient_write_error(&error(code)));
            }
            for code in [libc::EBADF, libc::ENODEV, libc::ENXIO] {
                assert!(!is_transient_write_error(&error(code)));
            }
            let mut calls = 0;
            let err = retry_interrupted(|| {
                calls += 1;
                Err(error(libc::EINTR))
            })
            .unwrap_err();
            assert_eq!(calls, 4);
            assert!(is_transient_write_error(&err));
        }

        #[test]
        fn write_packet_picks_family_from_version_nibble() {
            let (device, peer) = pair();
            device.write_packet(&IPV4_PACKET).unwrap();
            let mut out = [0u8; 32];
            let n = peer.recv(&mut out).unwrap();
            assert_eq!(&out[..4], &[0, 0, 0, 2]);
            assert_eq!(n, 4 + IPV4_PACKET.len());
        }

        #[test]
        fn read_packet_returns_payload_slice() {
            let (device, peer) = pair();
            peer.send(&encode_frame(&IPV4_PACKET).unwrap()).unwrap();
            let mut buf = read_buf();
            let (family, payload) = device.read_packet(&mut buf).unwrap();
            assert_eq!(family, IpFamily::V4);
            assert_eq!(payload, &IPV4_PACKET);
        }

        #[test]
        fn illegal_family_from_device_is_frame_error() {
            let (device, peer) = pair();
            peer.send(&[0, 0, 0, 7, 0x45, 0]).unwrap();
            let mut buf = read_buf();
            let err = device.read_frame(&mut buf).unwrap_err();
            assert!(matches!(
                err,
                PlatformError::Frame(FrameError::UnknownFamily(_))
            ));
        }

        #[test]
        fn peer_close_surfaces_as_tun_error() {
            let (device, peer) = pair();
            drop(peer);
            let mut buf = read_buf();
            let err = device.read_frame(&mut buf).unwrap_err();
            assert!(matches!(err, PlatformError::Tun(_)), "{err}");
        }

        #[test]
        fn write_rejects_bad_packets_without_touching_fd() {
            let (device, _peer) = pair();
            assert!(matches!(
                device.write_packet(&[]).unwrap_err(),
                PlatformError::Frame(FrameError::EmptyPacket)
            ));
            assert!(matches!(
                device.write_packet(&[0x50; 4]).unwrap_err(),
                PlatformError::Frame(FrameError::UnknownVersion(5))
            ));
        }

        #[test]
        fn short_buffer_is_rejected() {
            let (device, _peer) = pair();
            let mut buf = [0u8; FRAME_HEADER_LEN - 1];
            assert!(matches!(
                device.read_frame(&mut buf).unwrap_err(),
                PlatformError::Frame(FrameError::TooShort(_))
            ));
        }

        /// 真实 utun 创建需要 root，默认不跑：
        /// `sudo cargo test -p znet-platform -- --ignored`
        #[test]
        #[ignore = "requires root to create a real utun device"]
        fn open_real_utun() {
            let device = TunDevice::open(None).expect("root required");
            assert!(device.name().starts_with("utun"), "got {}", device.name());
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod other {
    #[cfg(not(target_os = "windows"))]
    use std::os::fd::OwnedFd;
    #[cfg(target_os = "windows")]
    use std::os::windows::io::OwnedHandle;

    use crate::error::PlatformError;
    use crate::frame::IpFamily;

    /// 非 macOS 平台的 utun 占位设备。
    ///
    /// Windows Wintun 设备在 `windows::WintunDevice`，iOS 使用
    /// `NEPacketTunnelProvider`（`ARCHITECTURE.md` §4）。
    pub struct TunDevice {
        name: String,
    }

    impl std::fmt::Debug for TunDevice {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TunDevice")
                .field("name", &self.name)
                .finish()
        }
    }

    impl TunDevice {
        #[cfg(not(target_os = "windows"))]
        pub fn from_fd(_fd: OwnedFd, name: impl Into<String>) -> Self {
            Self { name: name.into() }
        }

        #[cfg(target_os = "windows")]
        pub fn from_handle(_handle: OwnedHandle, name: impl Into<String>) -> Self {
            Self { name: name.into() }
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub fn as_raw_fd(&self) -> i32 {
            -1
        }

        pub fn open(_unit: Option<u32>) -> Result<Self, PlatformError> {
            Err(PlatformError::Unsupported(
                "utun only exists on macOS; Windows uses Wintun, iOS uses NEPacketTunnelProvider"
                    .into(),
            ))
        }

        pub fn read_frame(&self, _buf: &mut [u8]) -> Result<(IpFamily, usize), PlatformError> {
            Err(PlatformError::Unsupported(
                "TUN device I/O is not implemented on this platform yet".into(),
            ))
        }

        pub fn write_packet(&self, _packet: &[u8]) -> Result<(), PlatformError> {
            Err(PlatformError::Unsupported(
                "TUN device I/O is not implemented on this platform yet".into(),
            ))
        }
    }
}
