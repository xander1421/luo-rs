//! Pure-Rust, zero-dependency wrapper around Linux Live Update Orchestrator
//! (`/dev/liveupdate`, `include/uapi/linux/liveupdate.h`, Linux 7.3–7.5+) and
//! `systemd` 262 `LUOSession=` file-descriptor store handoff (`sd_listen_fds`).

pub mod sha256;

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub const LIVEUPDATE_IOCTL_TYPE: usize = 0xBA;
pub const LIVEUPDATE_SESSION_NAME_LENGTH: usize = 64;

const fn ioctl_none(ty: usize, nr: usize) -> usize {
    (ty << 8) | nr
}

pub const LIVEUPDATE_IOCTL_CREATE_SESSION: usize = ioctl_none(LIVEUPDATE_IOCTL_TYPE, 0x00);
pub const LIVEUPDATE_IOCTL_RETRIEVE_SESSION: usize = ioctl_none(LIVEUPDATE_IOCTL_TYPE, 0x01);
pub const LIVEUPDATE_SESSION_PRESERVE_FD: usize = ioctl_none(LIVEUPDATE_IOCTL_TYPE, 0x40);
pub const LIVEUPDATE_SESSION_RETRIEVE_FD: usize = ioctl_none(LIVEUPDATE_IOCTL_TYPE, 0x41);
pub const LIVEUPDATE_SESSION_FINISH: usize = ioctl_none(LIVEUPDATE_IOCTL_TYPE, 0x42);
pub const LIVEUPDATE_SESSION_GET_NAME: usize = ioctl_none(LIVEUPDATE_IOCTL_TYPE, 0x43);

#[cfg(target_arch = "x86_64")]
const SYS_MEMFD_CREATE: isize = 319;
#[cfg(target_arch = "aarch64")]
const SYS_MEMFD_CREATE: isize = 279;

const MFD_CLOEXEC: u32 = 0x0001;
const SD_LISTEN_FDS_START: RawFd = 3;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const AF_UNIX: u16 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_CLOEXEC: i32 = 0o2000000;

#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

#[repr(C)]
struct IoVec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut core::ffi::c_void,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut core::ffi::c_void,
    msg_controllen: usize,
    msg_flags: i32,
    _pad1: i32,
}

#[repr(C)]
struct CmsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

#[repr(C, align(8))]
struct CmsgFdBuf {
    hdr: CmsgHdr,
    fd: i32,
    _pad: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CreateSessionArgs {
    pub size: u32,
    pub fd: i32,
    pub name: [u8; LIVEUPDATE_SESSION_NAME_LENGTH],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RetrieveSessionArgs {
    pub size: u32,
    pub fd: i32,
    pub name: [u8; LIVEUPDATE_SESSION_NAME_LENGTH],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PreserveFdArgs {
    pub size: u32,
    pub fd: i32,
    pub token: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RetrieveFdArgs {
    pub size: u32,
    pub fd: i32,
    pub token: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SessionFinishArgs {
    pub size: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SessionGetNameArgs {
    pub size: u32,
    pub reserved: u32,
    pub name: [u8; LIVEUPDATE_SESSION_NAME_LENGTH],
}

// Compile-time ABI checks against include/uapi/linux/liveupdate.h.
const _: () = {
    assert!(size_of::<CreateSessionArgs>() == 72);
    assert!(size_of::<RetrieveSessionArgs>() == 72);
    assert!(size_of::<PreserveFdArgs>() == 16);
    assert!(size_of::<RetrieveFdArgs>() == 16);
    assert!(size_of::<SessionFinishArgs>() == 8);
    assert!(size_of::<SessionGetNameArgs>() == 72);
};

unsafe extern "C" {
    fn ioctl(fd: i32, request: usize, ...) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn syscall(num: isize, ...) -> isize;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn sendmsg(sockfd: i32, msg: *const MsgHdr, flags: i32) -> isize;
}

/// Set `FD_CLOEXEC` on `fd` so child processes never inherit privileged LUO FDs.
pub fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { fcntl(fd, F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & FD_CLOEXEC) == 0 {
        let rc = unsafe { fcntl(fd, F_SETFD, flags | FD_CLOEXEC) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn validate_fd_name(fd_name: &str) -> io::Result<()> {
    if fd_name.is_empty()
        || fd_name.len() > 255
        || fd_name
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b':' || b == b'\n' || b == b'\r')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FDNAME must be 1..255 printable ASCII bytes without ':' or control chars",
        ));
    }
    Ok(())
}

fn encode_session_name(name: &str) -> io::Result<[u8; LIVEUPDATE_SESSION_NAME_LENGTH]> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= LIVEUPDATE_SESSION_NAME_LENGTH || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LUO session name must be 1..63 non-NUL bytes",
        ));
    }
    let mut buf = [0u8; LIVEUPDATE_SESSION_NAME_LENGTH];
    buf[..bytes.len()].copy_from_slice(bytes);
    Ok(buf)
}

/// Handle to `/dev/liveupdate`.
pub struct LiveUpdate {
    file: File,
}

impl LiveUpdate {
    pub fn open() -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/liveupdate")?;
        Ok(Self { file })
    }

    pub fn create_session(&self, name: &str) -> io::Result<LuoSession> {
        let mut args = CreateSessionArgs {
            size: size_of::<CreateSessionArgs>() as u32,
            fd: -1,
            name: encode_session_name(name)?,
        };
        let rc = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                LIVEUPDATE_IOCTL_CREATE_SESSION,
                &mut args as *mut CreateSessionArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if args.fd < 0 {
            return Err(io::Error::other("kernel returned invalid session fd"));
        }
        Ok(LuoSession {
            fd: unsafe { OwnedFd::from_raw_fd(args.fd) },
        })
    }

    pub fn retrieve_session(&self, name: &str) -> io::Result<LuoSession> {
        let mut args = RetrieveSessionArgs {
            size: size_of::<RetrieveSessionArgs>() as u32,
            fd: -1,
            name: encode_session_name(name)?,
        };
        let rc = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                LIVEUPDATE_IOCTL_RETRIEVE_SESSION,
                &mut args as *mut RetrieveSessionArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if args.fd < 0 {
            return Err(io::Error::other("kernel returned invalid session fd"));
        }
        Ok(LuoSession {
            fd: unsafe { OwnedFd::from_raw_fd(args.fd) },
        })
    }
}

/// Open Live Update session file descriptor.
pub struct LuoSession {
    fd: OwnedFd,
}

impl LuoSession {
    /// Adopt a LUO session handed over by `systemd` 262 via `LUOSession=<fd_name>`
    /// and `sd_listen_fds` (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`).
    ///
    /// Returns `Ok(None)` if no matching systemd listen FD is present for this PID.
    pub fn from_systemd(fd_name: &str) -> io::Result<Option<Self>> {
        let pid_str = match std::env::var("LISTEN_PID") {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let listen_pid: u32 = match pid_str.parse() {
            Ok(p) => p,
            Err(_) => return Ok(None),
        };
        if listen_pid != std::process::id() {
            return Ok(None);
        }
        let count: i32 = match std::env::var("LISTEN_FDS")
            .ok()
            .and_then(|v| v.parse().ok())
        {
            Some(c) if c > 0 => c,
            _ => return Ok(None),
        };
        let names_str = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
        if let Some(raw_fd) = find_systemd_fd(count, &names_str, fd_name) {
            // Set FD_CLOEXEC per sd_listen_fds(3) so child processes cannot inherit the LUO session.
            set_cloexec(raw_fd)?;
            return Ok(Some(Self {
                fd: unsafe { OwnedFd::from_raw_fd(raw_fd) },
            }));
        }
        Ok(None)
    }

    /// Wrap an already-open session FD (transfers ownership).
    ///
    /// # Safety
    /// Caller must ensure `fd` is a valid, uniquely owned LUO session file descriptor.
    pub unsafe fn from_raw_fd(fd: RawFd) -> Self {
        Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        }
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn name(&self) -> io::Result<String> {
        let mut args = SessionGetNameArgs {
            size: size_of::<SessionGetNameArgs>() as u32,
            reserved: 0,
            name: [0u8; LIVEUPDATE_SESSION_NAME_LENGTH],
        };
        let rc = unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_GET_NAME,
                &mut args as *mut SessionGetNameArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let nul = args
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(args.name.len());
        Ok(String::from_utf8_lossy(&args.name[..nul]).into_owned())
    }

    pub fn preserve_fd<F: AsRawFd>(&self, target: &F, token: u64) -> io::Result<()> {
        let mut args = PreserveFdArgs {
            size: size_of::<PreserveFdArgs>() as u32,
            fd: target.as_raw_fd(),
            token,
        };
        let rc = unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_PRESERVE_FD,
                &mut args as *mut PreserveFdArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn retrieve_fd(&self, token: u64) -> io::Result<OwnedFd> {
        let mut args = RetrieveFdArgs {
            size: size_of::<RetrieveFdArgs>() as u32,
            fd: -1,
            token,
        };
        let rc = unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_RETRIEVE_FD,
                &mut args as *mut RetrieveFdArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if args.fd < 0 {
            return Err(io::Error::other("kernel returned invalid retrieved fd"));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(args.fd) })
    }

    pub fn finish(&self) -> io::Result<()> {
        let mut args = SessionFinishArgs {
            size: size_of::<SessionFinishArgs>() as u32,
            reserved: 0,
        };
        let rc = unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_FINISH,
                &mut args as *mut SessionFinishArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Create an anonymous Linux `memfd` (`MFD_CLOEXEC`) backed by RAM.
pub fn create_memfd(name: &str) -> io::Result<File> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in memfd name"))?;
    let fd = unsafe { syscall(SYS_MEMFD_CREATE, cname.as_ptr(), MFD_CLOEXEC as usize) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

pub fn find_systemd_fd(count: i32, fdnames: &str, wanted: &str) -> Option<RawFd> {
    if count <= 0 || wanted.is_empty() {
        return None;
    }
    for (idx, name) in fdnames.split(':').take(count as usize).enumerate() {
        if name == wanted {
            let offset = i32::try_from(idx).ok()?;
            return SD_LISTEN_FDS_START.checked_add(offset);
        }
    }
    None
}

/// Send a `sd_notify` message (optionally attaching one FD via `SCM_RIGHTS`) to
/// `socket_path` (supports both filesystem paths and `@abstract` sockets).
pub fn sd_notify_to(socket_path: &str, payload: &str, attach_fd: Option<RawFd>) -> io::Result<()> {
    let raw_bytes = socket_path.as_bytes();
    if raw_bytes.len() < 2
        || raw_bytes.len() >= 108
        || raw_bytes.contains(&0)
        || (raw_bytes[0] != b'/' && raw_bytes[0] != b'@')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NOTIFY_SOCKET must be an absolute path or @abstract socket without NUL bytes",
        ));
    }
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX,
        sun_path: [0u8; 108],
    };
    let addr_len = if let Some(rest) = raw_bytes.strip_prefix(b"@") {
        addr.sun_path[0] = 0;
        addr.sun_path[1..1 + rest.len()].copy_from_slice(rest);
        (2 + 1 + rest.len()) as u32
    } else {
        addr.sun_path[..raw_bytes.len()].copy_from_slice(raw_bytes);
        (2 + raw_bytes.len() + 1) as u32
    };

    let sock_raw = unsafe { socket(AF_UNIX as i32, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if sock_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { OwnedFd::from_raw_fd(sock_raw) };

    let mut data = payload.as_bytes().to_vec();
    let mut iov = IoVec {
        iov_base: data.as_mut_ptr(),
        iov_len: data.len(),
    };
    let mut cbuf = CmsgFdBuf {
        hdr: CmsgHdr {
            cmsg_len: size_of::<CmsgHdr>() + size_of::<i32>(),
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        },
        fd: attach_fd.unwrap_or(-1),
        _pad: 0,
    };
    let (ctrl_ptr, ctrl_len) = if attach_fd.is_some() {
        (
            (&mut cbuf as *mut CmsgFdBuf).cast::<core::ffi::c_void>(),
            size_of::<CmsgFdBuf>(),
        )
    } else {
        (core::ptr::null_mut(), 0)
    };

    let msg = MsgHdr {
        msg_name: (&mut addr as *mut SockAddrUn).cast::<core::ffi::c_void>(),
        msg_namelen: addr_len,
        _pad0: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: ctrl_ptr,
        msg_controllen: ctrl_len,
        msg_flags: 0,
        _pad1: 0,
    };
    let sent = unsafe { sendmsg(sock.as_raw_fd(), &msg, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Push a fresh outgoing LUO session FD into `systemd`'s File Descriptor Store
/// via `NOTIFY_SOCKET` (`FDSTORE=1`, `FDNAME=<fd_name>`). Returns `Ok(false)` if
/// `NOTIFY_SOCKET` is unset.
pub fn sd_notify_fdstore(fd_name: &str, session: &LuoSession) -> io::Result<bool> {
    validate_fd_name(fd_name)?;
    let sock = match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => v,
        _ => return Ok(false),
    };
    let payload = format!("FDSTORE=1\nFDNAME={fd_name}\n");
    sd_notify_to(&sock, &payload, Some(session.as_raw_fd()))?;
    Ok(true)
}

/// Ask `systemd` to remove an old finished session FD by name from its FD store.
pub fn sd_notify_fdstore_remove(fd_name: &str) -> io::Result<bool> {
    validate_fd_name(fd_name)?;
    let sock = match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => v,
        _ => return Ok(false),
    };
    let payload = format!("FDSTOREREMOVE=1\nFDNAME={fd_name}\n");
    sd_notify_to(&sock, &payload, None)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn recvmsg(sockfd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    }

    #[test]
    fn uapi_ioctl_numbers_match_linux_headers() {
        assert_eq!(LIVEUPDATE_IOCTL_CREATE_SESSION, 0xBA00);
        assert_eq!(LIVEUPDATE_IOCTL_RETRIEVE_SESSION, 0xBA01);
        assert_eq!(LIVEUPDATE_SESSION_PRESERVE_FD, 0xBA40);
        assert_eq!(LIVEUPDATE_SESSION_RETRIEVE_FD, 0xBA41);
        assert_eq!(LIVEUPDATE_SESSION_FINISH, 0xBA42);
        assert_eq!(LIVEUPDATE_SESSION_GET_NAME, 0xBA43);
    }

    #[test]
    fn session_name_validation() {
        assert!(encode_session_name("").is_err());
        assert!(encode_session_name(&"a".repeat(64)).is_err());
        assert!(encode_session_name("bad\0name").is_err());
        let ok = encode_session_name(&"a".repeat(63)).unwrap();
        assert_eq!(ok[62], b'a');
        assert_eq!(ok[63], 0);
    }

    #[test]
    fn systemd_fdnames_lookup() {
        assert_eq!(find_systemd_fd(2, "sock:warm-cache", "warm-cache"), Some(4));
        assert_eq!(find_systemd_fd(1, "warm-cache:other", "other"), None);
        assert_eq!(find_systemd_fd(3, "a:b:c", "a"), Some(3));
        assert_eq!(find_systemd_fd(0, "a", "a"), None);
    }

    #[test]
    fn real_memfd_create_roundtrip() {
        use std::io::{Read, Seek, SeekFrom, Write};
        let mut f = create_memfd("luo-rs-unit-test").expect("memfd_create failed");
        f.write_all(b"liveupdate-real-ram").unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        let mut out = Vec::new();
        f.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"liveupdate-real-ram");
    }

    #[test]
    fn real_scm_rights_sd_notify_fdstore_roundtrip() {
        use std::io::{Read, Seek, SeekFrom, Write};
        use std::os::unix::net::UnixDatagram;

        let sock_path = format!(
            "/tmp/luo-rs-notify-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixDatagram::bind(&sock_path).expect("bind unix dgram");

        let mut mfd = create_memfd("scm-rights-test").expect("memfd");
        mfd.write_all(b"hello-scm-rights").unwrap();
        sd_notify_to(
            &sock_path,
            "FDSTORE=1\nFDNAME=warm-cache\n",
            Some(mfd.as_raw_fd()),
        )
        .expect("sd_notify_to failed");

        let mut payload = [0u8; 128];
        let mut iov = IoVec {
            iov_base: payload.as_mut_ptr(),
            iov_len: payload.len(),
        };
        let mut cbuf = CmsgFdBuf {
            hdr: CmsgHdr {
                cmsg_len: 0,
                cmsg_level: 0,
                cmsg_type: 0,
            },
            fd: -1,
            _pad: 0,
        };
        let mut msg = MsgHdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: (&mut cbuf as *mut CmsgFdBuf).cast::<core::ffi::c_void>(),
            msg_controllen: size_of::<CmsgFdBuf>(),
            msg_flags: 0,
            _pad1: 0,
        };
        let n = unsafe { recvmsg(listener.as_raw_fd(), &mut msg, 0) };
        let _ = std::fs::remove_file(&sock_path);
        assert!(n > 0);
        assert_eq!(&payload[..n as usize], b"FDSTORE=1\nFDNAME=warm-cache\n");
        assert_eq!(cbuf.hdr.cmsg_level, SOL_SOCKET);
        assert_eq!(cbuf.hdr.cmsg_type, SCM_RIGHTS);
        assert!(cbuf.fd >= 0);

        let mut recv_file = unsafe { File::from_raw_fd(cbuf.fd) };
        recv_file.seek(SeekFrom::Start(0)).unwrap();
        let mut text = Vec::new();
        recv_file.read_to_end(&mut text).unwrap();
        assert_eq!(text, b"hello-scm-rights");
    }

    #[test]
    fn rejects_sd_notify_header_injection_and_bad_socket_paths() {
        assert!(validate_fd_name("warm-cache").is_ok());
        assert!(validate_fd_name("").is_err());
        assert!(validate_fd_name("ok\nSTOPPING=1").is_err());
        assert!(validate_fd_name("ok\rSTATUS=bad").is_err());
        assert!(validate_fd_name("a:b").is_err());
        assert!(validate_fd_name("a\0b").is_err());

        assert!(sd_notify_to("", "READY=1", None).is_err());
        assert!(sd_notify_to("/", "READY=1", None).is_err());
        assert!(sd_notify_to("@", "READY=1", None).is_err());
        assert!(sd_notify_to("relative/notify.sock", "READY=1", None).is_err());
        assert!(sd_notify_to("/tmp/bad\0path", "READY=1", None).is_err());
    }

    #[test]
    fn set_cloexec_marks_fd_close_on_exec() {
        let f = create_memfd("cloexec-test").expect("memfd");
        let raw = f.as_raw_fd();
        // Clear CLOEXEC first, then prove set_cloexec restores it.
        assert_eq!(unsafe { fcntl(raw, F_SETFD, 0) }, 0);
        assert_eq!(unsafe { fcntl(raw, F_GETFD) } & FD_CLOEXEC, 0);
        set_cloexec(raw).expect("set_cloexec");
        assert_ne!(unsafe { fcntl(raw, F_GETFD) } & FD_CLOEXEC, 0);
    }
}
