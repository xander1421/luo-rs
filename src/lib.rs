//! Pure-Rust, zero-dependency wrapper around Linux Live Update Orchestrator
//! (`/dev/liveupdate`, `include/uapi/linux/liveupdate.h`, Linux 7.4+) and
//! `systemd` 262 `LUOSession=` file-descriptor store handoff (`sd_listen_fds`).

#[cfg(not(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
)))]
compile_error!(
    "luo-rs raw Linux FFI layouts require 64-bit little-endian Linux (x86_64, aarch64, or riscv64)"
);

pub mod sha256;

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

#[cfg(target_env = "musl")]
type IoctlReq = core::ffi::c_int;
#[cfg(not(target_env = "musl"))]
type IoctlReq = core::ffi::c_ulong;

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
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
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
const MSG_NOSIGNAL: i32 = 0x4000;
const EBUSY: i32 = 16;

static CLAIMED_LISTEN_FDS: OnceLock<Mutex<BTreeSet<RawFd>>> = OnceLock::new();

fn claimed_listen_fds() -> &'static Mutex<BTreeSet<RawFd>> {
    CLAIMED_LISTEN_FDS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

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

// Compile-time ABI size checks (independently cross-checked against kernel headers via tests/abi_oracle.c).
const _: () = {
    assert!(size_of::<CreateSessionArgs>() == 72);
    assert!(size_of::<RetrieveSessionArgs>() == 72);
    assert!(size_of::<PreserveFdArgs>() == 16);
    assert!(size_of::<RetrieveFdArgs>() == 16);
    assert!(size_of::<SessionFinishArgs>() == 8);
    assert!(size_of::<SessionGetNameArgs>() == 72);
};

unsafe extern "C" {
    fn ioctl(fd: i32, request: IoctlReq, ...) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn syscall(num: isize, ...) -> isize;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn sendmsg(sockfd: i32, msg: *const MsgHdr, flags: i32) -> isize;
}

/// Set `FD_CLOEXEC` on `fd` so child processes never inherit privileged LUO FDs.
pub fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFD)` reads descriptor flags without dereferencing any pointer.
    let flags = unsafe { fcntl(fd, F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & FD_CLOEXEC) == 0 {
        // SAFETY: `fcntl(F_SETFD)` updates only the descriptor's close-on-exec flag.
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
            .any(|b| !(0x20..=0x7e).contains(&b) || b == b':' || b == b'=')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FDNAME must be 1..255 printable ASCII bytes without ':', '=', or control chars",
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

/// Handle to `/dev/liveupdate` (exclusive-open singleton in Linux LUO).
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

    /// Open `/dev/liveupdate` with bounded backoff on `EBUSY` (another daemon
    /// briefly holding the exclusive `/dev/liveupdate` singleton).
    pub fn open_with_retry(max_attempts: usize, delay: Duration) -> io::Result<Self> {
        let attempts = max_attempts.max(1);
        for attempt in 0..attempts {
            match Self::open() {
                Ok(luo) => return Ok(luo),
                Err(e) if e.raw_os_error() == Some(EBUSY) && attempt + 1 < attempts => {
                    std::thread::sleep(delay);
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("attempts >= 1 always returns in loop")
    }

    pub fn create_session(&self, name: &str) -> io::Result<LuoSession> {
        let mut args = CreateSessionArgs {
            size: size_of::<CreateSessionArgs>() as u32,
            fd: -1,
            name: encode_session_name(name)?,
        };
        // SAFETY: `self.file` is an open `/dev/liveupdate` descriptor and `args` matches
        // `struct liveupdate_ioctl_create_session` in `include/uapi/linux/liveupdate.h`.
        let rc = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                LIVEUPDATE_IOCTL_CREATE_SESSION as IoctlReq,
                &mut args as *mut CreateSessionArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if args.fd < 0 {
            return Err(io::Error::other("kernel returned invalid session fd"));
        }
        // SAFETY: Kernel just allocated and returned a fresh, uniquely owned session FD in `args.fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(args.fd) };
        set_cloexec(fd.as_raw_fd())?;
        Ok(LuoSession { fd })
    }

    pub fn retrieve_session(&self, name: &str) -> io::Result<LuoSession> {
        let mut args = RetrieveSessionArgs {
            size: size_of::<RetrieveSessionArgs>() as u32,
            fd: -1,
            name: encode_session_name(name)?,
        };
        // SAFETY: `self.file` is an open `/dev/liveupdate` descriptor and `args` matches
        // `struct liveupdate_ioctl_retrieve_session` in `include/uapi/linux/liveupdate.h`.
        let rc = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                LIVEUPDATE_IOCTL_RETRIEVE_SESSION as IoctlReq,
                &mut args as *mut RetrieveSessionArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if args.fd < 0 {
            return Err(io::Error::other("kernel returned invalid session fd"));
        }
        // SAFETY: Kernel just allocated and returned a fresh, uniquely owned session FD in `args.fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(args.fd) };
        set_cloexec(fd.as_raw_fd())?;
        Ok(LuoSession { fd })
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
    /// Enforces single-claim ownership per inherited FD slot across the process so
    /// repeated calls never construct two `OwnedFd`s for the same descriptor, and
    /// sets `FD_CLOEXEC` on all unclaimed `SD_LISTEN_FDS_START..` descriptors per
    /// `sd_listen_fds(3)`.
    ///
    /// Returns `Ok(None)` if no matching unclaimed systemd listen FD is present.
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
        let Some(raw_fd) = find_systemd_fd(count, &names_str, fd_name) else {
            return Ok(None);
        };

        let mut claimed = claimed_listen_fds()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if claimed.contains(&raw_fd) {
            return Ok(None);
        }
        // Mark FD_CLOEXEC on all unclaimed inherited listen FDs per sd_listen_fds(3).
        for offset in 0..count {
            if let Some(fd) = SD_LISTEN_FDS_START.checked_add(offset)
                && !claimed.contains(&fd)
            {
                let _ = set_cloexec(fd);
            }
        }
        // Target FD must actually be valid and accept FD_CLOEXEC before we claim ownership.
        set_cloexec(raw_fd)?;
        claimed.insert(raw_fd);
        // SAFETY: `raw_fd` was passed to this exact PID via `LISTEN_PID`/`LISTEN_FDS` by the
        // service manager, verified open via `fcntl`, and recorded in `CLAIMED_LISTEN_FDS`
        // under lock so no second `OwnedFd` can ever be constructed for this slot.
        Ok(Some(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw_fd) },
        }))
    }

    /// Wrap an already-open session FD (transfers ownership).
    ///
    /// # Safety
    /// Caller must ensure `fd` is a valid, uniquely owned LUO session file descriptor.
    pub unsafe fn from_raw_fd(fd: RawFd) -> Self {
        // SAFETY: Caller upholds the `# Safety` contract of unique valid ownership of `fd`.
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
        // SAFETY: `self.fd` is an open LUO session descriptor and `args` matches
        // `struct liveupdate_session_get_name`.
        let rc = unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_GET_NAME as IoctlReq,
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
        // SAFETY: `self.fd` is an open LUO session descriptor and `args` matches
        // `struct liveupdate_session_preserve_fd`.
        let rc = unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_PRESERVE_FD as IoctlReq,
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
        // SAFETY: `self.fd` is an open LUO session descriptor and `args` matches
        // `struct liveupdate_session_retrieve_fd`.
        let rc = unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_RETRIEVE_FD as IoctlReq,
                &mut args as *mut RetrieveFdArgs,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if args.fd < 0 {
            return Err(io::Error::other("kernel returned invalid retrieved fd"));
        }
        // SAFETY: Kernel just allocated and returned a fresh, uniquely owned FD in `args.fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(args.fd) };
        set_cloexec(fd.as_raw_fd())?;
        Ok(fd)
    }

    pub fn finish(&self) -> io::Result<()> {
        let mut args = SessionFinishArgs {
            size: size_of::<SessionFinishArgs>() as u32,
            reserved: 0,
        };
        // SAFETY: `self.fd` is an open LUO session descriptor and `args` matches
        // `struct liveupdate_session_finish`.
        let rc = unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_FINISH as IoctlReq,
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
    // SAFETY: `cname` is a valid NUL-terminated C string and `SYS_MEMFD_CREATE` matches
    // the compile-time gated target architecture.
    let fd = unsafe { syscall(SYS_MEMFD_CREATE, cname.as_ptr(), MFD_CLOEXEC as usize) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `memfd_create` returned a newly allocated, uniquely owned file descriptor.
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

    // SAFETY: Standard POSIX `socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0)` call.
    let sock_raw = unsafe { socket(AF_UNIX as i32, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if sock_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `socket()` just returned a newly allocated, uniquely owned socket FD.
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

    loop {
        // SAFETY: All pointers in `msg` (`addr`, `iov`, `data`, optional `cbuf`) remain valid
        // for the full duration of `sendmsg`; `MSG_NOSIGNAL` prevents `SIGPIPE`.
        let sent = unsafe { sendmsg(sock.as_raw_fd(), &msg, MSG_NOSIGNAL) };
        if sent < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if sent as usize != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!(
                    "short sd_notify sendmsg: sent={sent} expected={}",
                    data.len()
                ),
            ));
        }
        return Ok(());
    }
}

/// Notify `systemd` (`Type=notify`) that the service finished startup (`READY=1`).
/// Returns `Ok(false)` if `NOTIFY_SOCKET` is unset.
pub fn sd_notify_ready() -> io::Result<bool> {
    let sock = match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => v,
        _ => return Ok(false),
    };
    sd_notify_to(&sock, "READY=1\n", None)?;
    Ok(true)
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
        fn dup2(oldfd: i32, newfd: i32) -> i32;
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
        // SAFETY: `listener` is an open Unix datagram socket and `msg` points to valid buffers.
        let n = unsafe { recvmsg(listener.as_raw_fd(), &mut msg, 0) };
        assert!(n > 0);
        assert_eq!(&payload[..n as usize], b"FDSTORE=1\nFDNAME=warm-cache\n");
        assert_eq!(cbuf.hdr.cmsg_level, SOL_SOCKET);
        assert_eq!(cbuf.hdr.cmsg_type, SCM_RIGHTS);
        assert!(cbuf.fd >= 0);

        // SAFETY: Kernel transferred ownership of a fresh duplicate FD in `cbuf.fd`.
        let mut rx = unsafe { File::from_raw_fd(cbuf.fd) };
        rx.seek(SeekFrom::Start(0)).unwrap();
        let mut got = Vec::new();
        rx.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"hello-scm-rights");

        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn reject_fdname_injection_and_non_ascii() {
        assert!(validate_fd_name("ok-name_1").is_ok());
        assert!(validate_fd_name("").is_err());
        assert!(validate_fd_name("bad\nFDSTORE=0").is_err());
        assert!(validate_fd_name("bad\rname").is_err());
        assert!(validate_fd_name("bad:colon").is_err());
        assert!(validate_fd_name("bad=equals").is_err());
        assert!(validate_fd_name("bad\0nul").is_err());
        assert!(validate_fd_name("bad\u{0080}utf8").is_err());
        assert!(validate_fd_name("café").is_err());
    }

    #[test]
    fn reject_relative_and_malformed_notify_sockets() {
        assert!(sd_notify_to("relative/notify.sock", "READY=1", None).is_err());
        assert!(sd_notify_to("/", "READY=1", None).is_err());
        assert!(sd_notify_to("@", "READY=1", None).is_err());
        assert!(sd_notify_to("/tmp/bad\0sock", "READY=1", None).is_err());
    }

    #[test]
    fn set_cloexec_marks_fd() {
        let f = create_memfd("cloexec-check").expect("memfd");
        set_cloexec(f.as_raw_fd()).expect("set_cloexec");
        // SAFETY: `f` is open and `F_GETFD` reads descriptor flags.
        let flags = unsafe { fcntl(f.as_raw_fd(), F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & FD_CLOEXEC, 0);
    }

    #[test]
    fn from_systemd_refuses_double_claim_same_fd() {
        // Place a fresh memfd at a high slot (>= SD_LISTEN_FDS_START) and simulate LISTEN_FDS.
        let mfd = create_memfd("double-claim-test").expect("memfd");
        let slot: RawFd = 42;
        // SAFETY: `dup2` duplicates `mfd` onto unused test descriptor `slot`.
        let rc = unsafe { dup2(mfd.as_raw_fd(), slot) };
        assert_eq!(rc, slot);

        let count = slot - SD_LISTEN_FDS_START + 1;
        let mut names = vec!["unused"; count as usize];
        names[(slot - SD_LISTEN_FDS_START) as usize] = "double-claim-slot";
        let names_str = names.join(":");

        // SAFETY: Single-threaded test setting LISTEN_* env vars for this exact PID.
        unsafe {
            std::env::set_var("LISTEN_PID", std::process::id().to_string());
            std::env::set_var("LISTEN_FDS", count.to_string());
            std::env::set_var("LISTEN_FDNAMES", &names_str);
        }

        let first = LuoSession::from_systemd("double-claim-slot").expect("first claim");
        assert!(first.is_some());
        assert_eq!(first.as_ref().unwrap().as_raw_fd(), slot);

        // Second claim (while held AND after drop) must return Ok(None) — never double-close!
        let second = LuoSession::from_systemd("double-claim-slot").expect("second claim");
        assert!(second.is_none());
        drop(first);
        let third = LuoSession::from_systemd("double-claim-slot").expect("third claim");
        assert!(third.is_none());

        // SAFETY: Clean up test env vars.
        unsafe {
            std::env::remove_var("LISTEN_PID");
            std::env::remove_var("LISTEN_FDS");
            std::env::remove_var("LISTEN_FDNAMES");
        }
    }
}
