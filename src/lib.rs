//! Pure-Rust, zero-dependency wrapper around Linux Live Update Orchestrator
//! (`/dev/liveupdate`, `include/uapi/linux/liveupdate.h`, Linux 7.4+) and
//! `sd_listen_fds` / `sd_notify` (`FDSTORE=1`, `BARRIER=1`) handoff.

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

pub mod luopack;
pub mod sha256;

use core::ptr::write_volatile;
use core::sync::atomic::{Ordering, compiler_fence};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{align_of, offset_of, size_of};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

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
const MFD_ALLOW_SEALING: u32 = 0x0002;
const MFD_NOEXEC_SEAL: u32 = 0x0008;
const SD_LISTEN_FDS_START: RawFd = 3;
const MAX_LISTEN_FDS: i32 = 4096;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;
const F_ADD_SEALS: i32 = 1033;
const F_GET_SEALS: i32 = 1034;
pub const F_SEAL_SEAL: i32 = 0x0001;
pub const F_SEAL_SHRINK: i32 = 0x0002;
pub const F_SEAL_GROW: i32 = 0x0004;
pub const F_SEAL_WRITE: i32 = 0x0008;
pub const F_SEAL_EXEC: i32 = 0x0020;
pub const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;
const PR_GET_DUMPABLE: i32 = 3;
const PR_SET_DUMPABLE: i32 = 4;
pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_RDWR: i32 = 2;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_NONBLOCK: i32 = 0o4000;
pub const O_CLOEXEC: i32 = 0o2000000;
pub const O_PATH: i32 = 0o10000000;
#[cfg(target_arch = "aarch64")]
pub const O_DIRECTORY: i32 = 0o40000;
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
pub const O_DIRECTORY: i32 = 0o200000;
#[cfg(target_arch = "aarch64")]
pub const O_NOFOLLOW: i32 = 0o100000;
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
pub const O_NOFOLLOW: i32 = 0o400000;
const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const MAP_SHARED: i32 = 0x01;
const MADV_SEQUENTIAL: i32 = 2;
const MADV_DONTDUMP: i32 = 16;
const SC_PAGESIZE: i32 = 30;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const AF_UNIX: u16 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_CLOEXEC: i32 = 0o2000000;
const MSG_NOSIGNAL: i32 = 0x4000;
const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;
const EINTR: i32 = 4;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;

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
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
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

// Compile-time ABI size, alignment, and field-offset assertions
// (independently cross-checked against kernel & libc headers via tests/abi_oracle.c).
const _: () = {
    assert!(size_of::<CreateSessionArgs>() == 72);
    assert!(align_of::<CreateSessionArgs>() == 4);
    assert!(offset_of!(CreateSessionArgs, size) == 0);
    assert!(offset_of!(CreateSessionArgs, fd) == 4);
    assert!(offset_of!(CreateSessionArgs, name) == 8);

    assert!(size_of::<RetrieveSessionArgs>() == 72);
    assert!(align_of::<RetrieveSessionArgs>() == 4);
    assert!(offset_of!(RetrieveSessionArgs, size) == 0);
    assert!(offset_of!(RetrieveSessionArgs, fd) == 4);
    assert!(offset_of!(RetrieveSessionArgs, name) == 8);

    assert!(size_of::<PreserveFdArgs>() == 16);
    assert!(align_of::<PreserveFdArgs>() == 8);
    assert!(offset_of!(PreserveFdArgs, size) == 0);
    assert!(offset_of!(PreserveFdArgs, fd) == 4);
    assert!(offset_of!(PreserveFdArgs, token) == 8);

    assert!(size_of::<RetrieveFdArgs>() == 16);
    assert!(align_of::<RetrieveFdArgs>() == 8);
    assert!(offset_of!(RetrieveFdArgs, size) == 0);
    assert!(offset_of!(RetrieveFdArgs, fd) == 4);
    assert!(offset_of!(RetrieveFdArgs, token) == 8);

    assert!(size_of::<SessionFinishArgs>() == 8);
    assert!(align_of::<SessionFinishArgs>() == 4);
    assert!(offset_of!(SessionFinishArgs, size) == 0);
    assert!(offset_of!(SessionFinishArgs, reserved) == 4);

    assert!(size_of::<SessionGetNameArgs>() == 72);
    assert!(align_of::<SessionGetNameArgs>() == 4);
    assert!(offset_of!(SessionGetNameArgs, size) == 0);
    assert!(offset_of!(SessionGetNameArgs, reserved) == 4);
    assert!(offset_of!(SessionGetNameArgs, name) == 8);

    assert!(size_of::<SockAddrUn>() == 110);
    assert!(offset_of!(SockAddrUn, sun_family) == 0);
    assert!(offset_of!(SockAddrUn, sun_path) == 2);

    assert!(size_of::<IoVec>() == 16);
    assert!(offset_of!(IoVec, iov_base) == 0);
    assert!(offset_of!(IoVec, iov_len) == 8);

    assert!(size_of::<MsgHdr>() == 56);
    assert!(offset_of!(MsgHdr, msg_name) == 0);
    assert!(offset_of!(MsgHdr, msg_namelen) == 8);
    assert!(offset_of!(MsgHdr, msg_iov) == 16);
    assert!(offset_of!(MsgHdr, msg_iovlen) == 24);
    assert!(offset_of!(MsgHdr, msg_control) == 32);
    assert!(offset_of!(MsgHdr, msg_controllen) == 40);
    assert!(offset_of!(MsgHdr, msg_flags) == 48);

    assert!(size_of::<CmsgHdr>() == 16);
    assert!(offset_of!(CmsgHdr, cmsg_len) == 0);
    assert!(offset_of!(CmsgHdr, cmsg_level) == 8);
    assert!(offset_of!(CmsgHdr, cmsg_type) == 12);

    assert!(size_of::<CmsgFdBuf>() == 24);
    assert!(align_of::<CmsgFdBuf>() == 8);
    assert!(offset_of!(CmsgFdBuf, hdr) == 0);
    assert!(offset_of!(CmsgFdBuf, fd) == 16);

    assert!(size_of::<PollFd>() == 8);
    assert!(offset_of!(PollFd, fd) == 0);
    assert!(offset_of!(PollFd, events) == 4);
    assert!(offset_of!(PollFd, revents) == 6);
};

unsafe extern "C" {
    fn ioctl(fd: i32, request: IoctlReq, ...) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> i32;
    fn syscall(num: isize, ...) -> isize;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn sendmsg(sockfd: i32, msg: *const MsgHdr, flags: i32) -> isize;
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    fn mmap(
        addr: *mut core::ffi::c_void,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut core::ffi::c_void;
    fn munmap(addr: *mut core::ffi::c_void, length: usize) -> i32;
    fn madvise(addr: *mut core::ffi::c_void, length: usize, advice: i32) -> i32;
    fn sysconf(name: i32) -> isize;
}

pub(crate) fn system_page_size() -> io::Result<u64> {
    static PAGE_SIZE: OnceLock<u64> = OnceLock::new();
    if let Some(&ps) = PAGE_SIZE.get() {
        return Ok(ps);
    }
    // SAFETY: `sysconf(_SC_PAGESIZE)` takes an integer enum and dereferences no pointers.
    let ps = unsafe { sysconf(SC_PAGESIZE) };
    if ps <= 0 || (ps as u64 & (ps as u64 - 1)) != 0 {
        return Err(io::Error::other(format!(
            "unexpected sysconf(_SC_PAGESIZE) value: {ps}"
        )));
    }
    let ps_u64 = ps as u64;
    let _ = PAGE_SIZE.set(ps_u64);
    Ok(ps_u64)
}

fn ensure_char_device(file: &File, path: &str) -> io::Result<()> {
    let ft = file.metadata()?.file_type();
    if !ft.is_char_device() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{path} is not a character device"),
        ));
    }
    Ok(())
}

/// Invoke a pointer-argument `ioctl` retrying on `EINTR`.
///
/// # Safety
/// Caller must ensure `fd` is an open descriptor supporting `request` and `arg` points to
/// a valid UAPI struct matching `request` for the duration of the syscall.
unsafe fn ioctl_retry<T>(fd: RawFd, request: usize, arg: *mut T) -> io::Result<()> {
    loop {
        // SAFETY: Upheld by caller's safety contract.
        let rc = unsafe { ioctl(fd, request as IoctlReq, arg) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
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

fn decode_session_name(raw: &[u8; LIVEUPDATE_SESSION_NAME_LENGTH]) -> io::Result<String> {
    let Some(nul) = raw.iter().position(|&b| b == 0) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned unterminated LUO session name",
        ));
    };
    if nul == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned empty LUO session name",
        ));
    }
    let s = std::str::from_utf8(&raw[..nul]).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned non-UTF-8 LUO session name",
        )
    })?;
    Ok(s.to_owned())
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
            .custom_flags(O_NOFOLLOW)
            .open("/dev/liveupdate")?;
        ensure_char_device(&file, "/dev/liveupdate")?;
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
        unsafe {
            ioctl_retry(
                self.file.as_raw_fd(),
                LIVEUPDATE_IOCTL_CREATE_SESSION,
                &mut args as *mut CreateSessionArgs,
            )?;
        }
        if args.fd < 0 {
            return Err(io::Error::other("kernel returned invalid session fd"));
        }
        // SAFETY: Kernel just allocated and returned a fresh, uniquely owned session FD in `args.fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(args.fd) };
        set_cloexec(fd.as_raw_fd())?;
        Ok(LuoSession { fd })
    }

    /// Create an outgoing LUO session with bounded backoff on `EEXIST`.
    ///
    /// Needed right after `FDSTOREREMOVE=1` + `BARRIER=1` under `systemd`:
    /// `service_fd_store_unlink_full()` closes removed FDs via `asynchronous_close()`
    /// on a detached `(sd-close)` thread, so `luo_session_release()` for a large
    /// preserved memfd can still be in flight briefly after `BARRIER=1` returns.
    pub fn create_session_with_retry(
        &self,
        name: &str,
        max_attempts: usize,
        delay: Duration,
    ) -> io::Result<LuoSession> {
        let attempts = max_attempts.max(1);
        for attempt in 0..attempts {
            match self.create_session(name) {
                Ok(sess) => return Ok(sess),
                Err(e) if e.raw_os_error() == Some(EEXIST) && attempt + 1 < attempts => {
                    std::thread::sleep(delay);
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("attempts >= 1 always returns in loop")
    }

    pub fn retrieve_session(&self, name: &str) -> io::Result<LuoSession> {
        let mut args = RetrieveSessionArgs {
            size: size_of::<RetrieveSessionArgs>() as u32,
            fd: -1,
            name: encode_session_name(name)?,
        };
        // SAFETY: `self.file` is an open `/dev/liveupdate` descriptor and `args` matches
        // `struct liveupdate_ioctl_retrieve_session` in `include/uapi/linux/liveupdate.h`.
        unsafe {
            ioctl_retry(
                self.file.as_raw_fd(),
                LIVEUPDATE_IOCTL_RETRIEVE_SESSION,
                &mut args as *mut RetrieveSessionArgs,
            )?;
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
#[derive(Debug)]
pub struct LuoSession {
    fd: OwnedFd,
}

impl LuoSession {
    /// Wrap an already-owned LUO session `OwnedFd` (safe constructor).
    pub fn from_owned_fd(fd: OwnedFd) -> io::Result<Self> {
        set_cloexec(fd.as_raw_fd())?;
        Ok(Self { fd })
    }

    /// Adopt a LUO session handed over by a service manager via `sd_listen_fds`
    /// (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`).
    ///
    /// Enforces single-claim ownership per inherited FD slot within `luo-rs`, scans
    /// past already-claimed slots if duplicate `FDNAME` entries exist, bounds
    /// `LISTEN_FDS <= 4096`, and sets `FD_CLOEXEC` on unclaimed inherited slots.
    ///
    /// Returns `Ok(None)` if no matching unclaimed listen FD is present.
    ///
    /// # Safety
    /// Because `LISTEN_PID`/`LISTEN_FDS` describe raw inherited file descriptors
    /// outside Rust's type system, the caller MUST guarantee at process startup that:
    /// 1. No other crate or code in this process claims, closes, or reuses any
    ///    descriptor in `3..3+LISTEN_FDS`.
    /// 2. The environment (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`) accurately
    ///    reflects descriptors actually inherited from the service manager.
    ///
    /// Prefer [`LuoSession::from_owned_fd`] when using a dedicated activation crate.
    pub unsafe fn from_systemd(fd_name: &str) -> io::Result<Option<Self>> {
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
        if count > MAX_LISTEN_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("LISTEN_FDS={count} exceeds safety cap ({MAX_LISTEN_FDS})"),
            ));
        }
        let names_str = std::env::var("LISTEN_FDNAMES").unwrap_or_default();

        let mut claimed = claimed_listen_fds()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());

        // Mark FD_CLOEXEC on all unclaimed inherited listen FDs per sd_listen_fds(3).
        for offset in 0..count {
            if let Some(fd) = SD_LISTEN_FDS_START.checked_add(offset)
                && !claimed.contains(&fd)
            {
                let _ = set_cloexec(fd);
            }
        }

        let Some(raw_fd) = find_systemd_fd_matching(count, &names_str, fd_name, &claimed) else {
            return Ok(None);
        };

        // Target FD must be open and accept FD_CLOEXEC before we take ownership.
        set_cloexec(raw_fd)?;
        claimed.insert(raw_fd);
        // SAFETY: Caller upheld the `# Safety` contract of exclusive inherited FD ownership,
        // `raw_fd` was verified open via `fcntl`, and `CLAIMED_LISTEN_FDS` prevents any
        // second claim within `luo-rs`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        Ok(Some(Self { fd }))
    }

    /// Wrap an already-open session FD (transfers ownership).
    ///
    /// # Safety
    /// Caller must ensure `fd` is a valid, uniquely owned LUO session file descriptor.
    pub unsafe fn from_raw_fd(fd: RawFd) -> Self {
        // SAFETY: Caller upholds the `# Safety` contract of unique valid ownership of `fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Self { fd }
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
        unsafe {
            ioctl_retry(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_GET_NAME,
                &mut args as *mut SessionGetNameArgs,
            )?;
        }
        decode_session_name(&args.name)
    }

    pub fn preserve_fd<F: AsRawFd>(&self, target: &F, token: u64) -> io::Result<()> {
        let mut args = PreserveFdArgs {
            size: size_of::<PreserveFdArgs>() as u32,
            fd: target.as_raw_fd(),
            token,
        };
        // SAFETY: `self.fd` is an open LUO session descriptor and `args` matches
        // `struct liveupdate_session_preserve_fd`.
        unsafe {
            ioctl_retry(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_PRESERVE_FD,
                &mut args as *mut PreserveFdArgs,
            )?;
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
        unsafe {
            ioctl_retry(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_RETRIEVE_FD,
                &mut args as *mut RetrieveFdArgs,
            )?;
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
        unsafe {
            ioctl_retry(
                self.fd.as_raw_fd(),
                LIVEUPDATE_SESSION_FINISH,
                &mut args as *mut SessionFinishArgs,
            )?;
        }
        Ok(())
    }
}

/// Disable core dumps and non-privileged `ptrace` attachment for the calling process
/// via `prctl(PR_SET_DUMPABLE, 0)`.
pub fn set_non_dumpable() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` takes only integer arguments.
    let rc = unsafe { prctl(PR_SET_DUMPABLE, 0usize, 0usize, 0usize, 0usize) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Query current process dumpability via `prctl(PR_GET_DUMPABLE)`.
pub fn get_dumpable() -> io::Result<i32> {
    // SAFETY: `prctl(PR_GET_DUMPABLE)` takes no pointers and returns dumpability flag.
    let rc = unsafe { prctl(PR_GET_DUMPABLE, 0usize, 0usize, 0usize, 0usize) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

/// Match a Linux kernel cmdline parameter name against a canonical underscore name
/// using Linux `parameq()` semantics (`init/main.c` / `kernel/params.c`), where `-`
/// and `_` are equivalent in parameter keys.
fn param_key_eq(key: &str, canonical: &str) -> bool {
    key.len() == canonical.len()
        && key
            .bytes()
            .zip(canonical.bytes())
            .all(|(a, b)| (if a == b'-' { b'_' } else { a }) == b)
}

/// Return `true` iff `val` is an explicit falsy boolean literal accepted by Linux
/// `kstrtobool()` (`0`, `n`, `no`, `f`, `false`, `off`, case-insensitive, with optional
/// surrounding double quotes stripped).
fn is_explicit_kernel_false(val: &str) -> bool {
    let v = val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(val);
    v.eq_ignore_ascii_case("0")
        || v.eq_ignore_ascii_case("n")
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("f")
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("off")
}

/// Parse a Linux `/proc/cmdline` string and return `true` iff the kernel command line
/// enables `init_on_free=1` (or hyphen-normalized `init-on-free=1` per Linux `parameq`)
/// as an exact kernel parameter token before any `--` separator, honoring Linux
/// `early_param` left-to-right override order, quoted values, and the `page_poison`
/// precedence rule (`mm/mm_init.c`: `CONFIG_PAGE_POISONING=y` disables `init_on_free`
/// whenever `page_poison` is enabled). Fails closed on substring spoofs, non-`1`
/// values, or any non-false `page_poison` / `page-poison` parameter.
pub fn cmdline_has_init_on_free(cmdline: &str) -> bool {
    let mut enabled = false;
    let mut page_poison = false;
    let bytes = cmdline.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut in_quotes = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                in_quotes = !in_quotes;
            } else if b.is_ascii_whitespace() && !in_quotes {
                break;
            }
            i += 1;
        }
        let token = &cmdline[start..i];
        if token == "--" {
            break;
        }
        let unquoted = token
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(token);
        if let Some((key, val)) = unquoted.split_once('=') {
            if param_key_eq(key, "init_on_free") {
                enabled = token == unquoted && val == "1";
            } else if param_key_eq(key, "page_poison") && !is_explicit_kernel_false(val) {
                page_poison = true;
            }
        }
    }
    enabled && !page_poison
}

/// Return `true` iff the running Linux kernel was booted with the exact kernel
/// parameter `init_on_free=1` in `/proc/cmdline` (Linux `mm/mm_init.c` `early_param`,
/// which zeroes freed pages in `mm/page_alloc.c` and is not exported under
/// `/sys/kernel/mm`). Fails closed (`false`) if `/proc/cmdline` cannot be read.
pub fn kernel_init_on_free_enabled() -> bool {
    let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") else {
        return false;
    };
    cmdline_has_init_on_free(&cmdline)
}

/// Overwrite every byte of `buf` with zeros using volatile writes and a `SeqCst`
/// compiler fence so dead-store elimination cannot elide wiping before hole-punching.
fn zeroize_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: `slot` is a valid, uniquely borrowed mutable byte inside `buf`.
        unsafe { write_volatile(slot, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Deallocate backing pages in `[offset, offset + len)` of an unsealed file/memfd while
/// preserving its logical file size (`fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`).
pub fn punch_hole<F: AsRawFd>(file: &F, offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let off = i64::try_from(offset)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch_hole offset > i64::MAX"))?;
    let length = i64::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch_hole len > i64::MAX"))?;
    loop {
        // SAFETY: `file` is a valid open descriptor and `off`/`length` are non-negative `i64`.
        let rc = unsafe {
            fallocate(
                file.as_raw_fd(),
                FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                off,
                length,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

/// Zero and deallocate an unsealed `memfd` in place: overwrite every byte with zeros
/// via `write_volatile` under `MADV_DONTDUMP`, then deallocate every backing page with
/// `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`.
pub fn shred_memfd(file: &File) -> io::Result<()> {
    const WINDOW: usize = 4 * 1024 * 1024;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(());
    }
    let mut off = 0u64;
    while off < len {
        let n = ((len - off) as usize).min(WINDOW);
        // SAFETY: Caller exclusively owns this unsealed memfd and `off` is 4 MiB page-aligned.
        let mut map = unsafe { MappedMemfd::map(file, off, n, true) }?;
        map.madvise_dontdump()?;
        if let Some(slice) = map.as_mut_slice() {
            zeroize_bytes(slice);
        }
        drop(map);
        off += n as u64;
    }
    let page_size = system_page_size()?;
    let punch_len = len
        .checked_add(page_size - 1)
        .map(|v| v & !(page_size - 1))
        .unwrap_or(len);
    punch_hole(file, 0, punch_len)
}

/// Create an anonymous Linux `memfd` backed by RAM (`MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL`,
/// cleanly falling back to `MFD_CLOEXEC | MFD_ALLOW_SEALING` on kernels without `MFD_NOEXEC_SEAL`).
pub fn create_memfd(name: &str) -> io::Result<File> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in memfd name"))?;
    let primary_flags = (MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL) as usize;
    // SAFETY: `cname` is a valid NUL-terminated C string and `SYS_MEMFD_CREATE` matches
    // the compile-time gated target architecture.
    let mut fd = unsafe { syscall(SYS_MEMFD_CREATE, cname.as_ptr(), primary_flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINVAL) {
            let fallback_flags = (MFD_CLOEXEC | MFD_ALLOW_SEALING) as usize;
            // SAFETY: Same valid `cname` and target-gated `SYS_MEMFD_CREATE`.
            fd = unsafe { syscall(SYS_MEMFD_CREATE, cname.as_ptr(), fallback_flags) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            return Err(err);
        }
    }
    // SAFETY: `memfd_create` returned a newly allocated, uniquely owned file descriptor.
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

/// Apply `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL` to a sealable `memfd`
/// so its size and contents are immutable (all four seals are in `MEMFD_LUO_ALL_SEALS`
/// and preserved across kexec by `mm/memfd_luo.c`). Must be called with no active writable
/// `MAP_SHARED` mappings and before `LIVEUPDATE_SESSION_PRESERVE_FD`.
pub fn seal_memfd_immutable<F: AsRawFd>(file: &F) -> io::Result<()> {
    let seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
    // SAFETY: `F_ADD_SEALS` validates the descriptor and integer seal bitmask in the kernel.
    let rc = unsafe { fcntl(file.as_raw_fd(), F_ADD_SEALS, seals) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read the active seal bitmask on a `memfd` via `F_GET_SEALS`.
pub fn get_memfd_seals<F: AsRawFd>(file: &F) -> io::Result<i32> {
    // SAFETY: `F_GET_SEALS` reads the descriptor's seal mask without dereferencing pointers.
    let rc = unsafe { fcntl(file.as_raw_fd(), F_GET_SEALS) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

/// RAII zero-copy `MAP_SHARED` window over a `memfd` region. Guarantees `munmap` on drop.
pub struct MappedMemfd {
    ptr: *mut u8,
    len: usize,
    writable: bool,
}

impl MappedMemfd {
    /// Map `[offset, offset + len)` of `file` via `MAP_SHARED`.
    /// `offset` must be aligned to `sysconf(_SC_PAGESIZE)`; `len` must be in `1..=isize::MAX`.
    ///
    /// # Safety
    /// Creating `&[u8]` or `&mut [u8]` over a `MAP_SHARED` mapping is sound only if:
    /// 1. `offset + len` does not exceed the file's backing size for the mapping's entire
    ///    lifetime (truncating or mapping past EOF triggers `SIGBUS` on access).
    /// 2. No other mapping, file descriptor write, or external process mutates the mapped
    ///    byte range while any returned `&[u8]` or `&mut [u8]` is live, and no second
    ///    `MappedMemfd` overlaps `[offset, offset + len)` when `writable` is true.
    ///
    /// Prefer [`MappedMemfd::map_sealed_readonly`] for read-only access to sealed `memfd`s.
    pub unsafe fn map<F: AsRawFd>(
        file: &F,
        offset: u64,
        len: usize,
        writable: bool,
    ) -> io::Result<Self> {
        let page_size = system_page_size()?;
        if len == 0
            || len > isize::MAX as usize
            || (offset & (page_size - 1)) != 0
            || offset.checked_add(len as u64).is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mmap window must have len in 1..=isize::MAX, system-page-aligned offset, and no u64 overflow",
            ));
        }
        let off = i64::try_from(offset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "mmap offset overflows i64")
        })?;
        let prot = if writable {
            PROT_READ | PROT_WRITE
        } else {
            PROT_READ
        };
        // SAFETY: `file` is a valid open descriptor, `offset` is page-aligned, and `len > 0`.
        let ptr = unsafe {
            mmap(
                core::ptr::null_mut(),
                len,
                prot,
                MAP_SHARED,
                file.as_raw_fd(),
                off,
            )
        };
        if ptr == usize::MAX as *mut core::ffi::c_void {
            return Err(io::Error::last_os_error());
        }
        // Advisory hint for sequential scan; ignore failure.
        // SAFETY: `[ptr, ptr + len)` is a live mapping we just created.
        let _ = unsafe { madvise(ptr, len, MADV_SEQUENTIAL) };
        Ok(Self {
            ptr: ptr.cast::<u8>(),
            len,
            writable,
        })
    }

    /// Safely map `[offset, offset + len)` read-only from a `memfd` sealed against both
    /// writes and truncation (`F_SEAL_WRITE | F_SEAL_SHRINK`).
    ///
    /// Because the kernel guarantees no process can write or shrink the `memfd` once both
    /// seals are active, and this constructor verifies `offset + len <= file_len`, the
    /// returned immutable slice cannot observe concurrent mutation or `SIGBUS` truncation.
    pub fn map_sealed_readonly(file: &File, offset: u64, len: usize) -> io::Result<Self> {
        let seals = get_memfd_seals(file)?;
        let required = F_SEAL_WRITE | F_SEAL_SHRINK;
        if (seals & required) != required {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "memfd must hold F_SEAL_WRITE | F_SEAL_SHRINK for safe read-only mmap",
            ));
        }
        let end = offset.checked_add(len as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "mmap range overflows u64")
        })?;
        let file_len = file.metadata()?.len();
        if end > file_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mmap range {offset}..{end} exceeds file length {file_len}"),
            ));
        }
        // SAFETY: `F_SEAL_WRITE | F_SEAL_SHRINK` guarantees immutability and non-truncation
        // across all processes, and `offset + len <= file_len` prevents `SIGBUS` past EOF.
        unsafe { Self::map(file, offset, len, false) }
    }

    /// Exclude this mapping from process core dumps via `madvise(MADV_DONTDUMP)`.
    pub fn madvise_dontdump(&self) -> io::Result<()> {
        // SAFETY: `[self.ptr, self.ptr + self.len)` is a live page-aligned mapping owned by `self`.
        let rc = unsafe {
            madvise(
                self.ptr.cast::<core::ffi::c_void>(),
                self.len,
                MADV_DONTDUMP,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Borrow the mapped region as an immutable byte slice.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `[self.ptr, self.ptr + self.len)` is a live `MAP_SHARED` mapping owned by `self`.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// Borrow the mapped region as a mutable byte slice (`None` if mapped read-only).
    pub fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
        if !self.writable {
            return None;
        }
        // SAFETY: `self.writable` is true (`PROT_READ | PROT_WRITE`) and `&mut self` grants unique access.
        Some(unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) })
    }
}

impl Drop for MappedMemfd {
    fn drop(&mut self) {
        // SAFETY: `[self.ptr, self.ptr + self.len)` was returned by `mmap` and has not been unmapped.
        let _ = unsafe { munmap(self.ptr.cast::<core::ffi::c_void>(), self.len) };
    }
}

fn find_systemd_fd_matching(
    count: i32,
    fdnames: &str,
    wanted: &str,
    skip: &BTreeSet<RawFd>,
) -> Option<RawFd> {
    if count <= 0 || wanted.is_empty() {
        return None;
    }
    for (idx, name) in fdnames.split(':').take(count as usize).enumerate() {
        if name == wanted {
            let offset = i32::try_from(idx).ok()?;
            let fd = SD_LISTEN_FDS_START.checked_add(offset)?;
            if !skip.contains(&fd) {
                return Some(fd);
            }
        }
    }
    None
}

pub fn find_systemd_fd(count: i32, fdnames: &str, wanted: &str) -> Option<RawFd> {
    find_systemd_fd_matching(count, fdnames, wanted, &BTreeSet::new())
}

/// Send a `sd_notify` message (optionally attaching one FD via `SCM_RIGHTS`) to
/// `socket_path` (supports both filesystem paths and `@abstract` sockets).
pub fn sd_notify_to(socket_path: &str, payload: &str, attach_fd: Option<RawFd>) -> io::Result<()> {
    let raw_bytes = socket_path.as_bytes();
    let is_abstract = raw_bytes.first() == Some(&b'@');
    let is_path = raw_bytes.first() == Some(&b'/');
    let too_long = if is_abstract {
        // Abstract sockets use leading NUL + up to 107 name bytes (no trailing NUL).
        raw_bytes.len() > 108
    } else {
        // Filesystem paths require a trailing NUL within 108-byte `sun_path`.
        raw_bytes.len() >= 108
    };
    if raw_bytes.len() < 2 || too_long || raw_bytes.contains(&0) || (!is_abstract && !is_path) {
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

    let data = payload.as_bytes();
    let mut iov = IoVec {
        // `sendmsg` only reads from `iov_base`; POSIX defines `iov_base` as `void *`.
        iov_base: data.as_ptr().cast_mut(),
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

/// Synchronize with the `NOTIFY_SOCKET` receiver using the `sd_notify_barrier(3)`
/// protocol: sends `BARRIER=1\n` with the write end of a fresh pipe via `SCM_RIGHTS`,
/// drops the local write end, and waits for EOF (`POLLHUP`) on the read end so all
/// previously queued `FDSTORE=1` / `FDSTOREREMOVE=1` datagrams have been processed.
pub fn sd_notify_barrier_to(socket_path: &str, timeout: Duration) -> io::Result<()> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element `i32` array for `pipe2`.
    if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` returned two fresh, uniquely owned pipe descriptors.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `pipe2` returned two fresh, uniquely owned pipe descriptors.
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    sd_notify_to(socket_path, "BARRIER=1", Some(write_fd.as_raw_fd()))?;
    drop(write_fd);

    let deadline = Instant::now() + timeout;
    let mut pfd = PollFd {
        fd: read_fd.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    };
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "sd_notify BARRIER=1 timed out waiting for service manager",
            ));
        }
        let rem_ms = deadline
            .duration_since(now)
            .as_millis()
            .clamp(1, i32::MAX as u128) as i32;
        // SAFETY: `pfd` is a valid 1-element `PollFd` slice for `poll`.
        let rc = unsafe { poll(&mut pfd, 1, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            continue;
        }
        if (pfd.revents & (POLLHUP | POLLIN)) != 0 {
            return Ok(());
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) != 0 {
            return Err(io::Error::other(format!(
                "sd_notify barrier poll error revents=0x{:x}",
                pfd.revents
            )));
        }
    }
}

/// Wait for `NOTIFY_SOCKET` peer to process all prior notifications (`BARRIER=1`).
/// Returns `Ok(false)` if `NOTIFY_SOCKET` is unset.
pub fn sd_notify_barrier(timeout: Duration) -> io::Result<bool> {
    let sock = match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => v,
        _ => return Ok(false),
    };
    sd_notify_barrier_to(&sock, timeout)?;
    Ok(true)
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

fn sd_notify_ready_with_status_to(sock: &str, status: &str) -> io::Result<()> {
    if status.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sd_notify STATUS must not contain NUL, LF, or CR",
        ));
    }
    let payload = format!("READY=1\nSTATUS={status}\n");
    sd_notify_to(sock, &payload, None)
}

/// Notify `systemd` (`Type=notify`) with `READY=1` and a human-readable `STATUS=` line
/// (visible in `systemctl status`). Rejects NUL/newline/carriage-return to prevent
/// notification field injection. Returns `Ok(false)` if `NOTIFY_SOCKET` is unset.
pub fn sd_notify_ready_with_status(status: &str) -> io::Result<bool> {
    if status.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sd_notify STATUS must not contain NUL, LF, or CR",
        ));
    }
    let sock = match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => v,
        _ => return Ok(false),
    };
    sd_notify_ready_with_status_to(&sock, status)?;
    Ok(true)
}

fn sd_notify_fdstore_file_to<F: AsFd>(sock: &str, fd_name: &str, file: &F) -> io::Result<()> {
    validate_fd_name(fd_name)?;
    let payload = format!("FDSTORE=1\nFDNAME={fd_name}\n");
    sd_notify_to(sock, &payload, Some(file.as_fd().as_raw_fd()))
}

/// Push any file descriptor (for example a sealed `memfd` under systemd 262 Mode 1
/// `FileDescriptorStorePreserve=yes` without `LUOSession=`) into `systemd`'s File
/// Descriptor Store via `NOTIFY_SOCKET`. Returns `Ok(false)` if `NOTIFY_SOCKET` is unset.
pub fn sd_notify_fdstore_file<F: AsFd>(fd_name: &str, file: &F) -> io::Result<bool> {
    validate_fd_name(fd_name)?;
    let sock = match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => v,
        _ => return Ok(false),
    };
    sd_notify_fdstore_file_to(&sock, fd_name, file)?;
    Ok(true)
}

fn sd_fdstore_max_from(notify_socket: Option<&str>, fdstore: Option<&str>) -> Option<u32> {
    let sock = notify_socket?;
    if sock.is_empty() {
        return None;
    }
    let cap = fdstore?.parse::<u32>().ok()?;
    (cap > 0).then_some(cap)
}

/// Return the service manager's advertised `FileDescriptorStoreMax=` capacity from
/// `$FDSTORE` (systemd >= 254, see `systemd.exec(5)`) when `$NOTIFY_SOCKET` is also set.
pub fn sd_fdstore_max() -> Option<u32> {
    let sock = std::env::var("NOTIFY_SOCKET").ok();
    let fdstore = std::env::var("FDSTORE").ok();
    sd_fdstore_max_from(sock.as_deref(), fdstore.as_deref())
}

/// Returns `true` only when `$NOTIFY_SOCKET` is set AND `$FDSTORE` advertises a non-zero
/// `FileDescriptorStoreMax=` capacity.
pub fn sd_fdstore_enabled() -> bool {
    sd_fdstore_max().is_some()
}

/// Push a fresh outgoing LUO session FD into `systemd`'s File Descriptor Store
/// via `NOTIFY_SOCKET` (`FDSTORE=1`, `FDNAME=<fd_name>`). Returns `Ok(false)` if
/// `NOTIFY_SOCKET` is unset.
///
/// Note: successful return means the datagram was queued on `NOTIFY_SOCKET`; call
/// [`sd_notify_barrier`] to synchronize until PID 1 processes the message.
pub fn sd_notify_fdstore(fd_name: &str, session: &LuoSession) -> io::Result<bool> {
    sd_notify_fdstore_file(fd_name, &session.fd)
}

/// Ask `systemd` to remove an old session FD by name from its FD store.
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

    fn recv_one_scm_fd(listener_fd: RawFd) -> (isize, Vec<u8>, i32, i32, OwnedFd) {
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
        // SAFETY: `listener_fd` is an open Unix datagram socket and `msg` points to valid buffers.
        let n = unsafe { recvmsg(listener_fd, &mut msg, 0) };
        assert!(n > 0);
        assert!(cbuf.fd >= 0);
        // SAFETY: Kernel transferred ownership of a fresh duplicate FD in `cbuf.fd`.
        let rx = unsafe { OwnedFd::from_raw_fd(cbuf.fd) };
        (
            n,
            payload[..n as usize].to_vec(),
            cbuf.hdr.cmsg_level,
            cbuf.hdr.cmsg_type,
            rx,
        )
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
    fn systemd_fdnames_lookup_and_skip_claimed() {
        assert_eq!(find_systemd_fd(2, "sock:warm-cache", "warm-cache"), Some(4));
        assert_eq!(find_systemd_fd(1, "warm-cache:other", "other"), None);
        assert_eq!(find_systemd_fd(3, "a:b:c", "a"), Some(3));
        assert_eq!(find_systemd_fd(0, "a", "a"), None);

        let mut claimed = BTreeSet::new();
        claimed.insert(3);
        assert_eq!(
            find_systemd_fd_matching(3, "dup:other:dup", "dup", &claimed),
            Some(5)
        );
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

        let (n, payload, cmsg_level, cmsg_type, rx_fd) = recv_one_scm_fd(listener.as_raw_fd());
        assert!(n > 0);
        assert_eq!(payload, b"FDSTORE=1\nFDNAME=warm-cache\n");
        assert_eq!(cmsg_level, SOL_SOCKET);
        assert_eq!(cmsg_type, SCM_RIGHTS);
        assert!(rx_fd.as_raw_fd() >= 0);
        let mut rx = File::from(rx_fd);
        rx.seek(SeekFrom::Start(0)).unwrap();
        let mut got = Vec::new();
        rx.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"hello-scm-rights");

        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sd_notify_barrier_waits_for_peer_close_and_times_out_if_held() {
        use std::os::unix::net::UnixDatagram;

        let sock_path = format!(
            "/tmp/luo-rs-barrier-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixDatagram::bind(&sock_path).expect("bind unix dgram");

        // 1. Peer closes received barrier pipe -> barrier returns Ok(()).
        let peer_sock = listener.try_clone().unwrap();
        let handle = std::thread::spawn(move || {
            let (_, payload, cmsg_level, cmsg_type, pipe_write_end) =
                recv_one_scm_fd(peer_sock.as_raw_fd());
            assert_eq!(cmsg_level, SOL_SOCKET);
            assert_eq!(cmsg_type, SCM_RIGHTS);
            assert_eq!(payload, b"BARRIER=1");
            drop(pipe_write_end);
        });
        sd_notify_barrier_to(&sock_path, Duration::from_secs(2)).expect("barrier must pass");
        handle.join().unwrap();

        // 2. Peer holds barrier pipe open -> barrier must fail with TimedOut.
        let (tx, rx) = std::sync::mpsc::channel();
        let peer_sock2 = listener.try_clone().unwrap();
        let handle2 = std::thread::spawn(move || {
            let (_, payload, cmsg_level, cmsg_type, held_write_end) =
                recv_one_scm_fd(peer_sock2.as_raw_fd());
            assert_eq!(cmsg_level, SOL_SOCKET);
            assert_eq!(cmsg_type, SCM_RIGHTS);
            assert_eq!(payload, b"BARRIER=1");
            let _ = rx.recv();
            drop(held_write_end);
        });
        let err = sd_notify_barrier_to(&sock_path, Duration::from_millis(80))
            .expect_err("held barrier must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let _ = tx.send(());
        handle2.join().unwrap();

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
        assert!(sd_notify_to(&format!("/{}", "a".repeat(107)), "READY=1", None).is_err());
        assert!(sd_notify_to(&format!("@{}", "a".repeat(108)), "READY=1", None).is_err());
    }

    #[test]
    fn set_cloexec_transitions_cleared_fd_to_cloexec() {
        let f = create_memfd("cloexec-check").expect("memfd");
        // create_memfd sets MFD_CLOEXEC; explicitly clear FD_CLOEXEC first so the test
        // is non-vacuous and would fail if set_cloexec() were a no-op.
        // SAFETY: `f` is a valid open descriptor owned exclusively by this test.
        let rc = unsafe { fcntl(f.as_raw_fd(), F_SETFD, 0) };
        assert_eq!(rc, 0);
        // SAFETY: `f` is open and `F_GETFD` reads descriptor flags.
        let before = unsafe { fcntl(f.as_raw_fd(), F_GETFD) };
        assert_eq!(before & FD_CLOEXEC, 0);

        set_cloexec(f.as_raw_fd()).expect("set_cloexec");

        // SAFETY: `f` is open and `F_GETFD` reads descriptor flags.
        let after = unsafe { fcntl(f.as_raw_fd(), F_GETFD) };
        assert!(after >= 0);
        assert_ne!(after & FD_CLOEXEC, 0);
    }

    #[test]
    fn sealed_memfd_blocks_writes_truncation_and_further_seals() {
        use std::io::Write;
        let mut f = create_memfd("seal-immutable-test").expect("memfd");
        f.set_len(8192).expect("set_len");
        // Unsealed memfd must be rejected by safe `map_sealed_readonly`.
        assert_eq!(
            MappedMemfd::map_sealed_readonly(&f, 0, 8192)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        {
            // SAFETY: Freshly created unshared memfd, sized to 8192 bytes, sole live mapping.
            let mut map = unsafe { MappedMemfd::map(&f, 0, 8192, true) }.expect("rw map");
            map.as_mut_slice().unwrap().fill(0x5a);
        }
        // Partial seal (F_SEAL_WRITE without F_SEAL_SHRINK) must still be rejected.
        // SAFETY: `f` is a valid sealable memfd owned exclusively by this test.
        let seal_rc = unsafe { fcntl(f.as_raw_fd(), F_ADD_SEALS, F_SEAL_WRITE) };
        assert_eq!(seal_rc, 0);
        assert_eq!(
            MappedMemfd::map_sealed_readonly(&f, 0, 8192)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        seal_memfd_immutable(&f).expect("seal_memfd_immutable");
        let seals = get_memfd_seals(&f).expect("get_memfd_seals");
        let required = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
        // Mask rather than `==` so `MFD_NOEXEC_SEAL` / `vm.memfd_noexec >= 1` (`F_SEAL_EXEC`) also passes.
        assert_eq!(seals & required, required);
        assert_eq!(seals & !(required | F_SEAL_EXEC), 0);
        // Any mutation (write, shrink, grow, writable mmap, extra seal) must fail with EPERM.
        assert_eq!(
            f.write_all(b"tamper").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            f.set_len(4096).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            f.set_len(16384).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        // SAFETY: Testing that the kernel rejects writable mmap on a write-sealed memfd.
        let rw_err = unsafe { MappedMemfd::map(&f, 0, 8192, true) }
            .err()
            .unwrap();
        assert_eq!(rw_err.kind(), io::ErrorKind::PermissionDenied);
        // Mapping past EOF must be rejected before mmap to prevent SIGBUS.
        assert_eq!(
            MappedMemfd::map_sealed_readonly(&f, 0, 12288)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        // Safe read-only zero-copy mmap succeeds and reads exact preserved bytes.
        let ro = MappedMemfd::map_sealed_readonly(&f, 0, 8192).expect("safe ro map");
        assert!(ro.as_slice().iter().all(|&b| b == 0x5a));
    }

    #[test]
    fn mapped_memfd_rejects_zero_oversize_and_unaligned_offsets() {
        let f = create_memfd("mmap-bounds-test").expect("memfd");
        f.set_len(8192).expect("set_len");
        // SAFETY: Each call triggers upfront bounds validation and never calls mmap.
        let e0 = unsafe { MappedMemfd::map(&f, 0, 0, false) }.err().unwrap();
        assert_eq!(e0.kind(), io::ErrorKind::InvalidInput);
        // SAFETY: Upfront len > isize::MAX rejection before mmap.
        let e1 = unsafe { MappedMemfd::map(&f, 0, (isize::MAX as usize) + 1, false) }
            .err()
            .unwrap();
        assert_eq!(e1.kind(), io::ErrorKind::InvalidInput);
        // SAFETY: Upfront unaligned offset rejection before mmap.
        let e2 = unsafe { MappedMemfd::map(&f, 1, 4096, false) }
            .err()
            .unwrap();
        assert_eq!(e2.kind(), io::ErrorKind::InvalidInput);
        // SAFETY: Upfront offset + len overflow rejection before mmap.
        let e3 = unsafe { MappedMemfd::map(&f, u64::MAX - 4095, 8192, false) }
            .err()
            .unwrap();
        assert_eq!(e3.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn ensure_char_device_rejects_regular_and_memfd_files() {
        let f = create_memfd("not-a-chrdev").expect("memfd");
        assert_eq!(
            ensure_char_device(&f, "/dev/liveupdate")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn o_nofollow_rejects_symlink() {
        use std::os::unix::fs::symlink;
        let base = format!(
            "/tmp/luo-rs-nofollow-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let target = format!("{base}.target");
        let link = format!("{base}.link");
        std::fs::write(&target, b"x").expect("write target");
        symlink(&target, &link).expect("symlink");
        let err = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&link)
            .expect_err("O_NOFOLLOW must reject symlink");
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
        assert_eq!(err.raw_os_error(), Some(40)); // ELOOP
    }

    #[test]
    fn sd_notify_ready_with_status_rejects_injection_and_delivers_status() {
        assert_eq!(
            sd_notify_ready_with_status("ok\nFDSTORE=1")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            sd_notify_ready_with_status("ok\rSTATUS=bad")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            sd_notify_ready_with_status("ok\0bad").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let sock_path = format!(
            "/tmp/luo-rs-status-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let _ = std::fs::remove_file(&sock_path);
        let listener = std::os::unix::net::UnixDatagram::bind(&sock_path).expect("bind");
        let status = "LUO warm-restored 64MiB";
        sd_notify_ready_with_status_to(&sock_path, status).expect("send status");
        let mut buf = [0u8; 128];
        let n = listener.recv(&mut buf).expect("recv");
        assert_eq!(&buf[..n], format!("READY=1\nSTATUS={status}\n").as_bytes());

        // Exercise sd_notify_fdstore_file_to with an owned sealed memfd (AsFd I/O safety).
        let memfd = create_memfd("fdstore-file-test").expect("memfd");
        sd_notify_fdstore_file_to(&sock_path, "warm-memfd", &memfd).expect("send fdstore file");
        let n2 = listener.recv(&mut buf).expect("recv fdstore");
        let _ = std::fs::remove_file(&sock_path);
        assert_eq!(&buf[..n2], b"FDSTORE=1\nFDNAME=warm-memfd\n");
    }

    #[test]
    fn decode_session_name_rejects_invalid_utf8_empty_and_unterminated() {
        let mut valid = [0u8; LIVEUPDATE_SESSION_NAME_LENGTH];
        valid[..10].copy_from_slice(b"warm-cache");
        assert_eq!(decode_session_name(&valid).unwrap(), "warm-cache");

        // Max 63-byte valid name + NUL terminator.
        let mut max_ok = [0u8; LIVEUPDATE_SESSION_NAME_LENGTH];
        max_ok[..63].fill(b'z');
        assert_eq!(decode_session_name(&max_ok).unwrap(), "z".repeat(63));

        // Invalid UTF-8 bytes must be rejected (never silently replaced with U+FFFD).
        let mut bad_utf8 = [0u8; LIVEUPDATE_SESSION_NAME_LENGTH];
        bad_utf8[..4].copy_from_slice(&[b'a', 0xff, 0xfe, b'b']);
        assert_eq!(
            decode_session_name(&bad_utf8).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Empty name must be rejected.
        let empty = [0u8; LIVEUPDATE_SESSION_NAME_LENGTH];
        assert_eq!(
            decode_session_name(&empty).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Unterminated 64-byte buffer (no NUL) must be rejected.
        let no_nul = [b'x'; LIVEUPDATE_SESSION_NAME_LENGTH];
        assert_eq!(
            decode_session_name(&no_nul).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn sd_fdstore_max_requires_notify_socket_and_positive_fdstore_cap() {
        assert_eq!(sd_fdstore_max_from(None, Some("4")), None);
        assert_eq!(sd_fdstore_max_from(Some(""), Some("4")), None);
        assert_eq!(sd_fdstore_max_from(Some("/run/systemd/notify"), None), None);
        assert_eq!(
            sd_fdstore_max_from(Some("/run/systemd/notify"), Some("")),
            None
        );
        assert_eq!(
            sd_fdstore_max_from(Some("/run/systemd/notify"), Some("0")),
            None
        );
        assert_eq!(
            sd_fdstore_max_from(Some("/run/systemd/notify"), Some("yes")),
            None
        );
        assert_eq!(
            sd_fdstore_max_from(Some("/run/systemd/notify"), Some("1")),
            Some(1)
        );
        assert_eq!(
            sd_fdstore_max_from(Some("/run/systemd/notify"), Some("4")),
            Some(4)
        );
    }

    #[test]
    fn session_ioctl_error_paths_on_non_luo_fd() {
        // Real kernel ioctl error paths: LUO ioctls on a memfd fail with ENOTTY/EINVAL.
        let mfd = create_memfd("not-a-luo-session").expect("memfd");
        let target = create_memfd("dummy-target").expect("memfd2");
        let fake_sess = LuoSession::from_owned_fd(mfd.into()).expect("wrap fd");
        assert!(fake_sess.name().is_err());
        assert!(fake_sess.preserve_fd(&target, 1).is_err());
        assert!(fake_sess.retrieve_fd(1).is_err());
        assert!(fake_sess.finish().is_err());
    }

    #[test]
    fn memfd_noexec_seal_supports_hole_punching_and_shredding() {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let mut f = create_memfd("punch-hole-test").expect("memfd");
        // Write 1 MiB of non-zero data.
        let data = vec![0x5Au8; 1024 * 1024];
        f.write_all(&data).unwrap();
        let before_blocks = f.metadata().unwrap().blocks();
        assert!(before_blocks >= 2048, "expected allocated blocks");

        // Punch first 512 KiB -> allocated blocks drop by ~half.
        punch_hole(&f, 0, 512 * 1024).expect("punch first half");
        let mid_blocks = f.metadata().unwrap().blocks();
        assert!(
            mid_blocks < before_blocks && mid_blocks > 0,
            "mid_blocks={mid_blocks} before={before_blocks}"
        );

        // Shred remainder -> zero blocks left.
        shred_memfd(&f).expect("shred_memfd");
        assert_eq!(f.metadata().unwrap().blocks(), 0);
        assert_eq!(f.metadata().unwrap().len(), 1024 * 1024);

        // Also verify sub-page unaligned length succeeds with mandatory MADV_DONTDUMP.
        let mut small = create_memfd("shred-small-test").expect("small memfd");
        small.write_all(b"secret-13byte").unwrap();
        shred_memfd(&small).expect("shred small memfd");
        assert_eq!(small.metadata().unwrap().blocks(), 0);
        assert_eq!(small.metadata().unwrap().len(), 13);

        // Verify MADV_DONTDUMP helper succeeds on a real mapped memfd.
        // SAFETY: Fresh unshared memfd of length 1 MiB, sole live mapping.
        let map = unsafe { MappedMemfd::map(&f, 0, 4096, false) }.expect("ro map");
        map.madvise_dontdump().expect("madvise(MADV_DONTDUMP)");
    }

    #[test]
    fn cmdline_has_init_on_free_is_token_exact_and_rejects_spoofs() {
        // Exact matches at every position and whitespace style.
        assert!(cmdline_has_init_on_free("init_on_free=1"));
        assert!(cmdline_has_init_on_free("init_on_free=1 quiet"));
        assert!(cmdline_has_init_on_free(
            "root=UUID=abc rw init_on_free=1 kho=on liveupdate=on\n"
        ));
        assert!(cmdline_has_init_on_free("quiet\tinit_on_free=1\n"));
        assert!(cmdline_has_init_on_free("init_on_free=0 init_on_free=1"));
        assert!(cmdline_has_init_on_free("init_on_free=1 -- init_on_free=0"));

        // Must reject absence, disable, non-exact values, and substring spoofs.
        for bad in [
            "",
            "root=UUID=abc rw kho=on liveupdate=on",
            "init_on_free=0",
            "init_on_free=",
            "init_on_free=y",
            "init_on_free=on",
            "init_on_free=true",
            "fooinit_on_free=1",
            "my_init_on_free=1",
            "x=init_on_free=1",
            "init_on_free=10",
            "init_on_free=1foo",
            "init_on_free=1,0",
            "init_on_free=1 init_on_free=0",
            "init_on_free=1 init_on_free=10",
            "quiet -- init_on_free=1",
            "desc=\"hello init_on_free=1 world\"",
            "\"init_on_free=1\"",
            "desc=\"unclosed init_on_free=1",
        ] {
            assert!(
                !cmdline_has_init_on_free(bad),
                "must reject cmdline: {bad:?}"
            );
        }
    }

    #[test]
    fn cmdline_has_init_on_free_handles_parameq_hyphens_and_page_poison_override() {
        // Linux parameq() normalizes '-' <-> '_' on early_param keys before '='.
        for good in [
            "init-on-free=1",
            "root=UUID=abc init-on-free=1 kho=on",
            "init-on_free=1",
            "init_on-free=1",
            "init-on-free=0 init_on_free=1",
            "init_on_free=0 init-on-free=1",
            "init_on_free=1 page_poison=0",
            "init_on_free=1 page-poison=off",
            "init_on_free=1 -- page_poison=1",
        ] {
            assert!(
                cmdline_has_init_on_free(good),
                "must accept cmdline: {good:?}"
            );
        }

        // Hyphenated disable and CONFIG_PAGE_POISONING=y page_poison override fail closed.
        for bad in [
            "init_on_free=1 init-on-free=0",
            "init-on-free=1 init_on_free=0",
            "init-on-free=1 init-on-free=0",
            "init_on_free=1 \"init-on-free=0\"",
            "fooinit-on-free=1",
            "init_on_free=1 page_poison=1",
            "page_poison=1 init_on_free=1",
            "init_on_free=1 page-poison=1",
            "init_on_free=1 page_poison=on",
            "init_on_free=1 page-poison=ON",
            "init_on_free=1 page_poison=y",
            "init_on_free=1 page_poison=\"1\"",
            "init_on_free=1 \"page_poison=1\"",
            "init-on-free=1 page_poison=1",
        ] {
            assert!(
                !cmdline_has_init_on_free(bad),
                "must reject cmdline: {bad:?}"
            );
        }
    }

    #[test]
    fn kernel_init_on_free_enabled_matches_live_proc_cmdline() {
        let live = std::fs::read_to_string("/proc/cmdline").expect("read /proc/cmdline");
        assert_eq!(
            kernel_init_on_free_enabled(),
            cmdline_has_init_on_free(&live)
        );
    }
}
