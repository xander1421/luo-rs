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
    fn syscall(num: isize, ...) -> isize;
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
    if count <= 0 {
        return None;
    }
    for (idx, name) in fdnames.split(':').take(count as usize).enumerate() {
        if name == wanted {
            return Some(SD_LISTEN_FDS_START + idx as RawFd);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
