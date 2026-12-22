//! `LUOPACK1`: deterministic, cryptographically verified binary multi-file archive
//! designed for preservation inside a single Linux Live Update Orchestrator (`LUO`)
//! sealed `memfd` (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`).
//!
//! Wire format (all integers little-endian):
//! - Fixed header (`72` bytes):
//!   - `[0..8]`   `magic = b"LUOPACK1"`
//!   - `[8..12]`  `version: u32 = 1`
//!   - `[12..16]` `entry_count: u32`
//!   - `[16..20]` `flags: u32 = 0`
//!   - `[20..24]` `reserved: u32 = 0`
//!   - `[24..32]` `entry_table_len: u64`
//!   - `[32..40]` `total_payload_len: u64`
//!   - `[40..72]` `manifest_sha256: [u8; 32] = SHA-256(header[0..40] || entry_table)`
//! - Entry table (`entry_table_len` bytes, `entry_count` entries sorted strictly ascending
//!   by UTF-8 relative path bytes):
//!   - `path_len: u32` (`1..=4096`)
//!   - `mode: u32` (regular file permission bits only, `mode & !0o0777 == 0`)
//!   - `payload_len: u64`
//!   - `payload_sha256: [u8; 32]`
//!   - `path_utf8: [u8; path_len]`
//! - Payload section (`total_payload_len` bytes):
//!   - Raw concatenated file bytes in manifest order.

use crate::crypto::{
    AEAD_FRAME_OVERHEAD, EphemeralKeyRecord, TAG_LEN, aead_decrypt_in_place, aead_encrypt_in_place,
    build_chunk_aad, derive_chunk_nonce, zeroize_bytes,
};
use crate::sha256::{Sha256, hex};
use crate::{
    F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, MappedMemfd, O_CLOEXEC, O_CREAT,
    O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_PATH, O_RDONLY, O_RDWR, O_WRONLY, create_memfd,
    get_memfd_seals, punch_hole, seal_memfd_immutable, system_page_size,
};
use std::collections::BTreeSet;
use std::ffi::{CString, OsStr};
use std::fmt;
use std::fs::{File, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const LUOPACK_MAGIC: &[u8; 8] = b"LUOPACK1";
pub const LUOPACK_VERSION: u32 = 1;
pub const HEADER_LEN: usize = 72;
pub const ENTRY_FIXED_LEN: usize = 48;
pub const MAX_ENTRY_COUNT: u32 = 1_000_000;
pub const MAX_ENTRY_TABLE_LEN: u64 = 128 * 1024 * 1024;
pub const MAX_PATH_LEN: usize = 4096;
pub const MAX_COMPONENT_LEN: usize = 255;
pub const REGULAR_PERM_MASK: u32 = 0o0777;
/// Dedicated 64-bit LUO preservation token (`"LUOPACK\x01"`).
pub const TOKEN_LUOPACK1: u64 = 0x4C55_4F50_4143_4B01;
/// Header flag bit indicating each entry payload is framed as chunked RFC 8439 ChaCha20-Poly1305 AEAD.
pub const LUOPACK_FLAG_ENCRYPTED: u32 = 1 << 0;
/// Single-entry archive path used by zero-double-buffer CRIU streaming (`pack-stream` / `unpack-stream`).
pub const STREAM_ENTRY_NAME: &str = "criu.stream";
/// Bounded 256 KiB streaming I/O and AEAD frame chunk size.
pub const STREAM_CHUNK_BYTES: usize = 256 * 1024;
/// Cadence (8 MiB) for punching consumed holes from unsealed `memfd`s during `--punch-hole` restore.
pub const PUNCH_HOLE_INTERVAL_BYTES: u64 = 8 * 1024 * 1024;

const IO_CHUNK_BYTES: usize = 64 * 1024;
/// 4 MiB page-aligned window for safe read-only `mmap` over sealed `memfd`s.
const MMAP_WINDOW_BYTES: usize = 4 * 1024 * 1024;

const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const ELOOP: i32 = 40;

unsafe extern "C" {
    fn open(pathname: *const core::ffi::c_char, flags: i32, ...) -> i32;
    fn openat(dirfd: i32, pathname: *const core::ffi::c_char, flags: i32, ...) -> i32;
    fn mkdir(pathname: *const core::ffi::c_char, mode: u32) -> i32;
    fn mkdirat(dirfd: i32, pathname: *const core::ffi::c_char, mode: u32) -> i32;
    fn renameat(
        olddirfd: i32,
        oldpath: *const core::ffi::c_char,
        newdirfd: i32,
        newpath: *const core::ffi::c_char,
    ) -> i32;
    fn unlinkat(dirfd: i32, pathname: *const core::ffi::c_char, flags: i32) -> i32;
}

#[derive(Debug)]
pub enum LuopackError {
    Io(io::Error),
    InvalidMagic,
    UnsupportedVersion(u32),
    UnsupportedFlags {
        flags: u32,
        reserved: u32,
    },
    Truncated {
        expected: u64,
        actual: u64,
    },
    TrailingData {
        expected: u64,
        actual: u64,
    },
    IntegerOverflow(&'static str),
    LimitExceeded(String),
    ChecksumMismatch {
        context: String,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    InvalidPath {
        path: String,
        reason: &'static str,
    },
    InvalidManifest(String),
    UnsafeFilesystem(String),
}

impl fmt::Display for LuopackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidMagic => write!(f, "invalid LUOPACK1 magic"),
            Self::UnsupportedVersion(v) => {
                write!(
                    f,
                    "unsupported LUOPACK1 version {v} (expected {LUOPACK_VERSION})"
                )
            }
            Self::UnsupportedFlags { flags, reserved } => {
                write!(
                    f,
                    "unsupported LUOPACK1 header flags=0x{flags:x} reserved=0x{reserved:x}"
                )
            }
            Self::Truncated { expected, actual } => {
                write!(
                    f,
                    "truncated LUOPACK1 archive: actual={actual} bytes < expected={expected} bytes"
                )
            }
            Self::TrailingData { expected, actual } => {
                write!(
                    f,
                    "LUOPACK1 trailing garbage: actual={actual} bytes > expected={expected} bytes"
                )
            }
            Self::IntegerOverflow(msg) => write!(f, "LUOPACK1 integer overflow: {msg}"),
            Self::LimitExceeded(msg) => write!(f, "LUOPACK1 safety limit exceeded: {msg}"),
            Self::ChecksumMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 checksum mismatch ({context}): expected={} actual={}",
                hex(expected),
                hex(actual)
            ),
            Self::InvalidPath { path, reason } => {
                write!(f, "invalid archive path '{path}': {reason}")
            }
            Self::InvalidManifest(msg) => write!(f, "invalid LUOPACK1 manifest: {msg}"),
            Self::UnsafeFilesystem(msg) => write!(f, "unsafe filesystem state: {msg}"),
        }
    }
}

impl std::error::Error for LuopackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for LuopackError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryMeta {
    pub path: String,
    pub mode: u32,
    /// Byte offset of this entry's payload relative to the start of the payload section.
    pub payload_offset: u64,
    pub payload_len: u64,
    pub payload_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackSummary {
    pub version: u32,
    pub entry_count: u32,
    pub flags: u32,
    pub entry_table_len: u64,
    pub total_payload_len: u64,
    pub archive_len: u64,
    pub manifest_sha256: [u8; 32],
    pub archive_sha256: [u8; 32],
    pub entries: Vec<EntryMeta>,
}

/// Options for packing a directory tree into a `memfd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackDirOptions {
    /// Seal the output `memfd` immutable (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`).
    /// Set to `false` (`--unsealed`) when post-restore `--punch-hole` streaming is needed.
    pub seal: bool,
    /// Unlink each regular file from `src_dir` immediately after copying and verifying it into
    /// the `memfd` so tmpfs source dumps avoid 2x RAM spikes.
    pub unlink_source: bool,
    /// Encrypt every entry payload with chunked RFC 8439 ChaCha20-Poly1305 using a fresh
    /// ephemeral key stored in a companion unsealed 4 KiB key-memfd.
    pub encrypt: bool,
}

impl Default for PackDirOptions {
    fn default() -> Self {
        Self {
            seal: true,
            unlink_source: false,
            encrypt: false,
        }
    }
}

/// Options for single-entry zero-double-buffer streaming capture (`pack-stream`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamPackOptions {
    /// Optional hard ceiling on stored payload bytes written into the `memfd`.
    pub max_bytes: Option<u64>,
    /// Seal the output `memfd` immutable (`false` for `--unsealed`).
    pub seal: bool,
    /// Encrypt the stream in 256 KiB RFC 8439 ChaCha20-Poly1305 AEAD frames with an
    /// unsealed 4 KiB ephemeral key-memfd.
    pub encrypt: bool,
}

impl Default for StreamPackOptions {
    fn default() -> Self {
        Self {
            max_bytes: None,
            seal: true,
            encrypt: false,
        }
    }
}

/// Options for extracting a verified `LUOPACK1` archive into a directory.
pub struct UnpackOptions<'a> {
    pub mode: ExtractMode,
    /// Punch consumed pages out of an unsealed `memfd` every 8 MiB (requires `SESSION_FINISH`
    /// beforehand on LUO-retrieved `memfd`s).
    pub punch_hole: bool,
    /// Ephemeral AEAD key record when unpacking a `LUOPACK_FLAG_ENCRYPTED` archive.
    pub key: Option<&'a EphemeralKeyRecord>,
}

/// File permission policy when extracting a verified `LUOPACK1` archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractMode {
    /// Create `out_dir` and subdirectories `0700`, stage temp files `0600`, then apply each
    /// entry's clamped regular-file mode (`0o0777`, never SUID/SGID/sticky) before atomic rename.
    PreserveClamped,
    /// Create `out_dir` and subdirectories `0700` and clamp every extracted file strictly to `0600`.
    Force0600,
}

/// Clamp raw Unix `st_mode` to regular file permission bits (`0o0777`), stripping file-type
/// and special bits (`setuid`/`setgid`/`sticky`).
pub const fn clamp_regular_mode(raw_mode: u32) -> u32 {
    raw_mode & REGULAR_PERM_MASK
}

/// Strictly validate an archive-relative POSIX path:
/// - non-empty UTF-8, `<= 4096` bytes
/// - relative only (no leading or trailing `/`)
/// - no NUL or control characters (ASCII C0/DEL or Unicode C1)
/// - no empty components (`//`), `.`, or `..`
/// - every path component `<= 255` bytes
pub fn validate_rel_path(path: &str) -> Result<(), LuopackError> {
    if path.is_empty() {
        return Err(LuopackError::InvalidPath {
            path: String::new(),
            reason: "empty path",
        });
    }
    if path.len() > MAX_PATH_LEN {
        return Err(LuopackError::InvalidPath {
            path: path.chars().take(64).collect(),
            reason: "path exceeds MAX_PATH_LEN",
        });
    }
    if path.starts_with('/') {
        return Err(LuopackError::InvalidPath {
            path: path.to_string(),
            reason: "absolute path rejected",
        });
    }
    if path.ends_with('/') {
        return Err(LuopackError::InvalidPath {
            path: path.to_string(),
            reason: "trailing slash rejected",
        });
    }
    if path.bytes().any(|b| b == 0) {
        return Err(LuopackError::InvalidPath {
            path: path.replace('\0', "\\0"),
            reason: "NUL byte rejected",
        });
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(LuopackError::InvalidPath {
            path: path.escape_debug().to_string(),
            reason: "control character rejected",
        });
    }
    for comp in path.split('/') {
        if comp.is_empty() {
            return Err(LuopackError::InvalidPath {
                path: path.to_string(),
                reason: "empty path component rejected",
            });
        }
        if comp == "." || comp == ".." {
            return Err(LuopackError::InvalidPath {
                path: path.to_string(),
                reason: "dot or parent traversal component rejected",
            });
        }
        if comp.len() > MAX_COMPONENT_LEN {
            return Err(LuopackError::InvalidPath {
                path: path.to_string(),
                reason: "path component exceeds 255 bytes",
            });
        }
    }
    Ok(())
}

fn path_to_cstring(path: &Path) -> Result<CString, LuopackError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| LuopackError::InvalidPath {
        path: path.to_string_lossy().into_owned(),
        reason: "NUL byte in filesystem path",
    })
}

fn str_to_cstring(s: &str) -> Result<CString, LuopackError> {
    CString::new(s.as_bytes()).map_err(|_| LuopackError::InvalidPath {
        path: s.replace('\0', "\\0"),
        reason: "NUL byte in path component",
    })
}

/// Strip trailing `/` characters (keeping `/` itself) so `open(..., O_NOFOLLOW)`
/// cannot follow a symlink via a trailing slash.
fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    PathBuf::from(OsStr::from_bytes(&bytes[..end]))
}

fn open_path_raw(path: &Path, flags: i32, mode: u32) -> io::Result<File> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    loop {
        // SAFETY: `cpath` is a valid NUL-terminated C string; `flags` and `mode` are plain ints.
        let fd = unsafe { open(cpath.as_ptr(), flags, mode) };
        if fd >= 0 {
            // SAFETY: `open` returned a fresh, uniquely owned file descriptor.
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn openat_raw(dir_fd: RawFd, name: &CString, flags: i32, mode: u32) -> io::Result<File> {
    loop {
        // SAFETY: `dir_fd` is an open directory FD and `name` is a valid NUL-terminated C string.
        let fd = unsafe { openat(dir_fd, name.as_ptr(), flags, mode) };
        if fd >= 0 {
            // SAFETY: `openat` returned a fresh, uniquely owned file descriptor.
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn probe_at_nofollow(dir_fd: RawFd, name: &CString) -> io::Result<Option<std::fs::Metadata>> {
    match openat_raw(dir_fd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0) {
        Ok(f) => Ok(Some(f.metadata()?)),
        Err(e) if e.raw_os_error() == Some(ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

fn open_dir_nofollow(path: &Path, label: &str) -> Result<File, LuopackError> {
    let clean = strip_trailing_slashes(path);
    match open_path_raw(&clean, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0) {
        Ok(f) => Ok(f),
        Err(e) if e.raw_os_error() == Some(ELOOP) => Err(LuopackError::UnsafeFilesystem(format!(
            "refusing symlink at {label} '{}'",
            clean.display()
        ))),
        Err(e) if e.raw_os_error() == Some(ENOTDIR) => Err(LuopackError::UnsafeFilesystem(
            format!("{label} '{}' is not a directory", clean.display()),
        )),
        Err(e) => Err(LuopackError::Io(e)),
    }
}

struct UnlinkGuard {
    dir_fd: RawFd,
    name: CString,
    armed: bool,
}

impl UnlinkGuard {
    fn new(dir_fd: RawFd, name: CString) -> Self {
        Self {
            dir_fd,
            name,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UnlinkGuard {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: `self.dir_fd` remains open for the guard's lexical lifetime and `self.name`
            // is a valid NUL-terminated C string.
            let _ = unsafe { unlinkat(self.dir_fd, self.name.as_ptr(), 0) };
        }
    }
}

fn create_unique_temp_file(
    dir_fd: RawFd,
    tag: u64,
    rw: bool,
) -> Result<(File, CString, UnlinkGuard), LuopackError> {
    let pid = std::process::id();
    let base_flags = if rw { O_RDWR } else { O_WRONLY } | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
    for attempt in 0..1024u32 {
        let name = str_to_cstring(&format!(".luopack.tmp.{pid}.{tag}.{attempt}"))?;
        match openat_raw(dir_fd, &name, base_flags, 0o600) {
            Ok(file) => {
                let guard = UnlinkGuard::new(dir_fd, name.clone());
                return Ok((file, name, guard));
            }
            Err(e) if e.raw_os_error() == Some(EEXIST) => continue,
            Err(e) => return Err(LuopackError::Io(e)),
        }
    }
    Err(LuopackError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary filename",
    )))
}

struct PendingEntry {
    rel_path: String,
    mode: u32,
    expected_len: u64,
}

fn walk_source_dir(
    dir_path: &Path,
    dir_fd: &File,
    rel_prefix: &str,
    out: &mut Vec<PendingEntry>,
) -> Result<(), LuopackError> {
    // Verify `dir_path` was not swapped with a symlink between `open` and `read_dir`.
    let fd_meta = dir_fd.metadata()?;
    let path_meta = std::fs::symlink_metadata(dir_path)?;
    if path_meta.file_type().is_symlink()
        || !path_meta.is_dir()
        || fd_meta.dev() != path_meta.dev()
        || fd_meta.ino() != path_meta.ino()
    {
        return Err(LuopackError::UnsafeFilesystem(format!(
            "source directory '{}' changed or became a symlink during scan",
            dir_path.display()
        )));
    }

    for item in std::fs::read_dir(dir_path)? {
        let item = item?;
        let os_name = item.file_name();
        let Some(name) = os_name.to_str() else {
            return Err(LuopackError::InvalidPath {
                path: os_name.to_string_lossy().into_owned(),
                reason: "non-UTF-8 path in source directory",
            });
        };
        let rel_path = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        validate_rel_path(&rel_path)?;

        let cname = str_to_cstring(name)?;
        let Some(meta) = probe_at_nofollow(dir_fd.as_raw_fd(), &cname)? else {
            return Err(LuopackError::InvalidManifest(format!(
                "source entry '{rel_path}' vanished during scan"
            )));
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "refusing symlink '{rel_path}' in source directory"
            )));
        }
        if ft.is_dir() {
            let child_fd = openat_raw(
                dir_fd.as_raw_fd(),
                &cname,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                0,
            )
            .map_err(|e| {
                if e.raw_os_error() == Some(ELOOP) {
                    LuopackError::UnsafeFilesystem(format!(
                        "refusing symlink directory '{rel_path}'"
                    ))
                } else {
                    LuopackError::Io(e)
                }
            })?;
            walk_source_dir(&dir_path.join(name), &child_fd, &rel_path, out)?;
        } else if ft.is_file() {
            if out.len() >= MAX_ENTRY_COUNT as usize {
                return Err(LuopackError::LimitExceeded(format!(
                    "entry_count exceeds MAX_ENTRY_COUNT ({MAX_ENTRY_COUNT})"
                )));
            }
            out.push(PendingEntry {
                rel_path,
                mode: clamp_regular_mode(meta.mode()),
                expected_len: meta.len(),
            });
        } else {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "refusing non-regular file '{rel_path}' in source directory"
            )));
        }
    }
    Ok(())
}

fn open_rel_regular_file_with_parent(
    root_dir_fd: RawFd,
    rel_path: &str,
) -> Result<(File, Option<File>, CString), LuopackError> {
    let mut parts = rel_path.split('/').peekable();
    let mut owned_dir: Option<File> = None;
    let mut cur_fd = root_dir_fd;
    while let Some(comp) = parts.next() {
        let cname = str_to_cstring(comp)?;
        if parts.peek().is_some() {
            let next = openat_raw(
                cur_fd,
                &cname,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                0,
            )
            .map_err(|e| {
                if e.raw_os_error() == Some(ELOOP) || e.raw_os_error() == Some(ENOTDIR) {
                    LuopackError::UnsafeFilesystem(format!(
                        "refusing symlink or non-directory component '{comp}' in '{rel_path}'"
                    ))
                } else {
                    LuopackError::Io(e)
                }
            })?;
            cur_fd = next.as_raw_fd();
            owned_dir = Some(next);
        } else {
            let f = openat_raw(
                cur_fd,
                &cname,
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0,
            )
            .map_err(|e| {
                if e.raw_os_error() == Some(ELOOP) {
                    LuopackError::UnsafeFilesystem(format!(
                        "refusing symlink at source file '{rel_path}'"
                    ))
                } else {
                    LuopackError::Io(e)
                }
            })?;
            let meta = f.metadata()?;
            if !meta.file_type().is_file() {
                return Err(LuopackError::UnsafeFilesystem(format!(
                    "source entry '{rel_path}' is not a regular file"
                )));
            }
            return Ok((f, owned_dir, cname));
        }
    }
    Err(LuopackError::InvalidPath {
        path: rel_path.to_string(),
        reason: "empty path",
    })
}

fn check_prefix_conflicts(paths: &[&str]) -> Result<(), LuopackError> {
    let file_set: BTreeSet<&str> = paths.iter().copied().collect();
    for &p in paths {
        for (idx, b) in p.bytes().enumerate() {
            if b == b'/' && file_set.contains(&p[..idx]) {
                return Err(LuopackError::InvalidManifest(format!(
                    "path conflict: '{}' is both a regular file and a parent directory of '{}'",
                    &p[..idx],
                    p
                )));
            }
        }
    }
    Ok(())
}

fn build_header_prefix(
    version: u32,
    entry_count: u32,
    flags: u32,
    reserved: u32,
    entry_table_len: u64,
    total_payload_len: u64,
) -> [u8; 40] {
    let mut hdr = [0u8; 40];
    hdr[0..8].copy_from_slice(LUOPACK_MAGIC);
    hdr[8..12].copy_from_slice(&version.to_le_bytes());
    hdr[12..16].copy_from_slice(&entry_count.to_le_bytes());
    hdr[16..20].copy_from_slice(&flags.to_le_bytes());
    hdr[20..24].copy_from_slice(&reserved.to_le_bytes());
    hdr[24..32].copy_from_slice(&entry_table_len.to_le_bytes());
    hdr[32..40].copy_from_slice(&total_payload_len.to_le_bytes());
    hdr
}

fn serialize_entry_table(entries: &[EntryMeta], expected_len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(expected_len);
    for e in entries {
        buf.extend_from_slice(&(e.path.len() as u32).to_le_bytes());
        buf.extend_from_slice(&e.mode.to_le_bytes());
        buf.extend_from_slice(&e.payload_len.to_le_bytes());
        buf.extend_from_slice(&e.payload_sha256);
        buf.extend_from_slice(e.path.as_bytes());
    }
    debug_assert_eq!(buf.len(), expected_len);
    buf
}

fn hash_file_whole(file: &mut File, expected_len: u64) -> Result<[u8; 32], LuopackError> {
    let mut reader = ArchiveReader::from_file(file)?;
    if reader.len() != expected_len {
        return Err(LuopackError::InvalidManifest(format!(
            "archive length mismatch after write: actual={} expected={expected_len}",
            reader.len()
        )));
    }
    reader.seek_to(0)?;
    let mut hasher = Sha256::new();
    reader.stream_range(expected_len, |chunk| {
        hasher.update(chunk);
        Ok(())
    })?;
    Ok(hasher.finalize())
}

fn read_chunk_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn encrypted_entry_len(plain_len: u64) -> Result<u64, LuopackError> {
    let data_chunks = plain_len.div_ceil(STREAM_CHUNK_BYTES as u64);
    let total_frames = data_chunks
        .checked_add(1)
        .ok_or(LuopackError::IntegerOverflow("encrypted AEAD frame count"))?;
    let overhead = total_frames
        .checked_mul(AEAD_FRAME_OVERHEAD)
        .ok_or(LuopackError::IntegerOverflow("encrypted AEAD overhead"))?;
    plain_len
        .checked_add(overhead)
        .ok_or(LuopackError::IntegerOverflow("encrypted entry payload_len"))
}

fn encrypt_entry_stream<R: Read, W: Write>(
    input: &mut R,
    dst: &mut W,
    entry_idx: u32,
    key_rec: &EphemeralKeyRecord,
    max_stored_bytes: Option<u64>,
    expected_plain_len: Option<(&str, u64)>,
) -> Result<(u64, u64, [u8; 32]), LuopackError> {
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut hasher = Sha256::new();
    let mut stored_len: u64 = 0;
    let mut plain_len: u64 = 0;
    let mut ctr: u64 = 0;

    loop {
        let n = read_chunk_up_to(input, &mut buf)?;
        if n == 0 {
            break;
        }
        plain_len = plain_len
            .checked_add(n as u64)
            .ok_or(LuopackError::IntegerOverflow("encrypted plaintext bytes"))?;
        if let Some((path, expect)) = expected_plain_len
            && plain_len > expect
        {
            zeroize_bytes(&mut buf);
            return Err(LuopackError::InvalidManifest(format!(
                "source file '{path}' grew while packing (expected {expect} bytes)"
            )));
        }
        let frame_len = (n as u64)
            .checked_add(AEAD_FRAME_OVERHEAD)
            .ok_or(LuopackError::IntegerOverflow("AEAD frame length"))?;
        let next_stored = stored_len
            .checked_add(frame_len)
            .ok_or(LuopackError::IntegerOverflow("encrypted stored bytes"))?;
        if let Some(limit) = max_stored_bytes
            && next_stored > limit
        {
            zeroize_bytes(&mut buf);
            return Err(LuopackError::LimitExceeded(format!(
                "stream payload exceeds --max-bytes ceiling ({next_stored} > {limit})"
            )));
        }
        let nonce = derive_chunk_nonce(key_rec.base_nonce(), entry_idx, ctr);
        let aad = build_chunk_aad(entry_idx, ctr, false);
        let tag = aead_encrypt_in_place(key_rec.key(), &nonce, &aad, &mut buf[..n]);
        let len_le = (n as u32).to_le_bytes();
        dst.write_all(&len_le)?;
        dst.write_all(&buf[..n])?;
        dst.write_all(&tag)?;
        hasher.update(&len_le);
        hasher.update(&buf[..n]);
        hasher.update(&tag);
        stored_len = next_stored;
        ctr = ctr
            .checked_add(1)
            .ok_or(LuopackError::IntegerOverflow("AEAD chunk counter"))?;
    }

    if let Some((path, expect)) = expected_plain_len
        && plain_len != expect
    {
        zeroize_bytes(&mut buf);
        return Err(LuopackError::InvalidManifest(format!(
            "source file '{path}' shrank while packing (expected {expect} bytes, read {plain_len})"
        )));
    }

    // Final authenticated sentinel frame (`chunk_len == 0`, `is_final == true`) prevents truncation.
    let next_stored = stored_len
        .checked_add(AEAD_FRAME_OVERHEAD)
        .ok_or(LuopackError::IntegerOverflow("AEAD final frame length"))?;
    if let Some(limit) = max_stored_bytes
        && next_stored > limit
    {
        zeroize_bytes(&mut buf);
        return Err(LuopackError::LimitExceeded(format!(
            "stream payload exceeds --max-bytes ceiling ({next_stored} > {limit})"
        )));
    }
    let nonce = derive_chunk_nonce(key_rec.base_nonce(), entry_idx, ctr);
    let aad = build_chunk_aad(entry_idx, ctr, true);
    let final_tag = aead_encrypt_in_place(key_rec.key(), &nonce, &aad, &mut []);
    let zero_len = 0u32.to_le_bytes();
    dst.write_all(&zero_len)?;
    dst.write_all(&final_tag)?;
    hasher.update(&zero_len);
    hasher.update(&final_tag);
    stored_len = next_stored;

    zeroize_bytes(&mut buf);
    Ok((stored_len, plain_len, hasher.finalize()))
}

struct HolePunchTracker {
    enabled: bool,
    page_size: u64,
    punched_up_to: u64,
    interval: u64,
}

impl HolePunchTracker {
    fn new(enabled: bool) -> io::Result<Self> {
        let page_size = if enabled { system_page_size()? } else { 4096 };
        Ok(Self {
            enabled,
            page_size,
            punched_up_to: 0,
            interval: PUNCH_HOLE_INTERVAL_BYTES,
        })
    }

    fn advance(&mut self, file: &File, consumed_offset: u64) -> io::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let aligned = consumed_offset & !(self.page_size - 1);
        if aligned > self.punched_up_to && (aligned - self.punched_up_to) >= self.interval {
            punch_hole(file, self.punched_up_to, aligned - self.punched_up_to)?;
            self.punched_up_to = aligned;
        }
        Ok(())
    }

    fn finish(&mut self, file: &File, total_len: u64) -> io::Result<()> {
        if !self.enabled || total_len <= self.punched_up_to {
            return Ok(());
        }
        // Round up to page boundary with FALLOC_FL_KEEP_SIZE so shmem frees the final
        // partial page without extending i_size.
        let aligned_end = total_len
            .checked_add(self.page_size - 1)
            .map(|v| v & !(self.page_size - 1))
            .unwrap_or(total_len);
        punch_hole(file, self.punched_up_to, aligned_end - self.punched_up_to)?;
        self.punched_up_to = aligned_end;
        Ok(())
    }
}

fn ensure_unsealed_for_punch_hole(file: &File) -> Result<(), LuopackError> {
    let seals = get_memfd_seals(file).unwrap_or(0);
    if (seals & (F_SEAL_WRITE | F_SEAL_SHRINK)) != 0 {
        return Err(LuopackError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--punch-hole requires an unsealed memfd (pack with --unsealed); active seals=0x{seals:x}"
            ),
        )));
    }
    Ok(())
}

fn pack_dir_write_with_options(
    src_dir: &Path,
    dst: &mut File,
    unlink_source: bool,
    key_rec: Option<&EphemeralKeyRecord>,
) -> Result<PackSummary, LuopackError> {
    let clean_src = strip_trailing_slashes(src_dir);
    let root_fd = open_dir_nofollow(&clean_src, "source directory")?;

    let mut pending = Vec::new();
    walk_source_dir(&clean_src, &root_fd, "", &mut pending)?;
    pending.sort_by(|a, b| a.rel_path.as_bytes().cmp(b.rel_path.as_bytes()));

    let path_refs: Vec<&str> = pending.iter().map(|p| p.rel_path.as_str()).collect();
    check_prefix_conflicts(&path_refs)?;

    let flags = if key_rec.is_some() {
        LUOPACK_FLAG_ENCRYPTED
    } else {
        0
    };
    let mut entry_table_len: u64 = 0;
    let mut total_payload_len: u64 = 0;
    for p in &pending {
        let rec_len = (ENTRY_FIXED_LEN as u64)
            .checked_add(p.rel_path.len() as u64)
            .ok_or(LuopackError::IntegerOverflow("entry record length"))?;
        entry_table_len = entry_table_len
            .checked_add(rec_len)
            .ok_or(LuopackError::IntegerOverflow("entry table length"))?;
        let stored_entry_len = if key_rec.is_some() {
            encrypted_entry_len(p.expected_len)?
        } else {
            p.expected_len
        };
        total_payload_len = total_payload_len
            .checked_add(stored_entry_len)
            .ok_or(LuopackError::IntegerOverflow("total payload length"))?;
    }
    if entry_table_len > MAX_ENTRY_TABLE_LEN {
        return Err(LuopackError::LimitExceeded(format!(
            "entry_table_len={entry_table_len} exceeds MAX_ENTRY_TABLE_LEN ({MAX_ENTRY_TABLE_LEN})"
        )));
    }
    let payload_start = (HEADER_LEN as u64)
        .checked_add(entry_table_len)
        .ok_or(LuopackError::IntegerOverflow("payload_start"))?;
    let archive_len = payload_start
        .checked_add(total_payload_len)
        .ok_or(LuopackError::IntegerOverflow("archive_len"))?;

    dst.set_len(archive_len)?;
    dst.seek(SeekFrom::Start(payload_start))?;

    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut entries = Vec::with_capacity(pending.len());
    let mut payload_offset: u64 = 0;
    for (idx, p) in pending.into_iter().enumerate() {
        let entry_idx = u32::try_from(idx)
            .map_err(|_| LuopackError::LimitExceeded("entry index overflows u32".into()))?;
        let (mut src_file, parent_holder, leaf_c) =
            open_rel_regular_file_with_parent(root_fd.as_raw_fd(), &p.rel_path)?;

        let (stored_len, payload_sha256) = if let Some(kr) = key_rec {
            let (slen, _plen, sha) = encrypt_entry_stream(
                &mut src_file,
                dst,
                entry_idx,
                kr,
                None,
                Some((&p.rel_path, p.expected_len)),
            )?;
            (slen, sha)
        } else {
            let mut entry_hasher = Sha256::new();
            let mut copied: u64 = 0;
            loop {
                let n = src_file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                copied = copied
                    .checked_add(n as u64)
                    .ok_or(LuopackError::IntegerOverflow("copied payload bytes"))?;
                if copied > p.expected_len {
                    return Err(LuopackError::InvalidManifest(format!(
                        "source file '{}' grew while packing (expected {} bytes)",
                        p.rel_path, p.expected_len
                    )));
                }
                entry_hasher.update(&buf[..n]);
                dst.write_all(&buf[..n])?;
            }
            if copied != p.expected_len {
                return Err(LuopackError::InvalidManifest(format!(
                    "source file '{}' shrank while packing (expected {} bytes, read {copied})",
                    p.rel_path, p.expected_len
                )));
            }
            (copied, entry_hasher.finalize())
        };

        drop(src_file);
        if unlink_source {
            let parent_fd = parent_holder
                .as_ref()
                .map_or(root_fd.as_raw_fd(), |f| f.as_raw_fd());
            // SAFETY: `parent_fd` is an `O_NOFOLLOW`-verified open directory descriptor and
            // `leaf_c` is a validated single path component C string.
            let rc = unsafe { unlinkat(parent_fd, leaf_c.as_ptr(), 0) };
            if rc < 0 {
                return Err(LuopackError::Io(io::Error::last_os_error()));
            }
        }
        drop(parent_holder);

        entries.push(EntryMeta {
            path: p.rel_path,
            mode: p.mode,
            payload_offset,
            payload_len: stored_len,
            payload_sha256,
        });
        payload_offset = payload_offset
            .checked_add(stored_len)
            .ok_or(LuopackError::IntegerOverflow("payload_offset"))?;
    }

    let entry_count = u32::try_from(entries.len())
        .map_err(|_| LuopackError::LimitExceeded("entry_count overflows u32".into()))?;
    let table_bytes = serialize_entry_table(&entries, entry_table_len as usize);
    let hdr_prefix = build_header_prefix(
        LUOPACK_VERSION,
        entry_count,
        flags,
        0,
        entry_table_len,
        total_payload_len,
    );
    let mut manifest_hasher = Sha256::new();
    manifest_hasher.update(&hdr_prefix);
    manifest_hasher.update(&table_bytes);
    let manifest_sha256 = manifest_hasher.finalize();

    dst.seek(SeekFrom::Start(0))?;
    dst.write_all(&hdr_prefix)?;
    dst.write_all(&manifest_sha256)?;
    dst.write_all(&table_bytes)?;
    dst.flush()?;

    if dst.metadata()?.len() != archive_len {
        return Err(LuopackError::InvalidManifest(format!(
            "destination length mismatch after pack: actual={} expected={archive_len}",
            dst.metadata()?.len()
        )));
    }

    Ok(PackSummary {
        version: LUOPACK_VERSION,
        entry_count,
        flags,
        entry_table_len,
        total_payload_len,
        archive_len,
        manifest_sha256,
        archive_sha256: [0u8; 32],
        entries,
    })
}

fn pack_dir_write(src_dir: &Path, dst: &mut File) -> Result<PackSummary, LuopackError> {
    pack_dir_write_with_options(src_dir, dst, false, None)
}

/// Pack all regular files recursively under `src_dir` into a seekable `dst` `File`
/// (`memfd` or regular file), returning the verified manifest summary and full archive SHA-256.
pub fn pack_dir_to_file(src_dir: &Path, dst: &mut File) -> Result<PackSummary, LuopackError> {
    let mut summary = pack_dir_write(src_dir, dst)?;
    summary.archive_sha256 = hash_file_whole(dst, summary.archive_len)?;
    Ok(summary)
}

/// Pack `src_dir` into a fresh Linux `memfd` with configurable sealing (`--unsealed`),
/// per-file source unlinking (`--unlink-source`), and chunked RFC 8439 ChaCha20-Poly1305
/// ephemeral-key encryption (`--ephemeral-key`).
pub fn pack_dir_to_memfd_with_options(
    src_dir: &Path,
    memfd_name: &str,
    opts: PackDirOptions,
) -> Result<(File, Option<File>, PackSummary), LuopackError> {
    let key_rec = if opts.encrypt {
        Some(EphemeralKeyRecord::generate()?)
    } else {
        None
    };
    let key_mfd = if let Some(ref kr) = key_rec {
        Some(kr.write_to_new_memfd(&format!("{memfd_name}-key"))?)
    } else {
        None
    };

    let mut mfd = create_memfd(memfd_name)?;
    let mut summary =
        pack_dir_write_with_options(src_dir, &mut mfd, opts.unlink_source, key_rec.as_ref())?;
    drop(key_rec);

    if opts.seal {
        seal_memfd_immutable(&mfd)?;
        let seals = get_memfd_seals(&mfd)?;
        let required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
        if (seals & required) != required {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "memfd seals incomplete after seal_memfd_immutable: got=0x{seals:x}"
            )));
        }
    }
    summary.archive_sha256 = hash_file_whole(&mut mfd, summary.archive_len)?;
    Ok((mfd, key_mfd, summary))
}

/// Pack `src_dir` into a fresh Linux `memfd`, seal it permanently with
/// `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, and compute the full
/// archive SHA-256 via zero-copy `MappedMemfd::map_sealed_readonly`.
pub fn pack_dir_to_sealed_memfd(
    src_dir: &Path,
    memfd_name: &str,
) -> Result<(File, PackSummary), LuopackError> {
    let (mfd, _key, summary) =
        pack_dir_to_memfd_with_options(src_dir, memfd_name, PackDirOptions::default())?;
    Ok((mfd, summary))
}

/// Stream an arbitrary byte source (e.g. `criu-image-streamer capture` over stdin or a pipe)
/// directly into a single-entry `LUOPACK1` archive named `criu.stream` inside a fresh `memfd`
/// using a bounded 256 KiB buffer, incremental SHA-256, optional `--max-bytes` ceiling,
/// optional `--unsealed`, and optional `--ephemeral-key` chunked AEAD. Zero tmpfs intermediate!
pub fn pack_stream_to_memfd<R: Read>(
    input: &mut R,
    memfd_name: &str,
    opts: StreamPackOptions,
) -> Result<(File, Option<File>, PackSummary), LuopackError> {
    let key_rec = if opts.encrypt {
        Some(EphemeralKeyRecord::generate()?)
    } else {
        None
    };
    let key_mfd = if let Some(ref kr) = key_rec {
        Some(kr.write_to_new_memfd(&format!("{memfd_name}-key"))?)
    } else {
        None
    };

    let entry_table_len = (ENTRY_FIXED_LEN + STREAM_ENTRY_NAME.len()) as u64;
    let payload_start = (HEADER_LEN as u64) + entry_table_len;
    let flags = if opts.encrypt {
        LUOPACK_FLAG_ENCRYPTED
    } else {
        0
    };

    let mut mfd = create_memfd(memfd_name)?;
    mfd.seek(SeekFrom::Start(payload_start))?;

    let (stored_payload_len, payload_sha256) = if let Some(ref kr) = key_rec {
        let (slen, _plen, sha) =
            encrypt_entry_stream(input, &mut mfd, 0, kr, opts.max_bytes, None)?;
        (slen, sha)
    } else {
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut entry_hasher = Sha256::new();
        let mut total: u64 = 0;
        loop {
            let n = read_chunk_up_to(input, &mut buf)?;
            if n == 0 {
                break;
            }
            let next_total = total
                .checked_add(n as u64)
                .ok_or(LuopackError::IntegerOverflow("stream payload bytes"))?;
            if let Some(limit) = opts.max_bytes
                && next_total > limit
            {
                return Err(LuopackError::LimitExceeded(format!(
                    "stream payload exceeds --max-bytes ceiling ({next_total} > {limit})"
                )));
            }
            mfd.write_all(&buf[..n])?;
            entry_hasher.update(&buf[..n]);
            total = next_total;
        }
        (total, entry_hasher.finalize())
    };
    drop(key_rec);

    let archive_len = payload_start
        .checked_add(stored_payload_len)
        .ok_or(LuopackError::IntegerOverflow("stream archive_len"))?;
    let entries = vec![EntryMeta {
        path: STREAM_ENTRY_NAME.to_string(),
        mode: 0o600,
        payload_offset: 0,
        payload_len: stored_payload_len,
        payload_sha256,
    }];
    let table_bytes = serialize_entry_table(&entries, entry_table_len as usize);
    let hdr_prefix = build_header_prefix(
        LUOPACK_VERSION,
        1,
        flags,
        0,
        entry_table_len,
        stored_payload_len,
    );
    let mut manifest_hasher = Sha256::new();
    manifest_hasher.update(&hdr_prefix);
    manifest_hasher.update(&table_bytes);
    let manifest_sha256 = manifest_hasher.finalize();

    mfd.seek(SeekFrom::Start(0))?;
    mfd.write_all(&hdr_prefix)?;
    mfd.write_all(&manifest_sha256)?;
    mfd.write_all(&table_bytes)?;
    mfd.flush()?;

    if mfd.metadata()?.len() != archive_len {
        return Err(LuopackError::InvalidManifest(format!(
            "stream memfd length mismatch after pack: actual={} expected={archive_len}",
            mfd.metadata()?.len()
        )));
    }

    if opts.seal {
        seal_memfd_immutable(&mfd)?;
        let seals = get_memfd_seals(&mfd)?;
        let required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
        if (seals & required) != required {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "memfd seals incomplete after seal_memfd_immutable: got=0x{seals:x}"
            )));
        }
    }
    let archive_sha256 = hash_file_whole(&mut mfd, archive_len)?;
    let summary = PackSummary {
        version: LUOPACK_VERSION,
        entry_count: 1,
        flags,
        entry_table_len,
        total_payload_len: stored_payload_len,
        archive_len,
        manifest_sha256,
        archive_sha256,
        entries,
    };
    Ok((mfd, key_mfd, summary))
}

/// Pack `src_dir` atomically into a local archive file at `out_archive` (staging via `0600`
/// `O_CREAT | O_EXCL | O_NOFOLLOW` temp file + `renameat`, refusing pre-existing symlinks).
pub fn pack_dir_to_archive_path(
    src_dir: &Path,
    out_archive: &Path,
) -> Result<PackSummary, LuopackError> {
    let clean_out = strip_trailing_slashes(out_archive);
    let Some(leaf_os) = clean_out.file_name() else {
        return Err(LuopackError::InvalidPath {
            path: clean_out.to_string_lossy().into_owned(),
            reason: "archive output path missing filename",
        });
    };
    let parent_path = match clean_out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_fd = open_dir_nofollow(parent_path, "archive parent directory")?;
    let leaf_c = CString::new(leaf_os.as_bytes()).map_err(|_| LuopackError::InvalidPath {
        path: clean_out.to_string_lossy().into_owned(),
        reason: "NUL byte in archive filename",
    })?;
    if let Some(meta) = probe_at_nofollow(parent_fd.as_raw_fd(), &leaf_c)? {
        if meta.file_type().is_symlink() {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "refusing pre-existing symlink at archive output '{}'",
                clean_out.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "archive output '{}' exists and is not a regular file",
                clean_out.display()
            )));
        }
    }

    let (mut tmp_file, tmp_c, mut guard) = create_unique_temp_file(parent_fd.as_raw_fd(), 0, true)?;
    let summary = pack_dir_to_file(src_dir, &mut tmp_file)?;
    drop(tmp_file);

    // SAFETY: `parent_fd` is open and `tmp_c`/`leaf_c` are valid NUL-terminated C strings.
    let rc = unsafe {
        renameat(
            parent_fd.as_raw_fd(),
            tmp_c.as_ptr(),
            parent_fd.as_raw_fd(),
            leaf_c.as_ptr(),
        )
    };
    if rc < 0 {
        return Err(LuopackError::Io(io::Error::last_os_error()));
    }
    guard.disarm();
    Ok(summary)
}

enum ArchiveReader<'a> {
    SealedMemfd {
        file: &'a File,
        total_len: u64,
        pos: u64,
        win_start: u64,
        window: Option<MappedMemfd>,
    },
    PlainFile {
        file: &'a mut File,
        total_len: u64,
        pos: u64,
    },
    Slice {
        data: &'a [u8],
        pos: usize,
    },
}

impl<'a> ArchiveReader<'a> {
    fn from_file(file: &'a mut File) -> Result<Self, LuopackError> {
        let total_len = file.metadata()?.len();
        let is_sealed_memfd = get_memfd_seals(file)
            .map(|s| (s & (F_SEAL_WRITE | F_SEAL_SHRINK)) == (F_SEAL_WRITE | F_SEAL_SHRINK))
            .unwrap_or(false);
        if is_sealed_memfd {
            Ok(Self::SealedMemfd {
                file,
                total_len,
                pos: 0,
                win_start: 0,
                window: None,
            })
        } else {
            file.seek(SeekFrom::Start(0))?;
            Ok(Self::PlainFile {
                file,
                total_len,
                pos: 0,
            })
        }
    }

    fn from_slice(data: &'a [u8]) -> Self {
        Self::Slice { data, pos: 0 }
    }

    fn len(&self) -> u64 {
        match self {
            Self::SealedMemfd { total_len, .. } | Self::PlainFile { total_len, .. } => *total_len,
            Self::Slice { data, .. } => data.len() as u64,
        }
    }

    fn seek_to(&mut self, offset: u64) -> Result<(), LuopackError> {
        let len = self.len();
        if offset > len {
            return Err(LuopackError::Truncated {
                expected: offset,
                actual: len,
            });
        }
        match self {
            Self::SealedMemfd { pos, .. } => {
                *pos = offset;
                Ok(())
            }
            Self::PlainFile { file, pos, .. } => {
                file.seek(SeekFrom::Start(offset))?;
                *pos = offset;
                Ok(())
            }
            Self::Slice { pos, .. } => {
                *pos = usize::try_from(offset)
                    .map_err(|_| LuopackError::IntegerOverflow("slice seek offset"))?;
                Ok(())
            }
        }
    }

    fn read_exact_bytes(&mut self, dst: &mut [u8]) -> Result<(), LuopackError> {
        let need = dst.len() as u64;
        let mut written = 0usize;
        self.stream_range(need, |chunk| {
            let take = chunk.len();
            dst[written..written + take].copy_from_slice(chunk);
            written += take;
            Ok(())
        })
    }

    fn punch_if_due(&mut self, puncher: &mut HolePunchTracker) -> Result<(), LuopackError> {
        if let Self::PlainFile { file, pos, .. } = self {
            puncher.advance(file, *pos)?;
        }
        Ok(())
    }

    fn punch_remaining(&mut self, puncher: &mut HolePunchTracker) -> Result<(), LuopackError> {
        if let Self::PlainFile {
            file, total_len, ..
        } = self
        {
            puncher.finish(file, *total_len)?;
        }
        Ok(())
    }

    fn stream_range_with_punch<F>(
        &mut self,
        mut remaining: u64,
        puncher: &mut HolePunchTracker,
        mut on_chunk: F,
    ) -> Result<(), LuopackError>
    where
        F: FnMut(&[u8]) -> Result<(), LuopackError>,
    {
        match self {
            Self::PlainFile {
                file,
                total_len,
                pos,
            } => {
                let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = file.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(LuopackError::Truncated {
                            expected: pos.saturating_add(remaining),
                            actual: *total_len,
                        });
                    }
                    on_chunk(&buf[..n])?;
                    *pos += n as u64;
                    remaining -= n as u64;
                    puncher.advance(file, *pos)?;
                }
                Ok(())
            }
            _ => self.stream_range(remaining, on_chunk),
        }
    }

    fn stream_range<F>(&mut self, mut remaining: u64, mut on_chunk: F) -> Result<(), LuopackError>
    where
        F: FnMut(&[u8]) -> Result<(), LuopackError>,
    {
        match self {
            Self::SealedMemfd {
                file,
                total_len,
                pos,
                win_start,
                window,
            } => {
                while remaining > 0 {
                    if *pos >= *total_len {
                        return Err(LuopackError::Truncated {
                            expected: pos.saturating_add(remaining),
                            actual: *total_len,
                        });
                    }
                    let want_win_start =
                        (*pos / MMAP_WINDOW_BYTES as u64) * MMAP_WINDOW_BYTES as u64;
                    let need_remap = match window {
                        Some(_) => *win_start != want_win_start,
                        None => true,
                    };
                    if need_remap {
                        *window = None;
                        let win_len =
                            (*total_len - want_win_start).min(MMAP_WINDOW_BYTES as u64) as usize;
                        let map = MappedMemfd::map_sealed_readonly(file, want_win_start, win_len)?;
                        *win_start = want_win_start;
                        *window = Some(map);
                    }
                    let slice = window.as_ref().expect("mapped window").as_slice();
                    let in_win = (*pos - *win_start) as usize;
                    let avail = slice.len() - in_win;
                    let take = (avail as u64).min(remaining) as usize;
                    on_chunk(&slice[in_win..in_win + take])?;
                    *pos += take as u64;
                    remaining -= take as u64;
                }
                Ok(())
            }
            Self::PlainFile {
                file,
                total_len,
                pos,
            } => {
                let mut buf = [0u8; IO_CHUNK_BYTES];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = file.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(LuopackError::Truncated {
                            expected: pos.saturating_add(remaining),
                            actual: *total_len,
                        });
                    }
                    on_chunk(&buf[..n])?;
                    *pos += n as u64;
                    remaining -= n as u64;
                }
                Ok(())
            }
            Self::Slice { data, pos } => {
                let rem_usize = usize::try_from(remaining)
                    .map_err(|_| LuopackError::IntegerOverflow("slice read length"))?;
                let end = pos
                    .checked_add(rem_usize)
                    .ok_or(LuopackError::IntegerOverflow("slice read end"))?;
                if end > data.len() {
                    return Err(LuopackError::Truncated {
                        expected: end as u64,
                        actual: data.len() as u64,
                    });
                }
                if rem_usize > 0 {
                    on_chunk(&data[*pos..end])?;
                    *pos = end;
                }
                Ok(())
            }
        }
    }
}

fn verify_reader(reader: &mut ArchiveReader<'_>) -> Result<PackSummary, LuopackError> {
    let actual_len = reader.len();
    if actual_len < HEADER_LEN as u64 {
        return Err(LuopackError::Truncated {
            expected: HEADER_LEN as u64,
            actual: actual_len,
        });
    }

    reader.seek_to(0)?;
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact_bytes(&mut header)?;

    if &header[0..8] != LUOPACK_MAGIC {
        return Err(LuopackError::InvalidMagic);
    }

    let version = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let entry_count = u32::from_le_bytes(header[12..16].try_into().unwrap());
    let flags = u32::from_le_bytes(header[16..20].try_into().unwrap());
    let reserved = u32::from_le_bytes(header[20..24].try_into().unwrap());
    let entry_table_len = u64::from_le_bytes(header[24..32].try_into().unwrap());
    let total_payload_len = u64::from_le_bytes(header[32..40].try_into().unwrap());
    let manifest_sha256: [u8; 32] = header[40..72].try_into().unwrap();

    // Check arithmetic overflow and entry_table bounds before any allocation.
    let table_end = (HEADER_LEN as u64)
        .checked_add(entry_table_len)
        .ok_or(LuopackError::IntegerOverflow("header + entry_table_len"))?;
    let expected_total =
        table_end
            .checked_add(total_payload_len)
            .ok_or(LuopackError::IntegerOverflow(
                "header + entry_table_len + total_payload_len",
            ))?;

    if entry_table_len > MAX_ENTRY_TABLE_LEN {
        return Err(LuopackError::LimitExceeded(format!(
            "entry_table_len={entry_table_len} exceeds MAX_ENTRY_TABLE_LEN ({MAX_ENTRY_TABLE_LEN})"
        )));
    }
    if actual_len < table_end {
        return Err(LuopackError::Truncated {
            expected: table_end,
            actual: actual_len,
        });
    }

    let table_len_usize = usize::try_from(entry_table_len)
        .map_err(|_| LuopackError::IntegerOverflow("entry_table_len usize"))?;
    let mut table_buf = vec![0u8; table_len_usize];
    reader.read_exact_bytes(&mut table_buf)?;

    // Authenticate header[0..40] + entry_table before interpreting semantic fields so
    // any 1-bit flip in version, entry_count, flags, reserved, total_payload_len,
    // manifest_sha256, or the entry table itself fails explicitly with ChecksumMismatch.
    let mut manifest_hasher = Sha256::new();
    manifest_hasher.update(&header[0..40]);
    manifest_hasher.update(&table_buf);
    let computed_manifest = manifest_hasher.finalize();
    if computed_manifest != manifest_sha256 {
        return Err(LuopackError::ChecksumMismatch {
            context: "header/manifest".to_string(),
            expected: manifest_sha256,
            actual: computed_manifest,
        });
    }

    if version != LUOPACK_VERSION {
        return Err(LuopackError::UnsupportedVersion(version));
    }
    if (flags & !LUOPACK_FLAG_ENCRYPTED) != 0 || reserved != 0 {
        return Err(LuopackError::UnsupportedFlags { flags, reserved });
    }
    if entry_count > MAX_ENTRY_COUNT {
        return Err(LuopackError::LimitExceeded(format!(
            "entry_count={entry_count} exceeds MAX_ENTRY_COUNT ({MAX_ENTRY_COUNT})"
        )));
    }

    let min_table_bytes = (entry_count as u64)
        .checked_mul((ENTRY_FIXED_LEN + 1) as u64)
        .ok_or(LuopackError::IntegerOverflow("min entry table bytes"))?;
    if min_table_bytes > entry_table_len {
        return Err(LuopackError::InvalidManifest(format!(
            "entry_count={entry_count} impossible for entry_table_len={entry_table_len}"
        )));
    }

    if actual_len < expected_total {
        return Err(LuopackError::Truncated {
            expected: expected_total,
            actual: actual_len,
        });
    }
    if actual_len > expected_total {
        return Err(LuopackError::TrailingData {
            expected: expected_total,
            actual: actual_len,
        });
    }

    let mut entries = Vec::with_capacity(entry_count as usize);
    let mut cursor: usize = 0;
    let mut payload_sum: u64 = 0;
    let mut prev_path: Option<String> = None;

    for idx in 0..entry_count {
        let fixed_end = cursor
            .checked_add(ENTRY_FIXED_LEN)
            .ok_or(LuopackError::IntegerOverflow("entry table cursor"))?;
        if fixed_end > table_buf.len() {
            return Err(LuopackError::InvalidManifest(format!(
                "entry #{idx} header truncated in entry table"
            )));
        }
        let path_len = u32::from_le_bytes(table_buf[cursor..cursor + 4].try_into().unwrap());
        let mode = u32::from_le_bytes(table_buf[cursor + 4..cursor + 8].try_into().unwrap());
        let payload_len =
            u64::from_le_bytes(table_buf[cursor + 8..cursor + 16].try_into().unwrap());
        let payload_sha256: [u8; 32] = table_buf[cursor + 16..cursor + 48].try_into().unwrap();
        cursor = fixed_end;

        if path_len == 0 || (path_len as usize) > MAX_PATH_LEN {
            return Err(LuopackError::InvalidPath {
                path: format!("entry#{idx}"),
                reason: "path_len out of range 1..=MAX_PATH_LEN",
            });
        }
        let path_end = cursor
            .checked_add(path_len as usize)
            .ok_or(LuopackError::IntegerOverflow("entry path end"))?;
        if path_end > table_buf.len() {
            return Err(LuopackError::InvalidManifest(format!(
                "entry #{idx} path truncated in entry table"
            )));
        }
        let path_str = std::str::from_utf8(&table_buf[cursor..path_end]).map_err(|_| {
            LuopackError::InvalidPath {
                path: format!("entry#{idx}"),
                reason: "invalid UTF-8 path bytes",
            }
        })?;
        validate_rel_path(path_str)?;
        if let Some(prev) = &prev_path
            && prev.as_bytes() >= path_str.as_bytes()
        {
            return Err(LuopackError::InvalidManifest(format!(
                "entry paths not strictly sorted / duplicate: '{prev}' >= '{path_str}'"
            )));
        }
        if (mode & !REGULAR_PERM_MASK) != 0 {
            return Err(LuopackError::InvalidManifest(format!(
                "entry '{path_str}' has disallowed mode bits 0o{mode:o}"
            )));
        }
        let payload_offset = payload_sum;
        payload_sum = payload_sum
            .checked_add(payload_len)
            .ok_or(LuopackError::IntegerOverflow("sum of entry payload_len"))?;
        cursor = path_end;

        let path = path_str.to_string();
        prev_path = Some(path.clone());
        entries.push(EntryMeta {
            path,
            mode,
            payload_offset,
            payload_len,
            payload_sha256,
        });
    }

    if cursor != table_buf.len() {
        return Err(LuopackError::InvalidManifest(format!(
            "unparsed trailing bytes in entry table: consumed={cursor} total={}",
            table_buf.len()
        )));
    }
    if payload_sum != total_payload_len {
        return Err(LuopackError::InvalidManifest(format!(
            "sum of entry lengths ({payload_sum}) != header total_payload_len ({total_payload_len})"
        )));
    }

    let path_refs: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    check_prefix_conflicts(&path_refs)?;

    // Verify every entry payload SHA-256 while computing the full archive SHA-256.
    let mut archive_hasher = Sha256::new();
    archive_hasher.update(&header);
    archive_hasher.update(&table_buf);

    for entry in &entries {
        let mut entry_hasher = Sha256::new();
        reader.stream_range(entry.payload_len, |chunk| {
            entry_hasher.update(chunk);
            archive_hasher.update(chunk);
            Ok(())
        })?;
        let actual_sha = entry_hasher.finalize();
        if actual_sha != entry.payload_sha256 {
            return Err(LuopackError::ChecksumMismatch {
                context: format!("entry '{}'", entry.path),
                expected: entry.payload_sha256,
                actual: actual_sha,
            });
        }
    }

    Ok(PackSummary {
        version,
        entry_count,
        flags,
        entry_table_len,
        total_payload_len,
        archive_len: actual_len,
        manifest_sha256,
        archive_sha256: archive_hasher.finalize(),
        entries,
    })
}

/// Verify a `LUOPACK1` archive in memory (header, manifest SHA-256, paths, bounds, and
/// every entry payload SHA-256).
pub fn verify_archive_bytes(bytes: &[u8]) -> Result<PackSummary, LuopackError> {
    let mut reader = ArchiveReader::from_slice(bytes);
    verify_reader(&mut reader)
}

/// Verify a `LUOPACK1` archive stored in a `File` or sealed `memfd` without extracting.
pub fn verify_archive_file(src: &mut File) -> Result<PackSummary, LuopackError> {
    let mut reader = ArchiveReader::from_file(src)?;
    verify_reader(&mut reader)
}

/// Verify a `LUOPACK1` archive stored on disk at `in_archive` (refusing symlinks).
pub fn verify_archive_path(in_archive: &Path) -> Result<PackSummary, LuopackError> {
    let mut file = open_archive_input_file(in_archive)?;
    verify_archive_file(&mut file)
}

fn open_archive_input_file(in_archive: &Path) -> Result<File, LuopackError> {
    let clean = strip_trailing_slashes(in_archive);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(&clean)
        .map_err(|e| {
            if e.raw_os_error() == Some(ELOOP) {
                LuopackError::UnsafeFilesystem(format!(
                    "refusing symlink at archive input '{}'",
                    clean.display()
                ))
            } else {
                LuopackError::Io(e)
            }
        })?;
    if !file.metadata()?.file_type().is_file() {
        return Err(LuopackError::UnsafeFilesystem(format!(
            "archive input '{}' is not a regular file",
            clean.display()
        )));
    }
    Ok(file)
}

/// Pre-flight check existing paths under `root_dir_fd` so any pre-existing symlink or
/// non-regular target collision aborts BEFORE a single directory or file is created.
fn preflight_existing_tree(root_dir_fd: RawFd, entries: &[EntryMeta]) -> Result<(), LuopackError> {
    for entry in entries {
        let mut parts = entry.path.split('/').peekable();
        let mut owned_dir: Option<File> = None;
        let mut cur_fd = root_dir_fd;
        while let Some(comp) = parts.next() {
            let cname = str_to_cstring(comp)?;
            let Some(meta) = probe_at_nofollow(cur_fd, &cname)? else {
                break;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(LuopackError::UnsafeFilesystem(format!(
                    "refusing pre-existing symlink along target path '{}'",
                    entry.path
                )));
            }
            if parts.peek().is_some() {
                if !ft.is_dir() {
                    return Err(LuopackError::UnsafeFilesystem(format!(
                        "pre-existing non-directory component '{comp}' blocks '{}'",
                        entry.path
                    )));
                }
                let next = openat_raw(
                    cur_fd,
                    &cname,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                    0,
                )
                .map_err(|e| {
                    if e.raw_os_error() == Some(ELOOP) || e.raw_os_error() == Some(ENOTDIR) {
                        LuopackError::UnsafeFilesystem(format!(
                            "refusing symlink or non-directory component '{comp}' in '{}'",
                            entry.path
                        ))
                    } else {
                        LuopackError::Io(e)
                    }
                })?;
                cur_fd = next.as_raw_fd();
                owned_dir = Some(next);
            } else if !ft.is_file() {
                return Err(LuopackError::UnsafeFilesystem(format!(
                    "pre-existing non-regular target blocks '{}'",
                    entry.path
                )));
            }
        }
        drop(owned_dir);
    }
    Ok(())
}

fn ensure_out_dir(out_dir: &Path, entries: &[EntryMeta]) -> Result<File, LuopackError> {
    let clean = strip_trailing_slashes(out_dir);
    let cpath = path_to_cstring(&clean)?;
    // SAFETY: `cpath` is a valid NUL-terminated C string.
    let mk_rc = unsafe { mkdir(cpath.as_ptr(), 0o700) };
    if mk_rc == 0 {
        let dir_fd = open_dir_nofollow(&clean, "output directory")?;
        dir_fd.set_permissions(Permissions::from_mode(0o700))?;
        return Ok(dir_fd);
    }
    let mk_err = io::Error::last_os_error();
    if mk_err.raw_os_error() != Some(EEXIST) {
        return Err(LuopackError::Io(mk_err));
    }
    let dir_fd = open_dir_nofollow(&clean, "output directory")?;
    preflight_existing_tree(dir_fd.as_raw_fd(), entries)?;
    Ok(dir_fd)
}

fn ensure_parent_dir(
    root_dir_fd: RawFd,
    rel_path: &str,
) -> Result<(Option<File>, &str), LuopackError> {
    let mut parts = rel_path.split('/').peekable();
    let mut owned_dir: Option<File> = None;
    let mut cur_fd = root_dir_fd;
    while let Some(comp) = parts.next() {
        if parts.peek().is_none() {
            return Ok((owned_dir, comp));
        }
        let cname = str_to_cstring(comp)?;
        let next = match openat_raw(
            cur_fd,
            &cname,
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
            0,
        ) {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(ENOENT) => {
                // SAFETY: `cur_fd` is an open directory FD and `cname` is a valid C string.
                let rc = unsafe { mkdirat(cur_fd, cname.as_ptr(), 0o700) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(EEXIST) {
                        return Err(LuopackError::Io(err));
                    }
                }
                let f = openat_raw(
                    cur_fd,
                    &cname,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                    0,
                )
                .map_err(|oe| {
                    if oe.raw_os_error() == Some(ELOOP) || oe.raw_os_error() == Some(ENOTDIR) {
                        LuopackError::UnsafeFilesystem(format!(
                            "refusing symlink or non-directory component '{comp}' in '{rel_path}'"
                        ))
                    } else {
                        LuopackError::Io(oe)
                    }
                })?;
                f.set_permissions(Permissions::from_mode(0o700))?;
                f
            }
            Err(e) if e.raw_os_error() == Some(ELOOP) || e.raw_os_error() == Some(ENOTDIR) => {
                return Err(LuopackError::UnsafeFilesystem(format!(
                    "refusing symlink or non-directory component '{comp}' in '{rel_path}'"
                )));
            }
            Err(e) => return Err(LuopackError::Io(e)),
        };
        cur_fd = next.as_raw_fd();
        owned_dir = Some(next);
    }
    Err(LuopackError::InvalidPath {
        path: rel_path.to_string(),
        reason: "empty path",
    })
}

fn decrypt_entry_stream<W: Write>(
    reader: &mut ArchiveReader<'_>,
    entry_idx: u32,
    entry: &EntryMeta,
    key_rec: &EphemeralKeyRecord,
    puncher: &mut HolePunchTracker,
    output: &mut W,
) -> Result<u64, LuopackError> {
    let expected_stored_len = entry.payload_len;
    let expected_sha256 = &entry.payload_sha256;
    let context = entry.path.as_str();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut remaining = expected_stored_len;
    let mut ctr: u64 = 0;
    let mut plain_total: u64 = 0;
    let mut saw_final = false;
    let mut entry_hasher = Sha256::new();

    while remaining > 0 {
        if saw_final {
            zeroize_bytes(&mut buf);
            return Err(LuopackError::TrailingData {
                expected: expected_stored_len - remaining,
                actual: expected_stored_len,
            });
        }
        if remaining < AEAD_FRAME_OVERHEAD {
            zeroize_bytes(&mut buf);
            return Err(LuopackError::Truncated {
                expected: expected_stored_len + (AEAD_FRAME_OVERHEAD - remaining),
                actual: expected_stored_len,
            });
        }
        let mut len_le = [0u8; 4];
        reader.read_exact_bytes(&mut len_le)?;
        entry_hasher.update(&len_le);
        remaining -= 4;

        let chunk_len = u32::from_le_bytes(len_le) as usize;
        if chunk_len > STREAM_CHUNK_BYTES {
            zeroize_bytes(&mut buf);
            return Err(LuopackError::LimitExceeded(format!(
                "{context} AEAD chunk length {chunk_len} exceeds STREAM_CHUNK_BYTES ({STREAM_CHUNK_BYTES})"
            )));
        }
        let need = (chunk_len as u64) + (TAG_LEN as u64);
        if need > remaining {
            zeroize_bytes(&mut buf);
            return Err(LuopackError::Truncated {
                expected: expected_stored_len + (need - remaining),
                actual: expected_stored_len,
            });
        }
        if chunk_len > 0 {
            reader.read_exact_bytes(&mut buf[..chunk_len])?;
            entry_hasher.update(&buf[..chunk_len]);
            remaining -= chunk_len as u64;
        }
        let mut tag = [0u8; TAG_LEN];
        reader.read_exact_bytes(&mut tag)?;
        entry_hasher.update(&tag);
        remaining -= TAG_LEN as u64;

        let is_final = chunk_len == 0;
        let nonce = derive_chunk_nonce(key_rec.base_nonce(), entry_idx, ctr);
        let aad = build_chunk_aad(entry_idx, ctr, is_final);
        if !aead_decrypt_in_place(key_rec.key(), &nonce, &aad, &mut buf[..chunk_len], &tag) {
            zeroize_bytes(&mut buf);
            return Err(LuopackError::ChecksumMismatch {
                context: format!("{context} AEAD chunk #{ctr}"),
                expected: [0u8; 32],
                actual: [0u8; 32],
            });
        }
        if is_final {
            saw_final = true;
        } else {
            output.write_all(&buf[..chunk_len])?;
            plain_total = plain_total
                .checked_add(chunk_len as u64)
                .ok_or(LuopackError::IntegerOverflow("decrypted plaintext bytes"))?;
        }
        ctr = ctr
            .checked_add(1)
            .ok_or(LuopackError::IntegerOverflow("AEAD chunk counter"))?;
        reader.punch_if_due(puncher)?;
    }

    zeroize_bytes(&mut buf);
    if !saw_final {
        return Err(LuopackError::Truncated {
            expected: expected_stored_len + AEAD_FRAME_OVERHEAD,
            actual: expected_stored_len,
        });
    }
    let actual_sha = entry_hasher.finalize();
    if actual_sha != *expected_sha256 {
        return Err(LuopackError::ChecksumMismatch {
            context: format!("extract verification of '{context}'"),
            expected: *expected_sha256,
            actual: actual_sha,
        });
    }
    Ok(plain_total)
}

fn check_encryption_flag_match(flags: u32, expect_encrypted: bool) -> Result<(), LuopackError> {
    let is_enc = (flags & LUOPACK_FLAG_ENCRYPTED) != 0;
    if is_enc && !expect_encrypted {
        return Err(LuopackError::InvalidManifest(
            "archive is encrypted (LUOPACK_FLAG_ENCRYPTED); pass --ephemeral-key".to_string(),
        ));
    }
    if !is_enc && expect_encrypted {
        return Err(LuopackError::InvalidManifest(
            "archive is plaintext (flags=0) but --ephemeral-key was supplied".to_string(),
        ));
    }
    Ok(())
}

/// Pre-flight check and full SHA-256 verification before extracting a directory archive.
/// Safe to run BEFORE `LIVEUPDATE_SESSION_FINISH` in `--punch-hole` mode (O(1) RAM).
pub fn preflight_unpack_dir(
    src: &mut File,
    out_dir: &Path,
    punch_hole_enabled: bool,
    expect_encrypted: bool,
) -> Result<PackSummary, LuopackError> {
    if punch_hole_enabled {
        ensure_unsealed_for_punch_hole(src)?;
    }
    let mut reader = ArchiveReader::from_file(src)?;
    let summary = verify_reader(&mut reader)?;
    check_encryption_flag_match(summary.flags, expect_encrypted)?;

    // If `out_dir` already exists, verify no symlink/type collisions BEFORE session finish.
    let clean = strip_trailing_slashes(out_dir);
    match open_path_raw(&clean, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0) {
        Ok(dir_fd) => preflight_existing_tree(dir_fd.as_raw_fd(), &summary.entries)?,
        Err(e) if e.raw_os_error() == Some(ENOENT) => {}
        Err(e) if e.raw_os_error() == Some(ELOOP) => {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "refusing symlink at output directory '{}'",
                clean.display()
            )));
        }
        Err(e) if e.raw_os_error() == Some(ENOTDIR) => {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "output directory '{}' is not a directory",
                clean.display()
            )));
        }
        Err(e) => return Err(LuopackError::Io(e)),
    }
    Ok(summary)
}

/// Extract an already-preflighted `LUOPACK1` archive into `out_dir` with optional AEAD
/// decryption and 8 MiB streaming hole-punching (`--punch-hole`).
pub fn extract_verified_dir(
    src: &mut File,
    summary: &PackSummary,
    out_dir: &Path,
    opts: UnpackOptions<'_>,
) -> Result<(), LuopackError> {
    check_encryption_flag_match(summary.flags, opts.key.is_some())?;
    if opts.punch_hole {
        ensure_unsealed_for_punch_hole(src)?;
    }

    let root_dir = ensure_out_dir(out_dir, &summary.entries)?;
    if opts.mode == ExtractMode::Force0600 {
        root_dir.set_permissions(Permissions::from_mode(0o700))?;
    }

    let mut reader = ArchiveReader::from_file(src)?;
    let mut puncher = HolePunchTracker::new(opts.punch_hole)?;
    let payload_start = (HEADER_LEN as u64)
        .checked_add(summary.entry_table_len)
        .ok_or(LuopackError::IntegerOverflow("payload_start"))?;

    for (idx, entry) in summary.entries.iter().enumerate() {
        let entry_idx = u32::try_from(idx)
            .map_err(|_| LuopackError::LimitExceeded("entry index overflows u32".into()))?;
        let (parent_holder, leaf) = ensure_parent_dir(root_dir.as_raw_fd(), &entry.path)?;
        let parent_fd = parent_holder
            .as_ref()
            .map_or(root_dir.as_raw_fd(), |f| f.as_raw_fd());
        let leaf_c = str_to_cstring(leaf)?;

        if let Some(meta) = probe_at_nofollow(parent_fd, &leaf_c)? {
            if meta.file_type().is_symlink() {
                return Err(LuopackError::UnsafeFilesystem(format!(
                    "refusing pre-existing symlink at target '{}'",
                    entry.path
                )));
            }
            if !meta.file_type().is_file() {
                return Err(LuopackError::UnsafeFilesystem(format!(
                    "refusing non-regular existing target '{}'",
                    entry.path
                )));
            }
        }

        let (mut tmp_file, tmp_c, mut guard) =
            create_unique_temp_file(parent_fd, idx as u64, false)?;
        let entry_start = payload_start
            .checked_add(entry.payload_offset)
            .ok_or(LuopackError::IntegerOverflow("entry payload start"))?;
        reader.seek_to(entry_start)?;

        if let Some(key_rec) = opts.key {
            let _ = decrypt_entry_stream(
                &mut reader,
                entry_idx,
                entry,
                key_rec,
                &mut puncher,
                &mut tmp_file,
            )?;
        } else {
            let mut write_hasher = Sha256::new();
            reader.stream_range_with_punch(entry.payload_len, &mut puncher, |chunk| {
                write_hasher.update(chunk);
                tmp_file.write_all(chunk)?;
                Ok(())
            })?;
            let written_sha = write_hasher.finalize();
            if written_sha != entry.payload_sha256 {
                return Err(LuopackError::ChecksumMismatch {
                    context: format!("extract verification of '{}'", entry.path),
                    expected: entry.payload_sha256,
                    actual: written_sha,
                });
            }
        }

        let target_mode = match opts.mode {
            ExtractMode::PreserveClamped => clamp_regular_mode(entry.mode),
            ExtractMode::Force0600 => 0o600,
        };
        tmp_file.set_permissions(Permissions::from_mode(target_mode))?;
        drop(tmp_file);

        // SAFETY: `parent_fd` is open and `tmp_c`/`leaf_c` are valid NUL-terminated C strings.
        let rc = unsafe { renameat(parent_fd, tmp_c.as_ptr(), parent_fd, leaf_c.as_ptr()) };
        if rc < 0 {
            return Err(LuopackError::Io(io::Error::last_os_error()));
        }
        guard.disarm();
    }

    reader.punch_remaining(&mut puncher)?;
    Ok(())
}

/// Verify and extract a `LUOPACK1` archive from `src` with full options (mode, `--punch-hole`,
/// and optional `--ephemeral-key`).
pub fn unpack_memfd_to_dir_with_options(
    src: &mut File,
    out_dir: &Path,
    opts: UnpackOptions<'_>,
) -> Result<PackSummary, LuopackError> {
    let summary = preflight_unpack_dir(src, out_dir, opts.punch_hole, opts.key.is_some())?;
    extract_verified_dir(src, &summary, out_dir, opts)?;
    Ok(summary)
}

/// Verify header, manifest SHA-256, and EVERY entry's payload SHA-256 first, then extract
/// all files atomically into `out_dir` (`0700` dirs, `0600` temp staging files, symlink-proof
/// `openat`/`mkdirat`/`renameat`). Writes ZERO files if any verification or pre-flight check fails.
pub fn unpack_file_to_dir(
    src: &mut File,
    out_dir: &Path,
    mode: ExtractMode,
) -> Result<PackSummary, LuopackError> {
    unpack_memfd_to_dir_with_options(
        src,
        out_dir,
        UnpackOptions {
            mode,
            punch_hole: false,
            key: None,
        },
    )
}

/// Open local archive file `in_archive` (refusing symlinks), verify completely, and extract
/// atomically into `out_dir`.
pub fn unpack_archive_path_to_dir(
    in_archive: &Path,
    out_dir: &Path,
    mode: ExtractMode,
) -> Result<PackSummary, LuopackError> {
    let mut file = open_archive_input_file(in_archive)?;
    unpack_file_to_dir(&mut file, out_dir, mode)
}

/// Pre-flight check and full SHA-256 verification of a single-entry `criu.stream` `LUOPACK1`
/// archive before streaming out (safe to run BEFORE `LIVEUPDATE_SESSION_FINISH` in O(1) RAM).
pub fn preflight_unpack_stream(
    src: &mut File,
    punch_hole_enabled: bool,
    expect_encrypted: bool,
) -> Result<PackSummary, LuopackError> {
    if punch_hole_enabled {
        ensure_unsealed_for_punch_hole(src)?;
    }
    let mut reader = ArchiveReader::from_file(src)?;
    let summary = verify_reader(&mut reader)?;
    check_encryption_flag_match(summary.flags, expect_encrypted)?;
    if summary.entry_count != 1 || summary.entries[0].path != STREAM_ENTRY_NAME {
        return Err(LuopackError::InvalidManifest(format!(
            "unpack-stream expects single entry '{STREAM_ENTRY_NAME}', found {} entries",
            summary.entry_count
        )));
    }
    Ok(summary)
}

/// Stream an already-preflighted single-entry `criu.stream` `LUOPACK1` payload to `output`,
/// authenticating AEAD chunks if `key` is set and punching holes every 8 MiB if `punch_hole`
/// is enabled. Returns total plaintext bytes written.
pub fn extract_verified_stream<W: Write>(
    src: &mut File,
    summary: &PackSummary,
    output: &mut W,
    punch_hole_enabled: bool,
    key: Option<&EphemeralKeyRecord>,
) -> Result<u64, LuopackError> {
    check_encryption_flag_match(summary.flags, key.is_some())?;
    if punch_hole_enabled {
        ensure_unsealed_for_punch_hole(src)?;
    }
    if summary.entry_count != 1 || summary.entries[0].path != STREAM_ENTRY_NAME {
        return Err(LuopackError::InvalidManifest(format!(
            "unpack-stream expects single entry '{STREAM_ENTRY_NAME}'"
        )));
    }
    let entry = &summary.entries[0];
    let payload_start = (HEADER_LEN as u64)
        .checked_add(summary.entry_table_len)
        .ok_or(LuopackError::IntegerOverflow("payload_start"))?;

    let mut reader = ArchiveReader::from_file(src)?;
    let mut puncher = HolePunchTracker::new(punch_hole_enabled)?;
    reader.seek_to(payload_start)?;

    let plain_bytes = if let Some(key_rec) = key {
        decrypt_entry_stream(&mut reader, 0, entry, key_rec, &mut puncher, output)?
    } else {
        let mut write_hasher = Sha256::new();
        reader.stream_range_with_punch(entry.payload_len, &mut puncher, |chunk| {
            write_hasher.update(chunk);
            output.write_all(chunk)?;
            Ok(())
        })?;
        let written_sha = write_hasher.finalize();
        if written_sha != entry.payload_sha256 {
            return Err(LuopackError::ChecksumMismatch {
                context: format!("extract verification of '{STREAM_ENTRY_NAME}'"),
                expected: entry.payload_sha256,
                actual: written_sha,
            });
        }
        entry.payload_len
    };

    output.flush()?;
    reader.punch_remaining(&mut puncher)?;
    Ok(plain_bytes)
}

/// Atomically extract an already-preflighted `criu.stream` payload to `out_path` via a
/// `0600` `O_CREAT | O_EXCL | O_NOFOLLOW` temp file + `renameat` (refusing symlinks).
pub fn extract_verified_stream_to_path(
    src: &mut File,
    summary: &PackSummary,
    out_path: &Path,
    punch_hole_enabled: bool,
    key: Option<&EphemeralKeyRecord>,
) -> Result<u64, LuopackError> {
    let clean_out = strip_trailing_slashes(out_path);
    let Some(leaf_os) = clean_out.file_name() else {
        return Err(LuopackError::InvalidPath {
            path: clean_out.to_string_lossy().into_owned(),
            reason: "stream output path missing filename",
        });
    };
    let parent_path = match clean_out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_fd = open_dir_nofollow(parent_path, "stream output parent directory")?;
    let leaf_c = CString::new(leaf_os.as_bytes()).map_err(|_| LuopackError::InvalidPath {
        path: clean_out.to_string_lossy().into_owned(),
        reason: "NUL byte in stream output filename",
    })?;
    if let Some(meta) = probe_at_nofollow(parent_fd.as_raw_fd(), &leaf_c)? {
        if meta.file_type().is_symlink() {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "refusing pre-existing symlink at stream output '{}'",
                clean_out.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(LuopackError::UnsafeFilesystem(format!(
                "stream output '{}' exists and is not a regular file",
                clean_out.display()
            )));
        }
    }

    let (mut tmp_file, tmp_c, mut guard) =
        create_unique_temp_file(parent_fd.as_raw_fd(), 0, false)?;
    let plain_bytes =
        extract_verified_stream(src, summary, &mut tmp_file, punch_hole_enabled, key)?;
    drop(tmp_file);

    // SAFETY: `parent_fd` is open and `tmp_c`/`leaf_c` are valid NUL-terminated C strings.
    let rc = unsafe {
        renameat(
            parent_fd.as_raw_fd(),
            tmp_c.as_ptr(),
            parent_fd.as_raw_fd(),
            leaf_c.as_ptr(),
        )
    };
    if rc < 0 {
        return Err(LuopackError::Io(io::Error::last_os_error()));
    }
    guard.disarm();
    Ok(plain_bytes)
}

/// Verify and stream a single-entry `criu.stream` `LUOPACK1` `memfd` directly to `output`.
pub fn unpack_stream_from_memfd<W: Write>(
    src: &mut File,
    output: &mut W,
    punch_hole_enabled: bool,
    key: Option<&EphemeralKeyRecord>,
) -> Result<(PackSummary, u64), LuopackError> {
    let summary = preflight_unpack_stream(src, punch_hole_enabled, key.is_some())?;
    let plain_bytes = extract_verified_stream(src, &summary, output, punch_hole_enabled, key)?;
    Ok((summary, plain_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rel_path_rejects_traversal_absolute_nul_and_control_chars() {
        for ok in [
            "core-1.img",
            "pages-1.img",
            "nested/dir/file.bin",
            "a/b/c/d.txt",
            ".hidden",
            "file..with..dots",
        ] {
            assert!(validate_rel_path(ok).is_ok(), "should accept '{ok}'");
        }
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "../escape",
            "..",
            ".",
            "./foo",
            "a/./b",
            "a/../../b",
            "a/b/..",
            "a//b",
            "dir/",
            "bad\0nul",
            "bad\nline",
            "bad\rcr",
            "bad\x07bell",
            "bad\x7fdel",
            "bad\u{0085}c1",
        ] {
            assert!(
                matches!(
                    validate_rel_path(bad),
                    Err(LuopackError::InvalidPath { .. })
                ),
                "must reject '{bad:?}'"
            );
        }
        let long_comp = "a".repeat(256);
        assert!(matches!(
            validate_rel_path(&long_comp),
            Err(LuopackError::InvalidPath { .. })
        ));
    }

    #[test]
    fn clamp_regular_mode_strips_special_and_filetype_bits() {
        assert_eq!(clamp_regular_mode(0o100644), 0o644);
        assert_eq!(clamp_regular_mode(0o104755), 0o755);
        assert_eq!(clamp_regular_mode(0o102750), 0o750);
        assert_eq!(clamp_regular_mode(0o101600), 0o600);
        assert_eq!(clamp_regular_mode(0o007777), 0o777);
    }

    #[test]
    fn verify_rejects_bogus_magic_truncation_and_overflow_without_panic_or_oom() {
        // Short buffer (< HEADER_LEN)
        assert!(matches!(
            verify_archive_bytes(b"LUOPACK"),
            Err(LuopackError::Truncated { .. })
        ));
        assert!(matches!(
            verify_archive_bytes(&[0u8; 71]),
            Err(LuopackError::Truncated { .. })
        ));

        // Bogus magic
        let mut bogus = [0u8; HEADER_LEN];
        bogus[0..8].copy_from_slice(b"NOTLUOPK");
        assert!(matches!(
            verify_archive_bytes(&bogus),
            Err(LuopackError::InvalidMagic)
        ));

        // Integer overflow in header + entry_table_len
        let mut ovf1 = [0u8; HEADER_LEN];
        ovf1[0..40].copy_from_slice(&build_header_prefix(1, 0, 0, 0, u64::MAX, 0));
        assert!(matches!(
            verify_archive_bytes(&ovf1),
            Err(LuopackError::IntegerOverflow(_))
        ));

        // Integer overflow in table_end + total_payload_len
        let mut ovf2 = [0u8; HEADER_LEN];
        ovf2[0..40].copy_from_slice(&build_header_prefix(1, 0, 0, 0, 64, u64::MAX - 10));
        assert!(matches!(
            verify_archive_bytes(&ovf2),
            Err(LuopackError::IntegerOverflow(_))
        ));

        // Huge entry_table_len beyond MAX_ENTRY_TABLE_LEN -> LimitExceeded (never allocates!)
        let mut huge_tbl = [0u8; HEADER_LEN];
        huge_tbl[0..40].copy_from_slice(&build_header_prefix(
            1,
            1,
            0,
            0,
            MAX_ENTRY_TABLE_LEN + 1,
            0,
        ));
        assert!(matches!(
            verify_archive_bytes(&huge_tbl),
            Err(LuopackError::LimitExceeded(_))
        ));

        // Forged huge entry_count with valid manifest_sha256 -> LimitExceeded / InvalidManifest (no OOM!)
        let mut huge_cnt = [0u8; HEADER_LEN];
        huge_cnt[0..40].copy_from_slice(&build_header_prefix(1, u32::MAX, 0, 0, 0, 0));
        let mut h = Sha256::new();
        h.update(&huge_cnt[0..40]);
        huge_cnt[40..72].copy_from_slice(&h.finalize());
        assert!(matches!(
            verify_archive_bytes(&huge_cnt),
            Err(LuopackError::LimitExceeded(_))
        ));

        // Entry count within MAX_ENTRY_COUNT but impossible for empty entry_table_len
        let mut bogus_cnt = [0u8; HEADER_LEN];
        bogus_cnt[0..40].copy_from_slice(&build_header_prefix(1, 10, 0, 0, 0, 0));
        let mut h2 = Sha256::new();
        h2.update(&bogus_cnt[0..40]);
        bogus_cnt[40..72].copy_from_slice(&h2.finalize());
        assert!(matches!(
            verify_archive_bytes(&bogus_cnt),
            Err(LuopackError::InvalidManifest(_))
        ));
    }

    #[test]
    fn verify_rejects_crafted_traversal_and_suid_entries_with_valid_checksums() {
        fn build_single_entry_archive(path: &[u8], mode: u32, payload: &[u8]) -> Vec<u8> {
            let mut ph = Sha256::new();
            ph.update(payload);
            let psha = ph.finalize();

            let mut tbl = Vec::new();
            tbl.extend_from_slice(&(path.len() as u32).to_le_bytes());
            tbl.extend_from_slice(&mode.to_le_bytes());
            tbl.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            tbl.extend_from_slice(&psha);
            tbl.extend_from_slice(path);

            let hdr = build_header_prefix(1, 1, 0, 0, tbl.len() as u64, payload.len() as u64);
            let mut mh = Sha256::new();
            mh.update(&hdr);
            mh.update(&tbl);
            let msha = mh.finalize();

            let mut out = Vec::new();
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&msha);
            out.extend_from_slice(&tbl);
            out.extend_from_slice(payload);
            out
        }

        for bad_path in [
            b"../escape".as_slice(),
            b"/etc/passwd".as_slice(),
            b"a/../../b".as_slice(),
            b"bad\0nul".as_slice(),
            b"bad\nctrl".as_slice(),
            b"\xff\xfe".as_slice(),
        ] {
            let arc = build_single_entry_archive(bad_path, 0o600, b"x");
            assert!(
                matches!(
                    verify_archive_bytes(&arc),
                    Err(LuopackError::InvalidPath { .. })
                ),
                "must reject crafted archive path {bad_path:?}"
            );
        }

        // SUID bit must be rejected even with valid SHA-256.
        let suid_arc = build_single_entry_archive(b"suid.bin", 0o4755, b"x");
        assert!(matches!(
            verify_archive_bytes(&suid_arc),
            Err(LuopackError::InvalidManifest(_))
        ));
    }
}
