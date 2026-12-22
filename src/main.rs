//! `luo-warmcache`: Linux Live Update Orchestrator (`LUO`) warm-RAM cache helper.
//!
//! Modes:
//! - `preserve <session> <size_mib> [--hold] [--barrier] [pci_dev_path ...]`:
//!   Preserves a deterministic `<size_mib>` MiB RAM `memfd` (and optional PCI LUO
//!   device fds) using a session passed via `LISTEN_FDS`/`LISTEN_FDNAMES`, a
//!   `NOTIFY_SOCKET` `FDSTORE=1` handoff (optionally synchronized with `BARRIER=1`
//!   via `--barrier`), or a direct `/dev/liveupdate` session held alive with `--hold`,
//!   then prints its real FIPS 180-4 SHA-256 digest. Refuses to exit and drop an
//!   unowned outgoing session.
//! - `retrieve <session> <size_mib> [pci|<count>]`:
//!   Retrieves the preserved `memfd` (and optional PCI LUO fds) across real `kexec`,
//!   verifies exact size, every byte, and SHA-256 digest, and finishes the session.
//! - `rearm <session> <size_mib> [--hold] [--barrier] [pci_dev_path ...]`:
//!   Multi-hop Live Update handoff: retrieves & verifies the incoming preserved
//!   `memfd` (and optional PCI LUO fds), calls `LIVEUPDATE_SESSION_FINISH` and
//!   closes the incoming session, creates a fresh outgoing LUO session with the
//!   same kernel session name, re-preserves the exact same `memfd` and PCI fds,
//!   and requires either `NOTIFY_SOCKET` (`FDSTORE=1`) handoff or `--hold`.
//! - `systemd-daemon <fd_name> <size_mib>` (EXPERIMENTAL — untested on live systemd 262 PID 1):
//!   Runs under a `Type=notify` + `NotifyAccess=main` service manager passing a LUO
//!   session via `LISTEN_FDS`: checks `NOTIFY_SOCKET` before finishing an incoming
//!   session, distinguishes cold outgoing sessions strictly by `EINVAL` (never
//!   `ENOENT`), recovers from same-kernel `EEXIST` restarts, and signals `READY=1`.

use luo_rs::sha256::{Sha256, hex};
use luo_rs::{
    LiveUpdate, LuoSession, create_memfd, sd_notify_barrier, sd_notify_fdstore,
    sd_notify_fdstore_remove, sd_notify_ready,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::process::ExitCode;
use std::time::Duration;

const CHUNK_BYTES: usize = 64 * 1024;
const TOKEN_WARM_MEMFD: u64 = 0x5741_524D_0001;
const TOKEN_PCI_DEV: u64 = 0x5741_524D_0002;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

const USAGE: &str = "usage: luo-warmcache <preserve|retrieve|rearm|systemd-daemon> <session> <size_mib> [--hold] [--barrier] [pci|<count>|pci_dev_path ...]";

fn fill_deterministic(buf: &mut [u8], offset: u64) {
    for (i, slot) in buf.iter_mut().enumerate() {
        let pos = offset.wrapping_add(i as u64);
        let x = pos.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        *slot = ((x >> 56) ^ (x >> 24) ^ pos) as u8;
    }
}

fn populate_memfd(file: &mut File, total_bytes: u64) -> io::Result<[u8; 32]> {
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut hasher = Sha256::new();
    let mut off = 0u64;
    while off < total_bytes {
        let n = ((total_bytes - off) as usize).min(CHUNK_BYTES);
        fill_deterministic(&mut buf[..n], off);
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])?;
        off += n as u64;
    }
    Ok(hasher.finalize())
}

fn verify_memfd(file: &mut File, total_bytes: u64) -> io::Result<[u8; 32]> {
    let actual_len = file.metadata()?.len();
    if actual_len != total_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("preserved memfd size mismatch: actual={actual_len} expect={total_bytes}"),
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut actual = vec![0u8; CHUNK_BYTES];
    let mut expect = vec![0u8; CHUNK_BYTES];
    let mut actual_hash = Sha256::new();
    let mut off = 0u64;
    while off < total_bytes {
        let n = ((total_bytes - off) as usize).min(CHUNK_BYTES);
        file.read_exact(&mut actual[..n])?;
        fill_deterministic(&mut expect[..n], off);
        if actual[..n] != expect[..n] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("byte mismatch in preserved memfd at offset {off}"),
            ));
        }
        actual_hash.update(&actual[..n]);
        off += n as u64;
    }
    Ok(actual_hash.finalize())
}

fn acquire_session(name: &str, retrieve: bool) -> io::Result<(LuoSession, &'static str, bool)> {
    // SAFETY: Single-threaded CLI startup; no other code in this process claims or closes
    // inherited `LISTEN_FDS` descriptors.
    if let Some(sess) = unsafe { LuoSession::from_systemd(name)? } {
        return Ok((sess, "systemd-LISTEN_FDS", true));
    }
    let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))?;
    let sess = if retrieve {
        luo.retrieve_session(name)?
    } else {
        luo.create_session(name)?
    };
    Ok((sess, "/dev/liveupdate", false))
}

fn parse_pci_count(raw: Option<&String>) -> io::Result<usize> {
    match raw {
        None => Ok(0),
        Some(s) if s == "pci" => Ok(1),
        Some(s) => s.parse::<usize>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid PCI count '{s}' (expected 'pci' or non-negative integer)"),
            )
        }),
    }
}

struct ModeFlags<'a> {
    hold: bool,
    barrier: bool,
    paths: Vec<&'a str>,
}

fn split_mode_flags(rest: &[String]) -> ModeFlags<'_> {
    let mut hold = false;
    let mut barrier = false;
    let mut paths = Vec::new();
    for item in rest {
        match item.as_str() {
            "--hold" => hold = true,
            "--barrier" => barrier = true,
            other => paths.push(other),
        }
    }
    ModeFlags {
        hold,
        barrier,
        paths,
    }
}

fn require_notify_socket() -> io::Result<()> {
    match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "NOTIFY_SOCKET unset under systemd-daemon (ensure Type=notify and NotifyAccess=main)",
        )),
    }
}

fn hold_forever(sess: LuoSession, _mfd: File, _pci: Vec<File>) -> ! {
    let _keep = (sess, _mfd, _pci);
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
    }
    let cmd = args[1].as_str();
    let session_name = args[2].as_str();
    let size_mib: u64 = args[3].parse().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "size_mib must be positive int")
    })?;
    let total_bytes = size_mib
        .checked_mul(1024 * 1024)
        .filter(|&b| b > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid size_mib"))?;

    match cmd {
        "preserve" => {
            let flags = split_mode_flags(&args[4..]);
            let (sess, source, externally_owned) = acquire_session(session_name, false)?;
            let kernel_name = sess.name()?;
            let mut mfd = create_memfd("luo-rs-warmcache")?;
            let digest = populate_memfd(&mut mfd, total_bytes)?;
            sess.preserve_fd(&mfd, TOKEN_WARM_MEMFD)?;
            let mut pci_kept: Vec<File> = Vec::new();
            for (idx, pci_path) in flags.paths.iter().enumerate() {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pf = OpenOptions::new().read(true).write(true).open(pci_path)?;
                sess.preserve_fd(&pf, token)?;
                println!("LUO-RS: preserved PCI device {pci_path} (token=0x{token:x})");
                pci_kept.push(pf);
            }
            let stored = if !externally_owned && !flags.hold {
                sd_notify_fdstore(session_name, &sess)?
            } else {
                false
            };
            if !externally_owned && !stored && !flags.hold {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "standalone preserve would close the sole session FD and unpreserve all files on exit; pass --hold or run with LISTEN_FDS / NOTIFY_SOCKET",
                ));
            }
            let barrier_ok = if stored && flags.barrier {
                sd_notify_barrier(BARRIER_TIMEOUT)?
            } else {
                false
            };
            println!(
                "\nLUO-RS: PRESERVED session='{kernel_name}' via={source} fdstore={stored} barrier={barrier_ok} hold={} size={size_mib}MiB sha256={}",
                flags.hold,
                hex(&digest)
            );
            let _ = io::stdout().flush();
            if flags.hold {
                hold_forever(sess, mfd, pci_kept);
            }
            if stored && !barrier_ok {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        }
        "retrieve" => {
            if args.len() > 5 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
            }
            let pci_count = parse_pci_count(args.get(4))?;
            let (sess, source, _) = acquire_session(session_name, true)?;
            let kernel_name = sess.name()?;
            for idx in 0..pci_count {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pci_fd = sess.retrieve_fd(token)?;
                println!(
                    "LUO-RS: retrieved PCI device #{idx} fd={} (token=0x{token:x})",
                    std::os::fd::AsRawFd::as_raw_fd(&pci_fd)
                );
                drop(pci_fd);
            }
            let owned = sess.retrieve_fd(TOKEN_WARM_MEMFD)?;
            let mut mfd = File::from(owned);
            let digest = verify_memfd(&mut mfd, total_bytes)?;
            drop(mfd);
            sess.finish()?;
            std::thread::sleep(Duration::from_millis(30));
            println!(
                "\nLUO-RS: VERIFIED+FINISHED session='{kernel_name}' via={source} size={size_mib}MiB sha256={}",
                hex(&digest)
            );
            let _ = io::stdout().flush();
            std::thread::sleep(Duration::from_millis(50));
            Ok(())
        }
        "rearm" => {
            let flags = split_mode_flags(&args[4..]);
            let (sess, source, externally_owned) = acquire_session(session_name, true)?;
            let kernel_name = sess.name()?;
            for idx in 0..flags.paths.len() {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pci_fd = sess.retrieve_fd(token)?;
                println!(
                    "LUO-RS: retrieved incoming PCI device #{idx} fd={} (token=0x{token:x})",
                    std::os::fd::AsRawFd::as_raw_fd(&pci_fd)
                );
                drop(pci_fd);
            }
            let owned = sess.retrieve_fd(TOKEN_WARM_MEMFD)?;
            let mut mfd = File::from(owned);
            let digest = verify_memfd(&mut mfd, total_bytes)?;
            if !flags.hold
                && std::env::var("NOTIFY_SOCKET")
                    .ok()
                    .filter(|v| !v.is_empty())
                    .is_none()
            {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "rearm requires NOTIFY_SOCKET (FDSTORE=1) or --hold; checked before finishing incoming session",
                ));
            }
            sess.finish()?;
            drop(sess);

            if externally_owned {
                let _ = sd_notify_fdstore_remove(session_name)?;
                if flags.barrier {
                    let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
                }
            }

            // Incoming session is finished & closed; create a fresh OUTGOING session
            // (kernel/liveupdate/luo_session.c forbids PRESERVE_FD on incoming sessions)
            // and re-preserve the exact same warm memfd + PCI devices for the next kexec.
            let out_sess = {
                let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))
                    .map_err(|e| io::Error::new(e.kind(), format!("open /dev/liveupdate: {e}")))?;
                luo.create_session_with_retry(&kernel_name, 100, Duration::from_millis(10))
                    .map_err(|e| {
                        io::Error::new(e.kind(), format!("create_session({kernel_name}): {e}"))
                    })?
            };
            out_sess
                .preserve_fd(&mfd, TOKEN_WARM_MEMFD)
                .map_err(|e| io::Error::new(e.kind(), format!("re-preserve memfd: {e}")))?;
            let mut pci_kept: Vec<File> = Vec::new();
            for (idx, pci_path) in flags.paths.iter().enumerate() {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pf = OpenOptions::new().read(true).write(true).open(pci_path)?;
                out_sess.preserve_fd(&pf, token).map_err(|e| {
                    io::Error::new(e.kind(), format!("re-preserve {pci_path}: {e}"))
                })?;
                println!("LUO-RS: re-preserved PCI device {pci_path} (token=0x{token:x})");
                pci_kept.push(pf);
            }
            let stored = sd_notify_fdstore(session_name, &out_sess)?;
            if !stored && !flags.hold {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "rearm requires NOTIFY_SOCKET (FDSTORE=1) or --hold; refusing to drop newly created outgoing session",
                ));
            }
            let barrier_ok = if stored && flags.barrier {
                sd_notify_barrier(BARRIER_TIMEOUT)?
            } else {
                false
            };
            std::thread::sleep(Duration::from_millis(30));
            println!(
                "\nLUO-RS: REARMED session='{kernel_name}' via={source} fdstore={stored} barrier={barrier_ok} hold={} size={size_mib}MiB sha256={}",
                flags.hold,
                hex(&digest)
            );
            let _ = io::stdout().flush();
            if flags.hold {
                hold_forever(out_sess, mfd, pci_kept);
            }
            if stored && !barrier_ok {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        }
        "systemd-daemon" => {
            require_notify_socket()?;
            // SAFETY: Single-threaded daemon startup; no other code claims or closes
            // inherited `LISTEN_FDS` descriptors.
            let sess = unsafe { LuoSession::from_systemd(session_name)? }.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no systemd LUOSession named '{session_name}' in LISTEN_FDS"),
                )
            })?;
            let kernel_name = sess.name()?;
            match sess.retrieve_fd(TOKEN_WARM_MEMFD) {
                Ok(owned) => {
                    let mut mfd = File::from(owned);
                    let digest = verify_memfd(&mut mfd, total_bytes)?;
                    println!(
                        "LUO-RS: WARM RESTORE session='{kernel_name}' size={size_mib}MiB sha256={}",
                        hex(&digest)
                    );
                    sess.finish()?;
                    drop(sess);

                    if !sd_notify_fdstore_remove(session_name)? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while removing finished incoming session",
                        ));
                    }
                    let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;

                    // Create a fresh outgoing session for the next Live Update cycle,
                    // then release exclusive /dev/liveupdate immediately before sleeping.
                    let out_sess = {
                        let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))
                            .map_err(|e| {
                                io::Error::new(e.kind(), format!("open /dev/liveupdate: {e}"))
                            })?;
                        luo.create_session_with_retry(&kernel_name, 100, Duration::from_millis(10))
                            .map_err(|e| {
                                io::Error::new(
                                    e.kind(),
                                    format!("re-create outgoing session '{kernel_name}': {e}"),
                                )
                            })?
                    };
                    out_sess.preserve_fd(&mfd, TOKEN_WARM_MEMFD)?;
                    if !sd_notify_fdstore(session_name, &out_sess)? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while pushing fresh outgoing session to FDSTORE",
                        ));
                    }
                    let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
                    if !sd_notify_ready()? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while signaling READY=1",
                        ));
                    }
                    println!("LUO-RS: re-armed fresh outgoing session='{kernel_name}'");
                    hold_forever(out_sess, mfd, Vec::new());
                }
                Err(retrieve_err) if retrieve_err.raw_os_error() == Some(EINVAL) => {
                    // `LIVEUPDATE_SESSION_RETRIEVE_FD` returns `EINVAL` on an outgoing session
                    // (kernel/liveupdate/luo_session.c:427) — NEVER `ENOENT` (which only
                    // occurs on an incoming session missing TOKEN_WARM_MEMFD).
                    let mut mfd = create_memfd("luo-rs-warmcache")?;
                    let digest = populate_memfd(&mut mfd, total_bytes)?;
                    let active_sess = match sess.preserve_fd(&mfd, TOKEN_WARM_MEMFD) {
                        Ok(()) => sess,
                        Err(e) if e.raw_os_error() == Some(EEXIST) => {
                            // Same-kernel restart received an already-armed outgoing session
                            // from FileDescriptorStorePreserve=yes. Replace it cleanly after
                            // asking PID 1 to drop the old FDSTORE reference and synchronizing.
                            drop(sess);
                            if !sd_notify_fdstore_remove(session_name)? {
                                return Err(io::Error::new(
                                    io::ErrorKind::NotConnected,
                                    "NOTIFY_SOCKET unavailable during same-kernel restart recovery",
                                ));
                            }
                            let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
                            let fresh = {
                                let luo =
                                    LiveUpdate::open_with_retry(20, Duration::from_millis(50))
                                        .map_err(|e| {
                                            io::Error::new(
                                                e.kind(),
                                                format!("open /dev/liveupdate on restart: {e}"),
                                            )
                                        })?;
                                luo.create_session_with_retry(
                                    &kernel_name,
                                    100,
                                    Duration::from_millis(10),
                                )
                                .map_err(|e| {
                                    io::Error::new(
                                        e.kind(),
                                        format!(
                                            "recreate session '{kernel_name}' after FDSTOREREMOVE: {e}"
                                        ),
                                    )
                                })?
                            };
                            fresh.preserve_fd(&mfd, TOKEN_WARM_MEMFD)?;
                            if !sd_notify_fdstore(session_name, &fresh)? {
                                return Err(io::Error::new(
                                    io::ErrorKind::NotConnected,
                                    "NOTIFY_SOCKET unavailable while storing replacement session",
                                ));
                            }
                            let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
                            fresh
                        }
                        Err(e) if e.raw_os_error() == Some(EINVAL) => {
                            // `PRESERVE_FD` returning `EINVAL` proves `sess` was NOT an
                            // outgoing session; propagate the original `retrieve_fd` error.
                            return Err(io::Error::new(
                                retrieve_err.kind(),
                                format!(
                                    "retrieve_fd(0x{TOKEN_WARM_MEMFD:x}) failed on incoming session: {retrieve_err}"
                                ),
                            ));
                        }
                        Err(e) => return Err(e),
                    };
                    if !sd_notify_ready()? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while signaling READY=1 on cold start",
                        ));
                    }
                    println!(
                        "LUO-RS: COLD POPULATE+ARM session='{kernel_name}' size={size_mib}MiB sha256={}",
                        hex(&digest)
                    );
                    hold_forever(active_sess, mfd, Vec::new());
                }
                Err(e) => Err(io::Error::new(
                    e.kind(),
                    format!("retrieve_fd(0x{TOKEN_WARM_MEMFD:x}) failed unexpectedly: {e}"),
                )),
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown subcommand '{cmd}'\n{USAGE}"),
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("LUO-RS ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pci_count_rejects_malformed_arguments() {
        assert_eq!(parse_pci_count(None).unwrap(), 0);
        assert_eq!(parse_pci_count(Some(&"pci".to_string())).unwrap(), 1);
        assert_eq!(parse_pci_count(Some(&"0".to_string())).unwrap(), 0);
        assert_eq!(parse_pci_count(Some(&"3".to_string())).unwrap(), 3);
        assert_eq!(
            parse_pci_count(Some(&"/dev/nvidia-rs-luo-0000:01:00.0".to_string()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            parse_pci_count(Some(&"-1".to_string())).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn verify_memfd_catches_truncation_trailing_bytes_and_single_bitflip() {
        let size = 128 * 1024u64;
        let mut f = create_memfd("tamper-test").expect("memfd");
        let orig = populate_memfd(&mut f, size).expect("populate");
        assert_eq!(verify_memfd(&mut f, size).expect("valid"), orig);

        // Trailing byte injection must be rejected.
        f.seek(SeekFrom::End(0)).unwrap();
        f.write_all(&[0x42]).unwrap();
        assert_eq!(
            verify_memfd(&mut f, size).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Restore exact length, flip 1 single bit at offset 65537 -> must fail.
        f.set_len(size).unwrap();
        f.seek(SeekFrom::Start(65537)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x01;
        f.seek(SeekFrom::Start(65537)).unwrap();
        f.write_all(&b).unwrap();
        assert_eq!(
            verify_memfd(&mut f, size).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Truncated memfd must fail.
        f.set_len(size - 1).unwrap();
        assert_eq!(
            verify_memfd(&mut f, size).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
