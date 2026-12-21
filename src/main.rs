//! `luo-warmcache`: Linux Live Update Orchestrator (`LUO`) warm-RAM cache helper.
//!
//! Modes:
//! - `preserve <session> <size_mib> [pci_dev_path]`:
//!   Preserves a deterministic `<size_mib>` MiB RAM `memfd` (and optional PCI LUO
//!   device fd) using either a `systemd` 262 `LUOSession=<session>` passed via
//!   `LISTEN_FDS`/`LISTEN_FDNAMES` or a direct `/dev/liveupdate` session, then
//!   prints its real SHA-256 digest.
//! - `retrieve <session> <size_mib> [pci]`:
//!   Retrieves the preserved `memfd` (and optional PCI LUO fd) across real `kexec`,
//!   verifies every byte and SHA-256 digest against the deterministic payload, and
//!   finishes the LUO session.
//! - `rearm <session> <size_mib> [pci_dev_path ...]`:
//!   Multi-hop Live Update handoff: retrieves & verifies the incoming preserved
//!   `memfd` (and optional PCI LUO fds), calls `LIVEUPDATE_SESSION_FINISH` and
//!   closes the incoming session, creates a fresh outgoing LUO session with the
//!   same kernel session name, re-preserves the exact same `memfd` and PCI fds,
//!   and pushes the new outgoing session FD via `NOTIFY_SOCKET` (`FDSTORE=1`).
//! - `systemd-daemon <fd_name> <size_mib>`:
//!   Runs under `systemd` 262 with `LUOSession=<fd_name>` and
//!   `FileDescriptorStorePreserve=yes`: on warm restore retrieves & verifies RAM,
//!   finishes the incoming session, creates a fresh outgoing session, re-arms it,
//!   and updates systemd's FD store via `NOTIFY_SOCKET`.

use luo_rs::sha256::{Sha256, hex};
use luo_rs::{LiveUpdate, LuoSession, create_memfd, sd_notify_fdstore, sd_notify_fdstore_remove};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::FromRawFd;
use std::process::ExitCode;

const CHUNK_BYTES: usize = 64 * 1024;
const TOKEN_WARM_MEMFD: u64 = 0x5741_524D_0001;
const TOKEN_PCI_DEV: u64 = 0x5741_524D_0002;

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
    let mut expect_hash = Sha256::new();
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
        expect_hash.update(&expect[..n]);
        off += n as u64;
    }
    let ah = actual_hash.finalize();
    let eh = expect_hash.finalize();
    if ah != eh {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SHA-256 mismatch: actual={} expect={}", hex(&ah), hex(&eh)),
        ));
    }
    Ok(ah)
}

fn acquire_session(name: &str, retrieve: bool) -> io::Result<(LuoSession, &'static str)> {
    if let Some(sess) = LuoSession::from_systemd(name)? {
        return Ok((sess, "systemd-LISTEN_FDS"));
    }
    let luo = LiveUpdate::open()?;
    let sess = if retrieve {
        luo.retrieve_session(name)?
    } else {
        luo.create_session(name)?
    };
    Ok((sess, "/dev/liveupdate"))
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: luo-warmcache <preserve|retrieve|systemd-daemon> <session> <size_mib> [pci_dev_path]",
        ));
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
            let (sess, source) = acquire_session(session_name, false)?;
            let kernel_name = sess.name()?;
            let mut mfd = create_memfd("luo-rs-warmcache")?;
            let digest = populate_memfd(&mut mfd, total_bytes)?;
            sess.preserve_fd(&mfd, TOKEN_WARM_MEMFD)?;
            let mut _pci_kept: Vec<File> = Vec::new();
            for (idx, pci_path) in args.iter().skip(4).enumerate() {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pf = OpenOptions::new().read(true).write(true).open(pci_path)?;
                sess.preserve_fd(&pf, token)?;
                println!("LUO-RS: preserved PCI device {pci_path} (token=0x{token:x})");
                _pci_kept.push(pf);
            }
            println!(
                "\nLUO-RS: PRESERVED session='{kernel_name}' via={source} size={size_mib}MiB sha256={}",
                hex(&digest)
            );
            let _ = io::stdout().flush();
            std::thread::sleep(std::time::Duration::from_millis(50));
            Ok(())
        }
        "retrieve" => {
            let (sess, source) = acquire_session(session_name, true)?;
            let kernel_name = sess.name()?;
            let pci_count: usize = args
                .get(4)
                .map(|s| {
                    if s == "pci" {
                        1
                    } else {
                        s.parse::<usize>().unwrap_or(0)
                    }
                })
                .unwrap_or(0);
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
            let mut mfd = unsafe { File::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(owned)) };
            let digest = verify_memfd(&mut mfd, total_bytes)?;
            drop(mfd);
            sess.finish()?;
            std::thread::sleep(std::time::Duration::from_millis(30));
            println!(
                "\nLUO-RS: VERIFIED+FINISHED session='{kernel_name}' via={source} size={size_mib}MiB sha256={}",
                hex(&digest)
            );
            let _ = io::stdout().flush();
            // Let serial UART flush before process exit triggers CONFIG_DEBUG_STACK_USAGE printk.
            std::thread::sleep(std::time::Duration::from_millis(50));
            Ok(())
        }
        "rearm" => {
            let (sess, source) = acquire_session(session_name, true)?;
            let kernel_name = sess.name()?;
            let pci_paths: Vec<&str> = args.iter().skip(4).map(String::as_str).collect();
            for idx in 0..pci_paths.len() {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pci_fd = sess.retrieve_fd(token)?;
                println!(
                    "LUO-RS: retrieved incoming PCI device #{idx} fd={} (token=0x{token:x})",
                    std::os::fd::AsRawFd::as_raw_fd(&pci_fd)
                );
                drop(pci_fd);
            }
            let owned = sess.retrieve_fd(TOKEN_WARM_MEMFD)?;
            let mut mfd = unsafe { File::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(owned)) };
            let digest = verify_memfd(&mut mfd, total_bytes)?;
            sess.finish()?;
            drop(sess);

            // Incoming session is finished & closed; create a fresh OUTGOING session
            // (kernel/liveupdate/luo_session.c forbids PRESERVE_FD on incoming sessions)
            // and re-preserve the EXACT same warm memfd + PCI devices for the next kexec!
            let out_sess = {
                let luo = LiveUpdate::open()
                    .map_err(|e| io::Error::new(e.kind(), format!("open /dev/liveupdate: {e}")))?;
                luo.create_session(&kernel_name).map_err(|e| {
                    io::Error::new(e.kind(), format!("create_session({kernel_name}): {e}"))
                })?
            };
            out_sess
                .preserve_fd(&mfd, TOKEN_WARM_MEMFD)
                .map_err(|e| io::Error::new(e.kind(), format!("re-preserve memfd: {e}")))?;
            let mut _pci_kept: Vec<File> = Vec::new();
            for (idx, pci_path) in pci_paths.iter().enumerate() {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pf = OpenOptions::new().read(true).write(true).open(pci_path)?;
                out_sess.preserve_fd(&pf, token).map_err(|e| {
                    io::Error::new(e.kind(), format!("re-preserve {pci_path}: {e}"))
                })?;
                println!("LUO-RS: re-preserved PCI device {pci_path} (token=0x{token:x})");
                _pci_kept.push(pf);
            }
            let stored = sd_notify_fdstore(session_name, &out_sess)?;
            std::thread::sleep(std::time::Duration::from_millis(30));
            println!(
                "\nLUO-RS: REARMED session='{kernel_name}' via={source} fdstore={stored} size={size_mib}MiB sha256={}",
                hex(&digest)
            );
            let _ = io::stdout().flush();
            std::thread::sleep(std::time::Duration::from_millis(50));
            Ok(())
        }
        "systemd-daemon" => {
            let sess = LuoSession::from_systemd(session_name)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no systemd LUOSession named '{session_name}' in LISTEN_FDS"),
                )
            })?;
            let kernel_name = sess.name()?;
            match sess.retrieve_fd(TOKEN_WARM_MEMFD) {
                Ok(owned) => {
                    let mut mfd =
                        unsafe { File::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(owned)) };
                    let digest = verify_memfd(&mut mfd, total_bytes)?;
                    println!(
                        "LUO-RS: WARM RESTORE session='{kernel_name}' size={size_mib}MiB sha256={}",
                        hex(&digest)
                    );
                    sess.finish()?;
                    drop(sess);
                    let _ = sd_notify_fdstore_remove(session_name);

                    // Create a fresh outgoing session for the next Live Update cycle,
                    // then release exclusive /dev/liveupdate immediately before sleeping.
                    let out_sess = {
                        let luo = LiveUpdate::open()?;
                        luo.create_session(&kernel_name)?
                    };
                    out_sess.preserve_fd(&mfd, TOKEN_WARM_MEMFD)?;
                    let stored = sd_notify_fdstore(session_name, &out_sess)?;
                    println!(
                        "LUO-RS: re-armed fresh outgoing session='{kernel_name}' fdstore={stored}"
                    );
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(3600));
                    }
                }
                Err(_) => {
                    let mut mfd = create_memfd("luo-rs-warmcache")?;
                    let digest = populate_memfd(&mut mfd, total_bytes)?;
                    sess.preserve_fd(&mfd, TOKEN_WARM_MEMFD)?;
                    println!(
                        "LUO-RS: COLD POPULATE+ARM session='{kernel_name}' size={size_mib}MiB sha256={}",
                        hex(&digest)
                    );
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(3600));
                    }
                }
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown subcommand '{cmd}'"),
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
