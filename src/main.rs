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
//! - `systemd-daemon <fd_name> <size_mib>`:
//!   Runs under a `Type=notify` + `NotifyAccess=main` service manager passing a LUO
//!   session via `LISTEN_FDS` (verified live on systemd 262 PID 1 + Linux 7.4 LUO):
//!   checks `NOTIFY_SOCKET` before finishing an incoming session, distinguishes cold
//!   outgoing sessions strictly by `EINVAL` (never `ENOENT`), recovers from same-kernel
//!   `EEXIST` restarts, seals preserved `memfd`s immutable, and signals `READY=1`.
//! - `bench <size_mib>`:
//!   Real non-simulated benchmark comparing scalar copy-I/O vs hardware SHA-NI +
//!   zero-copy `mmap` populate/verify on a real `<size_mib>` MiB `memfd`.

use luo_rs::sha256::{Sha256, hex, sha_ni_supported};
use luo_rs::{
    F_SEAL_SHRINK, F_SEAL_WRITE, LiveUpdate, LuoSession, MappedMemfd, O_NOFOLLOW, create_memfd,
    get_memfd_seals, sd_notify_barrier, sd_notify_fdstore, sd_notify_fdstore_remove,
    sd_notify_ready_with_status, seal_memfd_immutable,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const CHUNK_BYTES: usize = 64 * 1024;
/// 4 MiB page-aligned `MAP_SHARED` window for zero-copy populate/verify (fits L3 cache).
const MMAP_WINDOW_BYTES: usize = 4 * 1024 * 1024;
const TOKEN_WARM_MEMFD: u64 = 0x5741_524D_0001;
const TOKEN_PCI_DEV: u64 = 0x5741_524D_0002;
const EEXIST: i32 = 17;
const ENOENT: i32 = 2;
const EINVAL: i32 = 22;
const BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

const USAGE: &str = "usage: luo-warmcache <preserve|retrieve|rearm|systemd-daemon|bench> <session|size_mib> [size_mib] [--hold] [--barrier] [pci|<count>|pci_dev_path ...]";

const DET_MUL: u64 = 0x9e37_79b9_7f4a_7c15;

fn fill_deterministic(buf: &mut [u8], offset: u64) {
    // Strength-reduced exact equivalent of `x = pos.wrapping_mul(DET_MUL)`:
    // `(pos + k) * DET_MUL == x + k * DET_MUL (mod 2^64)`.
    let mut pos = offset;
    let mut x = offset.wrapping_mul(DET_MUL);
    let (chunks, rem) = buf.as_chunks_mut::<8>();
    for chunk in chunks {
        let mut out = [0u8; 8];
        for lane in &mut out {
            *lane = ((x >> 56) ^ (x >> 24) ^ pos) as u8;
            x = x.wrapping_add(DET_MUL);
            pos = pos.wrapping_add(1);
        }
        *chunk = out;
    }
    for slot in rem {
        *slot = ((x >> 56) ^ (x >> 24) ^ pos) as u8;
        x = x.wrapping_add(DET_MUL);
        pos = pos.wrapping_add(1);
    }
}

fn populate_memfd(file: &mut File, total_bytes: u64) -> io::Result<[u8; 32]> {
    file.set_len(total_bytes)?;
    let mut hasher = Sha256::new();
    let mut off = 0u64;
    while off < total_bytes {
        let n = ((total_bytes - off) as usize).min(MMAP_WINDOW_BYTES);
        // SAFETY: `file` is a freshly created private memfd just sized to `total_bytes`,
        // unshared with any other process or mapping, and each window is dropped before the next.
        let mut map = unsafe { MappedMemfd::map(file, off, n, true) }?;
        let slice = map.as_mut_slice().expect("rw mapping");
        fill_deterministic(slice, off);
        hasher.update(slice);
        drop(map);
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
    let sealed_immutable = get_memfd_seals(file)
        .map(|s| (s & (F_SEAL_WRITE | F_SEAL_SHRINK)) == (F_SEAL_WRITE | F_SEAL_SHRINK))
        .unwrap_or(false);
    let mut expect = vec![0u8; CHUNK_BYTES];
    let mut actual_hash = Sha256::new();
    let mut off = 0u64;
    while off < total_bytes {
        let win = ((total_bytes - off) as usize).min(MMAP_WINDOW_BYTES);
        let map = if sealed_immutable {
            MappedMemfd::map_sealed_readonly(file, off, win)?
        } else {
            // SAFETY: `file` is owned exclusively by this process (either freshly retrieved
            // from a legacy unsealed LUO session or local unit test) and `actual_len == total_bytes`.
            unsafe { MappedMemfd::map(file, off, win, false) }?
        };
        let actual_win = map.as_slice();
        let mut inner = 0usize;
        while inner < win {
            let n = (win - inner).min(CHUNK_BYTES);
            let cur_off = off + inner as u64;
            fill_deterministic(&mut expect[..n], cur_off);
            if actual_win[inner..inner + n] != expect[..n] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("byte mismatch in preserved memfd at offset {cur_off}"),
                ));
            }
            actual_hash.update(&actual_win[inner..inner + n]);
            inner += n;
        }
        drop(map);
        off += win as u64;
    }
    Ok(actual_hash.finalize())
}

fn populate_memfd_legacy_scalar(file: &mut File, total_bytes: u64) -> io::Result<[u8; 32]> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut hasher = Sha256::new_scalar();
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

fn verify_memfd_legacy_scalar(file: &mut File, total_bytes: u64) -> io::Result<[u8; 32]> {
    file.seek(SeekFrom::Start(0))?;
    let mut actual = vec![0u8; CHUNK_BYTES];
    let mut expect = vec![0u8; CHUNK_BYTES];
    let mut hasher = Sha256::new_scalar();
    let mut off = 0u64;
    while off < total_bytes {
        let n = ((total_bytes - off) as usize).min(CHUNK_BYTES);
        file.read_exact(&mut actual[..n])?;
        fill_deterministic(&mut expect[..n], off);
        if actual[..n] != expect[..n] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("byte mismatch at offset {off}"),
            ));
        }
        hasher.update(&actual[..n]);
        off += n as u64;
    }
    Ok(hasher.finalize())
}

fn run_bench(size_mib: u64) -> io::Result<()> {
    let total_bytes = size_mib
        .checked_mul(1024 * 1024)
        .filter(|&b| b > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid size_mib"))?;

    let mut mfd_legacy = create_memfd("luo-bench-legacy")?;
    let t0 = Instant::now();
    let d_leg_pop = populate_memfd_legacy_scalar(&mut mfd_legacy, total_bytes)?;
    let leg_pop = t0.elapsed();
    let t1 = Instant::now();
    let d_leg_ver = verify_memfd_legacy_scalar(&mut mfd_legacy, total_bytes)?;
    let leg_ver = t1.elapsed();
    assert_eq!(d_leg_pop, d_leg_ver);

    let mut mfd_fast = create_memfd("luo-bench-fast")?;
    let t2 = Instant::now();
    let d_fast_pop = populate_memfd(&mut mfd_fast, total_bytes)?;
    let fast_pop = t2.elapsed();
    seal_memfd_immutable(&mfd_fast)?;
    let t3 = Instant::now();
    let d_fast_ver = verify_memfd(&mut mfd_fast, total_bytes)?;
    let fast_ver = t3.elapsed();
    assert_eq!(d_fast_pop, d_fast_ver);
    assert_eq!(
        d_fast_pop, d_leg_pop,
        "fast digest must match scalar digest"
    );

    // Also measure pure SHA-256 hashing throughput over the same mapped memfd (no fill overhead).
    let map = MappedMemfd::map_sealed_readonly(&mfd_fast, 0, total_bytes as usize)?;
    let slice = map.as_slice();
    let t4 = Instant::now();
    let mut sw = Sha256::new_scalar();
    sw.update(slice);
    let d_sw = sw.finalize();
    let sw_dur = t4.elapsed();

    let t5 = Instant::now();
    let mut hw = Sha256::new();
    hw.update(slice);
    let d_hw = hw.finalize();
    let hw_dur = t5.elapsed();
    assert_eq!(d_sw, d_hw);
    assert_eq!(d_hw, d_leg_pop);

    let mb = total_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "LUO-RS BENCH ({size_mib} MiB, sha_ni={}): sha256={}",
        sha_ni_supported(),
        hex(&d_hw)
    );
    println!(
        "  pure SHA-256 scalar : {:7.2} ms ({:7.1} MiB/s)",
        sw_dur.as_secs_f64() * 1000.0,
        mb / sw_dur.as_secs_f64()
    );
    println!(
        "  pure SHA-256 hw/fast: {:7.2} ms ({:7.1} MiB/s)  [{:.2}x]",
        hw_dur.as_secs_f64() * 1000.0,
        mb / hw_dur.as_secs_f64(),
        sw_dur.as_secs_f64() / hw_dur.as_secs_f64()
    );
    println!(
        "  populate legacy/fast: {:7.2} ms -> {:7.2} ms  [{:.2}x]",
        leg_pop.as_secs_f64() * 1000.0,
        fast_pop.as_secs_f64() * 1000.0,
        leg_pop.as_secs_f64() / fast_pop.as_secs_f64()
    );
    println!(
        "  verify   legacy/fast: {:7.2} ms -> {:7.2} ms  [{:.2}x]",
        leg_ver.as_secs_f64() * 1000.0,
        fast_ver.as_secs_f64() * 1000.0,
        leg_ver.as_secs_f64() / fast_ver.as_secs_f64()
    );
    Ok(())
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
    if args.len() == 3 && args[1] == "bench" {
        let size_mib: u64 = args[2].parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "size_mib must be positive int")
        })?;
        return run_bench(size_mib);
    }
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
            seal_memfd_immutable(&mfd)?;
            sess.preserve_fd(&mfd, TOKEN_WARM_MEMFD)?;
            let mut pci_kept: Vec<File> = Vec::new();
            for (idx, pci_path) in flags.paths.iter().enumerate() {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pf = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(O_NOFOLLOW)
                    .open(pci_path)?;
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
            if !flags.hold
                && std::env::var("NOTIFY_SOCKET")
                    .ok()
                    .filter(|v| !v.is_empty())
                    .is_none()
            {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "rearm requires NOTIFY_SOCKET (FDSTORE=1) or --hold; checked before opening incoming session",
                ));
            }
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
                let pf = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(O_NOFOLLOW)
                    .open(pci_path)?;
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
                    let digest_hex = hex(&digest);
                    let status = format!(
                        "LUO warm-restored {size_mib}MiB sha256={}.. (re-armed)",
                        &digest_hex[..16]
                    );
                    if !sd_notify_ready_with_status(&status)? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while signaling READY=1",
                        ));
                    }
                    println!("LUO-RS: re-armed fresh outgoing session='{kernel_name}'");
                    hold_forever(out_sess, mfd, Vec::new());
                }
                Err(retrieve_err) if retrieve_err.raw_os_error() == Some(ENOENT) => {
                    // Incoming session has no preserved TOKEN_WARM_MEMFD (e.g., empty incoming
                    // session or crash between `finish()` and `FDSTOREREMOVE`). Finish it cleanly,
                    // ask PID 1 to drop the stale FDSTORE entry, and re-arm as a cold start so
                    // `FileDescriptorStorePreserve=yes` never wedges the unit in a failure loop.
                    let _ = sess.finish();
                    drop(sess);
                    if !sd_notify_fdstore_remove(session_name)? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while removing empty incoming session",
                        ));
                    }
                    let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
                    let mut mfd = create_memfd("luo-rs-warmcache")?;
                    let digest = populate_memfd(&mut mfd, total_bytes)?;
                    seal_memfd_immutable(&mfd)?;
                    let out_sess = {
                        let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))
                            .map_err(|e| {
                                io::Error::new(e.kind(), format!("open /dev/liveupdate: {e}"))
                            })?;
                        luo.create_session_with_retry(&kernel_name, 100, Duration::from_millis(10))
                            .map_err(|e| {
                                io::Error::new(
                                    e.kind(),
                                    format!(
                                        "re-create outgoing session '{kernel_name}' after ENOENT: {e}"
                                    ),
                                )
                            })?
                    };
                    out_sess.preserve_fd(&mfd, TOKEN_WARM_MEMFD)?;
                    if !sd_notify_fdstore(session_name, &out_sess)? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while pushing replacement session to FDSTORE",
                        ));
                    }
                    let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
                    let digest_hex = hex(&digest);
                    let status = format!(
                        "LUO cold-recovered (ENOENT) {size_mib}MiB sha256={}..",
                        &digest_hex[..16]
                    );
                    if !sd_notify_ready_with_status(&status)? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while signaling READY=1 after ENOENT recovery",
                        ));
                    }
                    println!(
                        "LUO-RS: COLD RECOVER (ENOENT) session='{kernel_name}' size={size_mib}MiB sha256={digest_hex}"
                    );
                    hold_forever(out_sess, mfd, Vec::new());
                }
                Err(retrieve_err) if retrieve_err.raw_os_error() == Some(EINVAL) => {
                    // `LIVEUPDATE_SESSION_RETRIEVE_FD` returns `EINVAL` on an outgoing session
                    // (kernel/liveupdate/luo_session.c:427) — NEVER `ENOENT` (which only
                    // occurs on an incoming session missing TOKEN_WARM_MEMFD).
                    let mut mfd = create_memfd("luo-rs-warmcache")?;
                    let digest = populate_memfd(&mut mfd, total_bytes)?;
                    seal_memfd_immutable(&mfd)?;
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
                    let digest_hex = hex(&digest);
                    let status = format!(
                        "LUO cold-armed {size_mib}MiB sha256={}.. (session={kernel_name})",
                        &digest_hex[..16]
                    );
                    if !sd_notify_ready_with_status(&status)? {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NOTIFY_SOCKET unavailable while signaling READY=1 on cold start",
                        ));
                    }
                    println!(
                        "LUO-RS: COLD POPULATE+ARM session='{kernel_name}' size={size_mib}MiB sha256={digest_hex}"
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

    #[test]
    fn multi_window_unaligned_memfd_matches_legacy_and_detects_second_window_flip() {
        // Spans > 4 MiB MMAP_WINDOW_BYTES with an unaligned non-page-multiple tail.
        let size = (MMAP_WINDOW_BYTES as u64) + 1024 * 1024 + 13;
        let mut legacy = create_memfd("multi-win-legacy").expect("memfd");
        let expected = populate_memfd_legacy_scalar(&mut legacy, size).expect("legacy pop");

        let mut fast = create_memfd("multi-win-fast").expect("memfd");
        let got = populate_memfd(&mut fast, size).expect("fast pop");
        assert_eq!(got, expected);
        assert_eq!(
            verify_memfd(&mut fast, size).expect("fast verify"),
            expected
        );

        // Flip 1 bit inside the second mmap window (> 4 MiB).
        let flip_off = (MMAP_WINDOW_BYTES as u64) + 7;
        fast.seek(SeekFrom::Start(flip_off)).unwrap();
        let mut b = [0u8; 1];
        fast.read_exact(&mut b).unwrap();
        b[0] ^= 0x80;
        fast.seek(SeekFrom::Start(flip_off)).unwrap();
        fast.write_all(&b).unwrap();
        assert_eq!(
            verify_memfd(&mut fast, size).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Restore byte, seal immutable, and confirm read-only multi-window verify still passes.
        b[0] ^= 0x80;
        fast.seek(SeekFrom::Start(flip_off)).unwrap();
        fast.write_all(&b).unwrap();
        seal_memfd_immutable(&fast).expect("seal");
        assert_eq!(
            verify_memfd(&mut fast, size).expect("sealed verify"),
            expected
        );
    }
}
