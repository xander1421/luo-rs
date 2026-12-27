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
    get_memfd_seals, sd_fdstore_enabled, sd_notify_barrier, sd_notify_fdstore,
    sd_notify_fdstore_remove, sd_notify_ready_with_status, seal_memfd_immutable,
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

fn require_fdstore_enabled(context: &str) -> io::Result<()> {
    match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!(
                    "{context} requires NOTIFY_SOCKET (ensure Type=notify and NotifyAccess=main)"
                ),
            ));
        }
    }
    if !sd_fdstore_enabled() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{context} requires systemd FDSTORE enabled ($FDSTORE > 0 via FileDescriptorStoreMax=)"
            ),
        ));
    }
    Ok(())
}

#[derive(Debug)]
enum FdstoreOutcome {
    /// `$NOTIFY_SOCKET` or `$FDSTORE > 0` was not advertised before sending.
    NotEnabled,
    /// Both `FDSTORE=1` and `BARRIER=1` succeeded.
    Confirmed,
    /// `FDSTORE=1` send failed before reaching systemd.
    PushFailed(io::Error),
    /// `FDSTORE=1` was sent, but `BARRIER=1` failed or could not be confirmed.
    BarrierFailed(io::Error),
}

#[derive(Debug, PartialEq, Eq)]
enum HandoffDecision {
    /// Confirmed in systemd FDSTORE (`FDSTORE=1` + `BARRIER=1`).
    Confirmed,
    /// FDSTORE not enabled; caller requested `--hold`.
    HoldLocal,
    /// Handoff failed after creating/sending; hold sole local session open instead of dropping it.
    HoldOnFailure(String),
    /// FDSTORE not enabled before sending and `--hold` was not set.
    FailNotEnabled,
}

fn push_fdstore_confirmed_with<FEnabled, FStore, FBarrier>(
    fdstore_enabled: FEnabled,
    push_fdstore: FStore,
    wait_barrier: FBarrier,
) -> FdstoreOutcome
where
    FEnabled: FnOnce() -> bool,
    FStore: FnOnce() -> io::Result<bool>,
    FBarrier: FnOnce() -> io::Result<bool>,
{
    if !fdstore_enabled() {
        return FdstoreOutcome::NotEnabled;
    }
    match push_fdstore() {
        Ok(true) => {}
        Ok(false) => return FdstoreOutcome::NotEnabled,
        Err(e) => return FdstoreOutcome::PushFailed(e),
    }
    match wait_barrier() {
        Ok(true) => FdstoreOutcome::Confirmed,
        Ok(false) => FdstoreOutcome::BarrierFailed(io::Error::new(
            io::ErrorKind::NotConnected,
            "NOTIFY_SOCKET unavailable during BARRIER=1 after FDSTORE=1",
        )),
        Err(e) => FdstoreOutcome::BarrierFailed(e),
    }
}

/// Push `sess` to systemd FDSTORE and confirm via `BARRIER=1` only when `$NOTIFY_SOCKET`
/// and `$FDSTORE > 0` are both advertised. Distinguishes pre-send disabled state,
/// `FDSTORE=1` send failure, and post-`FDSTORE=1` `BARRIER=1` confirmation failure.
fn push_fdstore_confirmed(fd_name: &str, sess: &LuoSession) -> FdstoreOutcome {
    push_fdstore_confirmed_with(
        sd_fdstore_enabled,
        || sd_notify_fdstore(fd_name, sess),
        || sd_notify_barrier(BARRIER_TIMEOUT),
    )
}

fn resolve_fdstore_handoff(hold: bool, outcome: FdstoreOutcome) -> HandoffDecision {
    match outcome {
        FdstoreOutcome::Confirmed => HandoffDecision::Confirmed,
        FdstoreOutcome::NotEnabled if hold => HandoffDecision::HoldLocal,
        FdstoreOutcome::NotEnabled => HandoffDecision::FailNotEnabled,
        FdstoreOutcome::BarrierFailed(e) => HandoffDecision::HoldOnFailure(format!(
            "FDSTORE=1 was sent, but BARRIER=1 confirmation failed ({e})"
        )),
        FdstoreOutcome::PushFailed(e) => {
            HandoffDecision::HoldOnFailure(format!("FDSTORE=1 handoff failed ({e})"))
        }
    }
}

fn hold_forever(sess: LuoSession, _mfd: Option<File>, _pci: Vec<File>) -> ! {
    let _keep = (sess, _mfd, _pci);
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Guard an incoming retrieved session on verification/retrieval error so standalone mode
/// never silently closes (and therefore finishes/destroys) the preserved cache.
fn protect_incoming_on_error(
    sess: LuoSession,
    mfd: Option<File>,
    session_name: &str,
    externally_owned: bool,
    hold: bool,
    err: io::Error,
) -> io::Error {
    if externally_owned {
        // PID 1 still holds its FDSTORE reference; do NOT call finish() or FDSTOREREMOVE.
        eprintln!(
            "LUO-RS WARNING: incoming session '{session_name}' check failed ({err}); leaving inherited FDSTORE session untouched"
        );
        return err;
    }
    match push_fdstore_confirmed(session_name, &sess) {
        FdstoreOutcome::Confirmed => {
            eprintln!(
                "LUO-RS WARNING: incoming session '{session_name}' check failed ({err}); pushed session to systemd FDSTORE instead of closing/finishing it"
            );
            return err;
        }
        FdstoreOutcome::NotEnabled => {}
        FdstoreOutcome::PushFailed(push_err) => {
            eprintln!(
                "LUO-RS WARNING: failed to push incoming session '{session_name}' to FDSTORE after error ({push_err})"
            );
        }
        FdstoreOutcome::BarrierFailed(barrier_err) => {
            eprintln!(
                "LUO-RS WARNING: pushed incoming session '{session_name}' to FDSTORE after error, but BARRIER=1 failed ({barrier_err}); holding session open so preserved cache is not destroyed"
            );
            let _ = io::stderr().flush();
            hold_forever(sess, mfd, Vec::new());
        }
    }
    if hold {
        eprintln!(
            "LUO-RS ERROR: incoming session '{session_name}' check failed ({err}); holding session open (--hold) so preserved cache is not destroyed"
        );
        let _ = io::stderr().flush();
        hold_forever(sess, mfd, Vec::new());
    }
    eprintln!(
        "LUO-RS WARNING: incoming session '{session_name}' check failed ({err}) without FDSTORE or --hold; exiting will close and finish the session"
    );
    err
}

trait DaemonOps {
    type Session;

    fn session_name(&self, sess: &Self::Session) -> io::Result<String>;
    fn retrieve_memfd(&self, sess: &Self::Session, token: u64) -> io::Result<File>;
    fn preserve_memfd(&self, sess: &Self::Session, file: &File, token: u64) -> io::Result<()>;
    fn finish_session(&self, sess: &Self::Session) -> io::Result<()>;
    fn create_fresh_session(&mut self, kernel_name: &str) -> io::Result<Self::Session>;
    fn fdstore_remove(&mut self, fd_name: &str) -> io::Result<()>;
    fn fdstore_push(&mut self, fd_name: &str, sess: &Self::Session) -> io::Result<()>;
    fn barrier(&mut self) -> io::Result<()>;
    fn notify_ready(&mut self, status: &str) -> io::Result<()>;
}

struct RealDaemonOps;

impl DaemonOps for RealDaemonOps {
    type Session = LuoSession;

    fn session_name(&self, sess: &Self::Session) -> io::Result<String> {
        sess.name()
    }

    fn retrieve_memfd(&self, sess: &Self::Session, token: u64) -> io::Result<File> {
        sess.retrieve_fd(token).map(File::from)
    }

    fn preserve_memfd(&self, sess: &Self::Session, file: &File, token: u64) -> io::Result<()> {
        sess.preserve_fd(file, token)
    }

    fn finish_session(&self, sess: &Self::Session) -> io::Result<()> {
        sess.finish()
    }

    fn create_fresh_session(&mut self, kernel_name: &str) -> io::Result<Self::Session> {
        let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))
            .map_err(|e| io::Error::new(e.kind(), format!("open /dev/liveupdate: {e}")))?;
        luo.create_session_with_retry(kernel_name, 100, Duration::from_millis(10))
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("re-create outgoing session '{kernel_name}': {e}"),
                )
            })
    }

    fn fdstore_remove(&mut self, fd_name: &str) -> io::Result<()> {
        if !sd_notify_fdstore_remove(fd_name)? {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "NOTIFY_SOCKET unavailable while removing finished session from FDSTORE",
            ));
        }
        Ok(())
    }

    fn fdstore_push(&mut self, fd_name: &str, sess: &Self::Session) -> io::Result<()> {
        if !sd_notify_fdstore(fd_name, sess)? {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "NOTIFY_SOCKET unavailable while pushing outgoing session to FDSTORE",
            ));
        }
        Ok(())
    }

    fn barrier(&mut self) -> io::Result<()> {
        if !sd_notify_barrier(BARRIER_TIMEOUT)? {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "NOTIFY_SOCKET unavailable during BARRIER=1 synchronization",
            ));
        }
        Ok(())
    }

    fn notify_ready(&mut self, status: &str) -> io::Result<()> {
        if !sd_notify_ready_with_status(status)? {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "NOTIFY_SOCKET unavailable while signaling READY=1",
            ));
        }
        Ok(())
    }
}

fn run_systemd_daemon_cycle<O: DaemonOps>(
    ops: &mut O,
    sess: O::Session,
    session_name: &str,
    size_mib: u64,
    total_bytes: u64,
) -> io::Result<(O::Session, File)> {
    let kernel_name = ops.session_name(&sess)?;
    match ops.retrieve_memfd(&sess, TOKEN_WARM_MEMFD) {
        Ok(mut mfd) => {
            let digest = verify_memfd(&mut mfd, total_bytes)?;
            println!(
                "LUO-RS: WARM RESTORE session='{kernel_name}' size={size_mib}MiB sha256={}",
                hex(&digest)
            );
            ops.finish_session(&sess)?;
            drop(sess);

            ops.fdstore_remove(session_name)?;
            ops.barrier()?;

            // Create a fresh outgoing session for the next Live Update cycle,
            // then release exclusive /dev/liveupdate immediately before sleeping.
            let out_sess = ops.create_fresh_session(&kernel_name)?;
            ops.preserve_memfd(&out_sess, &mfd, TOKEN_WARM_MEMFD)?;
            ops.fdstore_push(session_name, &out_sess)?;
            ops.barrier()?;

            let digest_hex = hex(&digest);
            let status = format!(
                "LUO warm-restored {size_mib}MiB sha256={}.. (re-armed)",
                &digest_hex[..16]
            );
            ops.notify_ready(&status)?;
            println!("LUO-RS: re-armed fresh outgoing session='{kernel_name}'");
            Ok((out_sess, mfd))
        }
        Err(retrieve_err) if retrieve_err.raw_os_error() == Some(ENOENT) => {
            // Incoming session has no preserved TOKEN_WARM_MEMFD (e.g., empty incoming
            // session or crash between `finish()` and `FDSTOREREMOVE`). Warn loudly,
            // finish cleanly, drop stale FDSTORE entry + barrier, and recover via cold start
            // so `FileDescriptorStorePreserve=yes` never wedges the unit in a failure loop.
            eprintln!(
                "LUO-RS WARNING: incoming session '{kernel_name}' returned ENOENT on RETRIEVE_FD(0x{TOKEN_WARM_MEMFD:x}) (empty session or crash before FDSTOREREMOVE); recovering via cold start"
            );
            ops.finish_session(&sess)?;
            drop(sess);

            ops.fdstore_remove(session_name)?;
            ops.barrier()?;

            let mut mfd = create_memfd("luo-rs-warmcache")?;
            let digest = populate_memfd(&mut mfd, total_bytes)?;
            seal_memfd_immutable(&mfd)?;
            let out_sess = ops.create_fresh_session(&kernel_name)?;
            ops.preserve_memfd(&out_sess, &mfd, TOKEN_WARM_MEMFD)?;
            ops.fdstore_push(session_name, &out_sess)?;
            ops.barrier()?;

            let digest_hex = hex(&digest);
            let status = format!(
                "LUO cold-recovered (ENOENT) {size_mib}MiB sha256={}..",
                &digest_hex[..16]
            );
            ops.notify_ready(&status)?;
            println!(
                "LUO-RS: COLD RECOVER (ENOENT) session='{kernel_name}' size={size_mib}MiB sha256={digest_hex}"
            );
            Ok((out_sess, mfd))
        }
        Err(retrieve_err) if retrieve_err.raw_os_error() == Some(EINVAL) => {
            // `LIVEUPDATE_SESSION_RETRIEVE_FD` returns `EINVAL` on an outgoing session
            // (kernel/liveupdate/luo_session.c:427) — NEVER `ENOENT` (which only
            // occurs on an incoming session missing TOKEN_WARM_MEMFD).
            let mut mfd = create_memfd("luo-rs-warmcache")?;
            let digest = populate_memfd(&mut mfd, total_bytes)?;
            seal_memfd_immutable(&mfd)?;
            let active_sess = match ops.preserve_memfd(&sess, &mfd, TOKEN_WARM_MEMFD) {
                Ok(()) => sess,
                Err(e) if e.raw_os_error() == Some(EEXIST) => {
                    // Same-kernel restart received an already-armed outgoing session
                    // from FileDescriptorStorePreserve=yes. Replace it cleanly after
                    // asking PID 1 to drop the old FDSTORE reference and synchronizing.
                    drop(sess);
                    ops.fdstore_remove(session_name)?;
                    ops.barrier()?;
                    let fresh = ops.create_fresh_session(&kernel_name)?;
                    ops.preserve_memfd(&fresh, &mfd, TOKEN_WARM_MEMFD)?;
                    ops.fdstore_push(session_name, &fresh)?;
                    ops.barrier()?;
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
            ops.notify_ready(&status)?;
            println!(
                "LUO-RS: COLD POPULATE+ARM session='{kernel_name}' size={size_mib}MiB sha256={digest_hex}"
            );
            Ok((active_sess, mfd))
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("retrieve_fd(0x{TOKEN_WARM_MEMFD:x}) failed unexpectedly: {e}"),
        )),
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
            // SAFETY: Single-threaded CLI startup; no other code in this process claims or closes
            // inherited `LISTEN_FDS` descriptors.
            let inherited = unsafe { LuoSession::from_systemd(session_name)? };
            let externally_owned = inherited.is_some();
            if !externally_owned && !flags.hold && !sd_fdstore_enabled() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "standalone preserve without LISTEN_FDS requires systemd FDSTORE ($NOTIFY_SOCKET + $FDSTORE > 0) or --hold; checked before creating session",
                ));
            }
            let (sess, source) = if let Some(sess) = inherited {
                (sess, "systemd-LISTEN_FDS")
            } else {
                let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))?;
                (luo.create_session(session_name)?, "/dev/liveupdate")
            };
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
            let (stored, barrier_ok) = if !externally_owned && !flags.hold {
                match resolve_fdstore_handoff(false, push_fdstore_confirmed(session_name, &sess)) {
                    HandoffDecision::Confirmed => (true, true),
                    HandoffDecision::HoldOnFailure(reason) => {
                        eprintln!(
                            "LUO-RS ERROR: {reason} for session '{kernel_name}'; holding session open so preserved files are not dropped"
                        );
                        let _ = io::stderr().flush();
                        hold_forever(sess, Some(mfd), pci_kept);
                    }
                    HandoffDecision::HoldLocal | HandoffDecision::FailNotEnabled => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "FDSTORE handoff + BARRIER=1 could not be confirmed; pass --hold or enable FileDescriptorStoreMax=",
                        ));
                    }
                }
            } else if externally_owned && flags.barrier {
                (false, sd_notify_barrier(BARRIER_TIMEOUT)?)
            } else {
                (false, false)
            };
            println!(
                "\nLUO-RS: PRESERVED session='{kernel_name}' via={source} fdstore={stored} barrier={barrier_ok} hold={} size={size_mib}MiB sha256={}",
                flags.hold,
                hex(&digest)
            );
            let _ = io::stdout().flush();
            if flags.hold {
                hold_forever(sess, Some(mfd), pci_kept);
            }
            Ok(())
        }
        "retrieve" => {
            let flags = split_mode_flags(&args[4..]);
            if flags.paths.len() > 1 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
            }
            let pci_arg = flags.paths.first().map(|s| (*s).to_string());
            let pci_count = parse_pci_count(pci_arg.as_ref())?;
            let (sess, source, externally_owned) = acquire_session(session_name, true)?;
            let kernel_name = match sess.name() {
                Ok(n) => n,
                Err(e) => {
                    return Err(protect_incoming_on_error(
                        sess,
                        None,
                        session_name,
                        externally_owned,
                        flags.hold,
                        e,
                    ));
                }
            };
            for idx in 0..pci_count {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pci_fd = match sess.retrieve_fd(token) {
                    Ok(fd) => fd,
                    Err(e) => {
                        return Err(protect_incoming_on_error(
                            sess,
                            None,
                            session_name,
                            externally_owned,
                            flags.hold,
                            e,
                        ));
                    }
                };
                println!(
                    "LUO-RS: retrieved PCI device #{idx} fd={} (token=0x{token:x})",
                    std::os::fd::AsRawFd::as_raw_fd(&pci_fd)
                );
                drop(pci_fd);
            }
            let owned = match sess.retrieve_fd(TOKEN_WARM_MEMFD) {
                Ok(fd) => fd,
                Err(e) => {
                    return Err(protect_incoming_on_error(
                        sess,
                        None,
                        session_name,
                        externally_owned,
                        flags.hold,
                        e,
                    ));
                }
            };
            let mut mfd = File::from(owned);
            let digest = match verify_memfd(&mut mfd, total_bytes) {
                Ok(d) => d,
                Err(e) => {
                    return Err(protect_incoming_on_error(
                        sess,
                        Some(mfd),
                        session_name,
                        externally_owned,
                        flags.hold,
                        e,
                    ));
                }
            };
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
            if !flags.hold && !sd_fdstore_enabled() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "rearm requires systemd FDSTORE ($NOTIFY_SOCKET + $FDSTORE > 0) or --hold; checked before opening incoming session",
                ));
            }
            let (sess, source, externally_owned) = acquire_session(session_name, true)?;
            let kernel_name = match sess.name() {
                Ok(n) => n,
                Err(e) => {
                    return Err(protect_incoming_on_error(
                        sess,
                        None,
                        session_name,
                        externally_owned,
                        flags.hold,
                        e,
                    ));
                }
            };
            for idx in 0..flags.paths.len() {
                let token = TOKEN_PCI_DEV + idx as u64;
                let pci_fd = match sess.retrieve_fd(token) {
                    Ok(fd) => fd,
                    Err(e) => {
                        return Err(protect_incoming_on_error(
                            sess,
                            None,
                            session_name,
                            externally_owned,
                            flags.hold,
                            e,
                        ));
                    }
                };
                println!(
                    "LUO-RS: retrieved incoming PCI device #{idx} fd={} (token=0x{token:x})",
                    std::os::fd::AsRawFd::as_raw_fd(&pci_fd)
                );
                drop(pci_fd);
            }
            let owned = match sess.retrieve_fd(TOKEN_WARM_MEMFD) {
                Ok(fd) => fd,
                Err(e) => {
                    return Err(protect_incoming_on_error(
                        sess,
                        None,
                        session_name,
                        externally_owned,
                        flags.hold,
                        e,
                    ));
                }
            };
            let mut mfd = File::from(owned);
            let digest = match verify_memfd(&mut mfd, total_bytes) {
                Ok(d) => d,
                Err(e) => {
                    return Err(protect_incoming_on_error(
                        sess,
                        Some(mfd),
                        session_name,
                        externally_owned,
                        flags.hold,
                        e,
                    ));
                }
            };
            sess.finish()?;
            drop(sess);

            if externally_owned && sd_notify_fdstore_remove(session_name)? {
                let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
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
            let stored = match resolve_fdstore_handoff(
                flags.hold,
                push_fdstore_confirmed(session_name, &out_sess),
            ) {
                HandoffDecision::Confirmed => true,
                HandoffDecision::HoldLocal => false,
                HandoffDecision::HoldOnFailure(reason) => {
                    let hold_note = if flags.hold { " (--hold)" } else { "" };
                    eprintln!(
                        "LUO-RS ERROR: {reason} for outgoing session '{kernel_name}'; holding session open{hold_note} so preserved files are not dropped"
                    );
                    let _ = io::stderr().flush();
                    hold_forever(out_sess, Some(mfd), pci_kept);
                }
                HandoffDecision::FailNotEnabled => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "rearm FDSTORE handoff + BARRIER=1 could not be confirmed; refusing to drop outgoing session without --hold",
                    ));
                }
            };
            let barrier_ok = stored;
            println!(
                "\nLUO-RS: REARMED session='{kernel_name}' via={source} fdstore={stored} barrier={barrier_ok} hold={} size={size_mib}MiB sha256={}",
                flags.hold,
                hex(&digest)
            );
            let _ = io::stdout().flush();
            if flags.hold {
                hold_forever(out_sess, Some(mfd), pci_kept);
            }
            Ok(())
        }
        "systemd-daemon" => {
            require_fdstore_enabled("systemd-daemon")?;
            // SAFETY: Single-threaded daemon startup; no other code claims or closes
            // inherited `LISTEN_FDS` descriptors.
            let sess = unsafe { LuoSession::from_systemd(session_name)? }.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no systemd LUOSession named '{session_name}' in LISTEN_FDS"),
                )
            })?;
            let mut ops = RealDaemonOps;
            let (active_sess, mfd) =
                run_systemd_daemon_cycle(&mut ops, sess, session_name, size_mib, total_bytes)?;
            hold_forever(active_sess, Some(mfd), Vec::new());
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

    #[derive(Debug)]
    struct TestSession {
        id: u32,
        name: String,
    }

    struct RecordingDaemonOps {
        retrieve_result: std::cell::RefCell<Option<io::Result<File>>>,
        first_preserve_err: std::cell::Cell<Option<i32>>,
        finish_err: std::cell::Cell<Option<i32>>,
        events: std::cell::RefCell<Vec<String>>,
        next_id: u32,
    }

    impl RecordingDaemonOps {
        fn new(retrieve_result: io::Result<File>, first_preserve_err: Option<i32>) -> Self {
            Self {
                retrieve_result: std::cell::RefCell::new(Some(retrieve_result)),
                first_preserve_err: std::cell::Cell::new(first_preserve_err),
                finish_err: std::cell::Cell::new(None),
                events: std::cell::RefCell::new(Vec::new()),
                next_id: 2,
            }
        }

        fn with_finish_err(self, errno: i32) -> Self {
            self.finish_err.set(Some(errno));
            self
        }
    }

    impl DaemonOps for RecordingDaemonOps {
        type Session = TestSession;

        fn session_name(&self, sess: &Self::Session) -> io::Result<String> {
            Ok(sess.name.clone())
        }

        fn retrieve_memfd(&self, sess: &Self::Session, token: u64) -> io::Result<File> {
            self.events
                .borrow_mut()
                .push(format!("retrieve:{}:0x{token:x}", sess.id));
            self.retrieve_result
                .borrow_mut()
                .take()
                .expect("retrieve called once")
        }

        fn preserve_memfd(&self, sess: &Self::Session, _file: &File, token: u64) -> io::Result<()> {
            self.events
                .borrow_mut()
                .push(format!("preserve:{}:0x{token:x}", sess.id));
            if let Some(errno) = self.first_preserve_err.take() {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(())
        }

        fn finish_session(&self, sess: &Self::Session) -> io::Result<()> {
            self.events.borrow_mut().push(format!("finish:{}", sess.id));
            if let Some(errno) = self.finish_err.take() {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(())
        }

        fn create_fresh_session(&mut self, kernel_name: &str) -> io::Result<Self::Session> {
            let id = self.next_id;
            self.next_id += 1;
            self.events
                .borrow_mut()
                .push(format!("create:{id}:{kernel_name}"));
            Ok(TestSession {
                id,
                name: kernel_name.to_string(),
            })
        }

        fn fdstore_remove(&mut self, fd_name: &str) -> io::Result<()> {
            self.events
                .borrow_mut()
                .push(format!("fdstore_remove:{fd_name}"));
            Ok(())
        }

        fn fdstore_push(&mut self, fd_name: &str, sess: &Self::Session) -> io::Result<()> {
            self.events
                .borrow_mut()
                .push(format!("fdstore_push:{}:{}", sess.id, fd_name));
            Ok(())
        }

        fn barrier(&mut self) -> io::Result<()> {
            self.events.borrow_mut().push("barrier".to_string());
            Ok(())
        }

        fn notify_ready(&mut self, status: &str) -> io::Result<()> {
            self.events.borrow_mut().push(format!("ready:{status}"));
            Ok(())
        }
    }

    #[test]
    fn systemd_daemon_enoent_branch_recovers_via_cold_start_in_exact_order() {
        let mut ops = RecordingDaemonOps::new(Err(io::Error::from_raw_os_error(ENOENT)), None);
        let init_sess = TestSession {
            id: 1,
            name: "warm-cache".to_string(),
        };
        let (out_sess, mut mfd) =
            run_systemd_daemon_cycle(&mut ops, init_sess, "warm-cache", 1, 1024 * 1024)
                .expect("ENOENT cold recovery must succeed");
        assert_eq!(out_sess.id, 2);
        // Real kernel memfd populated, sealed, and passes full verification.
        verify_memfd(&mut mfd, 1024 * 1024).expect("recovered memfd must verify");

        let ev = ops.events.borrow();
        assert_eq!(
            &ev[..8],
            &[
                format!("retrieve:1:0x{TOKEN_WARM_MEMFD:x}"),
                "finish:1".to_string(),
                "fdstore_remove:warm-cache".to_string(),
                "barrier".to_string(),
                "create:2:warm-cache".to_string(),
                format!("preserve:2:0x{TOKEN_WARM_MEMFD:x}"),
                "fdstore_push:2:warm-cache".to_string(),
                "barrier".to_string(),
            ]
        );
        assert!(ev[8].starts_with("ready:LUO cold-recovered (ENOENT) 1MiB "));
    }

    #[test]
    fn systemd_daemon_einval_cold_arm_and_eexist_restart_recovery() {
        // 1. Cold start: RETRIEVE_FD -> EINVAL, PRESERVE_FD -> Ok.
        let mut ops_cold = RecordingDaemonOps::new(Err(io::Error::from_raw_os_error(EINVAL)), None);
        let (sess_cold, mut mfd_cold) = run_systemd_daemon_cycle(
            &mut ops_cold,
            TestSession {
                id: 1,
                name: "warm-cache".into(),
            },
            "warm-cache",
            1,
            1024 * 1024,
        )
        .expect("cold start");
        assert_eq!(sess_cold.id, 1);
        verify_memfd(&mut mfd_cold, 1024 * 1024).expect("cold memfd verifies");

        // 2. Same-kernel restart: RETRIEVE_FD -> EINVAL, PRESERVE_FD -> EEXIST -> replace.
        let mut ops_restart =
            RecordingDaemonOps::new(Err(io::Error::from_raw_os_error(EINVAL)), Some(EEXIST));
        let (sess_re, mut mfd_re) = run_systemd_daemon_cycle(
            &mut ops_restart,
            TestSession {
                id: 1,
                name: "warm-cache".into(),
            },
            "warm-cache",
            1,
            1024 * 1024,
        )
        .expect("same-kernel EEXIST restart recovery");
        assert_eq!(sess_re.id, 2);
        verify_memfd(&mut mfd_re, 1024 * 1024).expect("restarted memfd verifies");
        let ev = ops_restart.events.borrow();
        assert_eq!(
            &ev[..7],
            &[
                format!("retrieve:1:0x{TOKEN_WARM_MEMFD:x}"),
                format!("preserve:1:0x{TOKEN_WARM_MEMFD:x}"),
                "fdstore_remove:warm-cache".to_string(),
                "barrier".to_string(),
                "create:2:warm-cache".to_string(),
                format!("preserve:2:0x{TOKEN_WARM_MEMFD:x}"),
                "fdstore_push:2:warm-cache".to_string(),
            ]
        );
    }

    #[test]
    fn systemd_daemon_warm_restore_and_verify_failure_preserves_fdstore() {
        // 1. Valid warm restore re-arms into fresh outgoing session #2.
        let mut warm_mfd = create_memfd("warm-restore-unit").expect("memfd");
        populate_memfd(&mut warm_mfd, 1024 * 1024).expect("populate");
        seal_memfd_immutable(&warm_mfd).expect("seal");
        let mut ops = RecordingDaemonOps::new(Ok(warm_mfd), None);
        let (out, mut got_mfd) = run_systemd_daemon_cycle(
            &mut ops,
            TestSession {
                id: 1,
                name: "warm-cache".into(),
            },
            "warm-cache",
            1,
            1024 * 1024,
        )
        .expect("warm restore");
        assert_eq!(out.id, 2);
        verify_memfd(&mut got_mfd, 1024 * 1024).expect("warm memfd still valid");

        // 2. Corrupt incoming memfd -> MUST fail WITHOUT calling finish() or fdstore_remove().
        let mut bad_mfd = create_memfd("warm-corrupt-unit").expect("memfd");
        populate_memfd(&mut bad_mfd, 1024 * 1024).expect("populate");
        bad_mfd.seek(SeekFrom::Start(0)).unwrap();
        bad_mfd.write_all(&[0xFF]).unwrap();
        let mut ops_bad = RecordingDaemonOps::new(Ok(bad_mfd), None);
        let err = run_systemd_daemon_cycle(
            &mut ops_bad,
            TestSession {
                id: 1,
                name: "warm-cache".into(),
            },
            "warm-cache",
            1,
            1024 * 1024,
        )
        .expect_err("corrupt warm memfd must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let ev = ops_bad.events.borrow();
        assert_eq!(
            ev.as_slice(),
            &[format!("retrieve:1:0x{TOKEN_WARM_MEMFD:x}")]
        );
    }

    #[test]
    fn systemd_daemon_enoent_finish_error_propagates_and_retains_fdstore() {
        const EBUSY: i32 = 16;
        let mut ops = RecordingDaemonOps::new(Err(io::Error::from_raw_os_error(ENOENT)), None)
            .with_finish_err(EBUSY);
        let init_sess = TestSession {
            id: 1,
            name: "warm-cache".to_string(),
        };
        let err = run_systemd_daemon_cycle(&mut ops, init_sess, "warm-cache", 1, 1024 * 1024)
            .expect_err("FINISH failure during ENOENT recovery must propagate");
        assert_eq!(err.raw_os_error(), Some(EBUSY));

        // Crucially, FDSTOREREMOVE must NEVER run when FINISH failed!
        let ev = ops.events.borrow();
        assert_eq!(
            ev.as_slice(),
            &[
                format!("retrieve:1:0x{TOKEN_WARM_MEMFD:x}"),
                "finish:1".to_string(),
            ]
        );
    }

    #[test]
    fn fdstore_handoff_holds_on_barrier_failure_and_never_bypasses_hold_flag() {
        // 1. Both FDSTORE=1 and BARRIER=1 succeed -> Confirmed.
        let ok = push_fdstore_confirmed_with(|| true, || Ok(true), || Ok(true));
        assert_eq!(
            resolve_fdstore_handoff(false, ok),
            HandoffDecision::Confirmed
        );
        let ok_hold = push_fdstore_confirmed_with(|| true, || Ok(true), || Ok(true));
        assert_eq!(
            resolve_fdstore_handoff(true, ok_hold),
            HandoffDecision::Confirmed
        );

        // 2. FDSTORE=1 sent, BARRIER=1 times out / errors -> MUST hold even without --hold!
        let barrier_err = push_fdstore_confirmed_with(
            || true,
            || Ok(true),
            || Err(io::Error::new(io::ErrorKind::TimedOut, "barrier timeout")),
        );
        assert!(matches!(
            resolve_fdstore_handoff(false, barrier_err),
            HandoffDecision::HoldOnFailure(msg) if msg.contains("BARRIER=1")
        ));

        // 3. FDSTORE=1 sent, BARRIER=1 returns Ok(false) (NOTIFY_SOCKET vanished) -> MUST hold!
        let barrier_false = push_fdstore_confirmed_with(|| true, || Ok(true), || Ok(false));
        assert!(matches!(
            resolve_fdstore_handoff(false, barrier_false),
            HandoffDecision::HoldOnFailure(msg) if msg.contains("BARRIER=1")
        ));

        // 4. FDSTORE=1 send fails with --hold set (rearm --hold) -> MUST hold, never bypass --hold!
        let push_err_hold = push_fdstore_confirmed_with(
            || true,
            || Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")),
            || unreachable!("barrier must not run after push error"),
        );
        assert!(matches!(
            resolve_fdstore_handoff(true, push_err_hold),
            HandoffDecision::HoldOnFailure(msg) if msg.contains("FDSTORE=1")
        ));

        // 5. FDSTORE=1 send fails without --hold -> holds sole local session instead of dropping it.
        let push_err_nohold = push_fdstore_confirmed_with(
            || true,
            || Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe")),
            || unreachable!("barrier must not run after push error"),
        );
        assert!(matches!(
            resolve_fdstore_handoff(false, push_err_nohold),
            HandoffDecision::HoldOnFailure(msg) if msg.contains("FDSTORE=1")
        ));

        // 6. FDSTORE disabled -> HoldLocal when --hold, FailNotEnabled when !--hold.
        let disabled_hold = push_fdstore_confirmed_with(
            || false,
            || unreachable!("must not send when disabled"),
            || unreachable!("must not wait barrier when disabled"),
        );
        assert_eq!(
            resolve_fdstore_handoff(true, disabled_hold),
            HandoffDecision::HoldLocal
        );
        let disabled_nohold = push_fdstore_confirmed_with(
            || false,
            || unreachable!("must not send when disabled"),
            || unreachable!("must not wait barrier when disabled"),
        );
        assert_eq!(
            resolve_fdstore_handoff(false, disabled_nohold),
            HandoffDecision::FailNotEnabled
        );
    }
}
