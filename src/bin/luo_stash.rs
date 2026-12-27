//! `luo-stash`: pack and unpack multi-file directory trees or zero-double-buffer CRIU
//! streams into a single `LUOPACK1` binary archive stored inside a Linux Live Update
//! Orchestrator (`LUO`) `memfd` or a local archive file, with 1.0x peak RAM
//! `--unsealed` / `--punch-hole` streaming and fail-closed `--require-init-on-free`
//! kernel RAM-hygiene enforcement.
//!
//! Subcommands:
//! - `pack-dir <dir> <session_name> [--fdstore] [--hold] [--barrier] [--unlink-source] [--unsealed] [--require-init-on-free]`
//! - `unpack-dir <session_name> <out_dir> [--fdstore] [--mode-0600] [--punch-hole] [--no-finish] [--require-init-on-free]`
//! - `pack-stream <session_name> [--input <path>] [--max-bytes <n>] [--unsealed] [--fdstore] [--hold] [--barrier] [--require-init-on-free]`
//! - `unpack-stream <session_name> [--output <path>] [--punch-hole] [--no-finish] [--fdstore] [--require-init-on-free]`
//! - `pack-file <dir> <out_archive>`
//! - `unpack-file <in_archive> <out_dir> [--mode-0600]`
//! - `verify-file <in_archive>`

use luo_rs::luopack::{
    ExtractMode, LuopackError, PackDirOptions, PackSummary, StreamPackOptions, TOKEN_LUOPACK1,
    UnpackOptions, extract_verified_dir, extract_verified_stream, extract_verified_stream_to_path,
    pack_dir_to_archive_path, pack_dir_to_memfd_with_options, pack_stream_to_memfd,
    preflight_unpack_dir, preflight_unpack_stream, unpack_archive_path_to_dir, verify_archive_path,
};
use luo_rs::sha256::hex;
use luo_rs::{
    LiveUpdate, LuoSession, O_NOFOLLOW, kernel_init_on_free_enabled, sd_fdstore_enabled,
    sd_notify_barrier, sd_notify_fdstore, sd_notify_fdstore_remove, set_non_dumpable,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const EEXIST: i32 = 17;
const BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

const USAGE: &str = "\
usage:
  luo-stash pack-dir <dir> <session_name> [--fdstore] [--hold] [--barrier] [--unlink-source] [--unsealed] [--require-init-on-free]
  luo-stash unpack-dir <session_name> <out_dir> [--fdstore] [--mode-0600] [--punch-hole] [--no-finish] [--require-init-on-free]
  luo-stash pack-stream <session_name> [--input <path>] [--max-bytes <n>] [--unsealed] [--fdstore] [--hold] [--barrier] [--require-init-on-free]
  luo-stash unpack-stream <session_name> [--output <path>] [--punch-hole] [--no-finish] [--fdstore] [--require-init-on-free]
  luo-stash pack-file <dir> <out_archive>
  luo-stash unpack-file <in_archive> <out_dir> [--mode-0600]
  luo-stash verify-file <in_archive>

notes:
  --unlink-source  Destructive-streaming mode for disposable staging copies (e.g. CRIU
                   dumps on noswap tmpfs): unlinks each regular file immediately after
                   copying and verifying its inode identity to keep peak RAM near 1.0x.
                   Early files are already deleted if a later file or finalization fails;
                   never use on irreplaceable original data.";

enum CliError {
    Luopack(LuopackError),
    PolicyRefused(String),
}

impl From<LuopackError> for CliError {
    fn from(e: LuopackError) -> Self {
        Self::Luopack(e)
    }
}

impl From<io::Error> for CliError {
    fn from(e: io::Error) -> Self {
        Self::Luopack(LuopackError::Io(e))
    }
}

fn check_init_on_free(require: bool) -> Result<(), CliError> {
    if require && !kernel_init_on_free_enabled() {
        return Err(CliError::PolicyRefused(
            "--require-init-on-free set, but running kernel /proc/cmdline does not enable init_on_free=1"
                .to_string(),
        ));
    }
    Ok(())
}

fn print_manifest_entries(summary: &PackSummary) {
    for e in &summary.entries {
        println!(
            "  {:04o} {:>12} {}  {}",
            e.mode,
            e.payload_len,
            hex(&e.payload_sha256),
            e.path
        );
    }
}

fn require_fdstore_enabled(context: &str) -> io::Result<()> {
    match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!(
                    "{context} requires NOTIFY_SOCKET (ensure Type=notify or NotifyAccess=all)"
                ),
            ));
        }
    }
    if !sd_fdstore_enabled() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{context} requires systemd FDSTORE enabled ($FDSTORE > 0 via FileDescriptorStoreMax=); pass --hold for standalone mode"
            ),
        ));
    }
    Ok(())
}

fn hold_forever(sess: LuoSession, mfd: File) -> ! {
    let _keep = (sess, mfd);
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

struct SessionHandoff {
    sess: LuoSession,
    source: &'static str,
    stored: bool,
    barrier_ok: bool,
}

fn precheck_pack_ownership(
    session_name: &str,
    fdstore: bool,
    hold: bool,
) -> Result<Option<LuoSession>, LuopackError> {
    // SAFETY: Single-threaded CLI startup; no other code in this process claims or closes
    // inherited `LISTEN_FDS` descriptors.
    let inherited = unsafe { LuoSession::from_systemd(session_name)? };
    let externally_owned = inherited.is_some();

    if !externally_owned && !fdstore && !hold {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "standalone pack without LISTEN_FDS would close the sole LUO session FD on exit; pass --fdstore (with NOTIFY_SOCKET + $FDSTORE > 0) or --hold",
        )
        .into());
    }
    if fdstore && !externally_owned {
        require_fdstore_enabled("pack --fdstore")?;
    }
    Ok(inherited)
}

fn handoff_pack_session(
    inherited: Option<LuoSession>,
    session_name: &str,
    mfd: &File,
    fdstore: bool,
    barrier: bool,
) -> Result<SessionHandoff, LuopackError> {
    if let Some(sess) = inherited {
        let kernel_name = sess.name()?;
        match sess.preserve_fd(mfd, TOKEN_LUOPACK1) {
            Ok(()) => {
                let b = if barrier {
                    sd_notify_barrier(BARRIER_TIMEOUT)?
                } else {
                    false
                };
                Ok(SessionHandoff {
                    sess,
                    source: "systemd-LISTEN_FDS",
                    stored: false,
                    barrier_ok: b,
                })
            }
            Err(e) if e.raw_os_error() == Some(EEXIST) && fdstore => {
                // Same-kernel re-pack over an already-armed LUOSession= FD in systemd FDStore.
                require_fdstore_enabled("pack --fdstore EEXIST replacement")?;
                drop(sess);
                if !sd_notify_fdstore_remove(session_name)? {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "NOTIFY_SOCKET unavailable while removing stale FDStore session",
                    )
                    .into());
                }
                let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
                let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))?;
                let fresh =
                    luo.create_session_with_retry(&kernel_name, 100, Duration::from_millis(10))?;
                fresh.preserve_fd(mfd, TOKEN_LUOPACK1)?;
                if !sd_notify_fdstore(session_name, &fresh)? {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "NOTIFY_SOCKET unavailable while pushing replacement LUO session",
                    )
                    .into());
                }
                let b = sd_notify_barrier(BARRIER_TIMEOUT)?;
                if !b {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "BARRIER=1 confirmation failed after FDSTORE replacement",
                    )
                    .into());
                }
                Ok(SessionHandoff {
                    sess: fresh,
                    source: "systemd-LISTEN_FDS(replaced)",
                    stored: true,
                    barrier_ok: true,
                })
            }
            Err(e) => Err(e.into()),
        }
    } else {
        let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))?;
        let sess = luo.create_session_with_retry(session_name, 100, Duration::from_millis(10))?;
        sess.preserve_fd(mfd, TOKEN_LUOPACK1)?;
        let (stored, barrier_ok) = if fdstore {
            require_fdstore_enabled("pack --fdstore")?;
            if !sd_notify_fdstore(session_name, &sess)? {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "NOTIFY_SOCKET unavailable while pushing LUO session to FDStore",
                )
                .into());
            }
            if !sd_notify_barrier(BARRIER_TIMEOUT)? {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "BARRIER=1 confirmation failed after pushing LUO session to FDStore",
                )
                .into());
            }
            (true, true)
        } else {
            (false, false)
        };
        Ok(SessionHandoff {
            sess,
            source: "/dev/liveupdate",
            stored,
            barrier_ok,
        })
    }
}

fn acquire_incoming_session(
    session_name: &str,
) -> Result<(LuoSession, &'static str, bool), LuopackError> {
    // SAFETY: Single-threaded CLI startup; no other code in this process claims or closes
    // inherited `LISTEN_FDS` descriptors.
    if let Some(sess) = unsafe { LuoSession::from_systemd(session_name)? } {
        return Ok((sess, "systemd-LISTEN_FDS", true));
    }
    let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))?;
    let sess = luo.retrieve_session(session_name)?;
    Ok((sess, "/dev/liveupdate", false))
}

fn finish_and_cleanup_session(
    sess: LuoSession,
    session_name: &str,
    externally_owned: bool,
    fdstore: bool,
) -> Result<bool, LuopackError> {
    sess.finish()?;
    drop(sess);

    let mut fdstore_removed = false;
    if (externally_owned || fdstore) && sd_notify_fdstore_remove(session_name)? {
        fdstore_removed = true;
        let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
    }
    Ok(fdstore_removed)
}

fn cmd_pack_dir(args: &[String]) -> Result<(), CliError> {
    if args.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let dir = Path::new(&args[0]);
    let session_name = args[1].as_str();
    let mut fdstore = false;
    let mut hold = false;
    let mut barrier = false;
    let mut require_init_on_free = false;
    let mut opts = PackDirOptions::default();

    for flag in &args[2..] {
        match flag.as_str() {
            "--fdstore" => fdstore = true,
            "--hold" => hold = true,
            "--barrier" => barrier = true,
            "--unlink-source" => opts.unlink_source = true,
            "--unsealed" => opts.seal = false,
            "--require-init-on-free" => require_init_on_free = true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag '{other}' for pack-dir\n{USAGE}"),
                )
                .into());
            }
        }
    }

    check_init_on_free(require_init_on_free)?;

    let inherited = precheck_pack_ownership(session_name, fdstore, hold)?;
    let memfd_name = format!("luopack1-{session_name}");
    let (mfd, summary) = pack_dir_to_memfd_with_options(dir, &memfd_name, opts)?;
    let handoff = handoff_pack_session(inherited, session_name, &mfd, fdstore, barrier)?;

    let kernel_name = handoff.sess.name()?;
    println!(
        "LUOPACK1 action=pack-dir session={kernel_name} via={} fdstore={} barrier={} hold={hold} sealed={} unlink_source={} entries={} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        handoff.source,
        handoff.stored,
        handoff.barrier_ok,
        opts.seal,
        opts.unlink_source,
        summary.entry_count,
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    print_manifest_entries(&summary);
    let _ = io::stdout().flush();

    if hold {
        hold_forever(handoff.sess, mfd);
    }
    Ok(())
}

fn cmd_unpack_dir(args: &[String]) -> Result<(), CliError> {
    if args.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let session_name = args[0].as_str();
    let out_dir = Path::new(&args[1]);
    let mut fdstore = false;
    let mut mode = ExtractMode::PreserveClamped;
    let mut punch_hole = false;
    let mut no_finish = false;
    let mut require_init_on_free = false;

    for flag in &args[2..] {
        match flag.as_str() {
            "--fdstore" => fdstore = true,
            "--mode-0600" => mode = ExtractMode::Force0600,
            "--punch-hole" => punch_hole = true,
            "--no-finish" => no_finish = true,
            "--require-init-on-free" => require_init_on_free = true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag '{other}' for unpack-dir\n{USAGE}"),
                )
                .into());
            }
        }
    }

    if punch_hole && no_finish {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--punch-hole and --no-finish are incompatible (Linux memfd_luo forbids fallocate(PUNCH_HOLE) until SESSION_FINISH)",
        )
        .into());
    }

    check_init_on_free(require_init_on_free)?;

    let (sess, source, externally_owned) = acquire_incoming_session(session_name)?;
    let kernel_name = sess.name()?;
    let owned = sess.retrieve_fd(TOKEN_LUOPACK1)?;
    let mut mfd = File::from(owned);

    // Always verify header, manifest, every entry SHA-256, and out_dir preflight BEFORE
    // calling SESSION_FINISH or writing any files.
    let summary = preflight_unpack_dir(&mut mfd, out_dir, punch_hole)?;

    let (finished, fdstore_removed) = if punch_hole {
        // Finish session up-front so Linux memfd_luo unfreezes the unsealed memfd for
        // 8 MiB hole-punching (1.0x peak RAM).
        let removed = finish_and_cleanup_session(sess, session_name, externally_owned, fdstore)?;
        extract_verified_dir(
            &mut mfd,
            &summary,
            out_dir,
            UnpackOptions {
                mode,
                punch_hole: true,
            },
        )?;
        drop(mfd);
        (true, removed)
    } else {
        // Safe-rollback mode: complete full extraction BEFORE finishing session,
        // so any error leaves the session intact for caller rollback.
        extract_verified_dir(
            &mut mfd,
            &summary,
            out_dir,
            UnpackOptions {
                mode,
                punch_hole: false,
            },
        )?;
        drop(mfd);
        if no_finish {
            (false, false)
        } else {
            let removed =
                finish_and_cleanup_session(sess, session_name, externally_owned, fdstore)?;
            (true, removed)
        }
    };

    println!(
        "LUOPACK1 action=unpack-dir session={kernel_name} via={source} finished={finished} fdstore_removed={fdstore_removed} punch_hole={punch_hole} entries={} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        summary.entry_count,
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    print_manifest_entries(&summary);
    Ok(())
}

fn cmd_pack_stream(args: &[String]) -> Result<(), CliError> {
    if args.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let session_name = args[0].as_str();
    let mut input_path: Option<PathBuf> = None;
    let mut fdstore = false;
    let mut hold = false;
    let mut barrier = false;
    let mut require_init_on_free = false;
    let mut opts = StreamPackOptions::default();

    let mut idx = 1usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--input" => {
                idx += 1;
                let p = args.get(idx).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--input requires a path")
                })?;
                input_path = Some(PathBuf::from(p));
            }
            "--max-bytes" => {
                idx += 1;
                let raw = args.get(idx).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--max-bytes requires a value")
                })?;
                let limit = raw.parse::<u64>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --max-bytes value '{raw}'"),
                    )
                })?;
                opts.max_bytes = Some(limit);
            }
            "--unsealed" => opts.seal = false,
            "--fdstore" => fdstore = true,
            "--hold" => hold = true,
            "--barrier" => barrier = true,
            "--require-init-on-free" => require_init_on_free = true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag '{other}' for pack-stream\n{USAGE}"),
                )
                .into());
            }
        }
        idx += 1;
    }

    check_init_on_free(require_init_on_free)?;

    let inherited = precheck_pack_ownership(session_name, fdstore, hold)?;
    let memfd_name = format!("luopack1-stream-{session_name}");
    let (mfd, summary) = if let Some(ref path) = input_path {
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)?;
        pack_stream_to_memfd(&mut f, &memfd_name, opts)?
    } else {
        let stdin = io::stdin();
        let mut locked = stdin.lock();
        pack_stream_to_memfd(&mut locked, &memfd_name, opts)?
    };

    let handoff = handoff_pack_session(inherited, session_name, &mfd, fdstore, barrier)?;

    let kernel_name = handoff.sess.name()?;
    println!(
        "LUOPACK1 action=pack-stream session={kernel_name} via={} fdstore={} barrier={} hold={hold} sealed={} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        handoff.source,
        handoff.stored,
        handoff.barrier_ok,
        opts.seal,
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    let _ = io::stdout().flush();

    if hold {
        hold_forever(handoff.sess, mfd);
    }
    Ok(())
}

fn cmd_unpack_stream(args: &[String]) -> Result<(), CliError> {
    if args.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let session_name = args[0].as_str();
    let mut output_path: Option<PathBuf> = None;
    let mut punch_hole = false;
    let mut no_finish = false;
    let mut fdstore = false;
    let mut require_init_on_free = false;

    let mut idx = 1usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--output" => {
                idx += 1;
                let p = args.get(idx).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--output requires a path")
                })?;
                output_path = Some(PathBuf::from(p));
            }
            "--punch-hole" => punch_hole = true,
            "--no-finish" => no_finish = true,
            "--fdstore" => fdstore = true,
            "--require-init-on-free" => require_init_on_free = true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag '{other}' for unpack-stream\n{USAGE}"),
                )
                .into());
            }
        }
        idx += 1;
    }

    if punch_hole && no_finish {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--punch-hole and --no-finish are incompatible (Linux memfd_luo forbids fallocate(PUNCH_HOLE) until SESSION_FINISH)",
        )
        .into());
    }

    check_init_on_free(require_init_on_free)?;

    let (sess, source, externally_owned) = acquire_incoming_session(session_name)?;
    let kernel_name = sess.name()?;
    let owned = sess.retrieve_fd(TOKEN_LUOPACK1)?;
    let mut mfd = File::from(owned);

    let summary = preflight_unpack_stream(&mut mfd, punch_hole)?;

    let emit_stream = |mfd: &mut File, do_punch: bool| -> Result<u64, LuopackError> {
        if let Some(ref out_p) = output_path {
            extract_verified_stream_to_path(mfd, &summary, out_p, do_punch)
        } else {
            let stdout = io::stdout();
            let mut locked = stdout.lock();
            extract_verified_stream(mfd, &summary, &mut locked, do_punch)
        }
    };

    let (plain_bytes, finished, fdstore_removed) = if punch_hole {
        let removed = finish_and_cleanup_session(sess, session_name, externally_owned, fdstore)?;
        let written = emit_stream(&mut mfd, true)?;
        drop(mfd);
        (written, true, removed)
    } else {
        let written = emit_stream(&mut mfd, false)?;
        drop(mfd);
        if no_finish {
            (written, false, false)
        } else {
            let removed =
                finish_and_cleanup_session(sess, session_name, externally_owned, fdstore)?;
            (written, true, removed)
        }
    };

    let status_line = format!(
        "LUOPACK1 action=unpack-stream session={kernel_name} via={source} finished={finished} fdstore_removed={fdstore_removed} punch_hole={punch_hole} stream_bytes={plain_bytes} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    if output_path.is_some() {
        println!("{status_line}");
    } else {
        // Keep stdout clean binary CRIU stream bytes when piping to stdout.
        eprintln!("{status_line}");
    }
    Ok(())
}

fn cmd_pack_file(args: &[String]) -> Result<(), CliError> {
    if args.len() != 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let summary = pack_dir_to_archive_path(Path::new(&args[0]), Path::new(&args[1]))?;
    println!(
        "LUOPACK1 action=pack-file entries={} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        summary.entry_count,
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    print_manifest_entries(&summary);
    Ok(())
}

fn cmd_unpack_file(args: &[String]) -> Result<(), CliError> {
    if args.len() < 2 || args.len() > 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let mut mode = ExtractMode::PreserveClamped;
    if let Some(flag) = args.get(2) {
        match flag.as_str() {
            "--mode-0600" => mode = ExtractMode::Force0600,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag '{other}' for unpack-file\n{USAGE}"),
                )
                .into());
            }
        }
    }
    let summary = unpack_archive_path_to_dir(Path::new(&args[0]), Path::new(&args[1]), mode)?;
    println!(
        "LUOPACK1 action=unpack-file entries={} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        summary.entry_count,
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    print_manifest_entries(&summary);
    Ok(())
}

fn cmd_verify_file(args: &[String]) -> Result<(), CliError> {
    if args.len() != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let summary = verify_archive_path(Path::new(&args[0]))?;
    println!(
        "LUOPACK1 action=verify-file entries={} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        summary.entry_count,
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    print_manifest_entries(&summary);
    Ok(())
}

fn run() -> Result<(), CliError> {
    // RAM hardening: disable core dumps and non-privileged ptrace attachment immediately.
    set_non_dumpable()?;

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    match args[1].as_str() {
        "-h" | "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        "pack-dir" => cmd_pack_dir(&args[2..]),
        "unpack-dir" => cmd_unpack_dir(&args[2..]),
        "pack-stream" => cmd_pack_stream(&args[2..]),
        "unpack-stream" => cmd_unpack_stream(&args[2..]),
        "pack-file" => cmd_pack_file(&args[2..]),
        "unpack-file" => cmd_unpack_file(&args[2..]),
        "verify-file" => cmd_verify_file(&args[2..]),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown subcommand '{other}'\n{USAGE}"),
        )
        .into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::PolicyRefused(msg)) => {
            eprintln!("LUO-STASH REFUSED: {msg}");
            ExitCode::from(2)
        }
        Err(CliError::Luopack(e)) => {
            eprintln!("LUO-STASH ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}
