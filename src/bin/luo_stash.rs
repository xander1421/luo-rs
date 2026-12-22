//! `luo-stash`: pack and unpack multi-file directory trees (such as CRIU checkpoint
//! image directories) into a single `LUOPACK1` binary archive stored inside a sealed
//! Linux Live Update Orchestrator (`LUO`) `memfd` or a local archive file.
//!
//! Subcommands:
//! - `pack-dir <dir> <session_name> [--fdstore] [--hold] [--barrier]`
//! - `unpack-dir <session_name> <out_dir> [--fdstore] [--mode-0600]`
//! - `pack-file <dir> <out_archive>`
//! - `unpack-file <in_archive> <out_dir> [--mode-0600]`
//! - `verify-file <in_archive>`

use luo_rs::luopack::{
    ExtractMode, LuopackError, PackSummary, TOKEN_LUOPACK1, pack_dir_to_archive_path,
    pack_dir_to_sealed_memfd, unpack_archive_path_to_dir, unpack_file_to_dir, verify_archive_path,
};
use luo_rs::sha256::hex;
use luo_rs::{
    LiveUpdate, LuoSession, sd_notify_barrier, sd_notify_fdstore, sd_notify_fdstore_remove,
};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

const EEXIST: i32 = 17;
const BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

const USAGE: &str = "\
usage:
  luo-stash pack-dir <dir> <session_name> [--fdstore] [--hold] [--barrier]
  luo-stash unpack-dir <session_name> <out_dir> [--fdstore] [--mode-0600]
  luo-stash pack-file <dir> <out_archive>
  luo-stash unpack-file <in_archive> <out_dir> [--mode-0600]
  luo-stash verify-file <in_archive>";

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

fn require_notify_socket(context: &str) -> io::Result<()> {
    match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("{context} requires NOTIFY_SOCKET (ensure Type=notify or NotifyAccess=all)"),
        )),
    }
}

fn hold_forever(sess: LuoSession, mfd: File) -> ! {
    let _keep = (sess, mfd);
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn cmd_pack_dir(args: &[String]) -> Result<(), LuopackError> {
    if args.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let dir = Path::new(&args[0]);
    let session_name = args[1].as_str();
    let mut fdstore = false;
    let mut hold = false;
    let mut barrier = false;
    for flag in &args[2..] {
        match flag.as_str() {
            "--fdstore" => fdstore = true,
            "--hold" => hold = true,
            "--barrier" => barrier = true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag '{other}' for pack-dir\n{USAGE}"),
                )
                .into());
            }
        }
    }

    // SAFETY: Single-threaded CLI startup; no other code in this process claims or closes
    // inherited `LISTEN_FDS` descriptors.
    let inherited = unsafe { LuoSession::from_systemd(session_name)? };
    let externally_owned = inherited.is_some();

    if !externally_owned && !fdstore && !hold {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "standalone pack-dir without LISTEN_FDS would close the sole LUO session FD on exit; pass --fdstore (under systemd NOTIFY_SOCKET) or --hold",
        )
        .into());
    }
    if fdstore && !externally_owned {
        require_notify_socket("pack-dir --fdstore")?;
    }

    let memfd_name = format!("luopack1-{session_name}");
    let (mfd, summary) = pack_dir_to_sealed_memfd(dir, &memfd_name)?;

    let (sess, source, stored, barrier_ok) = if let Some(sess) = inherited {
        let kernel_name = sess.name()?;
        match sess.preserve_fd(&mfd, TOKEN_LUOPACK1) {
            Ok(()) => {
                let b = if barrier {
                    sd_notify_barrier(BARRIER_TIMEOUT)?
                } else {
                    false
                };
                (sess, "systemd-LISTEN_FDS", false, b)
            }
            Err(e) if e.raw_os_error() == Some(EEXIST) && fdstore => {
                // Same-kernel re-pack over an already-armed LUOSession= FD in systemd FDStore.
                require_notify_socket("pack-dir --fdstore EEXIST replacement")?;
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
                fresh.preserve_fd(&mfd, TOKEN_LUOPACK1)?;
                if !sd_notify_fdstore(session_name, &fresh)? {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "NOTIFY_SOCKET unavailable while pushing replacement LUO session",
                    )
                    .into());
                }
                let b = sd_notify_barrier(BARRIER_TIMEOUT)?;
                (fresh, "systemd-LISTEN_FDS(replaced)", true, b)
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))?;
        let sess = luo.create_session_with_retry(session_name, 100, Duration::from_millis(10))?;
        sess.preserve_fd(&mfd, TOKEN_LUOPACK1)?;
        let stored = if fdstore {
            if !sd_notify_fdstore(session_name, &sess)? {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "NOTIFY_SOCKET unavailable while pushing LUO session to FDStore",
                )
                .into());
            }
            true
        } else {
            false
        };
        let b = if stored {
            sd_notify_barrier(BARRIER_TIMEOUT)?
        } else {
            false
        };
        (sess, "/dev/liveupdate", stored, b)
    };

    let kernel_name = sess.name()?;
    println!(
        "LUOPACK1 action=pack-dir session={kernel_name} via={source} fdstore={stored} barrier={barrier_ok} hold={hold} entries={} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        summary.entry_count,
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    print_manifest_entries(&summary);
    let _ = io::stdout().flush();

    if hold {
        hold_forever(sess, mfd);
    }
    Ok(())
}

fn cmd_unpack_dir(args: &[String]) -> Result<(), LuopackError> {
    if args.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    let session_name = args[0].as_str();
    let out_dir = Path::new(&args[1]);
    let mut fdstore = false;
    let mut mode = ExtractMode::PreserveClamped;
    for flag in &args[2..] {
        match flag.as_str() {
            "--fdstore" => fdstore = true,
            "--mode-0600" => mode = ExtractMode::Force0600,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag '{other}' for unpack-dir\n{USAGE}"),
                )
                .into());
            }
        }
    }

    // SAFETY: Single-threaded CLI startup; no other code in this process claims or closes
    // inherited `LISTEN_FDS` descriptors.
    let (sess, source, externally_owned) =
        if let Some(sess) = unsafe { LuoSession::from_systemd(session_name)? } {
            (sess, "systemd-LISTEN_FDS", true)
        } else {
            let luo = LiveUpdate::open_with_retry(20, Duration::from_millis(50))?;
            let sess = luo.retrieve_session(session_name)?;
            (sess, "/dev/liveupdate", false)
        };

    let kernel_name = sess.name()?;
    let owned = sess.retrieve_fd(TOKEN_LUOPACK1)?;
    let mut mfd = File::from(owned);
    let summary = unpack_file_to_dir(&mut mfd, out_dir, mode)?;
    drop(mfd);
    sess.finish()?;
    drop(sess);

    let mut fdstore_removed = false;
    if (externally_owned || fdstore) && sd_notify_fdstore_remove(session_name)? {
        fdstore_removed = true;
        let _ = sd_notify_barrier(BARRIER_TIMEOUT)?;
    }

    println!(
        "LUOPACK1 action=unpack-dir session={kernel_name} via={source} fdstore_removed={fdstore_removed} entries={} payload_bytes={} archive_bytes={} manifest_sha256={} archive_sha256={}",
        summary.entry_count,
        summary.total_payload_len,
        summary.archive_len,
        hex(&summary.manifest_sha256),
        hex(&summary.archive_sha256),
    );
    print_manifest_entries(&summary);
    Ok(())
}

fn cmd_pack_file(args: &[String]) -> Result<(), LuopackError> {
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

fn cmd_unpack_file(args: &[String]) -> Result<(), LuopackError> {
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

fn cmd_verify_file(args: &[String]) -> Result<(), LuopackError> {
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

fn run() -> Result<(), LuopackError> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE).into());
    }
    match args[1].as_str() {
        "pack-dir" => cmd_pack_dir(&args[2..]),
        "unpack-dir" => cmd_unpack_dir(&args[2..]),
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
        Err(e) => {
            eprintln!("LUO-STASH ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}
