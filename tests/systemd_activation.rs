//! Subprocess-isolated integration tests for `LuoSession::from_systemd`.
//!
//! Spawns a clean child process via `pre_exec` (async-signal-safe `dup2`/`fcntl` only)
//! with inherited descriptors on FD 3 & 4 and `LISTEN_PID=$$ exec ...` — avoiding any
//! unsafe `std::env::set_var` or fixed-FD `dup2` mutations inside a multithreaded test
//! runner.

use luo_rs::{LuoSession, create_memfd, get_dumpable, set_non_dumpable};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;

unsafe extern "C" {
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
}

fn spawn_child_case(case: &str, listen_fds_override: Option<&str>) {
    let exe = std::env::current_exe().expect("current_exe");
    let fd_a = create_memfd("sd-act-a").expect("memfd a");
    let fd_b = create_memfd("sd-act-b").expect("memfd b");
    let raw_a = fd_a.as_raw_fd();
    let raw_b = fd_b.as_raw_fd();

    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "LISTEN_PID=$$ exec \"$1\" --exact child_entry --ignored --nocapture",
        "sh",
    ])
    .arg(&exe)
    .env("LUO_TEST_CHILD_CASE", case)
    .env("LISTEN_FDNAMES", "other-fd:target-session")
    .env("LISTEN_FDS", listen_fds_override.unwrap_or("2"));

    // SAFETY: `pre_exec` runs post-fork in a single-threaded child before `exec` and
    // calls only async-signal-safe `dup2` and `fcntl`. Descriptors 3 and 4 have
    // `FD_CLOEXEC` cleared so they survive `exec` as inherited `LISTEN_FDS`.
    unsafe {
        cmd.pre_exec(move || {
            let mut src_b = raw_b;
            if src_b == 3 {
                let tmp = dup2(raw_b, 10);
                if tmp < 0 {
                    return Err(io::Error::last_os_error());
                }
                src_b = 10;
            }
            if dup2(raw_a, 3) < 0 {
                return Err(io::Error::last_os_error());
            }
            if dup2(src_b, 4) < 0 {
                return Err(io::Error::last_os_error());
            }
            if fcntl(3, F_SETFD, 0) < 0 || fcntl(4, F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let out = cmd.output().expect("spawn child test");
    assert!(
        out.status.success(),
        "child case '{case}' failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "invoked exclusively as a subprocess by the parent integration tests"]
fn child_entry() {
    let case = std::env::var("LUO_TEST_CHILD_CASE")
        .expect("LUO_TEST_CHILD_CASE must be set when running child_entry");
    match case.as_str() {
        "single-claim-and-cloexec" => {
            // Confirm FD 3 (unclaimed sibling) starts without FD_CLOEXEC before adoption.
            // SAFETY: FD 3 was inherited from parent `pre_exec`.
            let before_3 = unsafe { fcntl(3, F_GETFD) };
            assert_eq!(before_3 & FD_CLOEXEC, 0, "FD 3 must start inheritable");

            // SAFETY: Isolated child process; no other code claims or closes FDs 3..=4.
            let first = unsafe { LuoSession::from_systemd("target-session") }
                .expect("first claim")
                .expect("expected target-session on FD 4");
            assert_eq!(first.as_raw_fd(), 4);

            // Both claimed FD 4 and unclaimed sibling FD 3 must now have FD_CLOEXEC set.
            // SAFETY: Both FDs are open in this child process.
            assert_ne!(unsafe { fcntl(3, F_GETFD) } & FD_CLOEXEC, 0);
            // SAFETY: `first` owns FD 4.
            assert_ne!(unsafe { fcntl(4, F_GETFD) } & FD_CLOEXEC, 0);

            // Second claim while held AND third claim after drop must return Ok(None).
            // SAFETY: Same isolated child process.
            let second = unsafe { LuoSession::from_systemd("target-session") }.expect("second");
            assert!(second.is_none());
            drop(first);
            // SAFETY: Same isolated child process.
            let third = unsafe { LuoSession::from_systemd("target-session") }.expect("third");
            assert!(third.is_none());
        }
        "reject-huge-listen-fds" => {
            // SAFETY: Isolated child process testing safety cap on LISTEN_FDS.
            let err = unsafe { LuoSession::from_systemd("target-session") }
                .expect_err("huge LISTEN_FDS must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        "non-dumpable" => {
            set_non_dumpable().expect("PR_SET_DUMPABLE(0)");
            assert_eq!(get_dumpable().expect("PR_GET_DUMPABLE"), 0);
        }
        other => panic!("unknown child case: {other}"),
    }
}

#[test]
fn from_systemd_single_claim_and_sibling_cloexec_in_subprocess() {
    spawn_child_case("single-claim-and-cloexec", None);
}

#[test]
fn from_systemd_rejects_oversized_listen_fds_in_subprocess() {
    spawn_child_case("reject-huge-listen-fds", Some("999999"));
}

#[test]
fn set_non_dumpable_disables_core_dumps_in_subprocess() {
    spawn_child_case("non-dumpable", None);
}

#[test]
fn luo_warmcache_requires_fdstore_env_before_opening_session() {
    let bin = env!("CARGO_BIN_EXE_luo-warmcache");
    for subcmd in ["preserve", "rearm", "systemd-daemon"] {
        let out = Command::new(bin)
            .args([subcmd, "warm-cache", "1"])
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .env("NOTIFY_SOCKET", "/tmp/nonexistent-notify.sock")
            .env_remove("FDSTORE")
            .output()
            .expect("run luo-warmcache");
        assert!(
            !out.status.success(),
            "{subcmd} must fail when $FDSTORE is unset and --hold is omitted"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("FDSTORE"),
            "{subcmd} stderr should mention FDSTORE requirement, got: {stderr}"
        );
        if subcmd == "systemd-daemon" {
            assert!(
                !stderr.contains("--hold"),
                "systemd-daemon does not support --hold and must not suggest it, got: {stderr}"
            );
        }
    }
}
