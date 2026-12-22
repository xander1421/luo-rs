//! Integration test that compiles and runs `tests/abi_oracle.c` against real
//! Linux 7.4+ UAPI and libc headers during `cargo test`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn has_liveupdate_get_name(header: &Path) -> bool {
    fs::read_to_string(header)
        .map(|s| s.contains("LIVEUPDATE_SESSION_GET_NAME"))
        .unwrap_or(false)
}

fn locate_uapi_liveupdate_header() -> Option<PathBuf> {
    if let Ok(inc) = std::env::var("LUO_UAPI_INCLUDE") {
        let p = PathBuf::from(&inc).join("linux/liveupdate.h");
        if has_liveupdate_get_name(&p) {
            return Some(p);
        }
        let direct = PathBuf::from(&inc);
        if has_liveupdate_get_name(&direct) {
            return Some(direct);
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        PathBuf::from("/usr/include/linux/liveupdate.h"),
        manifest_dir.join("../linux-liveupdate/include/uapi/linux/liveupdate.h"),
        PathBuf::from("/home/alex/Projects/linux-liveupdate/include/uapi/linux/liveupdate.h"),
    ];
    candidates.into_iter().find(|p| has_liveupdate_get_name(p))
}

#[test]
fn compile_and_run_c_abi_oracle() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let oracle_src = manifest_dir.join("tests/abi_oracle.c");
    assert!(
        oracle_src.is_file(),
        "missing C ABI oracle at {}",
        oracle_src.display()
    );

    let tmp_dir = PathBuf::from(format!(
        "/tmp/luo-rs-abi-oracle-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp_dir).expect("create abi oracle temp dir");

    let mut cc_args: Vec<String> = vec![
        "-Wall".into(),
        "-Wextra".into(),
        "-Werror".into(),
        oracle_src.to_string_lossy().into_owned(),
    ];

    let sys_hdr = Path::new("/usr/include/linux/liveupdate.h");
    if !has_liveupdate_get_name(sys_hdr) {
        let uapi_hdr = locate_uapi_liveupdate_header().expect(
            "Linux 7.4+ <linux/liveupdate.h> with LIVEUPDATE_SESSION_GET_NAME not found; \
             set LUO_UAPI_INCLUDE or install Linux 7.4+ headers",
        );
        // Stage ONLY linux/liveupdate.h in a temporary include dir so system <linux/types.h>
        // and libc headers remain authoritative (avoiding kernel-internal #warning).
        let inc_linux = tmp_dir.join("inc/linux");
        fs::create_dir_all(&inc_linux).expect("create staged inc/linux");
        fs::copy(&uapi_hdr, inc_linux.join("liveupdate.h")).expect("stage liveupdate.h");
        cc_args.push(format!("-I{}", tmp_dir.join("inc").display()));
    }

    let bin_path = tmp_dir.join("abi_oracle");
    cc_args.push("-o".into());
    cc_args.push(bin_path.to_string_lossy().into_owned());

    let cc = std::env::var("CC").unwrap_or_else(|_| "gcc".to_string());
    let compile = Command::new(&cc)
        .args(&cc_args)
        .output()
        .unwrap_or_else(|e| panic!("failed to invoke C compiler '{cc}': {e}"));
    assert!(
        compile.status.success(),
        "C ABI oracle compilation failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&bin_path)
        .output()
        .expect("execute compiled abi_oracle");
    let _ = fs::remove_dir_all(&tmp_dir);

    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "C ABI oracle failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("C ABI ORACLE PASS"),
        "unexpected abi_oracle output:\n{stdout}"
    );
}
