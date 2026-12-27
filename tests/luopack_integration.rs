//! Contrastive, non-vacuous integration tests for `LUOPACK1` (`luo_rs::luopack`)
//! and the `luo-stash` binary.

use luo_rs::luopack::{
    ExtractMode, HEADER_LEN, LUOPACK_MAGIC, LuopackError, PackDirOptions, STREAM_ENTRY_NAME,
    StreamPackOptions, UnpackOptions, extract_verified_dir, extract_verified_stream_to_path,
    pack_dir_to_archive_path, pack_dir_to_memfd_with_options, pack_dir_to_sealed_memfd,
    pack_stream_to_memfd, preflight_unpack_dir, preflight_unpack_stream,
    unpack_archive_path_to_dir, unpack_file_to_dir, unpack_memfd_to_dir_with_options,
    unpack_stream_from_memfd, verify_archive_bytes, verify_archive_file, verify_archive_path,
};
use luo_rs::sha256::{Sha256, hex};
use luo_rs::{
    F_SEAL_EXEC, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, get_memfd_seals,
    kernel_init_on_free_enabled,
};
use std::fs::{self, Permissions};
use std::io::{Cursor, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!(
            "/tmp/luopack-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test tempdir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Restore writable perms on any 0o400 files before cleanup.
        fn make_removable(p: &Path) {
            if let Ok(md) = fs::symlink_metadata(p) {
                if md.file_type().is_dir() {
                    let _ = fs::set_permissions(p, Permissions::from_mode(0o700));
                    if let Ok(rd) = fs::read_dir(p) {
                        for entry in rd.flatten() {
                            make_removable(&entry.path());
                        }
                    }
                } else if md.file_type().is_file() {
                    let _ = fs::set_permissions(p, Permissions::from_mode(0o600));
                }
            }
        }
        make_removable(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file_mode(path: &Path, data: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, data).expect("write test file");
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("set mode");
}

fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    for (i, slot) in out.iter_mut().enumerate() {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407 ^ (i as u64));
        *slot = (x >> 56) as u8;
    }
    out
}

fn assert_dir_empty_or_absent(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let count = fs::read_dir(dir).expect("read_dir").count();
    assert_eq!(count, 0, "expected ZERO files written to {}", dir.display());
}

#[test]
fn multi_file_nested_roundtrip_preserves_exact_bytes_and_modes_and_is_deterministic() {
    let tmp = TempDir::new("nested-roundtrip");
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();

    let files: Vec<(&str, Vec<u8>, u32)> = vec![
        ("core-1.img", deterministic_bytes(4096, 1), 0o600),
        ("empty.bin", Vec::new(), 0o640),
        (
            "nested/alpha/script.sh",
            b"#!/bin/sh\necho hi\n".to_vec(),
            0o755,
        ),
        (
            "nested/alpha/readonly.dat",
            deterministic_bytes(1337, 2),
            0o400,
        ),
        (
            "nested/beta/deep/pages-1.img",
            deterministic_bytes(131079, 3),
            0o644,
        ),
    ];

    for (rel, data, mode) in &files {
        write_file_mode(&src.join(rel), data, *mode);
    }

    let arc1 = tmp.path().join("pack1.luopack");
    let arc2 = tmp.path().join("pack2.luopack");
    let s1 = pack_dir_to_archive_path(&src, &arc1).expect("pack1");
    let s2 = pack_dir_to_archive_path(&src, &arc2).expect("pack2");

    // Bit-identical deterministic archives.
    let bytes1 = fs::read(&arc1).unwrap();
    let bytes2 = fs::read(&arc2).unwrap();
    assert_eq!(bytes1, bytes2);
    assert_eq!(s1, s2);
    assert_eq!(s1.entry_count, files.len() as u32);

    // Independent SHA-256 verification of the whole archive file.
    let mut h = Sha256::new();
    h.update(&bytes1);
    assert_eq!(h.finalize(), s1.archive_sha256);

    // Unpack with PreserveClamped: exact byte-for-byte + exact mode inside 0700 dirs.
    let out_preserve = tmp.path().join("out_preserve");
    let u1 = unpack_archive_path_to_dir(&arc1, &out_preserve, ExtractMode::PreserveClamped)
        .expect("unpack preserve");
    assert_eq!(u1, s1);
    assert_eq!(
        fs::metadata(&out_preserve).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(out_preserve.join("nested/alpha"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    for (rel, expect_data, expect_mode) in &files {
        let p = out_preserve.join(rel);
        let got_data = fs::read(&p).expect("read unpacked file");
        assert_eq!(&got_data, expect_data, "byte mismatch for {rel}");
        let got_mode = fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(got_mode, *expect_mode, "mode mismatch for {rel}");
    }

    // Unpack with Force0600: exact bytes, strictly 0600 files inside 0700 dir.
    let out_0600 = tmp.path().join("out_0600");
    let u2 = unpack_archive_path_to_dir(&arc1, &out_0600, ExtractMode::Force0600)
        .expect("unpack force0600");
    assert_eq!(u2, s1);
    assert_eq!(
        fs::metadata(&out_0600).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for (rel, expect_data, _) in &files {
        let p = out_0600.join(rel);
        assert_eq!(&fs::read(&p).unwrap(), expect_data);
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
}

#[test]
fn one_bit_flip_in_header_entry_table_and_payload_fails_checksum_and_writes_zero_files() {
    let tmp = TempDir::new("bitflip");
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    write_file_mode(&src.join("a.img"), &deterministic_bytes(8192, 11), 0o600);
    write_file_mode(
        &src.join("sub/b.img"),
        &deterministic_bytes(16384, 22),
        0o600,
    );

    let good_arc = tmp.path().join("good.luopack");
    let summary = pack_dir_to_archive_path(&src, &good_arc).expect("pack");
    let orig = fs::read(&good_arc).unwrap();
    let table_start = HEADER_LEN;
    let payload_start = HEADER_LEN + (summary.entry_table_len as usize);

    // Test 1-bit flips across:
    // - header fields (version, entry_count, flags, reserved, total_payload_len, manifest_sha256)
    // - entry table (first byte, middle path/mode byte, per-entry sha256 byte)
    // - payload (first entry byte, second entry middle byte, very last byte)
    let flip_offsets: &[(&str, usize)] = &[
        ("header-version", 8),
        ("header-entry_count", 12),
        ("header-flags", 16),
        ("header-reserved", 20),
        ("header-total_payload_len", 32),
        ("header-manifest_sha256-first", 40),
        ("header-manifest_sha256-last", 71),
        ("entry_table-first", table_start),
        (
            "entry_table-mid",
            table_start + (summary.entry_table_len as usize) / 2,
        ),
        ("entry_table-last", payload_start - 1),
        ("payload-first", payload_start),
        ("payload-second-entry", payload_start + 8192 + 500),
        ("payload-last", orig.len() - 1),
    ];

    for &(label, off) in flip_offsets {
        let mut bad = orig.clone();
        bad[off] ^= 0x01;
        let bad_arc = tmp.path().join(format!("bad-{label}.luopack"));
        fs::write(&bad_arc, &bad).unwrap();

        let out_dir = tmp.path().join(format!("out-{label}"));
        let err = unpack_archive_path_to_dir(&bad_arc, &out_dir, ExtractMode::PreserveClamped)
            .expect_err(&format!("bitflip at {label} (off={off}) MUST fail"));
        assert!(
            matches!(err, LuopackError::ChecksumMismatch { .. }),
            "expected explicit ChecksumMismatch for {label} (off={off}), got: {err}"
        );
        assert_dir_empty_or_absent(&out_dir);
    }
}

#[test]
fn rejects_truncated_bogus_magic_trailing_garbage_and_overflow_headers() {
    let tmp = TempDir::new("malformed");
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    write_file_mode(&src.join("x.bin"), &deterministic_bytes(4096, 99), 0o600);

    let arc = tmp.path().join("valid.luopack");
    let summary = pack_dir_to_archive_path(&src, &arc).unwrap();
    let valid = fs::read(&arc).unwrap();

    // 1. Truncated in header, table, and payload -> must reject cleanly, write ZERO files.
    for cut in [0usize, 8, 71, HEADER_LEN + 5, valid.len() - 1] {
        let trunc_path = tmp.path().join(format!("trunc-{cut}.luopack"));
        fs::write(&trunc_path, &valid[..cut]).unwrap();
        let out = tmp.path().join(format!("out-trunc-{cut}"));
        let err = unpack_archive_path_to_dir(&trunc_path, &out, ExtractMode::PreserveClamped)
            .expect_err("truncated archive must fail");
        assert!(
            matches!(err, LuopackError::Truncated { .. }),
            "cut={cut} expected Truncated, got {err}"
        );
        assert_dir_empty_or_absent(&out);
    }

    // 2. Trailing byte injection -> must reject with TrailingData, write ZERO files.
    let mut extra = valid.clone();
    extra.push(0xAA);
    let extra_path = tmp.path().join("trailing.luopack");
    fs::write(&extra_path, &extra).unwrap();
    let out_extra = tmp.path().join("out-trailing");
    let err = unpack_archive_path_to_dir(&extra_path, &out_extra, ExtractMode::PreserveClamped)
        .expect_err("trailing bytes must fail");
    assert!(matches!(err, LuopackError::TrailingData { .. }));
    assert_dir_empty_or_absent(&out_extra);

    // 3. Bogus magic -> InvalidMagic, write ZERO files.
    let mut bad_magic = valid.clone();
    bad_magic[0] ^= 0xFF;
    let bad_magic_path = tmp.path().join("badmagic.luopack");
    fs::write(&bad_magic_path, &bad_magic).unwrap();
    let out_magic = tmp.path().join("out-magic");
    let err = unpack_archive_path_to_dir(&bad_magic_path, &out_magic, ExtractMode::PreserveClamped)
        .expect_err("bogus magic must fail");
    assert!(matches!(err, LuopackError::InvalidMagic));
    assert_dir_empty_or_absent(&out_magic);

    // 4. Integer-overflow lengths in header & entry table -> clean rejection, no panic/OOM.
    let mut ovf = valid.clone();
    ovf[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        verify_archive_bytes(&ovf),
        Err(LuopackError::IntegerOverflow(_))
    ));

    let mut ovf_payload = valid.clone();
    ovf_payload[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        verify_archive_bytes(&ovf_payload),
        Err(LuopackError::IntegerOverflow(_))
    ));

    // Crafted entry table whose individual entry payload_lens overflow u64 sum (with valid manifest sha).
    let mut tbl = Vec::new();
    for (name, len) in [("a", u64::MAX - 5), ("b", 10u64)] {
        tbl.extend_from_slice(&(name.len() as u32).to_le_bytes());
        tbl.extend_from_slice(&0o600u32.to_le_bytes());
        tbl.extend_from_slice(&len.to_le_bytes());
        tbl.extend_from_slice(&[0u8; 32]);
        tbl.extend_from_slice(name.as_bytes());
    }
    let mut crafted = vec![0u8; HEADER_LEN];
    crafted[0..8].copy_from_slice(LUOPACK_MAGIC);
    crafted[8..12].copy_from_slice(&1u32.to_le_bytes());
    crafted[12..16].copy_from_slice(&2u32.to_le_bytes());
    crafted[24..32].copy_from_slice(&(tbl.len() as u64).to_le_bytes());
    crafted[32..40].copy_from_slice(&4u64.to_le_bytes()); // wrapped sum = 4
    let mut mh = Sha256::new();
    mh.update(&crafted[0..40]);
    mh.update(&tbl);
    crafted[40..72].copy_from_slice(&mh.finalize());
    crafted.extend_from_slice(&tbl);
    crafted.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        verify_archive_bytes(&crafted),
        Err(LuopackError::IntegerOverflow(_))
    ));

    let _ = summary;
}

#[test]
fn rejects_crafted_traversal_prefix_conflicts_and_preexisting_symlinks() {
    let tmp = TempDir::new("security");

    // Helper: craft a valid-checksum archive with arbitrary entry paths.
    let craft = |paths: &[&[u8]]| -> Vec<u8> {
        let payload = b"payload";
        let mut ph = Sha256::new();
        ph.update(payload);
        let psha = ph.finalize();

        let mut tbl = Vec::new();
        for p in paths {
            tbl.extend_from_slice(&(p.len() as u32).to_le_bytes());
            tbl.extend_from_slice(&0o600u32.to_le_bytes());
            tbl.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            tbl.extend_from_slice(&psha);
            tbl.extend_from_slice(p);
        }
        let total_payload = (paths.len() as u64) * (payload.len() as u64);
        let mut hdr = vec![0u8; HEADER_LEN];
        hdr[0..8].copy_from_slice(LUOPACK_MAGIC);
        hdr[8..12].copy_from_slice(&1u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&(paths.len() as u32).to_le_bytes());
        hdr[24..32].copy_from_slice(&(tbl.len() as u64).to_le_bytes());
        hdr[32..40].copy_from_slice(&total_payload.to_le_bytes());
        let mut mh = Sha256::new();
        mh.update(&hdr[0..40]);
        mh.update(&tbl);
        hdr[40..72].copy_from_slice(&mh.finalize());
        hdr.extend_from_slice(&tbl);
        for _ in paths {
            hdr.extend_from_slice(payload);
        }
        hdr
    };

    // 1. Traversal & NUL paths in archive must fail before writing anything.
    for (idx, bad) in [
        b"../escape".as_slice(),
        b"/etc/passwd".as_slice(),
        b"a/../../b".as_slice(),
        b"dir/bad\0name".as_slice(),
    ]
    .iter()
    .enumerate()
    {
        let arc_path = tmp.path().join(format!("trav-{idx}.luopack"));
        fs::write(&arc_path, craft(&[bad])).unwrap();
        let out = tmp.path().join(format!("out-trav-{idx}"));
        let err = unpack_archive_path_to_dir(&arc_path, &out, ExtractMode::PreserveClamped)
            .expect_err("traversal archive must fail");
        assert!(matches!(err, LuopackError::InvalidPath { .. }), "got {err}");
        assert_dir_empty_or_absent(&out);
    }

    // 2. File/directory prefix conflict ("a" and "a/b"), duplicate paths, and unsorted paths -> InvalidManifest.
    assert!(matches!(
        verify_archive_bytes(&craft(&[b"a", b"a/b"])),
        Err(LuopackError::InvalidManifest(_))
    ));
    assert!(matches!(
        verify_archive_bytes(&craft(&[b"dup", b"dup"])),
        Err(LuopackError::InvalidManifest(_))
    ));
    assert!(matches!(
        verify_archive_bytes(&craft(&[b"z", b"a"])),
        Err(LuopackError::InvalidManifest(_))
    ));

    // 3. Symlink inside source dir must be rejected by pack.
    let src_with_link = tmp.path().join("src-symlink");
    fs::create_dir(&src_with_link).unwrap();
    write_file_mode(&src_with_link.join("real.txt"), b"ok", 0o600);
    symlink("/etc/passwd", src_with_link.join("evil.lnk")).unwrap();
    let err = pack_dir_to_archive_path(&src_with_link, &tmp.path().join("nope.luopack"))
        .expect_err("packing symlink must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));

    // 4. Pre-existing symlinks in out_dir (root, parent dir, or leaf file) must refuse and write ZERO files.
    let good_src = tmp.path().join("good-src");
    fs::create_dir(&good_src).unwrap();
    write_file_mode(&good_src.join("a.txt"), b"first", 0o600);
    write_file_mode(&good_src.join("sub/b.txt"), b"second", 0o600);
    let good_arc = tmp.path().join("good-sec.luopack");
    pack_dir_to_archive_path(&good_src, &good_arc).unwrap();

    // 4a. out_dir itself is a symlink (even with trailing slash!).
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let link_out = tmp.path().join("link-out");
    symlink(&outside, &link_out).unwrap();
    let err = unpack_archive_path_to_dir(
        &good_arc,
        Path::new(&format!("{}/", link_out.display())),
        ExtractMode::PreserveClamped,
    )
    .expect_err("symlink out_dir must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));
    assert_dir_empty_or_absent(&outside);

    // 4b. Pre-existing symlink at subdirectory `out/sub` -> fails preflight before writing `a.txt`!
    let out_sub_lnk = tmp.path().join("out-sub-lnk");
    fs::create_dir(&out_sub_lnk).unwrap();
    symlink(&outside, out_sub_lnk.join("sub")).unwrap();
    let err = unpack_archive_path_to_dir(&good_arc, &out_sub_lnk, ExtractMode::PreserveClamped)
        .expect_err("pre-existing subdir symlink must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));
    assert!(
        !out_sub_lnk.join("a.txt").exists(),
        "preflight must prevent partial writes"
    );
    assert_dir_empty_or_absent(&outside);

    // 4c. Pre-existing symlink at target file `out/sub/b.txt` -> fails preflight before writing `a.txt`!
    let out_leaf_lnk = tmp.path().join("out-leaf-lnk");
    fs::create_dir_all(out_leaf_lnk.join("sub")).unwrap();
    let victim = outside.join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&victim, out_leaf_lnk.join("sub/b.txt")).unwrap();
    let err = unpack_archive_path_to_dir(&good_arc, &out_leaf_lnk, ExtractMode::PreserveClamped)
        .expect_err("pre-existing leaf symlink must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));
    assert!(
        !out_leaf_lnk.join("a.txt").exists(),
        "preflight must prevent partial writes"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
}

#[test]
fn large_over_4mib_roundtrip_through_real_sealed_memfd() {
    let tmp = TempDir::new("large-memfd");
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();

    // > 5.2 MiB total payload spanning multiple 4 MiB MappedMemfd windows with unaligned edges.
    let pages1 = deterministic_bytes(4 * 1024 * 1024 + 131_077, 0x1234);
    let pages2 = deterministic_bytes(1024 * 1024 + 19, 0x5678);
    let core_img = deterministic_bytes(777, 0x9abc);

    write_file_mode(&src.join("core-1.img"), &core_img, 0o600);
    write_file_mode(&src.join("pages-1.img"), &pages1, 0o600);
    write_file_mode(&src.join("sub/pages-2.img"), &pages2, 0o640);

    let (mut mfd, pack_summary) =
        pack_dir_to_sealed_memfd(&src, "luopack1-large-test").expect("pack_dir_to_sealed_memfd");
    assert!(pack_summary.total_payload_len > 5 * 1024 * 1024);

    // Confirm all 4 LUO-compatible seals are genuinely active on the kernel memfd.
    let seals = get_memfd_seals(&mfd).expect("F_GET_SEALS");
    let required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    assert_eq!(seals & required, required);
    // Confirm kernel refuses writes to the sealed memfd.
    assert!(mfd.write_all(b"x").is_err());

    // Verify directly via safe zero-copy MappedMemfd::map_sealed_readonly across multiple windows.
    let verified = verify_archive_file(&mut mfd).expect("verify sealed memfd");
    assert_eq!(verified, pack_summary);

    // Unpack directly from the sealed memfd into a fresh output directory.
    let out = tmp.path().join("restored");
    let unpacked = unpack_file_to_dir(&mut mfd, &out, ExtractMode::PreserveClamped)
        .expect("unpack sealed memfd");
    assert_eq!(unpacked, pack_summary);

    assert_eq!(fs::read(out.join("core-1.img")).unwrap(), core_img);
    assert_eq!(fs::read(out.join("pages-1.img")).unwrap(), pages1);
    assert_eq!(fs::read(out.join("sub/pages-2.img")).unwrap(), pages2);
    assert_eq!(
        fs::metadata(out.join("sub/pages-2.img"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn luo_stash_cli_pack_verify_unpack_and_corruption_rejection() {
    let bin = env!("CARGO_BIN_EXE_luo-stash");
    let tmp = TempDir::new("cli");
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    write_file_mode(&src.join("one.bin"), &deterministic_bytes(2048, 7), 0o600);
    write_file_mode(&src.join("dir/two.sh"), b"#!/bin/sh\nexit 0\n", 0o755);

    let arc = tmp.path().join("stash.luopack");
    let pack_out = Command::new(bin)
        .args(["pack-file", src.to_str().unwrap(), arc.to_str().unwrap()])
        .output()
        .expect("run luo-stash pack-file");
    assert!(
        pack_out.status.success(),
        "pack-file failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let pack_stdout = String::from_utf8_lossy(&pack_out.stdout);

    // Cross-check printed archive_sha256 against independent SHA-256 of the file on disk.
    let mut h = Sha256::new();
    h.update(&fs::read(&arc).unwrap());
    let disk_sha = hex(&h.finalize());
    assert!(
        pack_stdout.contains(&format!("archive_sha256={disk_sha}")),
        "stdout missing expected archive_sha256={disk_sha}:\n{pack_stdout}"
    );

    // verify-file passes.
    let ver_out = Command::new(bin)
        .args(["verify-file", arc.to_str().unwrap()])
        .output()
        .expect("run verify-file");
    assert!(ver_out.status.success());

    // unpack-file --mode-0600 restores exact bytes with 0600 inside 0700 dir.
    let out_dir = tmp.path().join("out");
    let unp_out = Command::new(bin)
        .args([
            "unpack-file",
            arc.to_str().unwrap(),
            out_dir.to_str().unwrap(),
            "--mode-0600",
        ])
        .output()
        .expect("run unpack-file");
    assert!(
        unp_out.status.success(),
        "unpack-file failed: {}",
        String::from_utf8_lossy(&unp_out.stderr)
    );
    assert_eq!(
        fs::read(out_dir.join("one.bin")).unwrap(),
        fs::read(src.join("one.bin")).unwrap()
    );
    assert_eq!(
        fs::metadata(out_dir.join("dir/two.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&out_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Corrupt 1 bit in archive -> CLI must exit non-zero and write ZERO files.
    let mut raw = fs::read(&arc).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    let bad_arc = tmp.path().join("corrupt.luopack");
    fs::write(&bad_arc, &raw).unwrap();
    let bad_out = tmp.path().join("bad-out");
    let fail = Command::new(bin)
        .args([
            "unpack-file",
            bad_arc.to_str().unwrap(),
            bad_out.to_str().unwrap(),
        ])
        .output()
        .expect("run corrupt unpack-file");
    assert!(!fail.status.success(), "corrupt archive MUST exit non-zero");
    let stderr = String::from_utf8_lossy(&fail.stderr);
    assert!(
        stderr.contains("SHA-256 checksum mismatch"),
        "expected explicit checksum error in stderr, got: {stderr}"
    );
    assert_dir_empty_or_absent(&bad_out);

    // Standalone pack-dir without LISTEN_FDS, --fdstore, or --hold must refuse loudly.
    let refuse = Command::new(bin)
        .args(["pack-dir", src.to_str().unwrap(), "test-sess"])
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("NOTIFY_SOCKET")
        .output()
        .expect("run standalone pack-dir");
    assert!(!refuse.status.success());
}

#[test]
fn empty_directory_roundtrip_via_file_and_sealed_memfd() {
    let tmp = TempDir::new("empty-dir");
    let src = tmp.path().join("empty-src");
    fs::create_dir(&src).unwrap();

    // Sealed memfd path
    let (mut mfd, s_mem) =
        pack_dir_to_sealed_memfd(&src, "luopack1-empty").expect("pack empty memfd");
    assert_eq!(s_mem.entry_count, 0);
    assert_eq!(s_mem.archive_len, HEADER_LEN as u64);
    let out_mem = tmp.path().join("out-mem");
    let u_mem =
        unpack_file_to_dir(&mut mfd, &out_mem, ExtractMode::Force0600).expect("unpack empty memfd");
    assert_eq!(u_mem, s_mem);
    assert_eq!(
        fs::metadata(&out_mem).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_dir_empty_or_absent(&out_mem);

    // Local archive file path
    let arc = tmp.path().join("empty.luopack");
    let s_file = pack_dir_to_archive_path(&src, &arc).expect("pack empty file");
    assert_eq!(s_file, s_mem);
    let out_file = tmp.path().join("out-file");
    let u_file = unpack_archive_path_to_dir(&arc, &out_file, ExtractMode::PreserveClamped)
        .expect("unpack empty file");
    assert_eq!(u_file, s_file);
    assert_eq!(
        fs::metadata(&out_file).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_dir_empty_or_absent(&out_file);
}

#[test]
fn pack_stream_and_unpack_stream_roundtrip_sealed_plaintext_and_empty() {
    let tmp = TempDir::new("stream-plain");

    // 1. Empty 0-byte stream roundtrip.
    let mut empty_in = Cursor::new(Vec::<u8>::new());
    let (mut mfd_empty, s_empty) = pack_stream_to_memfd(
        &mut empty_in,
        "luopack1-stream-empty",
        StreamPackOptions::default(),
    )
    .expect("pack empty stream");
    assert_eq!(s_empty.flags, 0);
    assert_eq!(s_empty.entry_count, 1);
    assert_eq!(s_empty.entries[0].path, STREAM_ENTRY_NAME);
    assert_eq!(s_empty.total_payload_len, 0);
    assert_eq!(mfd_empty.metadata().unwrap().len(), s_empty.archive_len);
    let mut out_empty = Vec::new();
    let (u_empty, written_empty) = unpack_stream_from_memfd(&mut mfd_empty, &mut out_empty, false)
        .expect("unpack empty stream");
    assert_eq!(u_empty, s_empty);
    assert_eq!(written_empty, 0);
    assert!(out_empty.is_empty());

    // 2. Multi-chunk (~600 KiB) sealed stream roundtrip + atomic file output + symlink refusal.
    let payload = deterministic_bytes(600 * 1024 + 37, 0xCAFE_BABE);
    let mut input = Cursor::new(payload.as_slice());
    let (mut mfd, summary) = pack_stream_to_memfd(
        &mut input,
        "luopack1-stream-sealed",
        StreamPackOptions::default(),
    )
    .expect("pack sealed stream");
    assert_eq!(summary.flags, 0);
    assert_eq!(summary.entry_count, 1);
    assert_eq!(summary.entries[0].path, STREAM_ENTRY_NAME);
    assert_eq!(summary.entries[0].mode, 0o600);
    assert_eq!(summary.total_payload_len, payload.len() as u64);
    assert_eq!(mfd.metadata().unwrap().len(), summary.archive_len);

    let seals = get_memfd_seals(&mfd).expect("get seals");
    let required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    assert_eq!(seals & required, required);
    assert_eq!(seals & !(required | F_SEAL_EXEC), 0);

    let mut out_buf = Vec::new();
    let (u_sum, written) =
        unpack_stream_from_memfd(&mut mfd, &mut out_buf, false).expect("unpack sealed");
    assert_eq!(u_sum, summary);
    assert_eq!(written, payload.len() as u64);
    assert_eq!(out_buf, payload);

    // Atomic file output path & symlink refusal.
    let out_file = tmp.path().join("criu.stream.out");
    let pre = preflight_unpack_stream(&mut mfd, false).expect("preflight");
    let n =
        extract_verified_stream_to_path(&mut mfd, &pre, &out_file, false).expect("extract to path");
    assert_eq!(n, payload.len() as u64);
    assert_eq!(fs::read(&out_file).unwrap(), payload);
    assert_eq!(
        fs::metadata(&out_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let link_out = tmp.path().join("evil-link");
    symlink(tmp.path().join("victim"), &link_out).unwrap();
    let err = extract_verified_stream_to_path(&mut mfd, &pre, &link_out, false)
        .expect_err("symlink output must be refused");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));

    // --punch-hole on a sealed memfd must be rejected cleanly.
    let err =
        preflight_unpack_stream(&mut mfd, true).expect_err("punch-hole on sealed memfd must fail");
    assert!(matches!(err, LuopackError::Io(_)));
}

#[test]
fn verify_rejects_nonzero_header_flags_even_with_valid_manifest_sha256() {
    let mut hdr = vec![0u8; HEADER_LEN];
    hdr[0..8].copy_from_slice(LUOPACK_MAGIC);
    hdr[8..12].copy_from_slice(&1u32.to_le_bytes());
    hdr[16..20].copy_from_slice(&1u32.to_le_bytes()); // non-zero flags
    let mut mh = Sha256::new();
    mh.update(&hdr[0..40]);
    hdr[40..72].copy_from_slice(&mh.finalize());
    assert!(matches!(
        verify_archive_bytes(&hdr),
        Err(LuopackError::UnsupportedFlags {
            flags: 1,
            reserved: 0
        })
    ));
}

#[test]
fn pack_stream_unsealed_and_unpack_stream_punch_hole_frees_real_pages_mid_stream() {
    // 18 MiB stream (> 2x 8 MiB hole-punch interval) proves real mid-stream page deallocation!
    let total_size = 18 * 1024 * 1024 + 4097;
    let payload = deterministic_bytes(total_size, 0x1122_3344);

    let mut input = Cursor::new(payload.as_slice());
    let (mut mfd, summary) = pack_stream_to_memfd(
        &mut input,
        "luopack1-punch-18m",
        StreamPackOptions {
            max_bytes: None,
            seal: false,
        },
    )
    .expect("pack 18 MiB unsealed stream");
    assert_eq!(summary.flags, 0);
    assert_eq!(
        get_memfd_seals(&mfd).expect("get seals") & (F_SEAL_WRITE | F_SEAL_SHRINK),
        0
    );

    let initial_blocks = mfd.metadata().unwrap().blocks();
    assert!(
        initial_blocks * 512 >= 18 * 1024 * 1024,
        "expected >= 18 MiB resident blocks before punch-hole, got {} bytes",
        initial_blocks * 512
    );

    // Writer wrapper that observes real kernel `st_blocks` mid-stream via a dup'd fd
    // (purely read-only fstat) after ~10 MiB has been streamed out.
    let stat_fd = mfd.try_clone().expect("dup for fstat");
    struct MidStreamObserver {
        out: Vec<u8>,
        stat_fd: fs::File,
        observed_mid_drop: bool,
        initial_blocks: u64,
    }
    impl Write for MidStreamObserver {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.out.extend_from_slice(buf);
            if !self.observed_mid_drop && self.out.len() >= 10 * 1024 * 1024 {
                let cur_blocks = self.stat_fd.metadata()?.blocks();
                if cur_blocks + (8 * 1024 * 1024 / 512) <= self.initial_blocks {
                    self.observed_mid_drop = true;
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut observer = MidStreamObserver {
        out: Vec::with_capacity(total_size),
        stat_fd,
        observed_mid_drop: false,
        initial_blocks,
    };
    let (u_sum, plain_len) =
        unpack_stream_from_memfd(&mut mfd, &mut observer, true).expect("unpack with --punch-hole");
    assert_eq!(u_sum, summary);
    assert_eq!(plain_len, total_size as u64);
    assert_eq!(observer.out, payload);
    assert!(
        observer.observed_mid_drop,
        "hole-punching must free >= 8 MiB of physical memfd pages MID-STREAM"
    );
    assert_eq!(
        mfd.metadata().unwrap().blocks(),
        0,
        "all memfd blocks must be freed after punch-hole stream completes"
    );
    assert_eq!(
        mfd.metadata().unwrap().len(),
        summary.archive_len,
        "FALLOC_FL_KEEP_SIZE must preserve logical archive length after hole-punching"
    );
}

#[test]
fn pack_stream_enforces_max_bytes_ceiling() {
    // Exact budget succeeds, +1 byte fails with LimitExceeded.
    let exact = vec![0x42u8; 4096];
    let mut c_ok = Cursor::new(exact.as_slice());
    let (_, sum) = pack_stream_to_memfd(
        &mut c_ok,
        "luopack1-max-ok",
        StreamPackOptions {
            max_bytes: Some(4096),
            seal: true,
        },
    )
    .expect("exact max_bytes must succeed");
    assert_eq!(sum.total_payload_len, 4096);

    let over = vec![0x42u8; 4097];
    let mut c_over = Cursor::new(over.as_slice());
    assert!(matches!(
        pack_stream_to_memfd(
            &mut c_over,
            "luopack1-max-over",
            StreamPackOptions {
                max_bytes: Some(4096),
                seal: true,
            },
        ),
        Err(LuopackError::LimitExceeded(_))
    ));

    // Zero budget accepts empty stream; unsealed stream also enforces ceiling.
    let mut c_empty = Cursor::new(Vec::<u8>::new());
    let (_, sum0) = pack_stream_to_memfd(
        &mut c_empty,
        "luopack1-max-zero-ok",
        StreamPackOptions {
            max_bytes: Some(0),
            seal: false,
        },
    )
    .expect("0-byte stream within max_bytes=0 must succeed");
    assert_eq!(sum0.total_payload_len, 0);

    let mut c_unsealed = Cursor::new(vec![0x77u8; 2048]);
    assert!(matches!(
        pack_stream_to_memfd(
            &mut c_unsealed,
            "luopack1-max-unsealed-over",
            StreamPackOptions {
                max_bytes: Some(1024),
                seal: false,
            },
        ),
        Err(LuopackError::LimitExceeded(_))
    ));
}

#[test]
fn pack_dir_unlink_source_unsealed_and_unpack_dir_punch_hole() {
    let tmp = TempDir::new("dir-unlink-punch");
    let src = tmp.path().join("criu-dump");
    fs::create_dir(&src).unwrap();

    let f1 = deterministic_bytes(5 * 1024 * 1024 + 17, 0xA1);
    let f2 = deterministic_bytes(5 * 1024 * 1024 + 31, 0xB2);
    let f3 = Vec::new();
    write_file_mode(&src.join("pages-1.img"), &f1, 0o600);
    write_file_mode(&src.join("sub/pages-2.img"), &f2, 0o640);
    write_file_mode(&src.join("empty.img"), &f3, 0o600);

    let (mut mfd, summary) = pack_dir_to_memfd_with_options(
        &src,
        "luopack1-dir-unsealed",
        PackDirOptions {
            seal: false,
            unlink_source: true,
        },
    )
    .expect("pack_dir with unlink_source + unsealed");
    assert_eq!(summary.flags, 0);
    assert_eq!(summary.entry_count, 3);

    // Every source regular file must have been unlinked immediately after copy!
    assert!(!src.join("pages-1.img").exists());
    assert!(!src.join("sub/pages-2.img").exists());
    assert!(!src.join("empty.img").exists());

    // Archive memfd must have >= 10 MiB resident before extraction.
    assert!(mfd.metadata().unwrap().blocks() * 512 >= 10 * 1024 * 1024);

    let out_dir = tmp.path().join("restored");
    let u_sum = unpack_memfd_to_dir_with_options(
        &mut mfd,
        &out_dir,
        UnpackOptions {
            mode: ExtractMode::PreserveClamped,
            punch_hole: true,
        },
    )
    .expect("unpack_dir with punch_hole");
    assert_eq!(u_sum, summary);

    // All backing blocks of archive memfd punched to 0!
    assert_eq!(mfd.metadata().unwrap().blocks(), 0);

    assert_eq!(fs::read(out_dir.join("pages-1.img")).unwrap(), f1);
    assert_eq!(fs::read(out_dir.join("sub/pages-2.img")).unwrap(), f2);
    assert_eq!(fs::read(out_dir.join("empty.img")).unwrap(), f3);
    assert_eq!(
        fs::metadata(out_dir.join("sub/pages-2.img"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
}

#[test]
fn luo_stash_cli_rejects_incompatible_flags_and_missing_fdstore_env() {
    let bin = env!("CARGO_BIN_EXE_luo-stash");
    let tmp = TempDir::new("cli-guards");
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    write_file_mode(&src.join("a.bin"), b"abc", 0o600);

    // 1. --punch-hole + --no-finish must be rejected up front on both unpack-dir & unpack-stream.
    for args in [
        vec![
            "unpack-dir",
            "sess",
            tmp.path().join("out").to_str().unwrap(),
            "--punch-hole",
            "--no-finish",
        ],
        vec!["unpack-stream", "sess", "--punch-hole", "--no-finish"],
    ] {
        let out = Command::new(bin)
            .args(&args)
            .output()
            .expect("run luo-stash");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("incompatible"),
            "expected incompatible flag error, got: {stderr}"
        );
    }

    // 2. pack-stream without LISTEN_FDS, --fdstore, or --hold must refuse cleanly.
    let out = Command::new(bin)
        .args(["pack-stream", "test-sess"])
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("NOTIFY_SOCKET")
        .env_remove("FDSTORE")
        .output()
        .expect("run standalone pack-stream");
    assert!(!out.status.success());

    // 3. pack-dir --fdstore / pack-stream --fdstore with NOTIFY_SOCKET set but FDSTORE unset/0 must refuse (#16).
    for cmd_args in [
        vec!["pack-dir", src.to_str().unwrap(), "test-sess", "--fdstore"],
        vec!["pack-stream", "test-sess", "--fdstore"],
    ] {
        let out = Command::new(bin)
            .args(&cmd_args)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .env("NOTIFY_SOCKET", "/tmp/nonexistent-notify.sock")
            .env("FDSTORE", "0")
            .output()
            .expect("run fdstore check");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("$FDSTORE > 0"),
            "expected $FDSTORE check error, got: {stderr}"
        );
    }

    // 4. --require-init-on-free fails closed with exit code 2 when host kernel lacks init_on_free=1.
    let out_dir = tmp.path().join("out-init-on-free");
    for cmd_args in [
        vec![
            "pack-dir",
            src.to_str().unwrap(),
            "test-sess",
            "--require-init-on-free",
        ],
        vec![
            "unpack-dir",
            "test-sess",
            out_dir.to_str().unwrap(),
            "--require-init-on-free",
        ],
        vec!["pack-stream", "test-sess", "--require-init-on-free"],
        vec!["unpack-stream", "test-sess", "--require-init-on-free"],
    ] {
        let out = Command::new(bin)
            .args(&cmd_args)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .env_remove("NOTIFY_SOCKET")
            .env_remove("FDSTORE")
            .output()
            .expect("run --require-init-on-free check");
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !kernel_init_on_free_enabled() {
            assert_eq!(
                out.status.code(),
                Some(2),
                "expected exit code 2 for {cmd_args:?}, got {:?}, stderr: {stderr}",
                out.status.code()
            );
            assert!(
                stderr.contains("init_on_free=1"),
                "expected init_on_free=1 refusal message, got: {stderr}"
            );
        } else {
            assert_ne!(
                out.status.code(),
                Some(2),
                "init_on_free=1 is active on host, must not fail closed with exit 2: {stderr}"
            );
        }
    }

    // 5. --help documents --unlink-source destructive-streaming semantics cleanly with exit 0.
    let help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run luo-stash --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_out.contains("--unlink-source") && help_out.contains("Destructive-streaming"),
        "help must warn about --unlink-source destructive-streaming semantics:\n{help_out}"
    );
}

#[test]
fn refuses_symlinked_parent_directories_for_pack_unpack_and_stream_paths() {
    let tmp = TempDir::new("parent-symlinks");
    let real_parent = tmp.path().join("real-parent");
    fs::create_dir(&real_parent).unwrap();
    let link_parent = tmp.path().join("link-parent");
    symlink(&real_parent, &link_parent).unwrap();

    // Real source dir & valid archive for testing.
    let real_src = real_parent.join("src");
    fs::create_dir(&real_src).unwrap();
    write_file_mode(&real_src.join("a.img"), b"hello-world", 0o600);
    let real_arc = real_parent.join("valid.luopack");
    pack_dir_to_archive_path(&real_src, &real_arc).expect("pack real archive");

    // 1. pack_dir through symlinked parent -> UnsafeFilesystem.
    let err = pack_dir_to_sealed_memfd(&link_parent.join("src"), "luopack1-link-src")
        .expect_err("symlinked parent on source dir must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));

    // 2. pack_dir_to_archive_path through symlinked parent -> UnsafeFilesystem.
    let err = pack_dir_to_archive_path(&real_src, &link_parent.join("out.luopack"))
        .expect_err("symlinked parent on archive output must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));
    assert!(!real_parent.join("out.luopack").exists());

    // 3. verify_archive_path / unpack_archive_path_to_dir through symlinked parent -> UnsafeFilesystem.
    let err = verify_archive_path(&link_parent.join("valid.luopack"))
        .expect_err("symlinked parent on archive input must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));

    // 4. unpack into NON-EXISTENT child under symlinked parent -> UnsafeFilesystem, dir NOT created!
    let err = unpack_archive_path_to_dir(
        &real_arc,
        &link_parent.join("new-out"),
        ExtractMode::PreserveClamped,
    )
    .expect_err("symlinked parent on missing out_dir must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));
    assert!(!real_parent.join("new-out").exists());

    // 5. unpack into PRE-EXISTING child under symlinked parent -> UnsafeFilesystem, zero writes!
    let pre_out = real_parent.join("existing-out");
    fs::create_dir(&pre_out).unwrap();
    let err = unpack_archive_path_to_dir(
        &real_arc,
        &link_parent.join("existing-out"),
        ExtractMode::PreserveClamped,
    )
    .expect_err("symlinked parent on existing out_dir must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));
    assert_dir_empty_or_absent(&pre_out);

    // 6. extract_verified_stream_to_path through symlinked parent -> UnsafeFilesystem, zero writes!
    let mut input = Cursor::new(b"stream-bytes".as_slice());
    let (mut smfd, _) = pack_stream_to_memfd(
        &mut input,
        "luopack1-link-stream",
        StreamPackOptions::default(),
    )
    .expect("pack stream");
    let pre = preflight_unpack_stream(&mut smfd, false).expect("preflight");
    let err =
        extract_verified_stream_to_path(&mut smfd, &pre, &link_parent.join("criu.out"), false)
            .expect_err("symlinked parent on stream output must fail");
    assert!(matches!(err, LuopackError::UnsafeFilesystem(_)));
    assert!(!real_parent.join("criu.out").exists());
}

#[test]
fn preserve_clamped_enforces_0700_on_preexisting_root_and_subdirectories() {
    let tmp = TempDir::new("preexisting-dir-mode");
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    write_file_mode(&src.join("root.img"), b"root-data", 0o640);
    write_file_mode(&src.join("sub/nested/leaf.img"), b"leaf-data", 0o644);

    let (mut mfd, _) = pack_dir_to_sealed_memfd(&src, "luopack1-dirmode").expect("pack");

    for mode in [ExtractMode::PreserveClamped, ExtractMode::Force0600] {
        let out = tmp.path().join(format!("out-{mode:?}"));
        let sub = out.join("sub");
        let nested = sub.join("nested");
        fs::create_dir_all(&nested).unwrap();
        // Deliberately pre-create overly permissive 0755 / 0777 directories!
        fs::set_permissions(&out, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&sub, Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(&nested, Permissions::from_mode(0o755)).unwrap();

        unpack_file_to_dir(&mut mfd, &out, mode).expect("unpack into pre-existing permissive dirs");

        for dir in [&out, &sub, &nested] {
            let perm = fs::metadata(dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                perm,
                0o700,
                "directory {} must be clamped to 0700 under {mode:?}, got 0o{perm:o}",
                dir.display()
            );
        }
    }
}

#[test]
fn mid_extraction_error_leaves_zero_partial_files_and_preserves_existing_tree() {
    use std::io::{Seek, SeekFrom};

    let tmp = TempDir::new("atomic-extract-failure");
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    write_file_mode(&src.join("a.img"), &deterministic_bytes(8192, 1), 0o600);
    write_file_mode(&src.join("sub/b.img"), &deterministic_bytes(8192, 2), 0o600);

    // 1. Fresh out_dir: corrupt entry #2 payload AFTER preflight -> out_dir must NOT exist and
    //    no .luopack.stage.* directory may remain in out_dir's parent!
    let (mut mfd1, _) = pack_dir_to_memfd_with_options(
        &src,
        "luopack1-atomic-fresh",
        PackDirOptions {
            seal: false,
            unlink_source: false,
        },
    )
    .expect("pack unsealed");
    let fresh_out = tmp.path().join("fresh-out");
    let summary1 = preflight_unpack_dir(&mut mfd1, &fresh_out, false).expect("preflight");
    let b_offset =
        (HEADER_LEN as u64) + summary1.entry_table_len + summary1.entries[1].payload_offset;
    mfd1.seek(SeekFrom::Start(b_offset)).unwrap();
    mfd1.write_all(&[0xFF]).unwrap();

    let err = extract_verified_dir(
        &mut mfd1,
        &summary1,
        &fresh_out,
        UnpackOptions {
            mode: ExtractMode::PreserveClamped,
            punch_hole: false,
        },
    )
    .expect_err("mid-extraction checksum mismatch on entry #2 must fail");
    assert!(matches!(err, LuopackError::ChecksumMismatch { .. }));
    assert!(
        !fresh_out.exists(),
        "failed extraction into fresh out_dir must not create partial out_dir"
    );
    let parent_leftovers: Vec<String> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".luopack.stage."))
        .collect();
    assert!(
        parent_leftovers.is_empty(),
        "leftover staging dirs after fresh extract failure: {parent_leftovers:?}"
    );

    // 2. Pre-existing out_dir with existing a.img -> mid-extraction error on entry #2 must NOT
    //    overwrite a.img, must NOT create sub/, and must leave ZERO .luopack.stage.* dirs!
    let (mut mfd2, _) = pack_dir_to_memfd_with_options(
        &src,
        "luopack1-atomic-existing",
        PackDirOptions {
            seal: false,
            unlink_source: false,
        },
    )
    .expect("pack unsealed 2");
    let existing_out = tmp.path().join("existing-out");
    fs::create_dir(&existing_out).unwrap();
    fs::write(existing_out.join("a.img"), b"PREVIOUS-GOOD-A").unwrap();
    let summary2 = preflight_unpack_dir(&mut mfd2, &existing_out, false).expect("preflight 2");
    let b_offset2 =
        (HEADER_LEN as u64) + summary2.entry_table_len + summary2.entries[1].payload_offset;
    mfd2.seek(SeekFrom::Start(b_offset2)).unwrap();
    mfd2.write_all(&[0xEE]).unwrap();

    let err = extract_verified_dir(
        &mut mfd2,
        &summary2,
        &existing_out,
        UnpackOptions {
            mode: ExtractMode::PreserveClamped,
            punch_hole: false,
        },
    )
    .expect_err("mid-extraction checksum mismatch on pre-existing out_dir must fail");
    assert!(matches!(err, LuopackError::ChecksumMismatch { .. }));
    assert_eq!(
        fs::read(existing_out.join("a.img")).unwrap(),
        b"PREVIOUS-GOOD-A",
        "pre-existing a.img must remain untouched when a later entry fails"
    );
    assert!(!existing_out.join("sub").exists());
    let leftovers: Vec<String> = fs::read_dir(&existing_out)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(leftovers, vec!["a.img".to_string()]);
}
