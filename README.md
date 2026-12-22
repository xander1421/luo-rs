# luo-rs

Zero-dependency Rust interface for the Linux Live Update Orchestrator (`/dev/liveupdate`, `include/uapi/linux/liveupdate.h`, Linux 7.4+ on 64-bit little-endian `x86_64`, `aarch64`, and `riscv64`) and `sd_listen_fds` / `sd_notify` (`FDSTORE=1`, `BARRIER=1`) handoff.

## Components

- `luo_rs` library (`src/lib.rs`, `src/sha256.rs`, `src/crypto.rs`, `src/luopack.rs`):
  - Exact Linux `0xBA` ioctl bindings (`CREATE_SESSION`, `RETRIEVE_SESSION`, `PRESERVE_FD`, `RETRIEVE_FD`, `FINISH`, `GET_NAME`) with compile-time `sizeof`, `alignof`, and `offset_of!` assertions cross-checked against `<uapi/linux/liveupdate.h>` and libc headers via `tests/abi_oracle.c` (compiled and run automatically by `cargo test`).
  - `LuoSession::from_owned_fd(fd)` (safe), `unsafe fn LuoSession::from_systemd(fd_name)` (single-claim inherited `LISTEN_FDS` adoption with `FD_CLOEXEC` enforcement and `LISTEN_FDS <= 4096` safety cap), and strict UTF-8 `LuoSession::name()`.
  - `sd_fdstore_enabled()` / `sd_fdstore_max()` (verifies `$NOTIFY_SOCKET` + `$FDSTORE > 0`), `sd_notify_fdstore`, `sd_notify_fdstore_file` (Mode 1 `FileDescriptorStorePreserve=yes` without `LUOSession=`), `sd_notify_fdstore_remove`, `sd_notify_ready`, `sd_notify_ready_with_status`, and `sd_notify_barrier` (`BARRIER=1` pipe-EOF synchronization).
  - `create_memfd(name)` (`MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL` with `EINVAL` fallback), `seal_memfd_immutable`, `get_memfd_seals`, `punch_hole`, `shred_memfd`, `set_non_dumpable` (`PR_SET_DUMPABLE=0`), `getrandom_bytes`, and RAII zero-copy `MappedMemfd` (`unsafe MappedMemfd::map` + safe `MappedMemfd::map_sealed_readonly` enforcing `F_SEAL_WRITE | F_SEAL_SHRINK` and EOF bounds).
  - Pure-Rust FIPS 180-4 SHA-256 (`sha256.rs`, runtime SHA-NI + scalar fallback) and constant-time RFC 8439 ChaCha20-Poly1305 (`crypto.rs`, verified against RFC 8439 §2.3.2, §2.4.2, §2.5.2, §2.8.2) with `MADV_DONTDUMP` `EphemeralKeyRecord` and unsealed 4 KiB key-memfd cryptographic shredding (`TOKEN_EPHEMERAL_KEY = 0xFFFF_FFFF_FFFF_FFFE`).
  - `LUOPACK1` binary multi-file & zero-double-buffer streaming archive codec (`luopack.rs`) with header/manifest SHA-256 + per-entry SHA-256 + optional chunked AEAD (`LUOPACK_FLAG_ENCRYPTED`), `--unlink-source`, `--unsealed`, and 8 MiB `--punch-hole` streaming restore.
- `luo-stash` binary (`src/bin/luo_stash.rs`, sets `prctl(PR_SET_DUMPABLE, 0)` on startup):
  - `pack-dir <dir> <session_name> [--fdstore] [--hold] [--barrier] [--unlink-source] [--unsealed] [--ephemeral-key]`
  - `unpack-dir <session_name> <out_dir> [--fdstore] [--mode-0600] [--punch-hole] [--no-finish] [--ephemeral-key]`
  - `pack-stream <session_name> [--input <path>] [--max-bytes <n>] [--unsealed] [--ephemeral-key] [--fdstore] [--hold] [--barrier]`
  - `unpack-stream <session_name> [--output <path>] [--punch-hole] [--no-finish] [--ephemeral-key] [--fdstore]`
  - `pack-file <dir> <out_archive>`
  - `unpack-file <in_archive> <out_dir> [--mode-0600]`
  - `verify-file <in_archive>`
- `luo-warmcache` binary (`src/main.rs`):
  - `preserve <session> <size_mib> [--hold] [--barrier] [pci_dev_path ...]`
  - `retrieve <session> <size_mib> [pci|<count>]`
  - `rearm <session> <size_mib> [--hold] [--barrier] [pci_dev_path ...]`
  - `systemd-daemon <fd_name> <size_mib>` (for `examples/luo-warmcache.service` — cold-start `LUOSession=` adoption, same-kernel `systemctl restart` `EEXIST`/async-close recovery, `ENOENT` empty-session recovery, `STATUS=` reporting, and bare-metal `systemctl kexec` warm restore verified live on `systemd 262.2` PID 1 + Linux `7.4.0-rc6` for the core daemon flow; `STATUS=` and `ENOENT` paths covered by unit tests pending next bare-metal kexec deploy)
  - `bench <size_mib>` (non-simulated scalar vs SHA-NI + zero-copy `mmap` populate/verify benchmark)

## Verification

Requires Rust `>= 1.88` (edition 2024).

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings -D clippy::undocumented_unsafe_blocks
cargo test
cargo test --target x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl

# Real C ABI oracle against Linux 7.4+ UAPI headers (install with `make headers_install`):
gcc -Wall -Wextra -Werror -I/path/to/linux-hdr/include tests/abi_oracle.c -o /tmp/abi_oracle && /tmp/abi_oracle
```

Verified on:
- **Bare metal (Linux `7.4.0-rc6` with `kho=on liveupdate=on` + live `systemd 262.2` PID 1):** direct `/dev/liveupdate` 64 MiB `memfd` preservation, `systemd-daemon` cold start via `LUOSession=` (`FD Store: 1`), same-kernel `systemctl restart` recovery (handling `systemd`'s detached `asynchronous_close()` `EEXIST` race via `create_session_with_retry()`), and bare-metal zero-POST `kexec_file_load` + `systemctl kexec` warm restore (`LUO-RS: WARM RESTORE` with identical 64 MiB SHA-256 across kernels).
- **KVM (Linux `7.4.0-rc6` `liveupdate/linux.git` `next` + local experimental `EXPORT_SYMBOL_GPL` patch; `CONFIG_KASAN=y`, `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_KOBJECT_RELEASE=y`):** 2-hop real `kexec_file_load` + `RB_KEXEC` preserving a 64 MiB `memfd` (byte-for-byte + identical SHA-256 across 3 kernels) and a test PCIe device (`/dev/nv-luo-test-0000:00:04.0`). Upstream `liveupdate/linux.git` `next` supports `memfd` preservation natively; modular out-of-tree PCI handlers require kernel exports not yet upstream.
