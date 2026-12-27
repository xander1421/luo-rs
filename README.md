# luo-rs

Zero-dependency Rust interface for the Linux Live Update Orchestrator (`/dev/liveupdate`, `include/uapi/linux/liveupdate.h`, Linux 7.4+ on 64-bit little-endian `x86_64`, `aarch64`, and `riscv64`) and `sd_listen_fds` / `sd_notify` (`FDSTORE=1`, `BARRIER=1`) handoff.

## Components

- `luo_rs` library (`src/lib.rs`, `src/sha256.rs`, `src/luopack.rs`):
  - Exact Linux `0xBA` ioctl bindings (`CREATE_SESSION`, `RETRIEVE_SESSION`, `PRESERVE_FD`, `RETRIEVE_FD`, `FINISH`, `GET_NAME`) with compile-time `sizeof`, `alignof`, and `offset_of!` assertions cross-checked against `<uapi/linux/liveupdate.h>` and libc headers via `tests/abi_oracle.c` (compiled and run automatically by `cargo test`; requires Linux 7.4+ UAPI headers and a C compiler, configurable via `LUO_UAPI_INCLUDE` and `CC`).
  - `LuoSession::from_owned_fd(fd)` (safe), `unsafe fn LuoSession::from_systemd(fd_name)` (single-claim inherited `LISTEN_FDS` adoption with `FD_CLOEXEC` enforcement and `LISTEN_FDS <= 4096` safety cap), and strict UTF-8 `LuoSession::name()`.
  - `sd_fdstore_enabled()` / `sd_fdstore_max()` (verifies `$NOTIFY_SOCKET` + `$FDSTORE > 0`), `sd_notify_fdstore`, `sd_notify_fdstore_file` (Mode 1 `FileDescriptorStorePreserve=yes` without `LUOSession=`), `sd_notify_fdstore_remove`, `sd_notify_ready`, `sd_notify_ready_with_status`, and `sd_notify_barrier` (`BARRIER=1` pipe-EOF synchronization).
  - `create_memfd(name)` (`MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL` with `EINVAL` fallback), `seal_memfd_immutable`, `get_memfd_seals`, `punch_hole`, `shred_memfd`, `set_non_dumpable` (`PR_SET_DUMPABLE=0`), `kernel_init_on_free_enabled` / `cmdline_has_init_on_free` (`/proc/cmdline` token-exact `init_on_free=1` hygiene check), and RAII zero-copy `MappedMemfd` (`unsafe MappedMemfd::map`, safe `MappedMemfd::map_sealed_readonly` enforcing `F_SEAL_WRITE | F_SEAL_SHRINK` and EOF bounds, and `madvise_dontdump` via `MADV_DONTDUMP`).
  - Pure-Rust FIPS 180-4 SHA-256 (`sha256.rs`, runtime SHA-NI + scalar fallback) for archive manifest and per-entry integrity verification; freed-page RAM scrubbing relies on Linux kernel `init_on_free=1` (`mm/page_alloc.c`) + `FALLOC_FL_PUNCH_HOLE` + `noswap` tmpfs + `PR_SET_DUMPABLE(0)` + `MADV_DONTDUMP` (no custom/hand-rolled encryption).
  - `LUOPACK1` binary multi-file & zero-double-buffer streaming archive codec (`luopack.rs`) with header/manifest SHA-256 + per-entry SHA-256, `--unlink-source`, `--unsealed`, and 8 MiB `--punch-hole` streaming restore.
- `luo-stash` binary (`src/bin/luo_stash.rs`, sets `prctl(PR_SET_DUMPABLE, 0)` on startup):
  - `pack-dir <dir> <session_name> [--fdstore] [--hold] [--barrier] [--unlink-source] [--unsealed] [--require-init-on-free]`
  - `unpack-dir <session_name> <out_dir> [--fdstore] [--mode-0600] [--punch-hole] [--no-finish] [--require-init-on-free]`
  - `pack-stream <session_name> [--input <path>] [--max-bytes <n>] [--unsealed] [--fdstore] [--hold] [--barrier] [--require-init-on-free]`
  - `unpack-stream <session_name> [--output <path>] [--punch-hole] [--no-finish] [--fdstore] [--require-init-on-free]`
  - `pack-file <dir> <out_archive>`
  - `unpack-file <in_archive> <out_dir> [--mode-0600]`
  - `verify-file <in_archive>`
  - Passing `--require-init-on-free` fails closed with exit code `2` unless `/proc/cmdline` enables the exact kernel token `init_on_free=1`.
- `luo-warmcache` binary (`src/main.rs`):
  - `preserve <session> <size_mib> [--hold] [--barrier] [pci_dev_path ...]`
  - `retrieve <session> <size_mib> [pci|<count>]`
  - `rearm <session> <size_mib> [--hold] [--barrier] [pci_dev_path ...]`
  - `systemd-daemon <fd_name> <size_mib>` (for `examples/luo-warmcache.service` — cold-start `LUOSession=` adoption, same-kernel `systemctl restart` `EEXIST`/async-close recovery, `ENOENT` empty-session recovery, `STATUS=` reporting, and bare-metal `systemctl kexec` warm restore verified live on `systemd 262.2` PID 1 + Linux `7.4.0-rc6` for the core daemon flow; `STATUS=` and `ENOENT` paths covered by unit tests pending next bare-metal kexec deploy)
  - `bench <size_mib>` (non-simulated scalar vs SHA-NI + zero-copy `mmap` populate/verify benchmark)

## Verification

Requires:
- Rust `>= 1.88` (edition 2024)
- A C compiler (`CC`, defaults to `gcc`) and Linux 7.4+ UAPI headers (`<linux/liveupdate.h>` with `LIVEUPDATE_SESSION_GET_NAME`) for `tests/abi_oracle.rs`, either installed under `/usr/include` or exported via `LUO_UAPI_INCLUDE=/path/to/linux/usr/include` (generated with `make headers_install`).

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings -D clippy::undocumented_unsafe_blocks
LUO_UAPI_INCLUDE=/path/to/linux/usr/include cargo test   # omit LUO_UAPI_INCLUDE if /usr/include has Linux 7.4+ headers; override compiler with CC=
LUO_UAPI_INCLUDE=/path/to/linux/usr/include cargo test --target x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl

# Standalone C ABI oracle against Linux 7.4+ UAPI headers:
gcc -Wall -Wextra -Werror -I/path/to/linux/usr/include tests/abi_oracle.c -o /tmp/abi_oracle && /tmp/abi_oracle
```

Verified on:
- **Bare metal (Linux `7.4.0-rc6` with `kho=on liveupdate=on` + live `systemd 262.2` PID 1):** direct `/dev/liveupdate` 64 MiB `memfd` preservation, `systemd-daemon` cold start via `LUOSession=` (`FD Store: 1`), same-kernel `systemctl restart` recovery (handling `systemd`'s detached `asynchronous_close()` `EEXIST` race via `create_session_with_retry()`), and bare-metal zero-POST `kexec_file_load` + `systemctl kexec` warm restore (`LUO-RS: WARM RESTORE` with identical 64 MiB SHA-256 across kernels).
- **KVM (Linux `7.4.0-rc6` `liveupdate/linux.git` `next` + local experimental `EXPORT_SYMBOL_GPL` patch; `CONFIG_KASAN=y`, `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_KOBJECT_RELEASE=y`):** 2-hop real `kexec_file_load` + `RB_KEXEC` preserving a 64 MiB `memfd` (byte-for-byte + identical SHA-256 across 3 kernels) and a test PCIe device (`/dev/nv-luo-test-0000:00:04.0`). Upstream `liveupdate/linux.git` `next` supports `memfd` preservation natively; modular out-of-tree PCI handlers require kernel exports not yet upstream.
