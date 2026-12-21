# luo-rs

Zero-dependency Rust interface for the Linux Live Update Orchestrator (`/dev/liveupdate`, `include/uapi/linux/liveupdate.h`, Linux 7.4+ on 64-bit little-endian `x86_64`, `aarch64`, and `riscv64`) and `sd_listen_fds` / `sd_notify` (`FDSTORE=1`, `BARRIER=1`) handoff.

## Components

- `luo_rs` library (`src/lib.rs`, `src/sha256.rs`):
  - Exact Linux `0xBA` ioctl bindings (`CREATE_SESSION`, `RETRIEVE_SESSION`, `PRESERVE_FD`, `RETRIEVE_FD`, `FINISH`, `GET_NAME`) with compile-time `sizeof`, `alignof`, and `offset_of!` assertions matching `<uapi/linux/liveupdate.h>` and 64-bit Linux socket/poll layouts.
  - `LuoSession::from_owned_fd(fd)` (safe) and `unsafe fn LuoSession::from_systemd(fd_name)` (single-claim inherited `LISTEN_FDS` adoption with `FD_CLOEXEC` enforcement and `LISTEN_FDS <= 4096` safety cap).
  - `sd_notify_fdstore`, `sd_notify_fdstore_remove`, `sd_notify_ready`, and `sd_notify_barrier` (`BARRIER=1` pipe-EOF synchronization).
  - `create_memfd(name)` creating RAM-backed anonymous `memfd`s (`MFD_CLOEXEC`).
  - Pure-Rust FIPS 180-4 SHA-256 (`sha256.rs`) verified against NIST test vectors.
- `luo-warmcache` binary (`src/main.rs`):
  - `preserve <session> <size_mib> [--hold] [--barrier] [pci_dev_path ...]`
  - `retrieve <session> <size_mib> [pci|<count>]`
  - `rearm <session> <size_mib> [--hold] [--barrier] [pci_dev_path ...]`
  - `systemd-daemon <fd_name> <size_mib>` (for `examples/luo-warmcache.service` — **experimental; not yet verified against a live `systemd 262` PID 1 instance**, including systemd 262's LUO session-name namespace policy)

## Verification

Requires Rust `>= 1.88` (edition 2024).

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --target x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl

# Real C ABI oracle against Linux 7.4+ UAPI headers (install with `make headers_install`):
gcc -Wall -Wextra -Werror -I/path/to/linux-hdr/include tests/abi_oracle.c -o /tmp/abi_oracle && /tmp/abi_oracle
```

End-to-end verified inside KVM on Linux `7.4.0-rc6` (`liveupdate/linux.git` `next` + local experimental `EXPORT_SYMBOL_GPL` patch for modular PCI drivers; `CONFIG_KASAN=y`, `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_KOBJECT_RELEASE=y`) across 2-hop real `kexec_file_load` + `RB_KEXEC` preserving a 64 MiB `memfd` (byte-for-byte + identical SHA-256 across 3 kernels) and a test PCIe device (`/dev/nv-luo-test-0000:00:04.0`). Note that upstream `liveupdate/linux.git` `next` supports `memfd` preservation natively; modular out-of-tree PCI handlers require kernel exports not yet upstream.
