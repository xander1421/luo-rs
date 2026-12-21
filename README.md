# luo-rs

Zero-dependency Rust interface for the Linux Live Update Orchestrator (`/dev/liveupdate`, `include/uapi/linux/liveupdate.h`, Linux 7.3–7.5+) and `systemd` 262 `LUOSession=` file-descriptor store handoff (`LISTEN_PID` / `LISTEN_FDS` / `LISTEN_FDNAMES`).

## Components

- `luo_rs` library (`src/lib.rs`, `src/sha256.rs`):
  - Exact Linux `0xBA` ioctl bindings (`CREATE_SESSION`, `RETRIEVE_SESSION`, `PRESERVE_FD`, `RETRIEVE_FD`, `FINISH`, `GET_NAME`) with compile-time `sizeof` assertions matching `<uapi/linux/liveupdate.h>`.
  - `LuoSession::from_systemd(fd_name)` adopting session FDs handed over by `systemd` 262 `LUOSession=`.
  - `create_memfd(name)` creating RAM-backed anonymous `memfd`s.
  - Pure-Rust FIPS 180-4 SHA-256 (`sha256.rs`) verified against NIST test vectors.
- `luo-warmcache` binary (`src/main.rs`):
  - `preserve <session> <size_mib> [pci_dev_path]`
  - `retrieve <session> <size_mib> [pci]`
  - `systemd-daemon <fd_name> <size_mib>` (for use with `examples/luo-warmcache.service`)

## Verification

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --target x86_64-unknown-linux-musl
```

End-to-end verified on Linux `7.4.0-rc6` (`liveupdate/linux.git` `next` with `CONFIG_PCI_LIVEUPDATE=y`) inside KVM across real `kexec_file_load` + `RB_KEXEC` preserving a 64 MiB `memfd` (byte-for-byte + identical SHA-256 across kernels) and a PCIe device (`/dev/luo_pci_edu`).
