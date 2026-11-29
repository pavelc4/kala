# kala-ebpf

[![Crates.io](https://img.shields.io/crates/v/kala-ebpf?style=flat-square&logo=rust)](https://crates.io/crates/kala-ebpf)
[![docs.rs](https://img.shields.io/docsrs/kala-ebpf?style=flat-square&logo=docsdotrs)](https://docs.rs/kala-ebpf)
[![CI](https://img.shields.io/github/actions/workflow/status/pavelc4/kala/ci.yml?style=flat-square&label=CI)](https://github.com/pavelc4/kala/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](#license)

Per-app frame-time probe for 64-bit Android, powered by an eBPF uprobe on
libgui's `Surface::queueBuffer`. Drop it into any tool or 24/7 daemon that
needs real, per-frame timing for a target app — no copying BPF programs or
ring-buffer plumbing required.

```rust
use std::time::Duration;
use kala_ebpf::{FrameProbe, check_support};

let support = check_support();
if !support.is_supported() {
    eprintln!("eBPF unsupported: {:?}", support.kernel_error);
    return Ok(());
}

let mut probe = FrameProbe::new()?;
probe.attach(1234)?; // PID of the target app

while let Some((pid, frametime)) =
    probe.recv_with_deadline(Duration::from_millis(50))
{
    println!("pid {pid}: {:.2} ms", frametime.as_secs_f64() * 1e3);
}
```

## Features & Daemon Ergonomics

* **Dynamic ELF symbol discovery** (`kala_ebpf::resolver`): zero-copy `mmap`
  inspection of `/system/lib64/libgui.so` (`.dynsym` / `.symtab`), ABI-aware
  ranking across Android 9–17 (`hook_queueBuffer`, `ANativeWindowBuffer*`,
  `sp<GraphicBuffer>`, `queueBufferImpl`, `queueBufferInternal`), direct
  `AbsoluteOffset` uprobe attachment, and hardcoded fallback table.
* **Preflight readiness check** (`kala_ebpf::check_support()`): verifies
  end-to-end kernel `BPF_PROG_LOAD`, maps (`RING_BUF`, `PROBE_STATS`), and a
  dry-run uprobe attach on `/system/lib64/libgui.so` targeting the calling
  process (`std::process::id()`), then unloads immediately — catching missing
  `CONFIG_UPROBE_EVENTS` or SELinux denials before monitoring starts.
* **24/7 daemon lifecycle**: `attached_pids()`, `detach_all()`, and
  `prune_dead_pids()` (auto-detaches crashed or LMK-killed PIDs via
  `kill(pid, 0)`), bounded per-PID buffer tracking (32 slots, zero-alloc
  stalest eviction), and `64 KiB` per-PID ring buffers.
* **Kernel & userspace telemetry**: lock-free per-CPU `PROBE_STATS` counters
  (`KernelStats`: `submitted`, `ring_drops`, `arg_read_fails`),
  `FrameProbe::kernel_stats(pid)`, `FrameProbe::attached_symbol(pid)`, and
  `FrameProbe::target_info(pid)` / `all_target_info()`.
* **Async / event-loop interop**: `FrameProbe` implements `AsRawFd` and
  non-blocking `try_recv()` / `try_recv_with_stats()` for integration with
  `tokio::io::unix::AsyncFd` or custom `epoll` loops.

## Cargo Features & Logging

| Feature | Default | Description |
| --- | --- | --- |
| `tracing` | Yes | Emits `tracing` events across dedicated module targets (zero-alloc when filtered out or paired with stack-buffered subscribers). |
| `log` | No | Emits `log` facade records (`default-features = false, features = ["log"]`). |
| `serde` | No | Derives `Serialize` / `Deserialize` on `FrameEvent`, `KernelStats`, `TargetInfo`, `SupportReport`, `FrameRecord`, `ResolvedSymbol`, `SymbolTier`, and `ResolutionSource`. |

Disable all logging at compile time with `default-features = false`.

Module log targets for `RUST_LOG` / `EnvFilter`:

* `kala_ebpf::loader` — `RLIMIT_MEMLOCK` adjustment and embedded BPF ELF load
* `kala_ebpf::resolver` — `mmap`, ELF metadata, matched/rejected symbols, fallbacks
* `kala_ebpf::uprobe` — per-candidate attach trials, winning symbol/offset, drop & `KernelStats`
* `kala_ebpf::tracker` — ring-buffer saturation, buffer churn/eviction, active-buffer yields
* `kala_ebpf::probe` — `FrameProbe` lifecycle, `check_support`, epoll wakeups, deadlines

Example filters:

```bash
# Maximum verbosity including per-frame and per-symbol rejection traces
RUST_LOG=kala_ebpf=trace ./my_daemon

# Lifecycle + resolver diagnostics without per-frame trace noise
RUST_LOG=kala_ebpf::resolver=trace,kala_ebpf=debug ./my_daemon
```

## Requirements

**At runtime**

* 64-bit Android Linux kernel with eBPF uprobe and BPF ring-buffer support
  (kernel 5.8+; verified through kernel 6.6 / Android 17).
* Root / `CAP_SYS_ADMIN` + `CAP_BPF`.
* `/system/lib64/libgui.so` present (real 64-bit Android image).

**At build time (maintainers only)**

* `bpf-linker` on the host: `cargo install bpf-linker`.
* A nightly toolchain (only used to build the BPF crate; the `kala-ebpf` crate
  itself builds on stable).
* The published crate carries the pre-built BPF object (produced by CI or
  `KALA_REBUILD_BPF=1 cargo build`), embedded via `include_bytes_aligned!`, so
  downstream consumers do **not** need `bpf-linker` or nightly. Fresh git
  checkouts compile `ebpf/` automatically at build time.

## How it works

`Surface::queueBuffer` is called by every Android frame producer (NDK, OpenGL,
Vulkan, system UI) right before a frame is handed to SurfaceFlinger. We attach
a uprobe to it, capture the buffer pointer (used as a per-back-buffer key) and
the kernel monotonic timestamp, update lock-free per-CPU kernel telemetry, and
submit a `FrameRecord` to a `64 KiB` per-PID ring buffer.

User-space polls each ring buffer with `mio`, groups records by buffer pointer
to undo triple-buffering interleave, and yields one frametime per displayed
frame.

## License

Licensed under the [MIT license](LICENSE).
