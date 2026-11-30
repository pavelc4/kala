# kala-ebpf

[![Crates.io](https://img.shields.io/crates/v/kala-ebpf?style=flat-square&logo=rust)](https://crates.io/crates/kala-ebpf)
[![docs.rs](https://img.shields.io/docsrs/kala-ebpf?style=flat-square&logo=docsdotrs)](https://docs.rs/kala-ebpf)
[![CI](https://img.shields.io/github/actions/workflow/status/pavelc4/kala/ci.yml?style=flat-square&label=CI)](https://github.com/pavelc4/kala/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](#license)

Per-app buffer-submission interval probe for 64-bit Android, using an eBPF
uprobe on `libgui`'s `Surface::queueBuffer`. Kala records queue timestamps and
buffer identities, then reports estimated producer-side cadence for a target app.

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

## Features

* Discovers and ranks `Surface::queueBuffer` symbols in `libgui.so` using
  `mmap`, with file-offset attachment and fallback symbols.
* `check_support()` tests BPF map creation, program verification, and a
  temporary uprobe on the calling process.
* `attached_pids()`, `detach_all()`, and `prune_dead_pids()` manage targets.
  Each PID has a `64 KiB` ring buffer and tracks up to 32 buffers.
* `kernel_stats(pid)` reports submitted records, ring drops, and argument-read
  failures. `attached_symbol(pid)`, `target_info(pid)`, and `all_target_info()`
  expose attachment details.
* `AsRawFd`, `try_recv()`, and `try_recv_with_stats()` support external event
  loops, including `tokio::io::unix::AsyncFd`.

## Cargo features and logging

* `tracing` is enabled by default. Initialize a subscriber in your application.
* `log` uses the standard logger with
  `default-features = false, features = ["log"]`.
* `serde` adds serialization for telemetry and resolver types.

Use `default-features = false` to compile out library logging. When both logging
features are enabled, `tracing` takes precedence.

Set `RUST_LOG` to filter all Kala logs or individual modules:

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

When a producer calls `Surface::queueBuffer`, Kala records the buffer pointer
and kernel monotonic timestamp in a `FrameRecord`, updates per-CPU counters, and
submits the record to a `64 KiB` per-PID ring buffer.

User space polls the ring buffer with `mio`, groups timestamps by buffer pointer,
and selects one active buffer stream to estimate submission intervals.

## Measurement scope

These intervals describe producer-side queue cadence. Kala does not observe
SurfaceFlinger's latch or present time, so queue timestamps alone cannot confirm
that a buffer appeared on screen or met its display deadline. Use Android
FrameTimeline data from Perfetto to classify actual presentations and missed
deadlines.

## Dynamic PID tracking

The `dynamic_pid_monitor` example reads lifecycle events from stdin and sends
them to a single `FrameProbe` owner. It calls `prune_dead_pids()` periodically.
An Android Binder `IProcessObserver` adapter can send the same events with
`try_send`:

```text
foreground 1234
background 1234
died 1234
```

Build and run the sample as root on a 64-bit Android device:

```bash
cargo build --release --example dynamic_pid_monitor --target aarch64-linux-android
adb push target/aarch64-linux-android/release/examples/dynamic_pid_monitor /data/local/tmp/
adb shell su -c /data/local/tmp/dynamic_pid_monitor
```

Translate `onForegroundActivitiesChanged(pid, uid, true)` to a foreground
event and `onProcessDied(pid, uid)` to a death event. Detach on background only
when the app policy no longer wants that PID; multi-window or background
rendering may continue. PID-exit callbacks and `prune_dead_pids()` should
converge on the same idempotent detach path.

## Diagnostics example

The `diagnostics` example runs `check_support()` before attaching to a target,
then prints the selected `libgui` symbol, frame intervals, and kernel counters.
It initializes a `tracing` subscriber and reads its filter from `RUST_LOG`:

```bash
cargo build --release --example diagnostics --target aarch64-linux-android
adb push target/aarch64-linux-android/release/examples/diagnostics /data/local/tmp/
adb shell su -c "/data/local/tmp/diagnostics $(pidof com.instagram.android) 10"
RUST_LOG=kala_ebpf=debug /data/local/tmp/diagnostics <pid> 10
```

`check_support()` proves kernel-map/program loading and a temporary attach to
its own process. Attaching to the monitored PID remains a separate check.

## License

Licensed under the [MIT license](LICENSE).
