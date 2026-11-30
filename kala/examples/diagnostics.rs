//! Check runtime support, configure logging, and inspect one attached target.
//!
//! ```text
//! cargo build --release --example diagnostics --target aarch64-linux-android
//! adb push target/aarch64-linux-android/release/examples/diagnostics /data/local/tmp/
//! adb shell su -c "/data/local/tmp/diagnostics \$(pidof com.instagram.android) 10"
//! ```
//!
//! Set `RUST_LOG` before running to control Kala's tracing output. The
//! preflight check targets the current process, so the real target attach is
//! still the final compatibility test.

use std::{
    env, process,
    time::{Duration, Instant},
};

use kala_ebpf::{FrameProbe, SupportReport, check_support};
use tracing_subscriber::{EnvFilter, fmt};

fn init_logging() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("kala_ebpf=info"));
    let _ = fmt().with_env_filter(filter).compact().try_init();
}

fn print_support(report: &SupportReport) {
    println!(
        "support: supported={} kernel_bpf_ok={} uprobe_attach_ok={} libgui_dynamic_ok={} symbols={} top_symbol={:?}",
        report.is_supported(),
        report.kernel_bpf_ok,
        report.uprobe_attach_ok,
        report.libgui_dynamic_ok,
        report.dynamic_symbol_count,
        report.top_symbol,
    );
    if let Some(error) = &report.kernel_error {
        eprintln!("kernel check failed: {error}");
    }
    if let Some(error) = &report.attach_error {
        eprintln!("uprobe check failed: {error}");
    }
}

fn main() {
    init_logging();

    let support = check_support();
    print_support(&support);
    if !support.is_supported() {
        process::exit(1);
    }

    let Some(pid_arg) = env::args().nth(1) else {
        eprintln!("usage: diagnostics <pid> [seconds]");
        return;
    };
    let Ok(pid) = pid_arg.parse() else {
        eprintln!("invalid pid: {pid_arg}");
        process::exit(2);
    };
    let seconds = env::args()
        .nth(2)
        .and_then(|value| value.parse().ok())
        .unwrap_or(10);

    let mut probe = match FrameProbe::new() {
        Ok(probe) => probe,
        Err(error) => {
            eprintln!("FrameProbe::new failed: {error}");
            process::exit(1);
        }
    };
    if let Err(error) = probe.attach(pid) {
        eprintln!("attach({pid}) failed: {error}");
        process::exit(1);
    }

    if let Ok(Some(info)) = probe.target_info(pid) {
        println!("attached: pid={} symbol={}", info.pid, info.attached_symbol);
    }

    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut intervals = 0_u64;
    while Instant::now() < deadline {
        if let Some(event) = probe.recv_with_stats(Duration::from_millis(100)) {
            intervals += 1;
            println!(
                "interval={:.2}ms records={} pump={}us",
                event.frametime.as_secs_f64() * 1e3,
                event.ring_records,
                event.pump_latency_ns / 1_000,
            );
        }
    }

    match probe.target_info(pid) {
        Ok(Some(info)) => println!(
            "summary: intervals={intervals} tracked_buffers={} active_buffer={:?} kernel_stats={:?}",
            info.tracked_buffers, info.active_buffer, info.kernel_stats,
        ),
        Ok(None) => eprintln!("target detached before summary"),
        Err(error) => eprintln!("failed to read target diagnostics: {error}"),
    }
}
