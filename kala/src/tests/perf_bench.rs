//! Host micro-benchmarks for `kala-ebpf` hot paths (latency & throughput).
//!
//! Covers operation timing and percentile reporting for the probe implementation.
//! Always run sequentially in release mode so benchmarks do not contend for CPU:
//!
//! ```bash
//! cargo test -p kala-ebpf --release perf_bench -- --ignored --test-threads=1 --nocapture
//! ```

use std::{hint::black_box, time::Instant};

use object::{
    Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope,
    write::{Object as WriteObject, StandardSection, Symbol, SymbolSection},
};

use crate::{
    resolver::{default_candidates, discover_symbols_in_elf},
    tracker::BufferTimes,
    wire::FrameRecord,
};

#[allow(clippy::cast_precision_loss)]
fn measure_ns_per_op(iters: usize, mut f: impl FnMut(usize)) -> f64 {
    for i in 0..(iters / 20).max(32) {
        f(i);
    }
    let start = Instant::now();
    for i in 0..iters {
        f(i);
    }
    start.elapsed().as_nanos() as f64 / iters as f64
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len() * pct / 100).min(sorted.len() - 1);
    sorted[idx]
}

fn build_realistic_elf(symbol_count: usize) -> Vec<u8> {
    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::Aarch64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    obj.append_section_data(text, &[0x1f, 0x20, 0x03, 0xd5], 4);

    let surface_syms = [
        "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi",
        "_ZN7android7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS1_INS_5FenceEEEPNS_24SurfaceQueueBufferOutputE",
        "_ZN7android7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS_23SurfaceQueueBufferInputEPNS_24SurfaceQueueBufferOutputE",
        "_ZN7android7Surface15queueBufferImplERKNS_2spINS_13GraphicBufferEEERKNS1_INS_5FenceEEEPKNS_23SurfaceQueueBufferInputEPNS_24SurfaceQueueBufferOutputE",
        "_ZN7android7Surface19queueBufferInternalEP13ANativeWindowP19ANativeWindowBufferi",
        "_ZN7android7Surface27hook_queueBuffer_DEPRECATEDEP13ANativeWindowP19ANativeWindowBuffer",
    ];

    for name in surface_syms {
        let offset = obj.append_section_data(text, &[0xc0, 0x03, 0x5f, 0xd6], 4);
        obj.add_symbol(Symbol {
            name: name.as_bytes().to_vec(),
            value: offset,
            size: 4,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
    }

    for i in 0..symbol_count {
        let name = format!("_ZN7android19BufferQueueProducer9helperFn{i}Ev");
        let offset = obj.append_section_data(text, &[0xc0, 0x03, 0x5f, 0xd6], 4);
        obj.add_symbol(Symbol {
            name: name.into_bytes(),
            value: offset,
            size: 4,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
    }

    obj.write().expect("benchmark ELF must serialize")
}

#[test]
#[ignore = "run sequentially: cargo test --release perf_bench -- --ignored --test-threads=1 --nocapture"]
#[allow(clippy::cast_precision_loss)]
fn bench_tracker_steady_and_churn_latency() {
    const STEADY_ITERS: usize = 200_000;
    const CHURN_ITERS: usize = 50_000;
    const SAMPLE_BATCH: usize = 2_000;

    let mut steady = BufferTimes::default();
    let frame_ns: u64 = 8_333_333; // 120 Hz
    let handles = [0x1001_u64, 0x1002, 0x1003];
    let mut ts = 1_000_000u64;

    let steady_ns = measure_ns_per_op(STEADY_ITERS, |i| {
        ts = ts.wrapping_add(frame_ns);
        let out = steady.record(FrameRecord {
            ktime_ns: ts,
            buffer: handles[i % 3],
        });
        black_box(out);
    });

    // Sample per-batch p50/p95/p99 latency during heavy handle churn.
    let mut churn = BufferTimes::default();
    let mut batch_ns = Vec::with_capacity(SAMPLE_BATCH);
    let mut timestamp_ns = 1_000_000u64;
    let mut handle = 1u64;

    let churn_ns = measure_ns_per_op(CHURN_ITERS, |_| {
        timestamp_ns = timestamp_ns.wrapping_add(frame_ns);
        handle = handle.wrapping_add(1);
        let out = churn.record(FrameRecord {
            ktime_ns: timestamp_ns,
            buffer: handle,
        });
        black_box(out);
    });

    for _ in 0..SAMPLE_BATCH {
        let t0 = Instant::now();
        for _ in 0..64 {
            timestamp_ns = timestamp_ns.wrapping_add(frame_ns);
            handle = handle.wrapping_add(1);
            black_box(churn.record(FrameRecord {
                ktime_ns: timestamp_ns,
                buffer: handle,
            }));
        }
        let per_op = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX) / 64;
        batch_ns.push(per_op);
    }
    batch_ns.sort_unstable();

    let p50 = percentile(&batch_ns, 50);
    let p95 = percentile(&batch_ns, 95);
    let p99 = percentile(&batch_ns, 99);
    let steady_mops = 1_000.0 / steady_ns.max(0.01);

    println!(
        "\n[PERF tracker] steady(3-buf): {steady_ns:.1} ns/op ({steady_mops:.2} M rec/s) | churn(evict): {churn_ns:.1} ns/op (p50={p50}ns p95={p95}ns p99={p99}ns)"
    );

    // Conservative regression guard (even debug builds easily clear 50 us/op).
    assert!(
        steady_ns < 50_000.0,
        "steady-state tracker latency regressed: {steady_ns:.1} ns/op"
    );
    assert!(
        churn_ns < 100_000.0,
        "handle-churn tracker latency regressed: {churn_ns:.1} ns/op"
    );
}

#[test]
#[ignore = "run sequentially: cargo test --release perf_bench -- --ignored --test-threads=1 --nocapture"]
fn bench_resolver_cold_parse_vs_cached_lookup() {
    // 3,000 symbols approximates a real Android libgui.so symbol table.
    let elf = build_realistic_elf(3_000);

    let cold_ns = measure_ns_per_op(200, |_| {
        let found = discover_symbols_in_elf(&elf).expect("ELF must parse");
        black_box(found.len());
    });

    // Warm OnceLock once, then benchmark repeated cached lookups.
    let _ = black_box(default_candidates());
    let cached_ns = measure_ns_per_op(1_000_000, |_| {
        black_box(default_candidates().len());
    });

    println!(
        "\n[PERF resolver] cold ELF parse (3k syms): {:.2} us/op | cached OnceLock lookup: {cached_ns:.2} ns/op",
        cold_ns / 1_000.0
    );

    assert!(
        cached_ns < 500.0,
        "cached default_candidates lookup regressed: {cached_ns:.2} ns/op"
    );
}
