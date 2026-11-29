//! Unit tests for preflight support reporting, daemon lifecycle helpers,
//! `TargetInfo`, `AsRawFd` / `try_recv` interop, and optional `serde` derives.

use std::os::unix::io::AsRawFd;

use crate::{
    FrameProbe, Pid, check_support, is_pid_alive,
    resolver::{FALLBACK_QUEUE_BUFFER_SYMBOLS, resolve_candidates_from_bytes},
    support::build_report,
    tracker::BufferTimes,
    uprobe::KernelProbeOutcome,
    wire::FrameRecord,
};

#[test]
fn support_report_combines_kernel_and_uprobe_attach_readiness() {
    let elf = build_minimal_elf_with_hook();
    let dynamic_candidates = resolve_candidates_from_bytes(&elf);
    let fallback_only = resolve_candidates_from_bytes(&[]);

    // 1. Kernel BPF load failed -> neither kernel nor attach ok.
    let kernel_failed = build_report(
        KernelProbeOutcome {
            kernel_error: Some("EPERM".to_owned()),
            attach_error: None,
            attached_symbol: None,
            attached_offset: None,
        },
        &dynamic_candidates,
    );
    assert!(!kernel_failed.is_supported());
    assert!(!kernel_failed.kernel_bpf_ok);
    assert!(!kernel_failed.uprobe_attach_ok);
    assert_eq!(kernel_failed.kernel_error.as_deref(), Some("EPERM"));
    assert!(kernel_failed.libgui_dynamic_ok);

    // 2. Kernel BPF ok, but uprobe attach failed (e.g. CONFIG_UPROBE_EVENTS=n).
    let attach_failed = build_report(
        KernelProbeOutcome {
            kernel_error: None,
            attach_error: Some("ENOENT uprobe".to_owned()),
            attached_symbol: None,
            attached_offset: None,
        },
        &dynamic_candidates,
    );
    assert!(!attach_failed.is_supported());
    assert!(attach_failed.kernel_bpf_ok);
    assert!(!attach_failed.uprobe_attach_ok);
    assert_eq!(attach_failed.attach_error.as_deref(), Some("ENOENT uprobe"));

    // 3. Full end-to-end ok with dynamic ELF discovery.
    let full_ok = build_report(
        KernelProbeOutcome {
            kernel_error: None,
            attach_error: None,
            attached_symbol: Some(dynamic_candidates[0].name().to_owned()),
            attached_offset: dynamic_candidates[0].file_offset(),
        },
        &dynamic_candidates,
    );
    assert!(full_ok.is_supported());
    assert!(full_ok.kernel_bpf_ok);
    assert!(full_ok.uprobe_attach_ok);
    assert!(full_ok.libgui_dynamic_ok);
    assert_eq!(full_ok.dynamic_symbol_count, 1);
    assert!(full_ok.top_file_offset.is_some());

    // 4. Fallback attach succeeded even if dynamic discovery returned 0 matches.
    let fallback_attach_ok = build_report(
        KernelProbeOutcome {
            kernel_error: None,
            attach_error: None,
            attached_symbol: Some(FALLBACK_QUEUE_BUFFER_SYMBOLS[0].to_owned()),
            attached_offset: None,
        },
        &fallback_only,
    );
    assert!(fallback_attach_ok.is_supported());
    assert!(!fallback_attach_ok.libgui_dynamic_ok);
    assert_eq!(
        fallback_attach_ok.top_symbol.as_deref(),
        Some(FALLBACK_QUEUE_BUFFER_SYMBOLS[0])
    );
}

#[test]
fn check_support_never_panics_on_host_environment() {
    let report = check_support();
    println!("check_support report: {report:#?}");
    assert!(report.top_symbol.is_some());
}

#[test]
fn pid_liveness_and_empty_lifecycle_helpers_behave_correctly() {
    let self_pid = Pid::try_from(std::process::id()).expect("host PID fits in i32");
    assert!(is_pid_alive(self_pid));
    assert!(!is_pid_alive(0));
    assert!(!is_pid_alive(-1));
    assert!(!is_pid_alive(Pid::MAX));

    let mut probe = FrameProbe::new().expect("FrameProbe::new");
    assert!(probe.as_raw_fd() >= 0);
    assert_eq!(probe.attached(), 0);
    assert_eq!(probe.attached_pids().count(), 0);
    assert_eq!(probe.detach_all(), 0);
    assert_eq!(probe.prune_dead_pids(), Vec::<Pid>::new());
    assert_eq!(probe.try_recv(), None);
    assert_eq!(probe.try_recv_with_stats(), None);
    assert_eq!(probe.target_info(self_pid).expect("target_info"), None);
    assert_eq!(
        probe.all_target_info().expect("all_target_info"),
        Vec::new()
    );
}

#[test]
fn buffer_times_exposes_tracked_count_and_active_buffer() {
    let mut times = BufferTimes::with_pid(777);
    assert_eq!(times.tracked_buffers(), 0);
    assert_eq!(times.active_buffer(), None);

    // First observation has no delta yet, so no active buffer is elected.
    let _ = times.record(FrameRecord {
        ktime_ns: 1_000_000,
        buffer: 0xAA,
    });
    assert_eq!(times.tracked_buffers(), 1);
    assert_eq!(times.active_buffer(), None);

    // Second observation creates a delta -> 0xAA becomes active.
    let delta = times.record(FrameRecord {
        ktime_ns: 17_666_667,
        buffer: 0xAA,
    });
    assert!(delta.is_some());
    assert_eq!(times.tracked_buffers(), 1);
    assert_eq!(times.active_buffer(), Some(0xAA));

    // A newly observed second buffer does not steal active status until it
    // matches history length with a smaller cumulative duration.
    let _ = times.record(FrameRecord {
        ktime_ns: 20_000_000,
        buffer: 0xBB,
    });
    assert_eq!(times.tracked_buffers(), 2);
    assert_eq!(times.active_buffer(), Some(0xAA));
}

fn build_minimal_elf_with_hook() -> Vec<u8> {
    use object::{
        Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope,
        write::{Object as WriteObject, StandardSection, Symbol, SymbolSection},
    };

    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::Aarch64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    let code = [0x1f_u8, 0x20, 0x03, 0xd5].repeat(16);
    obj.append_section_data(text, &code, 4);
    obj.add_symbol(Symbol {
        name: b"_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi"
            .to_vec(),
        value: 16,
        size: 4,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    obj.write().expect("synthetic ELF build")
}

#[cfg(feature = "serde")]
#[test]
fn serde_round_trip_all_public_telemetry_and_resolver_types() {
    use std::time::Duration;

    use crate::{
        FrameEvent, KernelStats, SupportReport, TargetInfo,
        resolver::{ResolutionSource, ResolvedSymbol, SymbolTier},
    };

    let event = FrameEvent {
        pid: 23785,
        frametime: Duration::from_nanos(8_333_333),
        pump_latency_ns: 4_500,
        ring_records: 3,
        burst_count: 1,
    };
    let json = serde_json::to_string(&event).expect("serialize FrameEvent");
    let decoded: FrameEvent = serde_json::from_str(&json).expect("deserialize FrameEvent");
    assert_eq!(decoded, event);

    let stats = KernelStats {
        submitted: 10_000,
        ring_drops: 2,
        arg_read_fails: 0,
    };
    let target = TargetInfo {
        pid: 23785,
        attached_symbol: FALLBACK_QUEUE_BUFFER_SYMBOLS[0].to_owned(),
        tracked_buffers: 3,
        active_buffer: Some(0xDEAD_BEEF),
        kernel_stats: stats,
    };
    let json = serde_json::to_string(&target).expect("serialize TargetInfo");
    let decoded: TargetInfo = serde_json::from_str(&json).expect("deserialize TargetInfo");
    assert_eq!(decoded, target);

    let elf = build_minimal_elf_with_hook();
    let candidates = resolve_candidates_from_bytes(&elf);
    let sym_json = serde_json::to_string(&candidates[0]).expect("serialize ResolvedSymbol");
    let sym_decoded: ResolvedSymbol =
        serde_json::from_str(&sym_json).expect("deserialize ResolvedSymbol");
    assert_eq!(sym_decoded, candidates[0]);
    assert_eq!(sym_decoded.source(), ResolutionSource::Dynamic);
    assert_eq!(sym_decoded.tier(), SymbolTier::HookQueueBuffer);

    let report = build_report(
        KernelProbeOutcome {
            kernel_error: None,
            attach_error: None,
            attached_symbol: Some(candidates[0].name().to_owned()),
            attached_offset: candidates[0].file_offset(),
        },
        &candidates,
    );
    let report_json = serde_json::to_string(&report).expect("serialize SupportReport");
    let report_decoded: SupportReport =
        serde_json::from_str(&report_json).expect("deserialize SupportReport");
    assert_eq!(report_decoded, report);

    let record = FrameRecord {
        ktime_ns: 123_456_789,
        buffer: 0xCAFE,
    };
    let record_json = serde_json::to_string(&record).expect("serialize FrameRecord");
    let record_decoded: FrameRecord =
        serde_json::from_str(&record_json).expect("deserialize FrameRecord");
    assert_eq!(record_decoded, record);
}
