//! End-to-end runtime preflight capability check for eBPF uprobe support.
//!
//! Unlike [`FrameProbe::new`](crate::FrameProbe::new) — which only constructs
//! the userspace `mio::Poll` handle — [`check_support`] verifies the full
//! attachment path:
//! 1. Loads the embedded eBPF object and creates `RING_BUF` + `PROBE_STATS`.
//! 2. Verifies `kala_frame_probe` through the kernel BPF verifier.
//! 3. Performs a dry-run uprobe attach targeting the current process
//!    (`std::process::id()`) on `/system/lib64/libgui.so` (verifying
//!    `CONFIG_UPROBE_EVENTS`, `perf_event_open`, `SELinux` policy, and symbol
//!    validity without touching any other app).
//! 4. Immediately unloads the temporary probe and drops all BPF descriptors.

use crate::{
    logging::{kala_debug, kala_info, kala_warn},
    resolver::{self, ResolutionSource, ResolvedSymbol},
    uprobe::{self, KernelProbeOutcome},
};

const TARGET: &str = "kala_ebpf::probe";

/// Structured outcome of [`check_support`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SupportReport {
    /// Whether the kernel loaded and verified `kala_frame_probe` and its maps.
    pub kernel_bpf_ok: bool,
    /// Human-readable reason if `kernel_bpf_ok` is `false`.
    pub kernel_error: Option<String>,
    /// Whether a dry-run uprobe attach targeting the current process on
    /// `/system/lib64/libgui.so` succeeded and unloaded cleanly.
    pub uprobe_attach_ok: bool,
    /// Human-readable reason if `uprobe_attach_ok` is `false`.
    pub attach_error: Option<String>,
    /// Whether `/system/lib64/libgui.so` yielded at least one dynamically
    /// discovered `Surface::queueBuffer` candidate.
    pub libgui_dynamic_ok: bool,
    /// Number of dynamically discovered symbols in `/system/lib64/libgui.so`.
    pub dynamic_symbol_count: usize,
    /// Attached symbol from the dry-run probe, or highest-priority resolved
    /// candidate if the dry-run attach did not succeed.
    pub top_symbol: Option<String>,
    /// File offset of `top_symbol` inside `libgui.so`, if dynamically resolved.
    pub top_file_offset: Option<u64>,
}

impl SupportReport {
    /// Returns `true` when the kernel verified the eBPF program **and** the
    /// dry-run uprobe attach on `/system/lib64/libgui.so` succeeded.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        self.kernel_bpf_ok && self.uprobe_attach_ok
    }
}

/// Probe end-to-end runtime kernel eBPF and uprobe attach readiness.
///
/// Performs a dry-run attach against the calling process's own PID on
/// `/system/lib64/libgui.so` and immediately unloads the program, leaving zero
/// kernel state behind while proving `CONFIG_BPF_SYSCALL`,
/// `BPF_MAP_TYPE_RINGBUF`, `CONFIG_UPROBE_EVENTS`, `perf_event_open`, and
/// `SELinux` permissions all work.
#[must_use]
pub fn check_support() -> SupportReport {
    kala_debug!(
        target: TARGET,
        "running end-to-end runtime eBPF uprobe preflight check"
    );
    let outcome = uprobe::probe_kernel_and_uprobe_support();
    let candidates = resolver::default_candidates();
    let report = build_report(outcome, candidates);

    if report.is_supported() {
        kala_info!(
            target: TARGET,
            "preflight OK (libgui_dynamic_ok={}, dynamic_symbols={}, top_symbol={:?}, top_offset={:?})",
            report.libgui_dynamic_ok,
            report.dynamic_symbol_count,
            report.top_symbol,
            report.top_file_offset
        );
    } else {
        kala_warn!(
            target: TARGET,
            "preflight unsupported (kernel_bpf_ok={}, kernel_error={:?}, uprobe_attach_ok={}, attach_error={:?}, libgui_dynamic_ok={}, dynamic_symbols={})",
            report.kernel_bpf_ok,
            report.kernel_error,
            report.uprobe_attach_ok,
            report.attach_error,
            report.libgui_dynamic_ok,
            report.dynamic_symbol_count
        );
    }
    report
}

pub(crate) fn build_report(
    outcome: KernelProbeOutcome,
    candidates: &[ResolvedSymbol],
) -> SupportReport {
    let dynamic_symbol_count = candidates
        .iter()
        .filter(|c| c.source() == ResolutionSource::Dynamic)
        .count();
    let top = candidates.first();
    let kernel_bpf_ok = outcome.kernel_error.is_none();
    let uprobe_attach_ok = kernel_bpf_ok && outcome.attach_error.is_none();
    let top_symbol = outcome
        .attached_symbol
        .or_else(|| top.map(|c| c.name().to_owned()));
    let top_file_offset = outcome
        .attached_offset
        .or_else(|| top.and_then(ResolvedSymbol::file_offset));

    SupportReport {
        kernel_bpf_ok,
        kernel_error: outcome.kernel_error,
        uprobe_attach_ok,
        attach_error: outcome.attach_error,
        libgui_dynamic_ok: dynamic_symbol_count > 0,
        dynamic_symbol_count,
        top_symbol,
        top_file_offset,
    }
}
