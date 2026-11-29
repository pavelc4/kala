//! Per-PID uprobe handle.
//!
//! Owns one [`aya::Ebpf`] instance, its uprobe program, the persistent ring
//! buffer reader, and the per-CPU kernel telemetry map. On drop the program
//! is automatically unloaded.

use std::{borrow::Cow, num::NonZeroU32, os::unix::io::AsRawFd, time::Instant};

use aya::{
    Ebpf,
    maps::{MapData, PerCpuArray, RingBuf},
    programs::{
        UProbe,
        uprobe::{UProbeAttachLocation, UProbeScope},
    },
};

use crate::{
    Pid,
    error::{ProbeError, Result},
    loader,
    logging::{kala_debug, kala_debug_enabled, kala_error, kala_info, kala_trace, kala_warn},
    resolver::{self, DEFAULT_LIBGUI_PATH},
    wire::{
        KernelStats, PROBE_STATS_MAP, RING_BUF_MAP, STAT_ARG_READ_FAILS, STAT_RING_DROPS,
        STAT_SUBMITTED,
    },
};

const TARGET: &str = "kala_ebpf::uprobe";
const PROGRAM_NAME: &str = "kala_frame_probe";

pub struct QueueBufferProbe {
    pid: Pid,
    attached_symbol: Cow<'static, str>,
    bpf: Ebpf,
    /// Owned ring-buffer reader. Created once at attach: every pump
    /// re-mmaps two pages and re-raises kernel traffic if we rebuilt
    /// it per call, and a fresh reader re-reads the consumer cursor
    /// from the meta page anyway, so one persistent reader is both
    /// cheaper and simpler to reason about.
    ring: RingBuf<MapData>,
    /// Per-CPU kernel telemetry array (`submitted`, `ring_drops`, `arg_read_fails`).
    stats: PerCpuArray<MapData, u64>,
}

impl QueueBufferProbe {
    /// Attach a fresh eBPF program to the given PID.
    ///
    /// Uses dynamic ELF symbol discovery on [`DEFAULT_LIBGUI_PATH`] first and
    /// automatically falls back to [`resolver::FALLBACK_QUEUE_BUFFER_SYMBOLS`]
    /// if discovery fails or no dynamically discovered symbol can be attached.
    pub fn attach(pid: Pid) -> Result<Self> {
        let Some(target_pid) = u32::try_from(pid).ok().and_then(NonZeroU32::new) else {
            kala_warn!(target: TARGET, "rejecting attach for invalid pid={pid}");
            return Err(ProbeError::InvalidPid(pid));
        };
        let started = kala_debug_enabled!(target: TARGET).then(Instant::now);
        let scope = UProbeScope::OneProcess(target_pid);

        kala_debug!(
            target: TARGET,
            "attaching uprobe (pid={pid}, lib={DEFAULT_LIBGUI_PATH}, program={PROGRAM_NAME})"
        );
        let mut bpf = loader::load()?;

        let (attached_symbol, _) = {
            let program: &mut UProbe = bpf
                .program_mut(PROGRAM_NAME)
                .ok_or_else(|| {
                    kala_error!(
                        target: TARGET,
                        "pid={pid} embedded eBPF object missing program {PROGRAM_NAME}"
                    );
                    ProbeError::SymbolNotFound
                })?
                .try_into()?;
            if let Err(err) = program.load() {
                kala_error!(
                    target: TARGET,
                    "pid={pid} failed to load BPF program {PROGRAM_NAME}: {err}"
                );
                return Err(err.into());
            }
            kala_debug!(
                target: TARGET,
                "pid={pid} verified and loaded BPF program {PROGRAM_NAME}"
            );
            attach_first_candidate(pid, program, scope)?
        };

        let ring_map = bpf.take_map(RING_BUF_MAP).ok_or_else(|| {
            kala_error!(
                target: TARGET,
                "pid={pid} embedded eBPF object missing map {RING_BUF_MAP}"
            );
            ProbeError::SymbolNotFound
        })?;
        let ring = RingBuf::try_from(ring_map)?;

        let stats_map = bpf.take_map(PROBE_STATS_MAP).ok_or_else(|| {
            kala_error!(
                target: TARGET,
                "pid={pid} embedded eBPF object missing map {PROBE_STATS_MAP}"
            );
            ProbeError::SymbolNotFound
        })?;
        let stats = PerCpuArray::try_from(stats_map)?;

        if let Some(t0) = started {
            kala_debug!(
                target: TARGET,
                "pid={pid} opened BPF maps ({RING_BUF_MAP} fd={}, {PROBE_STATS_MAP}) in {}us",
                ring.as_raw_fd(),
                t0.elapsed().as_micros()
            );
        }

        Ok(Self {
            pid,
            attached_symbol,
            bpf,
            ring,
            stats,
        })
    }

    /// The persistent ring-buffer reader for polling/reading.
    pub fn ring(&mut self) -> &mut RingBuf<MapData> {
        &mut self.ring
    }

    /// Mangled symbol name that successfully attached for this PID.
    pub fn attached_symbol(&self) -> &str {
        &self.attached_symbol
    }

    /// Read and aggregate kernel-side counters across all CPUs.
    pub fn kernel_stats(&self) -> Result<KernelStats> {
        let submitted = sum_per_cpu(&self.stats, STAT_SUBMITTED)?;
        let ring_drops = sum_per_cpu(&self.stats, STAT_RING_DROPS)?;
        let arg_read_fails = sum_per_cpu(&self.stats, STAT_ARG_READ_FAILS)?;
        let stats = KernelStats {
            submitted,
            ring_drops,
            arg_read_fails,
        };
        kala_trace!(
            target: TARGET,
            "pid={} kernel_stats: submitted={} ring_drops={} arg_read_fails={}",
            self.pid,
            stats.submitted,
            stats.ring_drops,
            stats.arg_read_fails
        );
        Ok(stats)
    }
}

impl Drop for QueueBufferProbe {
    fn drop(&mut self) {
        match self.kernel_stats() {
            Ok(stats) if stats.has_anomalies() => kala_warn!(
                target: TARGET,
                "pid={} dropping probe with kernel anomalies (symbol={}, submitted={}, ring_drops={}, arg_read_fails={})",
                self.pid,
                self.attached_symbol,
                stats.submitted,
                stats.ring_drops,
                stats.arg_read_fails
            ),
            Ok(stats) => kala_debug!(
                target: TARGET,
                "pid={} dropping probe (symbol={}, submitted={}, ring_drops=0, arg_read_fails=0)",
                self.pid,
                self.attached_symbol,
                stats.submitted
            ),
            Err(err) => kala_warn!(
                target: TARGET,
                "pid={} failed to read final kernel_stats during drop: {err}",
                self.pid
            ),
        }

        if let Some(program) = self
            .bpf
            .program_mut(PROGRAM_NAME)
            .and_then(|p| TryInto::<&mut UProbe>::try_into(p).ok())
        {
            match program.unload() {
                Ok(()) => kala_debug!(
                    target: TARGET,
                    "pid={} unloaded uprobe {PROGRAM_NAME} (symbol={})",
                    self.pid,
                    self.attached_symbol
                ),
                Err(err) => kala_warn!(
                    target: TARGET,
                    "pid={} failed to unload uprobe {PROGRAM_NAME}: {err}",
                    self.pid
                ),
            }
        }
    }
}

fn attach_first_candidate(
    pid: Pid,
    program: &mut UProbe,
    scope: UProbeScope,
) -> Result<(Cow<'static, str>, Option<u64>)> {
    let candidates = resolver::default_candidates();
    let total = candidates.len();
    kala_debug!(
        target: TARGET,
        "pid={pid} trying up to {total} uprobe candidates on {DEFAULT_LIBGUI_PATH}"
    );

    let mut last_err = ProbeError::SymbolNotFound;
    for (idx, candidate) in candidates.iter().enumerate() {
        let location = candidate.file_offset().map_or_else(
            || UProbeAttachLocation::Symbol(candidate.name()),
            UProbeAttachLocation::AbsoluteOffset,
        );
        kala_debug!(
            target: TARGET,
            "pid={pid} candidate {}/{total}: symbol={} source={:?} tier={:?} location={location:?}",
            idx + 1,
            candidate.name(),
            candidate.source(),
            candidate.tier()
        );
        match program.attach([location], DEFAULT_LIBGUI_PATH, scope) {
            Ok(_) => {
                kala_info!(
                    target: TARGET,
                    "pid={pid} attached uprobe (symbol={}, source={:?}, tier={:?}, offset={:?}, attempt={}/{total})",
                    candidate.name(),
                    candidate.source(),
                    candidate.tier(),
                    candidate.file_offset(),
                    idx + 1
                );
                return Ok((candidate.name_cow(), candidate.file_offset()));
            }
            Err(err) => {
                kala_debug!(
                    target: TARGET,
                    "pid={pid} candidate {}/{total} ({}) failed: {err}",
                    idx + 1,
                    candidate.name()
                );
                last_err = ProbeError::from(err);
            }
        }
    }

    kala_error!(
        target: TARGET,
        "pid={pid} exhausted all {total} uprobe candidates on {DEFAULT_LIBGUI_PATH}: {last_err}"
    );
    Err(last_err)
}

fn sum_per_cpu(stats: &PerCpuArray<MapData, u64>, index: u32) -> Result<u64> {
    let values = stats.get(&index, 0)?;
    Ok(values.iter().copied().fold(0u64, u64::wrapping_add))
}

/// Outcome of the end-to-end preflight probe in [`probe_kernel_and_uprobe_support`].
pub(crate) struct KernelProbeOutcome {
    pub kernel_error: Option<String>,
    pub attach_error: Option<String>,
    pub attached_symbol: Option<String>,
    pub attached_offset: Option<u64>,
}

/// Verify end-to-end runtime eBPF uprobe capability:
/// 1. Load the embedded BPF object and create `RING_BUF` + `PROBE_STATS`.
/// 2. Pass `kala_frame_probe` through the kernel BPF verifier (`program.load()`).
/// 3. Perform a dry-run uprobe attach targeting the current process
///    (`std::process::id()`) on `/system/lib64/libgui.so`, exercising
///    `CONFIG_UPROBE_EVENTS`, `perf_event_open`, `SELinux` policy, and symbol
///    validity without touching any other process.
/// 4. Immediately unload the program and drop all BPF file descriptors.
pub(crate) fn probe_kernel_and_uprobe_support() -> KernelProbeOutcome {
    let mut bpf = match loader::load() {
        Ok(bpf) => bpf,
        Err(err) => {
            return KernelProbeOutcome {
                kernel_error: Some(err.to_string()),
                attach_error: None,
                attached_symbol: None,
                attached_offset: None,
            };
        }
    };

    if bpf.map(RING_BUF_MAP).is_none() || bpf.map(PROBE_STATS_MAP).is_none() {
        return KernelProbeOutcome {
            kernel_error: Some(ProbeError::SymbolNotFound.to_string()),
            attach_error: None,
            attached_symbol: None,
            attached_offset: None,
        };
    }

    let raw_pid = std::process::id();
    let Some(self_pid) = NonZeroU32::new(raw_pid) else {
        return KernelProbeOutcome {
            kernel_error: Some(ProbeError::InvalidPid(0).to_string()),
            attach_error: None,
            attached_symbol: None,
            attached_offset: None,
        };
    };
    let self_pid_i32 = Pid::try_from(raw_pid).unwrap_or(1);

    let program: &mut UProbe = match bpf
        .program_mut(PROGRAM_NAME)
        .ok_or(ProbeError::SymbolNotFound)
        .and_then(|p| TryInto::<&mut UProbe>::try_into(p).map_err(ProbeError::from))
    {
        Ok(program) => program,
        Err(err) => {
            return KernelProbeOutcome {
                kernel_error: Some(err.to_string()),
                attach_error: None,
                attached_symbol: None,
                attached_offset: None,
            };
        }
    };

    if let Err(err) = program.load() {
        kala_warn!(
            target: TARGET,
            "preflight BPF program load failed ({PROGRAM_NAME}): {err}"
        );
        return KernelProbeOutcome {
            kernel_error: Some(ProbeError::from(err).to_string()),
            attach_error: None,
            attached_symbol: None,
            attached_offset: None,
        };
    }

    kala_debug!(
        target: TARGET,
        "preflight dry-run uprobe attach on self pid={self_pid_i32}"
    );
    let attach_res =
        attach_first_candidate(self_pid_i32, program, UProbeScope::OneProcess(self_pid));

    // Always unload immediately so preflight leaves zero kernel probes behind.
    if let Err(err) = program.unload() {
        kala_warn!(
            target: TARGET,
            "preflight failed to unload temporary uprobe {PROGRAM_NAME}: {err}"
        );
    } else {
        kala_debug!(
            target: TARGET,
            "preflight unloaded temporary uprobe {PROGRAM_NAME} cleanly"
        );
    }

    match attach_res {
        Ok((symbol, offset)) => KernelProbeOutcome {
            kernel_error: None,
            attach_error: None,
            attached_symbol: Some(symbol.into_owned()),
            attached_offset: offset,
        },
        Err(err) => {
            kala_warn!(
                target: TARGET,
                "preflight dry-run uprobe attach failed on self pid={self_pid_i32}: {err}"
            );
            KernelProbeOutcome {
                kernel_error: None,
                attach_error: Some(err.to_string()),
                attached_symbol: None,
                attached_offset: None,
            }
        }
    }
}
