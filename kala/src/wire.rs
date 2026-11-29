//! Wire format shared between the kernel-side eBPF program at
//! `kala-ebpf/` and this user-space loader.
//!
//! `FrameRecord` MUST stay byte-for-byte identical to the
//! `FrameRecord` declared in `kala-ebpf/src/main.rs`. If you change
//! either, change both and rebuild.

use std::ptr;

/// Map name of the kernel-side ring buffer carrying [`FrameRecord`] entries.
pub const RING_BUF_MAP: &str = "RING_BUF";

/// Map name of the kernel-side `PerCpuArray<u64>` carrying [`KernelStats`] counters.
pub const PROBE_STATS_MAP: &str = "PROBE_STATS";

/// `PROBE_STATS` index counting records successfully submitted to `RING_BUF`.
pub const STAT_SUBMITTED: u32 = 0;

/// `PROBE_STATS` index counting records dropped because `RING_BUF` was full.
pub const STAT_RING_DROPS: u32 = 1;

/// `PROBE_STATS` index counting uprobe calls where reading `ctx.arg(1)` failed.
pub const STAT_ARG_READ_FAILS: u32 = 2;

/// Kernel-side telemetry counters summed across all CPUs for an attached PID.
///
/// Backed by a lock-free `PerCpuArray<u64>` inside the eBPF program, so
/// incrementing counters on the uprobe hot path incurs zero atomic contention.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct KernelStats {
    /// Total [`FrameRecord`] entries submitted to the ring buffer.
    pub submitted: u64,
    /// Records dropped because the ring buffer was full (`RING_BUF.reserve` failed).
    pub ring_drops: u64,
    /// Uprobe invocations where reading `ctx.arg(1)` (buffer pointer) failed.
    pub arg_read_fails: u64,
}

impl KernelStats {
    /// Returns `true` if any kernel-side drop or register-read failure occurred.
    #[must_use]
    pub const fn has_anomalies(&self) -> bool {
        self.ring_drops > 0 || self.arg_read_fails > 0
    }
}

/// One ring-buffer record emitted by the BPF program on every
/// `Surface::queueBuffer` call.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// `FrameRecord` has no field invariants — both fields are public `u64`s and
// the only `unsafe` method is `from_ring_slice`'s unaligned pointer read.
#[cfg_attr(feature = "serde", allow(clippy::unsafe_derive_deserialize))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FrameRecord {
    /// Kernel monotonic time at the moment `queueBuffer` was called,
    /// in nanoseconds (see `bpf_ktime_get_ns`).
    pub ktime_ns: u64,

    /// The buffer pointer argument passed to `queueBuffer`. Used as a
    /// per-back-buffer key to undo triple-buffering interleave.
    pub buffer: u64,
}

impl FrameRecord {
    /// Reinterpret a ring-buffer slice as a [`FrameRecord`].
    ///
    /// Aya's `RingBuf::next()` yields `&[u8]` slices that point at the
    /// kernel-allocated record. Alignment of the underlying mmap is
    /// page-aligned, but the safe move is `read_unaligned` to keep
    /// miri / sanitizers happy even on architectures that would
    /// tolerate the misalignment in practice.
    ///
    /// # Safety
    ///
    /// Caller must ensure `bytes.len() >= size_of::<FrameRecord>()`.
    #[inline]
    #[must_use]
    pub unsafe fn from_ring_slice(bytes: &[u8]) -> Self {
        unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<FrameRecord>()) }
    }
}
