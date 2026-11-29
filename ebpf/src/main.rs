// kala — kernel-side eBPF program (crate `kala-ebpf-kernel`).
//
// Attaches as a uprobe on `android::Surface::queueBuffer` inside
// `/system/lib64/libgui.so`. On every call, captures the current
// monotonic kernel time and the buffer pointer argument, then submits
// a `FrameRecord` to the user-space ring buffer.
//
// User-space side lives in the `kala` crate.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_ktime_get_ns,
    macros::{map, uprobe},
    maps::{PerCpuArray, RingBuf},
    programs::ProbeContext,
};

/// Wire format shared with user-space. Must stay byte-for-byte
/// identical to `kala::wire::FrameRecord`.
#[repr(C)]
pub struct FrameRecord {
    pub ktime_ns: u64,
    pub buffer: u64,
}

/// Indices into `PROBE_STATS`. Must stay identical to `kala::wire::STAT_*`.
const STAT_SUBMITTED: u32 = 0;
const STAT_RING_DROPS: u32 = 1;
const STAT_ARG_READ_FAILS: u32 = 2;
const PROBE_STATS_LEN: u32 = 3;

// 64 KiB ring — power-of-2 multiple of 4K page size (~2,730 records = >22s of
// 120 FPS backlog), keeping per-PID locked kernel memory lean for 24/7 daemons.
#[map]
static RING_BUF: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

// Lock-free per-CPU counters for submitted records, ring-buffer drops, and
// register-read failures. Userspace sums across CPUs on demand without adding
// atomic contention on the hot uprobe path.
#[map]
static PROBE_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(PROBE_STATS_LEN, 0);

#[uprobe]
pub fn kala_frame_probe(ctx: ProbeContext) -> u32 {
    match emit(&ctx) {
        Some(()) => 0,
        None => 1,
    }
}

#[inline(always)]
fn bump_stat(index: u32) {
    if let Some(slot) = PROBE_STATS.get_ptr_mut(index) {
        // SAFETY: `PerCpuArray` yields a pointer exclusive to the currently
        // executing CPU inside a non-preemptible BPF context.
        unsafe {
            *slot = (*slot).wrapping_add(1);
        }
    }
}

#[inline(always)]
fn emit(ctx: &ProbeContext) -> Option<()> {
    // queueBuffer(ANativeWindowBuffer* buffer, int fence[, output*])
    //   arg(0) = `this` (Surface*)
    //   arg(1) = buffer pointer  <- what we key on
    let Some(buffer) = ctx.arg::<u64>(1) else {
        bump_stat(STAT_ARG_READ_FAILS);
        return None;
    };
    let ktime_ns = unsafe { bpf_ktime_get_ns() };

    let Some(mut slot) = RING_BUF.reserve::<FrameRecord>(0) else {
        bump_stat(STAT_RING_DROPS);
        return None;
    };
    slot.write(FrameRecord { ktime_ns, buffer });
    slot.submit(0);
    bump_stat(STAT_SUBMITTED);
    Some(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // No allocator, no stderr, no `unreachable!`. The verifier will
    // refuse loops that have no upper bound, so use a noreturn intrinsic.
    loop {}
}
