//! Per-PID frame tracker.
//!
//! Surface presentation is triple-buffered: `queueBuffer` is called
//! for up to N back-buffers in flight, and the timestamps come back
//! interleaved. To extract a clean "this frame's time" we group
//! events by the buffer pointer and diff against the previous
//! timestamp from the *same* buffer.
//!
//! To avoid double-counting (each frame would otherwise yield N
//! frametimes), we only surface a frametime when it belongs to the
//! buffer that currently has the longest history *and* shortest
//! cumulative time — the same heuristic upstream uses to pick "the"
//! active buffer.

use std::{collections::VecDeque, time::Duration};

use crate::{
    Pid,
    logging::{kala_debug, kala_debug_enabled, kala_trace, kala_trace_enabled, kala_warn},
    uprobe::QueueBufferProbe,
    wire::FrameRecord,
};

const TARGET: &str = "kala_ebpf::tracker";

/// Triple-buffering + one slot of slack, times a sensible upper bound
/// on FPS so a slow consumer doesn't drop history mid-frame.
pub(crate) const PER_BUFFER_HISTORY: usize = 144;

/// Maximum distinct buffer handles tracked simultaneously per PID.
///
/// Android surfaces typically cycle 2-4 back-buffers; 32 leaves ample room
/// for overlapping swapchain reallocations while bounding per-PID memory
/// (~74 KiB worst case) and keeping the active-buffer scan strictly O(1).
pub(crate) const MAX_TRACKED_BUFFERS: usize = 32;

/// Upper bound on ring records drained in a single `pump()` call.
///
/// Prevents a flood of non-yielding records (e.g. duplicate timestamps or
/// rapid swapchain churn) from monopolizing the caller's polling thread.
const MAX_PUMP_RECORDS_PER_CALL: usize = 1024;

pub struct FrameTracker {
    pub probe: QueueBufferProbe,
    times: BufferTimes,
}

/// Grouping of frametimes by buffer pointer plus the active-buffer
/// heuristic. Kept separate from the probe so the dedup logic is
/// unit-testable without loading a BPF program.
///
/// Uses a small flat `Vec` (capped at [`MAX_TRACKED_BUFFERS`]) instead of a
/// `HashMap`: scanning 2-4 contiguous `u64` keys is faster than hashing, and
/// evicting the stalest slot overwrites it in place with zero tombstones and
/// zero heap allocations under sustained swapchain churn.
pub(crate) struct BufferTimes {
    pid: Pid,
    pub(crate) per_buffer: Vec<(u64, BufferHistory)>,
}

impl Default for BufferTimes {
    fn default() -> Self {
        Self::with_pid(0)
    }
}

pub(crate) struct BufferHistory {
    last_ktime_ns: u64,
    pub(crate) durations: VecDeque<Duration>,
    total_duration: Duration,
}

impl FrameTracker {
    pub fn new(pid: Pid, probe: QueueBufferProbe) -> Self {
        Self {
            probe,
            times: BufferTimes::with_pid(pid),
        }
    }

    /// Pull records off the ring until a valid active-buffer frametime is
    /// produced, the ring buffer is exhausted, or [`MAX_PUMP_RECORDS_PER_CALL`]
    /// records have been inspected. Returns the frametime and the number of
    /// ring records consumed in this call.
    pub fn pump_counted(&mut self) -> (Option<Duration>, usize) {
        let mut count = 0;
        while count < MAX_PUMP_RECORDS_PER_CALL {
            let record = {
                let Some(item) = self.probe.ring().next() else {
                    if count > 0 {
                        kala_trace!(
                            target: TARGET,
                            "pid={} ring drained after {count} non-yielding record(s)",
                            self.times.pid
                        );
                    }
                    return (None, count);
                };
                count += 1;
                if item.len() < size_of::<FrameRecord>() {
                    kala_warn!(
                        target: TARGET,
                        "pid={} dropping truncated ring record (actual={} bytes, expected={} bytes)",
                        self.times.pid,
                        item.len(),
                        size_of::<FrameRecord>()
                    );
                    continue;
                }
                // SAFETY: length checked above.
                unsafe { FrameRecord::from_ring_slice(&item) }
            };
            if let Some(duration) = self.record(record) {
                return (Some(duration), count);
            }
        }
        // Only query the kernel counter map on this cold saturation path so
        // steady-state pumping never pays an extra BPF map syscall.
        match self.probe.kernel_stats() {
            Ok(stats) => kala_warn!(
                target: TARGET,
                "pid={} hit MAX_PUMP_RECORDS_PER_CALL ({MAX_PUMP_RECORDS_PER_CALL}) without yielding a frame (submitted={}, ring_drops={}, arg_read_fails={})",
                self.times.pid,
                stats.submitted,
                stats.ring_drops,
                stats.arg_read_fails
            ),
            Err(err) => kala_warn!(
                target: TARGET,
                "pid={} hit MAX_PUMP_RECORDS_PER_CALL ({MAX_PUMP_RECORDS_PER_CALL}) without yielding a frame (kernel_stats_err={err})",
                self.times.pid
            ),
        }
        (None, count)
    }

    /// Pull records off the ring until a valid active-buffer frametime is
    /// produced, or the ring buffer is exhausted.
    pub fn pump(&mut self) -> Option<Duration> {
        self.pump_counted().0
    }

    /// Number of distinct back-buffer handles currently tracked for this PID.
    #[must_use]
    pub fn tracked_buffers(&self) -> usize {
        self.times.tracked_buffers()
    }

    /// Currently selected active back-buffer handle, if at least one frame
    /// delta has been recorded.
    #[must_use]
    pub fn active_buffer(&self) -> Option<u64> {
        self.times.active_buffer()
    }

    fn record(&mut self, record: FrameRecord) -> Option<Duration> {
        self.times.record(record)
    }
}

impl BufferTimes {
    pub(crate) fn with_pid(pid: Pid) -> Self {
        Self {
            pid,
            per_buffer: Vec::with_capacity(MAX_TRACKED_BUFFERS),
        }
    }

    #[must_use]
    pub(crate) fn tracked_buffers(&self) -> usize {
        self.per_buffer.len()
    }

    #[must_use]
    pub(crate) fn active_buffer(&self) -> Option<u64> {
        self.pick_active_buffer().map(|(buf, _)| buf)
    }

    fn pick_active_buffer(&self) -> Option<(u64, usize)> {
        // Pick the active buffer: among buffers tied for the longest non-empty
        // history, the one with the smallest cumulative time is the
        // currently-presenting back-buffer. (The others belong to
        // queued-but-not-yet-shown frames.)
        let max_len = self
            .per_buffer
            .iter()
            .map(|(_, h)| h.durations.len())
            .max()
            .filter(|&len| len > 0)?;
        self.per_buffer
            .iter()
            .filter(|(_, h)| h.durations.len() == max_len)
            .min_by_key(|(_, h)| h.total_duration)
            .map(|(buffer, _)| (*buffer, max_len))
    }

    pub(crate) fn record(&mut self, record: FrameRecord) -> Option<Duration> {
        let Some(pos) = self
            .per_buffer
            .iter()
            .position(|(buf, _)| *buf == record.buffer)
        else {
            self.insert_or_evict(record);
            // First observation for this buffer — no delta yet.
            return None;
        };

        let trace_on = kala_trace_enabled!(target: TARGET);
        let history = &mut self.per_buffer[pos].1;
        let prev_ktime_ns = history.last_ktime_ns;
        let dt_ns = record.ktime_ns.saturating_sub(prev_ktime_ns);
        history.last_ktime_ns = record.ktime_ns;
        if dt_ns == 0 {
            if trace_on {
                log_zero_delta(self.pid, record.buffer, record.ktime_ns, prev_ktime_ns);
            }
            return None;
        }
        if history.durations.len() >= PER_BUFFER_HISTORY
            && let Some(evicted) = history.durations.pop_back()
        {
            history.total_duration = history.total_duration.saturating_sub(evicted);
            if trace_on {
                log_window_rollover(self.pid, record.buffer, evicted.as_nanos(), dt_ns);
            }
        }
        let dt = Duration::from_nanos(dt_ns);
        history.durations.push_front(dt);
        history.total_duration = history.total_duration.saturating_add(dt);

        let (active_buffer, max_len) = self.pick_active_buffer()?;

        if active_buffer != record.buffer {
            if trace_on {
                log_suppressed(
                    self.pid,
                    record.buffer,
                    dt_ns,
                    active_buffer,
                    max_len,
                    self.per_buffer.len(),
                );
            }
            return None;
        }

        let current = &self.per_buffer[pos].1;
        if trace_on {
            log_yielded(
                self.pid,
                record.buffer,
                dt_ns,
                current.durations.len(),
                current.total_duration.as_nanos(),
                self.per_buffer.len(),
            );
        }
        current.durations.front().copied()
    }

    /// Insert an unseen buffer handle, or recycle the stalest tracked slot in
    /// place (reusing its `VecDeque` allocation) when at [`MAX_TRACKED_BUFFERS`].
    fn insert_or_evict(&mut self, record: FrameRecord) {
        if self.per_buffer.len() >= MAX_TRACKED_BUFFERS {
            if let Some(slot) = self
                .per_buffer
                .iter_mut()
                .min_by_key(|(_, h)| h.last_ktime_ns)
            {
                let evicted_buf = slot.0;
                let evicted_ktime = slot.1.last_ktime_ns;
                let evicted_len = slot.1.durations.len();
                slot.0 = record.buffer;
                slot.1.last_ktime_ns = record.ktime_ns;
                slot.1.durations.clear();
                slot.1.total_duration = Duration::ZERO;
                if kala_debug_enabled!(target: TARGET) {
                    log_evicted(
                        self.pid,
                        evicted_buf,
                        evicted_ktime,
                        evicted_len,
                        record.buffer,
                        record.ktime_ns,
                    );
                }
            }
            return;
        }

        self.per_buffer.push((
            record.buffer,
            BufferHistory {
                last_ktime_ns: record.ktime_ns,
                durations: VecDeque::with_capacity(PER_BUFFER_HISTORY),
                total_duration: Duration::ZERO,
            },
        ));
        if kala_debug_enabled!(target: TARGET) {
            log_new_buffer(
                self.pid,
                record.buffer,
                record.ktime_ns,
                self.per_buffer.len(),
            );
        }
    }
}

// Out-of-line cold log helpers keep `BufferTimes::record`'s stack frame and
// register allocation identical to a non-logging build when debug/trace is off.

#[cold]
#[inline(never)]
fn log_evicted(
    pid: Pid,
    evicted_buf: u64,
    evicted_ktime: u64,
    evicted_len: usize,
    new_buf: u64,
    ktime_ns: u64,
) {
    kala_debug!(
        target: TARGET,
        "pid={pid} evicted stalest buffer {evicted_buf:#x} (last_ktime_ns={evicted_ktime}, history_len={evicted_len}) for buffer {new_buf:#x} (ktime_ns={ktime_ns})"
    );
}

#[cold]
#[inline(never)]
fn log_new_buffer(pid: Pid, buffer: u64, ktime_ns: u64, tracked: usize) {
    kala_debug!(
        target: TARGET,
        "pid={pid} tracking new buffer {buffer:#x} (ktime_ns={ktime_ns}, tracked={tracked}/{MAX_TRACKED_BUFFERS})"
    );
}

#[cold]
#[inline(never)]
fn log_zero_delta(pid: Pid, buffer: u64, ktime_ns: u64, prev_ktime_ns: u64) {
    kala_trace!(
        target: TARGET,
        "pid={pid} ignoring non-advancing timestamp on buffer {buffer:#x} (ktime_ns={ktime_ns}, prev_ktime_ns={prev_ktime_ns})"
    );
}

#[cold]
#[inline(never)]
fn log_window_rollover(pid: Pid, buffer: u64, evicted_ns: u128, dt_ns: u64) {
    kala_trace!(
        target: TARGET,
        "pid={pid} buffer {buffer:#x} history window rolled over (evicted_ns={evicted_ns}, new_ns={dt_ns})"
    );
}

#[cold]
#[inline(never)]
fn log_suppressed(
    pid: Pid,
    buffer: u64,
    dt_ns: u64,
    active_buffer: u64,
    max_len: usize,
    tracked: usize,
) {
    kala_trace!(
        target: TARGET,
        "pid={pid} buffer {buffer:#x} dt_ns={dt_ns} suppressed (active_buffer={active_buffer:#x}, max_len={max_len}, tracked={tracked})"
    );
}

#[cold]
#[inline(never)]
fn log_yielded(
    pid: Pid,
    buffer: u64,
    dt_ns: u64,
    history_len: usize,
    total_ns: u128,
    tracked: usize,
) {
    kala_trace!(
        target: TARGET,
        "pid={pid} buffer {buffer:#x} yielded frametime_ns={dt_ns} (history_len={history_len}, total_ns={total_ns}, tracked={tracked})"
    );
}
