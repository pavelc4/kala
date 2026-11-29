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

use crate::uprobe::QueueBufferProbe;
use crate::wire::FrameRecord;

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
    pub(crate) per_buffer: Vec<(u64, BufferHistory)>,
}

impl Default for BufferTimes {
    fn default() -> Self {
        Self {
            per_buffer: Vec::with_capacity(MAX_TRACKED_BUFFERS),
        }
    }
}

pub(crate) struct BufferHistory {
    last_ktime_ns: u64,
    pub(crate) durations: VecDeque<Duration>,
    total_duration: Duration,
}

impl FrameTracker {
    pub fn new(probe: QueueBufferProbe) -> Self {
        Self {
            probe,
            times: BufferTimes::default(),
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
                    return (None, count);
                };
                count += 1;
                if item.len() < size_of::<FrameRecord>() {
                    continue;
                }
                // SAFETY: length checked above.
                unsafe { FrameRecord::from_ring_slice(&item) }
            };
            if let Some(duration) = self.record(record) {
                return (Some(duration), count);
            }
        }
        (None, count)
    }

    /// Pull records off the ring until a valid active-buffer frametime is
    /// produced, or the ring buffer is exhausted.
    pub fn pump(&mut self) -> Option<Duration> {
        self.pump_counted().0
    }

    fn record(&mut self, record: FrameRecord) -> Option<Duration> {
        self.times.record(record)
    }
}

impl BufferTimes {
    pub(crate) fn record(&mut self, record: FrameRecord) -> Option<Duration> {
        let Some(pos) = self
            .per_buffer
            .iter()
            .position(|(buf, _)| *buf == record.buffer)
        else {
            // Unseen buffer handle: insert if below cap, otherwise recycle the
            // stalest slot in place (reusing its `VecDeque` allocation).
            if self.per_buffer.len() >= MAX_TRACKED_BUFFERS {
                if let Some(slot) = self
                    .per_buffer
                    .iter_mut()
                    .min_by_key(|(_, h)| h.last_ktime_ns)
                {
                    slot.0 = record.buffer;
                    slot.1.last_ktime_ns = record.ktime_ns;
                    slot.1.durations.clear();
                    slot.1.total_duration = Duration::ZERO;
                }
            } else {
                self.per_buffer.push((
                    record.buffer,
                    BufferHistory {
                        last_ktime_ns: record.ktime_ns,
                        durations: VecDeque::with_capacity(PER_BUFFER_HISTORY),
                        total_duration: Duration::ZERO,
                    },
                ));
            }
            // First observation for this buffer — no delta yet.
            return None;
        };

        let history = &mut self.per_buffer[pos].1;
        let dt_ns = record.ktime_ns.saturating_sub(history.last_ktime_ns);
        history.last_ktime_ns = record.ktime_ns;
        if dt_ns == 0 {
            return None;
        }
        if history.durations.len() >= PER_BUFFER_HISTORY
            && let Some(evicted) = history.durations.pop_back()
        {
            history.total_duration = history.total_duration.saturating_sub(evicted);
        }
        let dt = Duration::from_nanos(dt_ns);
        history.durations.push_front(dt);
        history.total_duration = history.total_duration.saturating_add(dt);

        // Pick the active buffer: among buffers tied for the longest
        // history, the one with the smallest cumulative time is the
        // currently-presenting back-buffer. (The others belong to
        // queued-but-not-yet-shown frames.)
        let max_len = self
            .per_buffer
            .iter()
            .map(|(_, h)| h.durations.len())
            .max()
            .unwrap_or(0);
        let active_buffer = self
            .per_buffer
            .iter()
            .filter(|(_, h)| h.durations.len() == max_len)
            .min_by_key(|(_, h)| h.total_duration)
            .map(|(buffer, _)| *buffer)?;

        if active_buffer != record.buffer {
            return None;
        }
        self.per_buffer[pos].1.durations.front().copied()
    }
}
