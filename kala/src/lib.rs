//! # kala-ebpf
//!
//! Per-app buffer-submission interval probe for Android, using an eBPF uprobe
//! on `libgui`'s `Surface::queueBuffer`. It reports producer-side cadence for
//! a target app through a Rust API.
//!
//! Repo: <https://github.com/pavelc4/kala>.
//!
//! ## Quick start
//!
//! ```no_run
//! use std::time::Duration;
//! use kala_ebpf::FrameProbe;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut probe = FrameProbe::new()?;
//! probe.attach(1234)?; // PID of the target app
//!
//! while let Some((pid, frametime)) =
//!     probe.recv_with_deadline(Duration::from_millis(50))
//! {
//!     println!("pid {pid}: {:.2} ms", frametime.as_secs_f64() * 1e3);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Logging & Observability
//!
//! `kala-ebpf` emits detailed lifecycle, ELF resolution, epoll, tracker, and
//! kernel drop telemetry across dedicated module targets:
//!
//! * `kala_ebpf::loader` — `RLIMIT_MEMLOCK` adjustment and embedded BPF ELF load
//! * `kala_ebpf::resolver` — `mmap`, ELF scan, per-symbol classification/rejection, fallbacks
//! * `kala_ebpf::uprobe` — per-candidate attach attempts, active symbol/offset, kernel counters
//! * `kala_ebpf::tracker` — ring-buffer drains, buffer churn/eviction, active-buffer selection
//! * `kala_ebpf::probe` — `FrameProbe` attach/detach, epoll wakeups, deadlines, frame yields
//!
//! Cargo features control the backend:
//!
//! * `tracing` (default) — emits native `tracing` events (zero-alloc when filtered out
//!   or paired with a stack-buffered subscriber).
//! * `log` — emits standard `log` facade records (`default-features = false, features = ["log"]`).
//! * Neither (`default-features = false`) — compiles all logging calls out completely.
//!
//! ## Requirements
//!
//! * Linux kernel with eBPF uprobe and ring-buffer support
//!   (kernel 5.8+; tested on 5.10).
//! * Root / `CAP_SYS_ADMIN` + `CAP_BPF` at runtime.
//! * `/system/lib64/libgui.so` present (i.e. a real Android image).
//! * Build time (maintainers only): regenerating the shipped eBPF
//!   asset needs `bpf-linker` (`cargo install bpf-linker`) and the
//!   pinned nightly — `KALA_REBUILD_BPF=1 cargo build`. The pre-built
//!   BPF object is embedded into the library, so downstream consumers
//!   do **not** need bpf-linker when they depend on `kala-ebpf` from
//!   crates.io.
//!
//! ## How it works
//!
//! `Surface::queueBuffer` runs when an Android producer submits a buffer to its
//! consumer queue. Kala records the buffer pointer and a kernel monotonic
//! timestamp in a [`FrameRecord`](wire::FrameRecord), then sends it through a
//! per-PID ring buffer.
//!
//! User space polls each ring buffer with `mio`, groups timestamps by buffer
//! pointer, and selects one active buffer stream to estimate submission
//! intervals. These intervals do not confirm when `SurfaceFlinger` presents a
//! buffer or whether it misses a display deadline. Use Android `FrameTimeline`
//! data, such as a Perfetto trace, for those results.

mod error;
mod loader;
mod logging;
mod support;
mod tracker;
mod uprobe;

pub mod resolver;
pub mod wire;

#[cfg(test)]
mod tests;

pub use error::{ProbeError, Result};
pub use support::{SupportReport, check_support};
pub use wire::KernelStats;

use std::{
    collections::{HashMap, VecDeque},
    io::{self, ErrorKind},
    os::unix::io::{AsRawFd, RawFd},
    time::{Duration, Instant},
};

use mio::{Events, Interest, Poll, Token, event::Event, unix::SourceFd};

use logging::{kala_debug, kala_error, kala_info, kala_trace, kala_warn};
use tracker::FrameTracker;
use uprobe::QueueBufferProbe;

const TARGET: &str = "kala_ebpf::probe";

/// Linux process id.
pub type Pid = i32;

/// Telemetry event returned by [`FrameProbe::recv_with_stats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FrameEvent {
    /// Linux process id that emitted the frame.
    pub pid: Pid,
    /// Interval between submissions for the selected buffer stream.
    pub frametime: Duration,
    /// Execution time of the `pump()` call in nanoseconds.
    pub pump_latency_ns: u64,
    /// Ring records consumed to produce this frame.
    pub ring_records: usize,
    /// Sequence count of frames drained in this epoll burst (1-based).
    pub burst_count: usize,
}

/// Diagnostic snapshot for a single attached PID returned by
/// [`FrameProbe::target_info`] and [`FrameProbe::all_target_info`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TargetInfo {
    /// Linux process id being monitored.
    pub pid: Pid,
    /// Mangled `libgui.so` symbol currently attached for this PID.
    pub attached_symbol: String,
    /// Number of distinct back-buffer handles currently tracked in userspace.
    pub tracked_buffers: usize,
    /// Currently selected active back-buffer handle, if at least one frame
    /// delta has been recorded.
    pub active_buffer: Option<u64>,
    /// Aggregated kernel-side eBPF counters across all CPUs.
    pub kernel_stats: KernelStats,
}

const EVENT_CAPACITY: usize = 1024;

/// Owns one or more per-PID uprobes and exposes a single polling
/// interface over their ring buffers.
///
/// Per-PID cleanup is automatic: dropping the [`FrameProbe`] drops
/// every attached uprobe, which unloads its eBPF program.
pub struct FrameProbe {
    poll: Poll,
    events: Events,
    targets: HashMap<Pid, FrameTracker>,
    pending: VecDeque<Pid>,
    burst_count: usize,
}

impl FrameProbe {
    /// Create a probe with no PIDs attached yet.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the poller cannot be created, the
    /// memlock limit cannot be raised, or the embedded eBPF program
    /// fails to initialize.
    pub fn new() -> Result<Self> {
        let poll = match Poll::new() {
            Ok(poll) => poll,
            Err(err) => {
                kala_error!(target: TARGET, "failed to create mio::Poll: {err}");
                return Err(err.into());
            }
        };
        kala_debug!(
            target: TARGET,
            "initialized FrameProbe (poll_fd={}, event_capacity={EVENT_CAPACITY})",
            poll.as_raw_fd()
        );
        Ok(Self {
            poll,
            events: Events::with_capacity(EVENT_CAPACITY),
            targets: HashMap::new(),
            pending: VecDeque::with_capacity(EVENT_CAPACITY),
            burst_count: 0,
        })
    }

    /// Start watching `pid`. Idempotent — re-attaching the same PID is
    /// a no-op so callers don't have to track state.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the symbol cannot be resolved in
    /// `libgui.so` or the ring buffer cannot be registered with the
    /// poller (in which case nothing is attached).
    ///
    /// # Panics
    ///
    /// Panics only if `pid` were negative when building the poll
    /// token — unreachable, because the `pid <= 0` guard above runs
    /// first in this same function.
    pub fn attach(&mut self, pid: Pid) -> Result<()> {
        if pid <= 0 {
            kala_warn!(target: TARGET, "attach rejected invalid pid={pid}");
            return Err(ProbeError::InvalidPid(pid));
        }
        if self.targets.contains_key(&pid) {
            kala_debug!(
                target: TARGET,
                "pid={pid} already attached; ignoring duplicate attach"
            );
            return Ok(());
        }
        let mut tracker = FrameTracker::new(pid, QueueBufferProbe::attach(pid)?);
        let fd = tracker.probe.ring().as_raw_fd();
        // `pid` was validated positive above; this cannot fail.
        let token = Token(usize::try_from(pid).expect("pid validated positive in attach"));
        kala_debug!(
            target: TARGET,
            "pid={pid} registering ring_fd={fd} with epoll (token={})",
            token.0
        );
        if let Err(err) =
            self.poll
                .registry()
                .register(&mut SourceFd(&fd), token, Interest::READABLE)
        {
            kala_error!(
                target: TARGET,
                "pid={pid} failed to register ring_fd={fd} with epoll: {err}"
            );
            return Err(err.into());
        }
        let symbol = tracker.probe.attached_symbol().to_owned();
        self.targets.insert(pid, tracker);
        kala_info!(
            target: TARGET,
            "attached pid={pid} (ring_fd={fd}, symbol={symbol}, attached_total={})",
            self.targets.len()
        );
        Ok(())
    }

    /// Stop watching `pid`. Returns `true` if the PID was attached.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when deregistering the ring buffer fails;
    /// the PID is removed either way.
    pub fn detach(&mut self, pid: Pid) -> Result<bool> {
        // Remove first: the tracker keeps its map (and fd) alive, so
        // the epoll CTL below still refers to a living descriptor, and
        // a failed deregistration still leaves the PID detached.
        let Some(mut tracker) = self.targets.remove(&pid) else {
            kala_debug!(
                target: TARGET,
                "detach called for unattached pid={pid}"
            );
            return Ok(false);
        };
        let pending_before = self.pending.len();
        self.pending.retain(|&queued| queued != pid);
        let purged_pending = pending_before - self.pending.len();

        match tracker.probe.kernel_stats() {
            Ok(stats) if stats.has_anomalies() => kala_warn!(
                target: TARGET,
                "detaching pid={pid} with kernel anomalies (submitted={}, ring_drops={}, arg_read_fails={}, purged_pending={purged_pending})",
                stats.submitted,
                stats.ring_drops,
                stats.arg_read_fails
            ),
            Ok(stats) => kala_info!(
                target: TARGET,
                "detaching pid={pid} (submitted={}, ring_drops=0, arg_read_fails=0, purged_pending={purged_pending}, remaining_attached={})",
                stats.submitted,
                self.targets.len()
            ),
            Err(err) => kala_warn!(
                target: TARGET,
                "detaching pid={pid} (failed to read kernel_stats: {err}, purged_pending={purged_pending}, remaining_attached={})",
                self.targets.len()
            ),
        }

        let fd = tracker.probe.ring().as_raw_fd();
        kala_debug!(
            target: TARGET,
            "pid={pid} deregistering ring_fd={fd} from epoll"
        );
        if let Err(err) = self.poll.registry().deregister(&mut SourceFd(&fd)) {
            kala_warn!(
                target: TARGET,
                "pid={pid} failed to deregister ring_fd={fd} from epoll: {err}"
            );
            return Err(err.into());
        }
        Ok(true)
    }

    /// Drains the pending queue, polling the ring buffers only when it
    /// runs dry. Returns `None` immediately when nothing is attached, or once
    /// `timeout` elapses without yielding a frame.
    pub fn recv_with_deadline(&mut self, timeout: Duration) -> Option<(Pid, Duration)> {
        if self.targets.is_empty() && self.pending.is_empty() {
            kala_trace!(
                target: TARGET,
                "recv_with_deadline returning None immediately (no attached targets)"
            );
            return None;
        }
        // Compute deadline lazily so burst drains from `pending` skip `clock_gettime`.
        let mut deadline: Option<Option<Instant>> = None;
        let mut polled_once = false;

        loop {
            if let Some(pid) = self.pending.pop_front() {
                if let Some(tracker) = self.targets.get_mut(&pid)
                    && let Some(duration) = tracker.pump()
                {
                    // Re-queue so remaining records in this ring buffer get pumped
                    // on subsequent calls without waiting on edge-triggered epoll.
                    self.pending.push_back(pid);
                    kala_trace!(
                        target: TARGET,
                        "recv_with_deadline yielded pid={pid} frametime_us={} pending={}",
                        duration.as_micros(),
                        self.pending.len()
                    );
                    return Some((pid, duration));
                }
                // When tracker.pump() returns None, this PID's ring buffer is completely drained.
                continue;
            }

            let dl = *deadline.get_or_insert_with(|| Instant::now().checked_add(timeout));
            let Some(remaining) = remaining_timeout(dl, timeout, polled_once) else {
                kala_trace!(
                    target: TARGET,
                    "recv_with_deadline expired (requested_us={}, polled_once={polled_once})",
                    timeout.as_micros()
                );
                return None;
            };
            polled_once = true;

            if !self.poll_into_pending(remaining) {
                return None;
            }
        }
    }

    /// Drains the pending queue, polling the ring buffers only when it
    /// runs dry. Returns detailed telemetry per frame including execution
    /// latency of the `pump()` call and burst count since last epoll wait.
    pub fn recv_with_stats(&mut self, timeout: Duration) -> Option<FrameEvent> {
        if self.targets.is_empty() && self.pending.is_empty() {
            kala_trace!(
                target: TARGET,
                "recv_with_stats returning None immediately (no attached targets)"
            );
            return None;
        }
        let mut deadline: Option<Option<Instant>> = None;
        let mut polled_once = false;

        loop {
            if let Some(pid) = self.pending.pop_front() {
                if let Some(tracker) = self.targets.get_mut(&pid) {
                    let t0 = Instant::now();
                    let (duration, records) = tracker.pump_counted();
                    let pump_latency_ns =
                        u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    if let Some(duration) = duration {
                        self.burst_count += 1;
                        self.pending.push_back(pid);
                        kala_trace!(
                            target: TARGET,
                            "recv_with_stats yielded pid={pid} frametime_us={} ring_records={records} pump_latency_ns={pump_latency_ns} burst_count={} pending={}",
                            duration.as_micros(),
                            self.burst_count,
                            self.pending.len()
                        );
                        return Some(FrameEvent {
                            pid,
                            frametime: duration,
                            pump_latency_ns,
                            ring_records: records,
                            burst_count: self.burst_count,
                        });
                    }
                }
                // When tracker.pump_counted() returns None, this PID's ring buffer is completely drained.
                continue;
            }

            let dl = *deadline.get_or_insert_with(|| Instant::now().checked_add(timeout));
            let Some(remaining) = remaining_timeout(dl, timeout, polled_once) else {
                kala_trace!(
                    target: TARGET,
                    "recv_with_stats expired (requested_us={}, polled_once={polled_once})",
                    timeout.as_micros()
                );
                return None;
            };
            polled_once = true;

            self.burst_count = 0;
            if !self.poll_into_pending(remaining) {
                return None;
            }
        }
    }

    /// Wait up to `remaining` for epoll readiness and enqueue signaled PIDs.
    /// Returns `false` if timed out or a non-`EINTR` poll error occurred.
    fn poll_into_pending(&mut self, remaining: Duration) -> bool {
        self.events.clear();
        kala_trace!(
            target: TARGET,
            "epoll_wait starting (remaining_us={}, attached={})",
            remaining.as_micros(),
            self.targets.len()
        );
        match self.poll.poll(&mut self.events, Some(remaining)) {
            Ok(()) if self.events.is_empty() => {
                kala_trace!(
                    target: TARGET,
                    "epoll_wait timed out with 0 events (remaining_us={})",
                    remaining.as_micros()
                );
                false
            }
            Ok(()) => {
                let before = self.pending.len();
                self.pending
                    .extend(self.events.iter().filter_map(pid_from_event));
                let enqueued = self.pending.len() - before;
                kala_trace!(
                    target: TARGET,
                    "epoll_wait ready (enqueued={enqueued}, pending_total={})",
                    self.pending.len()
                );
                true
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {
                kala_debug!(
                    target: TARGET,
                    "epoll_wait interrupted (EINTR); retrying within remaining budget"
                );
                true
            }
            Err(err) => {
                kala_warn!(
                    target: TARGET,
                    "epoll_wait failed unexpectedly (kind={:?}): {err}",
                    err.kind()
                );
                false
            }
        }
    }

    /// Non-blocking receive: drain one ready frame without sleeping on epoll.
    ///
    /// Intended for external event loops (such as `tokio::io::unix::AsyncFd`
    /// paired with [`AsRawFd`]) that wait on readiness themselves and then
    /// drain all buffered frames in a loop.
    pub fn try_recv(&mut self) -> Option<(Pid, Duration)> {
        self.recv_with_deadline(Duration::ZERO)
    }

    /// Non-blocking receive with full [`FrameEvent`] telemetry.
    pub fn try_recv_with_stats(&mut self) -> Option<FrameEvent> {
        self.recv_with_stats(Duration::ZERO)
    }

    /// Number of currently attached PIDs.
    #[must_use]
    pub fn attached(&self) -> usize {
        self.targets.len()
    }

    /// Iterate over all currently attached PIDs without allocating.
    pub fn attached_pids(&self) -> impl Iterator<Item = Pid> + '_ {
        self.targets.keys().copied()
    }

    /// Detach every currently attached PID and return how many were removed.
    ///
    /// Guarantees best-effort cleanup across all targets: if epoll
    /// deregistration fails for one PID, the error is logged and remaining
    /// PIDs are still detached and unloaded.
    pub fn detach_all(&mut self) -> usize {
        let pids: Vec<Pid> = self.targets.keys().copied().collect();
        let count = pids.len();
        for pid in pids {
            let _ = self.detach(pid);
        }
        if count > 0 {
            kala_info!(target: TARGET, "detached all {count} target(s)");
        }
        count
    }

    /// Detach any attached PID whose Linux process no longer exists (`ESRCH`),
    /// returning the list of pruned PIDs.
    ///
    /// Long-running daemons should call this periodically (or when target
    /// activity stalls) so crashed or LMK-killed apps never leak BPF programs,
    /// ring-buffer pages, or epoll file descriptors.
    pub fn prune_dead_pids(&mut self) -> Vec<Pid> {
        let dead: Vec<Pid> = self
            .targets
            .keys()
            .copied()
            .filter(|&pid| !is_pid_alive(pid))
            .collect();
        for &pid in &dead {
            let _ = self.detach(pid);
        }
        if !dead.is_empty() {
            kala_info!(
                target: TARGET,
                "pruned {} dead pid(s): {dead:?}",
                dead.len()
            );
        }
        dead
    }

    /// Mangled `libgui.so` symbol currently attached for `pid`, if attached.
    #[must_use]
    pub fn attached_symbol(&self, pid: Pid) -> Option<&str> {
        self.targets
            .get(&pid)
            .map(|tracker| tracker.probe.attached_symbol())
    }

    /// Read kernel-side eBPF telemetry counters for `pid` across all CPUs.
    ///
    /// Returns `Ok(None)` if `pid` is not currently attached.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError::Map`] if reading the per-CPU `PROBE_STATS` map
    /// fails.
    pub fn kernel_stats(&self, pid: Pid) -> Result<Option<KernelStats>> {
        let Some(tracker) = self.targets.get(&pid) else {
            return Ok(None);
        };
        tracker.probe.kernel_stats().map(Some)
    }

    /// Collect a diagnostic [`TargetInfo`] snapshot for `pid`, if attached.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError::Map`] if reading the per-CPU `PROBE_STATS` map
    /// fails.
    pub fn target_info(&self, pid: Pid) -> Result<Option<TargetInfo>> {
        let Some(tracker) = self.targets.get(&pid) else {
            return Ok(None);
        };
        Ok(Some(TargetInfo {
            pid,
            attached_symbol: tracker.probe.attached_symbol().to_owned(),
            tracked_buffers: tracker.tracked_buffers(),
            active_buffer: tracker.active_buffer(),
            kernel_stats: tracker.probe.kernel_stats()?,
        }))
    }

    /// Collect [`TargetInfo`] snapshots for all currently attached PIDs.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError::Map`] if reading any target's `PROBE_STATS` map
    /// fails.
    pub fn all_target_info(&self) -> Result<Vec<TargetInfo>> {
        let mut out = Vec::with_capacity(self.targets.len());
        for (&pid, tracker) in &self.targets {
            out.push(TargetInfo {
                pid,
                attached_symbol: tracker.probe.attached_symbol().to_owned(),
                tracked_buffers: tracker.tracked_buffers(),
                active_buffer: tracker.active_buffer(),
                kernel_stats: tracker.probe.kernel_stats()?,
            });
        }
        Ok(out)
    }

    /// Drain one queued record from the first attached tracker without
    /// waiting for epoll. Bench/tests use this to attribute costs to
    /// the ring-read path alone.
    pub fn pump_now(&mut self) -> Option<Duration> {
        let result = self
            .targets
            .values_mut()
            .next()
            .and_then(FrameTracker::pump);
        kala_trace!(
            target: TARGET,
            "pump_now result={:?}",
            result.map(|d| d.as_micros())
        );
        result
    }
}

impl AsRawFd for FrameProbe {
    /// Expose the underlying epoll file descriptor so [`FrameProbe`] can be
    /// integrated with external event loops (e.g. `tokio::io::unix::AsyncFd`).
    fn as_raw_fd(&self) -> RawFd {
        self.poll.as_raw_fd()
    }
}

/// Check whether a Linux PID still exists using `kill(pid, 0)`.
///
/// Returns `true` when `kill` succeeds or fails with `EPERM` (process exists
/// under another UID), and `false` on `ESRCH` or non-positive PIDs.
pub(crate) fn is_pid_alive(pid: Pid) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` performs existence/permission checking without
    // delivering any signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Compute the remaining wait budget before `deadline`.
///
/// Allows a single zero-duration non-blocking poll when the caller explicitly
/// requested `Duration::ZERO`, and returns `None` once the deadline expires.
pub(crate) fn remaining_timeout(
    deadline: Option<Instant>,
    requested: Duration,
    polled_once: bool,
) -> Option<Duration> {
    match deadline {
        Some(dl) => match dl.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() => Some(rem),
            _ if !polled_once && requested.is_zero() => Some(Duration::ZERO),
            _ => None,
        },
        None => (!polled_once).then_some(requested),
    }
}

/// Decode the `Pid` inside a mio token. Tokens were built from
/// validated PIDs, so anything that fails to narrow is the kernel
/// handing back a token we never registered — drop it instead of
/// inventing a frame for a phantom PID.
fn pid_from_event(event: &Event) -> Option<Pid> {
    let raw = event.token().0;
    if let Ok(pid) = Pid::try_from(raw) {
        Some(pid)
    } else {
        kala_warn!(
            target: TARGET,
            "dropping unconvertible epoll token (raw={raw})"
        );
        None
    }
}
