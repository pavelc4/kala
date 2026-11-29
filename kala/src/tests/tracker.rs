//! Unit tests for the per-buffer dedup heuristic in `tracker.rs`.
//!
//! These exercise `BufferTimes::record` directly without loading a
//! BPF program, so they run on any host machine (`cargo test`).

use std::time::Duration;

use crate::tracker::{BufferTimes, MAX_TRACKED_BUFFERS, PER_BUFFER_HISTORY};
use crate::wire::FrameRecord;

/// Allocation counter for the zero-alloc regression tests below.
///
/// Strictly thread-local: each test thread tracks only its own allocations,
/// so parallel tests cannot pollute each other's measurement windows.
mod alloc_count {
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
    };

    thread_local! {
        static TRACKED: Cell<bool> = const { Cell::new(false) };
        static ALLOCS: Cell<u64> = const { Cell::new(0) };
    }

    /// Opt the *current thread* into the counting window.
    pub fn mark_tracked() {
        TRACKED.with(|c| c.set(true));
    }

    /// Return the number of allocations observed on the *current thread*.
    pub fn current() -> u64 {
        ALLOCS.with(Cell::get)
    }

    pub struct Counting;

    // SAFETY: forwards to `System`, which is already thread-safe.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let _ = TRACKED.try_with(|tracked| {
                if tracked.get() {
                    let _ = ALLOCS.try_with(|count| count.set(count.get() + 1));
                }
            });
            // SAFETY: callers of `alloc` obey the `GlobalAlloc` contract.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: `ptr` came from `System.alloc` with the same layout.
            unsafe { System.dealloc(ptr, layout) }
        }
    }
}

#[global_allocator]
static TEST_ALLOCATOR: alloc_count::Counting = alloc_count::Counting;

// One buffer surface: every sighting after the first is a clean
// per-frame delta.
#[test]
fn single_buffer_yields_deltas_after_first_sight() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 16_666_667; // 60 Hz
    assert!(
        t.record(FrameRecord {
            ktime_ns: 1_000,
            buffer: 7
        })
        .is_none()
    );
    for i in 1u64..4 {
        let ft = t
            .record(FrameRecord {
                ktime_ns: 1_000 + frame_ns * i,
                buffer: 7,
            })
            .expect("steady single-buffer deltas must surface");
        assert_eq!(ft, Duration::from_nanos(frame_ns));
    }
}

// Uneven interleave: buffer A is seen every 2nd tick, B every 3rd,
// C on leftovers — so A's history is *uniquely* the longest from its
// second sighting. The heuristic must then surface exactly the
// per-buffer interval (2×frame) on every later A event and nothing
// else. No HashMap-tie ambiguity involved.
#[test]
fn uneven_interleave_surfaces_uniquely_longest_buffer() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 8_333_333; // 120 Hz
    let mut yields = 0;
    let mut a_events = 0u64;
    for i in 1u64..=24 {
        let (buffer, is_a) = match (i.is_multiple_of(2), i.is_multiple_of(3)) {
            (true, _) => (0x10, true),
            (false, true) => (0x11, false),
            (false, false) => (0x12, false),
        };
        if is_a {
            a_events += 1;
        }
        if let Some(ft) = t.record(FrameRecord {
            ktime_ns: frame_ns * i,
            buffer,
        }) {
            yields += 1;
            assert_eq!(ft, Duration::from_nanos(2 * frame_ns));
        }
    }
    assert_eq!(yields, a_events - 1, "every A sighting after the first");
}

// The ring can replay the same record (dt saturates to zero), which
// must not manufacture a phantom frame — and must not disturb the
// ongoing history.
#[test]
fn duplicate_events_do_not_double_count() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 16_666_667;
    let fr = |ns: u64| FrameRecord {
        ktime_ns: ns,
        buffer: 9,
    };
    assert!(t.record(fr(frame_ns)).is_none());
    assert_eq!(
        t.record(fr(2 * frame_ns)),
        Some(Duration::from_nanos(frame_ns))
    );
    assert_eq!(t.record(fr(2 * frame_ns)), None);
    assert_eq!(
        t.record(fr(3 * frame_ns)),
        Some(Duration::from_nanos(frame_ns))
    );
}

// History is capped at PER_BUFFER_HISTORY entries; after the cap
// starts recycling oldest slices, steady frames must keep flowing.
#[test]
fn steady_frames_keep_flowing_after_history_cap() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 16_666_667;
    let fr = |ns: u64| FrameRecord {
        ktime_ns: ns,
        buffer: 5,
    };
    let events = PER_BUFFER_HISTORY + 40;
    let mut yielded = 0;
    for i in 1..=events {
        if t.record(fr(frame_ns * i as u64)).is_some() {
            yielded += 1;
        }
    }
    assert_eq!(yielded, events - 1);
}

// Steady-state ingestion must not touch the heap: after the first
// sightings, the HashMap keys and per-buffer histories are all
// fixed-capacity and recycled in place. If this line fails, someone
// introduced a per-frame allocation — slow GC-like pressure that only
// shows up in multi-hour sessions.
#[test]
fn steady_state_is_allocation_free() {
    alloc_count::mark_tracked();
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 8_333_333; // 120 Hz

    // Uneven interleave (like the test above): A every 2nd tick, B
    // every 3rd, C on leftovers, so the active-buffer heuristic has a
    // deterministic winner — no HashMap tie noise.
    let buffer_for = |i: u64| -> (u64, bool) {
        match (i.is_multiple_of(2), i.is_multiple_of(3)) {
            (true, _) => (0x10, true),
            (false, true) => (0x11, false),
            (false, false) => (0x12, false),
        }
    };
    let mut seen = [false; 3];
    let mut check = |t: &mut BufferTimes, i: u64| {
        let (b, is_a) = buffer_for(i);
        let idx = usize::try_from(b - 0x10).unwrap_or(0);
        let ft = t.record(FrameRecord {
            ktime_ns: frame_ns * i,
            buffer: b,
        });
        if seen[idx] {
            assert_eq!(ft.is_some(), is_a, "interleave must surface A-only");
        } else {
            assert!(ft.is_none(), "first sighting yields no delta");
            seen[idx] = true;
        }
    };

    // Warm-up: creates all three buffer entries; first-time inserts
    // are allowed to allocate.
    for i in 1u64..=12 {
        check(&mut t, i);
    }

    let before = alloc_count::current();
    for i in 13u64..1_000 {
        check(&mut t, i);
    }
    let after = alloc_count::current();
    assert_eq!(after - before, 0, "steady-state frame ingestion allocated");
}

// Double-buffering: alternating buffers A and B in a 2-buffer swapchain.
#[test]
fn double_buffering_interleave_yields_steady_deltas() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 16_666_667; // 60 Hz
    let buf_a = 0xA0;
    let buf_b = 0xB0;

    // First sightings return None
    assert!(
        t.record(FrameRecord {
            ktime_ns: frame_ns,
            buffer: buf_a
        })
        .is_none()
    );
    assert!(
        t.record(FrameRecord {
            ktime_ns: 2 * frame_ns,
            buffer: buf_b
        })
        .is_none()
    );

    let mut yields = 0;
    for i in 3u64..=30 {
        let buf = if i % 2 == 1 { buf_a } else { buf_b };
        if let Some(ft) = t.record(FrameRecord {
            ktime_ns: i * frame_ns,
            buffer: buf,
        }) {
            yields += 1;
            // Each individual buffer is seen every 2 frames
            assert_eq!(ft, Duration::from_nanos(2 * frame_ns));
        }
    }
    assert!(
        yields > 0,
        "double-buffering should consistently produce frame deltas"
    );
}

// Quad-buffering: 4 back-buffers in flight (modern Vulkan/compositor swapchain).
#[test]
fn quad_buffering_pipeline_yields_stable_deltas() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 8_333_333; // 120 Hz
    let buffers = [0x100, 0x101, 0x102, 0x103];

    // Seed first sightings
    for (i, &b) in buffers.iter().enumerate() {
        assert!(
            t.record(FrameRecord {
                ktime_ns: (i as u64) * frame_ns,
                buffer: b
            })
            .is_none()
        );
    }

    let mut total_yielded = 0;
    for i in 4u64..=48 {
        let buf = buffers[usize::try_from(i % 4).unwrap()];
        if let Some(ft) = t.record(FrameRecord {
            ktime_ns: i * frame_ns,
            buffer: buf,
        }) {
            total_yielded += 1;
            assert_eq!(ft, Duration::from_nanos(4 * frame_ns));
        }
    }
    assert!(
        total_yielded >= 5,
        "quad-buffering pipeline must maintain active buffer tracking"
    );
}

// Buffer recreation / surface resize: old buffers disappear, new buffer pointers appear.
#[test]
fn buffer_reallocation_adapts_to_new_handles() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 16_666_667;

    // Phase 1: running with buffers 0x10, 0x11
    for i in 1u64..=10 {
        let buf = if i % 2 == 0 { 0x10 } else { 0x11 };
        t.record(FrameRecord {
            ktime_ns: i * frame_ns,
            buffer: buf,
        });
    }

    // Phase 2: orientation change / surface resize -> buffers replaced with 0x20, 0x21
    let mut phase2_yielded = 0;
    for i in 11u64..=30 {
        let buf = if i % 2 == 0 { 0x20 } else { 0x21 };
        if let Some(ft) = t.record(FrameRecord {
            ktime_ns: i * frame_ns,
            buffer: buf,
        }) {
            phase2_yielded += 1;
            assert_eq!(ft, Duration::from_nanos(2 * frame_ns));
        }
    }
    assert!(
        phase2_yielded > 0,
        "must adapt to newly allocated buffers after surface resize"
    );
}

// Frame drop / stutter spike: a sudden delay (33ms instead of 8.33ms) must be captured accurately.
#[test]
fn frame_drop_spike_correctly_detected() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 8_333_333; // 120 Hz
    let buf = 0x55;

    // Warm up single buffer
    assert!(
        t.record(FrameRecord {
            ktime_ns: frame_ns,
            buffer: buf
        })
        .is_none()
    );
    for i in 2u64..=5 {
        assert_eq!(
            t.record(FrameRecord {
                ktime_ns: i * frame_ns,
                buffer: buf
            }),
            Some(Duration::from_nanos(frame_ns))
        );
    }

    // Sudden 3-frame drop spike: jumps from 5 * frame_ns to 9 * frame_ns (4x delay = ~33.3ms)
    let spike_ns = 9 * frame_ns;
    let expected_spike = Duration::from_nanos(4 * frame_ns);
    assert_eq!(
        t.record(FrameRecord {
            ktime_ns: spike_ns,
            buffer: buf
        }),
        Some(expected_spike),
        "frame spike must be surfaced accurately"
    );

    // Resumes smooth 120 Hz
    assert_eq!(
        t.record(FrameRecord {
            ktime_ns: spike_ns + frame_ns,
            buffer: buf
        }),
        Some(Duration::from_nanos(frame_ns))
    );
}

// Timestamp retrograde and zero-delta resiliency (jitter in kernel monotonic clock).
#[test]
fn timestamp_retrograde_and_zero_delta_gracefully_handled() {
    let mut t = BufferTimes::default();
    let buf = 0x77;

    assert!(
        t.record(FrameRecord {
            ktime_ns: 10_000,
            buffer: buf
        })
        .is_none()
    );
    assert_eq!(
        t.record(FrameRecord {
            ktime_ns: 20_000,
            buffer: buf
        }),
        Some(Duration::from_nanos(10_000))
    );

    // Duplicate timestamp (dt = 0) -> None
    assert!(
        t.record(FrameRecord {
            ktime_ns: 20_000,
            buffer: buf
        })
        .is_none()
    );

    // Retrograde timestamp (clock jitter or out of order) -> saturating_sub yields 0 -> None
    assert!(
        t.record(FrameRecord {
            ktime_ns: 15_000,
            buffer: buf
        })
        .is_none()
    );

    // Recovers smoothly on next monotonic advance
    assert_eq!(
        t.record(FrameRecord {
            ktime_ns: 35_000,
            buffer: buf
        }),
        Some(Duration::from_micros(20))
    );
}

// Variable refresh rate (VRR): switching dynamically between 60Hz and 120Hz.
#[test]
fn variable_refresh_rate_dynamically_tracked() {
    let mut t = BufferTimes::default();
    let buf = 0x88;
    let hz60_ns: u64 = 16_666_667;
    let hz120_ns: u64 = 8_333_333;

    let mut current_ns = 1_000_000;
    assert!(
        t.record(FrameRecord {
            ktime_ns: current_ns,
            buffer: buf
        })
        .is_none()
    );

    // 60 Hz phase (5 frames)
    for _ in 0..5 {
        current_ns += hz60_ns;
        assert_eq!(
            t.record(FrameRecord {
                ktime_ns: current_ns,
                buffer: buf
            }),
            Some(Duration::from_nanos(hz60_ns))
        );
    }

    // Switches to 120 Hz phase (5 frames)
    for _ in 0..5 {
        current_ns += hz120_ns;
        assert_eq!(
            t.record(FrameRecord {
                ktime_ns: current_ns,
                buffer: buf
            }),
            Some(Duration::from_nanos(hz120_ns))
        );
    }
}

// Heavy churn: thousands of frames do not cause memory to grow unbounded.
#[test]
fn heavy_churn_memory_bound() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 8_333_333;
    let buffers = [0x301, 0x302, 0x303];

    for i in 1u64..=10_000 {
        let buf = buffers[usize::try_from(i % 3).unwrap()];
        t.record(FrameRecord {
            ktime_ns: i * frame_ns,
            buffer: buf,
        });
    }

    // Verify per-buffer queue does not exceed PER_BUFFER_HISTORY cap
    for (_, history) in &t.per_buffer {
        assert!(
            history.durations.len() <= PER_BUFFER_HISTORY,
            "history queue must strictly obey PER_BUFFER_HISTORY cap"
        );
    }
}

// Long-running Android gaming / UI sessions recreate surfaces and swapchains
// continuously, producing thousands of distinct buffer pointers. Verify that
// `per_buffer` evicts stalest handles at `MAX_TRACKED_BUFFERS`, keeps
// tracking the active swapchain accurately, and never leaks memory.
#[test]
fn buffer_handle_churn_evicts_stale_entries_and_bounds_memory() {
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 8_333_333; // 120 Hz
    let mut ts = 1_000_000u64;

    // Simulate 5,000 unique buffer handles cycling through (e.g., hundreds of
    // Activity transitions / Vulkan swapchain recreations).
    for handle in 1u64..=5_000 {
        ts += frame_ns;
        let _ = t.record(FrameRecord {
            ktime_ns: ts,
            buffer: handle,
        });
        assert!(
            t.per_buffer.len() <= MAX_TRACKED_BUFFERS,
            "per_buffer grew to {}, exceeding cap {MAX_TRACKED_BUFFERS}",
            t.per_buffer.len()
        );
    }

    assert_eq!(t.per_buffer.len(), MAX_TRACKED_BUFFERS);

    // After churn settles onto a fresh 3-buffer swapchain, active tracking must
    // still recover cleanly and surface steady 120 Hz deltas.
    let active_handles = [0xA001_u64, 0xA002, 0xA003];
    let mut yielded = 0usize;
    for i in 0u64..30 {
        ts += frame_ns;
        let buf = active_handles[usize::try_from(i % 3).expect("modulo 3 fits usize")];
        if let Some(ft) = t.record(FrameRecord {
            ktime_ns: ts,
            buffer: buf,
        }) {
            yielded += 1;
            assert_eq!(ft, Duration::from_nanos(3 * frame_ns));
        }
    }
    assert!(
        yielded > 0,
        "tracker must recover and yield frametimes after heavy handle churn"
    );
    assert!(t.per_buffer.len() <= MAX_TRACKED_BUFFERS);
}

// Once `per_buffer` reaches `MAX_TRACKED_BUFFERS`, recycling evicted entries
// must reuse existing `VecDeque` buffers with zero additional heap allocations.
#[test]
fn buffer_handle_churn_recycles_allocations_after_cap() {
    alloc_count::mark_tracked();
    let mut t = BufferTimes::default();
    let frame_ns: u64 = 8_333_333;
    let mut ts = 1_000u64;

    // Warm up to the exact capacity cap (plus one extra cycle so HashMap
    // table buckets are already allocated for MAX_TRACKED_BUFFERS entries).
    for handle in 1u64..=(MAX_TRACKED_BUFFERS as u64 + 8) {
        ts += frame_ns;
        let _ = t.record(FrameRecord {
            ktime_ns: ts,
            buffer: handle,
        });
    }

    let before = alloc_count::current();
    for handle in 10_000u64..12_000 {
        ts += frame_ns;
        let _ = t.record(FrameRecord {
            ktime_ns: ts,
            buffer: handle,
        });
    }
    let after = alloc_count::current();

    assert_eq!(
        after - before,
        0,
        "evicting and recycling buffer histories performed {} unexpected heap allocations",
        after - before
    );
    assert_eq!(t.per_buffer.len(), MAX_TRACKED_BUFFERS);
}
