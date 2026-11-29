//! Concurrency, deadline-enforcement, and deadlock-freedom tests.
//!
//! Models how downstream Android daemons (such as `auriya`'s `EbpfFrameStream`
//! worker) drive [`FrameProbe`] and [`crate::resolver`], ensuring no operation
//! can hang indefinitely, deadlock on lazy initialization, or panic on invalid
//! lifecycle calls.

use std::{
    sync::{Arc, Barrier, mpsc},
    thread,
    time::{Duration, Instant},
};

use crate::{
    FrameProbe, ProbeError, remaining_timeout,
    resolver::{
        FALLBACK_QUEUE_BUFFER_SYMBOLS, ResolutionSource, default_candidates,
        resolve_candidates_from_bytes,
    },
};

#[test]
fn frame_probe_empty_returns_immediately_without_blocking() {
    let mut probe = FrameProbe::new().expect("mio poller creation should succeed");
    assert_eq!(probe.attached(), 0);

    // Requesting a long 5s timeout with zero attached targets must return
    // immediately instead of sleeping in epoll_wait.
    let start = Instant::now();
    assert!(probe.recv_with_deadline(Duration::from_secs(5)).is_none());
    assert!(probe.recv_with_stats(Duration::from_secs(5)).is_none());
    assert!(probe.pump_now().is_none());

    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "empty FrameProbe blocked for {elapsed:?} instead of returning immediately"
    );
}

#[test]
fn remaining_timeout_enforces_strict_deadline_and_single_zero_poll() {
    // Zero timeout allows exactly one non-blocking poll, then terminates.
    let now = Instant::now();
    assert_eq!(
        remaining_timeout(Some(now), Duration::ZERO, false),
        Some(Duration::ZERO)
    );
    assert_eq!(remaining_timeout(Some(now), Duration::ZERO, true), None);

    // An already-expired deadline must terminate immediately.
    let past = Instant::now()
        .checked_sub(Duration::from_millis(10))
        .unwrap_or_else(Instant::now);
    assert_eq!(
        remaining_timeout(Some(past), Duration::from_millis(50), true),
        None
    );

    // An active future deadline returns a strictly bounded remaining duration.
    let future = Instant::now() + Duration::from_millis(100);
    let rem = remaining_timeout(Some(future), Duration::from_millis(100), false)
        .expect("future deadline must yield remaining duration");
    assert!(rem <= Duration::from_millis(100));

    // Duration::MAX overflow (`deadline == None`) allows one poll, then exits.
    assert_eq!(
        remaining_timeout(None, Duration::MAX, false),
        Some(Duration::MAX)
    );
    assert_eq!(remaining_timeout(None, Duration::MAX, true), None);
}

#[test]
fn frame_probe_invalid_pid_and_detach_never_panic_or_hang() {
    let mut probe = FrameProbe::new().expect("FrameProbe::new should succeed");

    for invalid_pid in [0, -1, -42, i32::MIN] {
        let err = probe
            .attach(invalid_pid)
            .expect_err("non-positive PID must be rejected");
        assert!(matches!(err, ProbeError::InvalidPid(p) if p == invalid_pid));
        assert!(!probe.detach(invalid_pid).expect("detach must not fail"));
    }

    // Detaching a positive PID that was never attached is a safe no-op.
    assert!(!probe.detach(999_999).expect("detach must not fail"));
    assert_eq!(probe.attached(), 0);
}

#[test]
fn concurrent_resolver_init_no_deadlock_or_race() {
    const THREADS: usize = 8;
    const ITERS: usize = 64;

    let barrier = Arc::new(Barrier::new(THREADS));
    let (done_tx, done_rx) = mpsc::channel();

    for _ in 0..THREADS {
        let barrier = Arc::clone(&barrier);
        let done_tx = done_tx.clone();
        thread::spawn(move || {
            barrier.wait();
            for _ in 0..ITERS {
                let cached = default_candidates();
                assert!(cached.len() >= FALLBACK_QUEUE_BUFFER_SYMBOLS.len());

                let fallback = resolve_candidates_from_bytes(b"corrupt");
                assert_eq!(fallback.len(), FALLBACK_QUEUE_BUFFER_SYMBOLS.len());
                assert_eq!(fallback[0].source(), ResolutionSource::Fallback);
            }
            let _ = done_tx.send(());
        });
    }
    drop(done_tx);

    // Every worker must finish well within a tight 2s watchdog budget.
    let deadline = Instant::now() + Duration::from_secs(2);
    for idx in 0..THREADS {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .expect("concurrent resolver workers exceeded 2s deadlock watchdog");
        done_rx
            .recv_timeout(remaining)
            .unwrap_or_else(|e| panic!("worker {idx} hung or panicked: {e}"));
    }
}

#[test]
fn daemon_worker_loop_handles_rapid_commands_within_timeout() {
    enum Cmd {
        Attach(i32, mpsc::Sender<bool>),
        Detach(i32, mpsc::Sender<bool>),
        Stop,
    }

    let mut probe = FrameProbe::new().expect("FrameProbe::new should succeed");
    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>();

    let worker = thread::spawn(move || {
        loop {
            while let Ok(cmd) = cmd_rx.try_recv() {
                match cmd {
                    Cmd::Attach(pid, reply) => {
                        let _ = reply.send(probe.attach(pid).is_ok());
                    }
                    Cmd::Detach(pid, reply) => {
                        let _ = reply.send(probe.detach(pid).unwrap_or(false));
                    }
                    Cmd::Stop => return,
                }
            }
            // Mirrors `auriya`'s poll loop; with no attached targets this must
            // never stall command delivery.
            let _ = probe.recv_with_deadline(Duration::from_millis(50));
            match cmd_rx.recv_timeout(Duration::from_millis(5)) {
                Ok(Cmd::Attach(pid, reply)) => {
                    let _ = reply.send(probe.attach(pid).is_ok());
                }
                Ok(Cmd::Detach(pid, reply)) => {
                    let _ = reply.send(probe.detach(pid).unwrap_or(false));
                }
                Ok(Cmd::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    });

    // Fire rapid Attach/Detach commands and verify every reply beats a 250ms budget.
    for pid in [-10, 0, -1, 0, -99] {
        let (tx, rx) = mpsc::channel();
        cmd_tx.send(Cmd::Attach(pid, tx)).expect("send attach");
        let attached = rx
            .recv_timeout(Duration::from_millis(250))
            .expect("attach command timed out");
        assert!(!attached);

        let (tx, rx) = mpsc::channel();
        cmd_tx.send(Cmd::Detach(pid, tx)).expect("send detach");
        let detached = rx
            .recv_timeout(Duration::from_millis(250))
            .expect("detach command timed out");
        assert!(!detached);
    }

    cmd_tx.send(Cmd::Stop).expect("send stop");
    worker.join().expect("worker thread must exit cleanly");
}
