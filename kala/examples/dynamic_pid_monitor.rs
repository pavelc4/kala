//! Attach and detach Kala probes as process lifecycle events arrive.
//!
//! The example reads lifecycle events from stdin so it works without a
//! Binder dependency. An Android `IProcessObserver` adapter can send the same
//! events through the channel; see the repository README for integration notes.
//!
//! ```text
//! cargo build --release --example dynamic_pid_monitor --target aarch64-linux-android
//! adb push target/aarch64-linux-android/release/examples/dynamic_pid_monitor /data/local/tmp/
//! adb shell su -c /data/local/tmp/dynamic_pid_monitor
//! ```
//!
//! Enter `foreground <pid>`, `background <pid>`, or `died <pid>` on stdin.

use std::{
    collections::HashSet,
    io::{self, BufRead},
    process,
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, Instant},
};

use kala_ebpf::{FrameProbe, Pid, check_support};

#[derive(Clone, Copy, Debug)]
enum ProcessEvent {
    ForegroundChanged { pid: Pid, foreground: bool },
    Died { pid: Pid },
}

fn parse_event(line: &str) -> Option<ProcessEvent> {
    let mut fields = line.split_whitespace();
    let kind = fields.next()?;
    let pid = fields.next()?.parse::<Pid>().ok()?;
    if pid <= 0 || fields.next().is_some() {
        return None;
    }
    match kind {
        "foreground" => Some(ProcessEvent::ForegroundChanged {
            pid,
            foreground: true,
        }),
        "background" => Some(ProcessEvent::ForegroundChanged {
            pid,
            foreground: false,
        }),
        "died" => Some(ProcessEvent::Died { pid }),
        _ => None,
    }
}

fn start_stdin_event_source(sender: SyncSender<ProcessEvent>) {
    thread::Builder::new()
        .name("kala-process-events".into())
        .spawn(move || {
            for line in io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                match parse_event(&line) {
                    Some(event) => match sender.try_send(event) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(_)) => {
                            eprintln!("process event queue full; dropped lifecycle event");
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    },
                    None => eprintln!("ignored invalid event: {line}"),
                }
            }
        })
        .unwrap_or_else(|error| {
            eprintln!("failed to start process event source: {error}");
            process::exit(1);
        });
}

fn apply_event(probe: &mut FrameProbe, tracked: &mut HashSet<Pid>, event: ProcessEvent) {
    match event {
        ProcessEvent::ForegroundChanged {
            pid,
            foreground: true,
        } => match probe.attach(pid) {
            Ok(()) => {
                tracked.insert(pid);
                println!("attached pid={pid} symbol={:?}", probe.attached_symbol(pid));
            }
            Err(error) => eprintln!("attach pid={pid} failed: {error}"),
        },
        ProcessEvent::ForegroundChanged {
            pid,
            foreground: false,
        }
        | ProcessEvent::Died { pid } => match probe.detach(pid) {
            Ok(true) => {
                tracked.remove(&pid);
                println!("detached pid={pid}");
            }
            Ok(false) => {
                tracked.remove(&pid);
            }
            Err(error) => eprintln!("detach pid={pid} failed: {error}"),
        },
    }
}

fn main() {
    let support = check_support();
    if !support.is_supported() {
        eprintln!("eBPF/uprobe preflight failed: {support:#?}");
        process::exit(1);
    }

    let mut probe = match FrameProbe::new() {
        Ok(probe) => probe,
        Err(error) => {
            eprintln!("FrameProbe::new failed: {error}");
            process::exit(1);
        }
    };
    let (event_tx, event_rx) = mpsc::sync_channel(128);
    start_stdin_event_source(event_tx);
    monitor_events(&mut probe, &event_rx);
}

fn monitor_events(probe: &mut FrameProbe, events: &Receiver<ProcessEvent>) {
    let mut tracked = HashSet::new();
    let mut next_liveness_check = Instant::now();

    loop {
        loop {
            match events.try_recv() {
                Ok(event) => apply_event(probe, &mut tracked, event),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    probe.detach_all();
                    return;
                }
            }
        }

        if Instant::now() >= next_liveness_check {
            for pid in probe.prune_dead_pids() {
                tracked.remove(&pid);
                println!("pruned exited pid={pid}");
            }
            next_liveness_check = Instant::now() + Duration::from_millis(500);
        }

        if tracked.is_empty() {
            match events.recv_timeout(Duration::from_millis(100)) {
                Ok(event) => apply_event(probe, &mut tracked, event),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            continue;
        }

        if let Some(event) = probe.recv_with_stats(Duration::from_millis(50)) {
            println!(
                "pid={} interval={:.2}ms records={} pump={}us",
                event.pid,
                event.frametime.as_secs_f64() * 1e3,
                event.ring_records,
                event.pump_latency_ns / 1_000,
            );
        }
    }
}
