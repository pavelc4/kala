//! Verification of verbose logging emission across `tracing` and `log`
//! backends, plus `KernelStats` / introspection API unit tests.

use crate::{FrameProbe, KernelStats};

#[test]
fn kernel_stats_anomaly_detection_and_unattached_queries() {
    let clean = KernelStats {
        submitted: 1000,
        ring_drops: 0,
        arg_read_fails: 0,
    };
    assert!(!clean.has_anomalies());
    assert!(!KernelStats::default().has_anomalies());

    let dropped = KernelStats {
        submitted: 1000,
        ring_drops: 1,
        arg_read_fails: 0,
    };
    assert!(dropped.has_anomalies());

    let arg_fail = KernelStats {
        submitted: 0,
        ring_drops: 0,
        arg_read_fails: 2,
    };
    assert!(arg_fail.has_anomalies());

    let probe = FrameProbe::new().expect("FrameProbe::new should succeed");
    assert_eq!(probe.attached_symbol(1234), None);
    assert_eq!(
        probe
            .kernel_stats(1234)
            .expect("unattached kernel_stats must not error"),
        None
    );
}

#[cfg(any(feature = "tracing", feature = "log"))]
fn build_diagnostic_elf() -> Vec<u8> {
    use object::{
        Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope,
        write::{Object as WriteObject, StandardSection, Symbol, SymbolSection},
    };

    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::Aarch64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    let code = [0x1f_u8, 0x20, 0x03, 0xd5].repeat(32);
    obj.append_section_data(text, &code, 4);

    let symbols = [
        (
            "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi",
            16u64,
        ),
        (
            "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferi.part.0",
            32u64,
        ),
        (
            "_ZN7android7Surface22DEPRECATED_queueBufferEP19ANativeWindowBufferi",
            48u64,
        ),
        (
            "_ZN7android7Surface12queueBuffersEP19ANativeWindowBufferi",
            64u64,
        ),
    ];

    for (name, offset) in symbols {
        obj.add_symbol(Symbol {
            name: name.as_bytes().to_vec(),
            value: offset,
            size: 4,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
    }
    obj.write().expect("synthetic ELF build must succeed")
}

#[cfg(any(feature = "tracing", feature = "log"))]
fn exercise_verbose_paths() {
    use std::{path::Path, time::Duration};

    use crate::{
        resolver::{discover_symbols_in_elf, resolve_candidates_for_path},
        tracker::{BufferTimes, MAX_TRACKED_BUFFERS, PER_BUFFER_HISTORY},
        wire::FrameRecord,
    };

    // Probe lifecycle + invalid input + empty fast-return.
    let mut probe = FrameProbe::new().expect("FrameProbe::new");
    let _ = probe.attach(0);
    let _ = probe.detach(999_999);
    let _ = probe.recv_with_deadline(Duration::from_millis(1));
    let _ = probe.recv_with_stats(Duration::from_millis(1));

    // Resolver fallback + synthetic ELF match/rejection diagnostics.
    let _ = resolve_candidates_for_path(Path::new("/nonexistent/kala_test_libgui.so"));
    let elf = build_diagnostic_elf();
    let dynamic = discover_symbols_in_elf(&elf).expect("synthetic ELF must parse");
    assert_eq!(dynamic.len(), 1);

    // Tracker full lifecycle: insert, duplicate ts, yield, non-active suppression,
    // sliding-window rollover, and stalest buffer eviction.
    let mut times = BufferTimes::with_pid(4242);
    let _ = times.record(FrameRecord {
        ktime_ns: 1_000,
        buffer: 0xA,
    });
    // Non-advancing timestamp on buffer 0xA.
    let _ = times.record(FrameRecord {
        ktime_ns: 1_000,
        buffer: 0xA,
    });
    // Yield on active buffer 0xA.
    let _ = times.record(FrameRecord {
        ktime_ns: 17_666_667,
        buffer: 0xA,
    });
    // Second buffer 0xB trails in history length -> suppressed.
    let _ = times.record(FrameRecord {
        ktime_ns: 2_000,
        buffer: 0xB,
    });
    let _ = times.record(FrameRecord {
        ktime_ns: 25_000_000,
        buffer: 0xB,
    });
    // Fill buffer 0xA past PER_BUFFER_HISTORY to trigger sliding-window rollover.
    let mut t = 34_000_000u64;
    for _ in 0..=PER_BUFFER_HISTORY {
        let _ = times.record(FrameRecord {
            ktime_ns: t,
            buffer: 0xA,
        });
        t += 16_666_667;
    }
    // Insert beyond MAX_TRACKED_BUFFERS to trigger stalest-buffer eviction.
    for i in 0..=(MAX_TRACKED_BUFFERS + 1) {
        let _ = times.record(FrameRecord {
            ktime_ns: t + (i as u64) * 1_000_000,
            buffer: 0x1000 + i as u64,
        });
    }
}

#[cfg(feature = "tracing")]
mod tracing_capture {
    use std::{
        cell::Cell,
        fmt::Write as _,
        sync::{Arc, Mutex, OnceLock},
    };

    use tracing::{
        Event, Id, Level, Metadata, Subscriber,
        field::{Field, Visit},
        span::{Attributes, Record},
        subscriber::Interest,
    };

    use super::exercise_verbose_paths;

    // Gate capture to only the logging test thread so parallel zero-alloc tests
    // on other threads return `enabled() == false` with zero allocations, while
    // avoiding `with_default` races against `NoSubscriber`'s global interest cache.
    thread_local! {
        static CAPTURE_ON_THIS_THREAD: Cell<bool> = const { Cell::new(false) };
    }

    #[derive(Clone, Debug)]
    struct CapturedEvent {
        level: Level,
        target: String,
        message: String,
    }

    struct CaptureVisitor(String);

    impl Visit for CaptureVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                let _ = write!(self.0, "{value:?}");
            } else {
                let _ = write!(self.0, " {}={value:?}", field.name());
            }
        }

        fn record_str(&mut self, field: &Field, value: &str) {
            if field.name() == "message" {
                self.0.push_str(value);
            } else {
                let _ = write!(self.0, " {}={value}", field.name());
            }
        }
    }

    struct CaptureSubscriber {
        events: Arc<Mutex<Vec<CapturedEvent>>>,
    }

    impl Subscriber for CaptureSubscriber {
        fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
            Interest::sometimes()
        }

        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            CAPTURE_ON_THIS_THREAD.try_with(Cell::get).unwrap_or(false)
        }

        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            if !self.enabled(event.metadata()) {
                return;
            }
            let mut visitor = CaptureVisitor(String::new());
            event.record(&mut visitor);
            let meta = event.metadata();
            self.events
                .lock()
                .expect("capture mutex")
                .push(CapturedEvent {
                    level: *meta.level(),
                    target: meta.target().to_owned(),
                    message: visitor.0,
                });
        }

        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

    static EVENTS: OnceLock<Arc<Mutex<Vec<CapturedEvent>>>> = OnceLock::new();

    #[test]
    fn tracing_emits_verbose_events_across_all_modules() {
        let events = Arc::clone(EVENTS.get_or_init(|| {
            let events = Arc::new(Mutex::new(Vec::new()));
            let _ = tracing::subscriber::set_global_default(CaptureSubscriber {
                events: Arc::clone(&events),
            });
            events
        }));

        CAPTURE_ON_THIS_THREAD.with(|flag| flag.set(true));
        exercise_verbose_paths();
        CAPTURE_ON_THIS_THREAD.with(|flag| flag.set(false));

        let recorded = events.lock().expect("capture mutex");
        let has = |level: Level, target: &str, needle: &str| {
            recorded
                .iter()
                .any(|e| e.level == level && e.target == target && e.message.contains(needle))
        };

        // FrameProbe events.
        assert!(has(
            Level::DEBUG,
            "kala_ebpf::probe",
            "initialized FrameProbe"
        ));
        assert!(has(
            Level::WARN,
            "kala_ebpf::probe",
            "attach rejected invalid pid=0"
        ));
        assert!(has(
            Level::DEBUG,
            "kala_ebpf::probe",
            "detach called for unattached pid=999999"
        ));
        assert!(has(
            Level::TRACE,
            "kala_ebpf::probe",
            "recv_with_deadline returning None immediately"
        ));

        // Resolver events (fallback + synthetic ELF + rejection reasons).
        assert!(has(
            Level::WARN,
            "kala_ebpf::resolver",
            "using hardcoded fallback table"
        ));
        assert!(has(Level::INFO, "kala_ebpf::resolver", "resolved"));
        assert!(has(
            Level::DEBUG,
            "kala_ebpf::resolver",
            "matched candidate:"
        ));
        assert!(has(
            Level::TRACE,
            "kala_ebpf::resolver",
            "reason=compiler_clone_suffix"
        ));
        assert!(has(
            Level::TRACE,
            "kala_ebpf::resolver",
            "reason=deprecated_method"
        ));
        assert!(has(
            Level::TRACE,
            "kala_ebpf::resolver",
            "reason=non_queue_buffer_method"
        ));

        // Tracker events (all with pid=4242).
        assert!(has(
            Level::DEBUG,
            "kala_ebpf::tracker",
            "pid=4242 tracking new buffer"
        ));
        assert!(has(
            Level::TRACE,
            "kala_ebpf::tracker",
            "pid=4242 ignoring non-advancing timestamp"
        ));
        assert!(has(
            Level::TRACE,
            "kala_ebpf::tracker",
            "pid=4242 buffer 0xa yielded frametime_ns="
        ));
        assert!(has(
            Level::TRACE,
            "kala_ebpf::tracker",
            "pid=4242 buffer 0xb dt_ns="
        ));
        assert!(has(
            Level::TRACE,
            "kala_ebpf::tracker",
            "history window rolled over"
        ));
        assert!(has(
            Level::DEBUG,
            "kala_ebpf::tracker",
            "pid=4242 evicted stalest buffer"
        ));
    }
}

#[cfg(all(feature = "log", not(feature = "tracing")))]
mod log_capture {
    use std::{
        cell::Cell,
        sync::{Mutex, OnceLock},
    };

    use log::{Level, LevelFilter, Log, Metadata, Record};

    use super::exercise_verbose_paths;

    // Gate capture to only the test thread so parallel zero-alloc tests on
    // other threads never pay formatting or allocation costs.
    thread_local! {
        static CAPTURE_ON_THIS_THREAD: Cell<bool> = const { Cell::new(false) };
    }

    struct CaptureLogger {
        records: Mutex<Vec<(Level, String, String)>>,
    }

    impl Log for CaptureLogger {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            CAPTURE_ON_THIS_THREAD.try_with(Cell::get).unwrap_or(false)
        }

        fn log(&self, record: &Record<'_>) {
            if !self.enabled(record.metadata()) {
                return;
            }
            self.records.lock().expect("log capture mutex").push((
                record.level(),
                record.target().to_owned(),
                record.args().to_string(),
            ));
        }

        fn flush(&self) {}
    }

    static LOGGER: OnceLock<CaptureLogger> = OnceLock::new();

    #[test]
    fn log_facade_emits_verbose_events_across_all_modules() {
        let logger = LOGGER.get_or_init(|| CaptureLogger {
            records: Mutex::new(Vec::new()),
        });
        let _ = log::set_logger(logger);
        log::set_max_level(LevelFilter::Trace);

        CAPTURE_ON_THIS_THREAD.with(|flag| flag.set(true));
        exercise_verbose_paths();
        CAPTURE_ON_THIS_THREAD.with(|flag| flag.set(false));

        let recorded = logger.records.lock().expect("log capture mutex");
        let has = |level: Level, target: &str, needle: &str| {
            recorded
                .iter()
                .any(|(lvl, tgt, msg)| *lvl == level && tgt == target && msg.contains(needle))
        };

        assert!(has(
            Level::Warn,
            "kala_ebpf::probe",
            "attach rejected invalid pid=0"
        ));
        assert!(has(
            Level::Trace,
            "kala_ebpf::resolver",
            "reason=compiler_clone_suffix"
        ));
        assert!(has(
            Level::Debug,
            "kala_ebpf::tracker",
            "pid=4242 evicted stalest buffer"
        ));
    }
}
