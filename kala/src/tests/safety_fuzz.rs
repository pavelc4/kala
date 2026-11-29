//! Panic-freedom fuzzing, wire-format alignment safety, and embedded eBPF
//! object integrity checks.

use std::path::PathBuf;

use object::{Architecture, Object, ObjectSection, ObjectSymbol};

use crate::{
    resolver::{
        FALLBACK_QUEUE_BUFFER_SYMBOLS, ResolutionSource, classify_symbol, discover_symbols_in_elf,
        parse_android_surface_method, resolve_candidates_from_bytes,
    },
    wire::FrameRecord,
};

/// Deterministic xorshift64 PRNG so fuzz tests are fast and 100% reproducible.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

#[test]
fn fuzz_resolver_arbitrary_and_corrupt_elf_never_panics() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_BABE);

    // 1. Empty, tiny, and random non-ELF byte slices.
    let mut buf = vec![0u8; 512];
    for len in [0usize, 1, 4, 16, 63, 64, 128, 512] {
        rng.fill_bytes(&mut buf[..len]);
        let _ = discover_symbols_in_elf(&buf[..len]);
        let candidates = resolve_candidates_from_bytes(&buf[..len]);
        assert_eq!(candidates.len(), FALLBACK_QUEUE_BUFFER_SYMBOLS.len());
        assert_eq!(candidates[0].source(), ResolutionSource::Fallback);
    }

    // 2. 150 ELF-magic-prefixed mutated payloads (simulating truncated,
    //    sparse-zeroed, or vendor-corrupted system shared objects).
    for iter in 0..150 {
        let len = 64 + (iter * 17) % 1024;
        let mut mutated = vec![0u8; len];
        rng.fill_bytes(&mut mutated);
        // Inject valid ELF64 little-endian magic header to exercise deep parser paths.
        mutated[0..4].copy_from_slice(b"\x7fELF");
        mutated[4] = 2; // ELFCLASS64
        mutated[5] = 1; // ELFDATA2LSB
        mutated[6] = 1; // EV_CURRENT

        let _ = discover_symbols_in_elf(&mutated);
        let candidates = resolve_candidates_from_bytes(&mutated);
        assert!(candidates.len() >= FALLBACK_QUEUE_BUFFER_SYMBOLS.len());
    }
}

#[test]
fn fuzz_itanium_parser_extreme_and_multibyte_inputs_never_panic() {
    let adversarial = [
        "",
        "_Z",
        "_ZN",
        "_ZNK",
        "_ZNE",
        "_ZN0E",
        "_ZN0000000000000000000000000000000000000E",
        "_ZN9999999999999999999999999999999999999androidE",
        "_ZN18446744073709551615androidE",
        "_ZN7android7Surface11queueBufferB99999999999999E",
        "_ZN7android7Surface11queueBufferB0E",
        "_ZN7android7Surface11queueBufferBE",
        "_ZN1a1b1c1d1e1f1g1h1i1jE",
        // Multibyte UTF-8 where declared byte length splits inside a multi-byte char.
        "_ZN7android7Surface2\u{1F980}E",
        "_ZN7android7Surface3\u{4E2D}\u{6587}E",
        "_ZN3\u{00E9}xE",
    ];

    for sym in adversarial {
        let _ = parse_android_surface_method(sym);
        assert_eq!(
            classify_symbol(sym),
            None,
            "adversarial input must be safely rejected: {sym:?}"
        );
    }
}

#[test]
fn wire_frame_record_unaligned_and_extreme_values_round_trip() {
    let cases = [
        FrameRecord {
            ktime_ns: 0,
            buffer: 0,
        },
        FrameRecord {
            ktime_ns: u64::MAX,
            buffer: u64::MAX,
        },
        FrameRecord {
            ktime_ns: 0x0123_4567_89AB_CDEF,
            buffer: 0xFEDC_BA98_7654_3210,
        },
    ];

    let record_size = size_of::<FrameRecord>();
    let mut backing = vec![0xAAu8; record_size + 16];

    for expected in cases {
        let mut raw = [0u8; 16];
        raw[..8].copy_from_slice(&expected.ktime_ns.to_ne_bytes());
        raw[8..16].copy_from_slice(&expected.buffer.to_ne_bytes());

        // Test every byte alignment offset 0..16 to verify `read_unaligned` safety.
        for offset in 0..16 {
            backing[offset..offset + record_size].copy_from_slice(&raw);
            // SAFETY: slice length is exactly `size_of::<FrameRecord>()`.
            let decoded =
                unsafe { FrameRecord::from_ring_slice(&backing[offset..offset + record_size]) };
            assert_eq!(decoded.ktime_ns, expected.ktime_ns);
            assert_eq!(decoded.buffer, expected.buffer);
        }
    }
}

#[test]
fn embedded_bpf_object_is_valid_and_panic_free() {
    let asset_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/kala-ebpf.bpf.o");
    let bytes = std::fs::read(&asset_path).unwrap_or_else(|e| {
        panic!(
            "embedded BPF asset missing at {}: {e}",
            asset_path.display()
        )
    });
    let file = object::File::parse(bytes.as_slice()).expect("BPF asset must be a valid ELF object");

    assert_eq!(
        file.architecture(),
        Architecture::Bpf,
        "embedded object must target BPF architecture"
    );

    let has_uprobe_section = file
        .sections()
        .any(|s| s.name().is_ok_and(|name| name.starts_with("uprobe")));
    assert!(
        has_uprobe_section,
        "BPF object must contain a `uprobe` ELF section"
    );

    let symbol_names: Vec<&str> = file.symbols().filter_map(|s| s.name().ok()).collect();
    assert!(
        symbol_names.contains(&"kala_frame_probe"),
        "BPF object must export `kala_frame_probe`"
    );
    assert!(
        symbol_names.contains(&"RING_BUF"),
        "BPF object must define `RING_BUF` map"
    );
    assert!(
        symbol_names.contains(&"PROBE_STATS"),
        "BPF object must define `PROBE_STATS` map"
    );

    // Ensure LLVM eliminated every panic/abort path so the kernel BPF verifier
    // never encounters an unbounded back-edge from `#[panic_handler]`.
    for name in &symbol_names {
        let lower = name.to_ascii_lowercase();
        assert!(
            !lower.contains("panic") && !lower.contains("begin_unwind"),
            "unexpected panic symbol in compiled BPF object: {name}"
        );
    }
}
