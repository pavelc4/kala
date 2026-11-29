//! Unit tests for the dynamic ELF symbol resolver in `resolver.rs`.

use std::{collections::HashSet, path::Path};

use object::{
    Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope,
    write::{Object as WriteObject, StandardSection, Symbol, SymbolSection},
};

use crate::resolver::{
    FALLBACK_QUEUE_BUFFER_SYMBOLS, ResolutionSource, ResolvedSymbol, SymbolTier, classify_symbol,
    discover_symbols_in_elf, discover_symbols_in_path, parse_android_surface_method,
    resolve_candidates_for_path, resolve_candidates_from_bytes,
};

#[test]
fn classifies_hook_queue_buffer_as_highest_tier() {
    let sym = "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi";
    let result = classify_symbol(sym);
    assert_eq!(result, Some((SymbolTier::HookQueueBuffer, 0)));
}

#[test]
fn classifies_legacy_and_modern_queue_buffer_overloads() {
    let legacy = "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferi";
    let a15_out =
        "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferiPNS_24SurfaceQueueBufferOutputE";
    let a16_rval = "_ZN7android7Surface11queueBufferEONS_2spINS_13GraphicBufferEEEiPNS_24SurfaceQueueBufferOutputE";
    let a17_fence = "_ZN7android7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS1_INS_5FenceEEEPNS_24SurfaceQueueBufferOutputE";
    let a17_input = "_ZN7android7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS_23SurfaceQueueBufferInputEPNS_24SurfaceQueueBufferOutputE";
    let a17_impl = "_ZN7android7Surface15queueBufferImplERKNS_2spINS_13GraphicBufferEEERKNS1_INS_5FenceEEEPKNS_23SurfaceQueueBufferInputEPNS_24SurfaceQueueBufferOutputE";
    let internal =
        "_ZN7android7Surface19queueBufferInternalEP13ANativeWindowP19ANativeWindowBufferi";

    assert_eq!(
        classify_symbol(legacy),
        Some((SymbolTier::QueueBufferRaw, 0))
    );
    assert_eq!(
        classify_symbol(a15_out),
        Some((SymbolTier::QueueBufferRaw, 0))
    );
    assert_eq!(
        classify_symbol(a17_fence),
        Some((SymbolTier::QueueBufferGraphicBuffer, 0))
    );
    assert_eq!(
        classify_symbol(a16_rval),
        Some((SymbolTier::QueueBufferGraphicBuffer, 1))
    );
    assert_eq!(
        classify_symbol(a17_input),
        Some((SymbolTier::QueueBufferGraphicBuffer, 2))
    );
    assert_eq!(
        classify_symbol(a17_impl),
        Some((SymbolTier::QueueBufferImpl, 0))
    );
    assert_eq!(
        classify_symbol(internal),
        Some((SymbolTier::QueueBufferInternal, 0))
    );
}

#[test]
fn accepts_nested_namespace_and_future_overload() {
    let nested =
        "_ZN7android3gui7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS_14FutureV18InputE";
    assert_eq!(
        classify_symbol(nested),
        Some((SymbolTier::QueueBufferGraphicBuffer, 2))
    );
}

#[test]
fn rejects_unrelated_deprecated_batch_and_clone_symbols() {
    let rejected = [
        "_ZN7android7Surface27hook_queueBuffer_DEPRECATEDEP13ANativeWindowP19ANativeWindowBuffer",
        "_ZN7android7Surface12queueBuffersERKNSt3__16vectorINS0_17BatchQueuedBufferENS1_9allocatorIS3_EEEE",
        "_ZN7android7Surface13dequeueBufferEPP19ANativeWindowBufferPi",
        "_ZN7android7Surface20onBufferQueuedLockedEiRKNS_2spINS_5FenceEEERKNS_22IGraphicBufferProducer17QueueBufferOutputE",
        "_ZN7android7Surface25getQueueBufferInputLockedEP19ANativeWindowBufferilPNS_22IGraphicBufferProducer16QueueBufferInputE",
        "_ZN7android7Surface33attachAndQueueBufferWithDataspaceEPS0_RKNS_2spINS_13GraphicBufferEEENS_8hardware8graphics6common4V1_29DataspaceE",
        "_ZN7android19BufferQueueProducer11queueBufferEiRKNS_22IGraphicBufferProducer16QueueBufferInputEPNS1_17QueueBufferOutputE",
        "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi.isra.0",
        "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferi.part.42",
    ];

    for sym in rejected {
        assert_eq!(
            classify_symbol(sym),
            None,
            "symbol should have been rejected: {sym}"
        );
    }
}

#[test]
fn corrupt_or_missing_elf_falls_back_to_hardcoded_defaults() {
    // Arrange
    let invalid_bytes = b"not an elf binary";

    // Act
    let candidates = resolve_candidates_from_bytes(invalid_bytes);

    // Assert
    assert_eq!(candidates.len(), FALLBACK_QUEUE_BUFFER_SYMBOLS.len());
    assert!(
        candidates
            .iter()
            .all(|c| c.source() == ResolutionSource::Fallback && c.address().is_none())
    );
    assert_eq!(candidates[0].name(), FALLBACK_QUEUE_BUFFER_SYMBOLS[0]);
}

#[test]
fn missing_file_path_falls_back_cleanly() {
    let missing = Path::new("/nonexistent/path/to/libgui.so");
    assert!(discover_symbols_in_path(missing).is_err());

    let candidates = resolve_candidates_for_path(missing);
    assert_eq!(candidates.len(), FALLBACK_QUEUE_BUFFER_SYMBOLS.len());
    assert_eq!(candidates[0].source(), ResolutionSource::Fallback);
}

#[test]
fn abi_tag_skipping_handles_tagged_identifiers() {
    let tagged = "_ZN7android7Surface11queueBufferB5v1800ERKNS_2spINS_13GraphicBufferEEEi";
    assert_eq!(
        parse_android_surface_method(tagged),
        Some(("queueBuffer", "RKNS_2spINS_13GraphicBufferEEEi"))
    );
}

#[test]
fn rejects_unrelated_android_subnamespace_surface() {
    let hardware_surface = "_ZN7android8hardware7Surface11queueBufferEP19ANativeWindowBufferi";
    assert_eq!(classify_symbol(hardware_surface), None);
}

fn build_synthetic_elf(symbols: &[&str]) -> Vec<u8> {
    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::Aarch64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    // Reserve non-zero offset so every defined function symbol has address != 0.
    obj.append_section_data(text, &[0x1f, 0x20, 0x03, 0xd5], 4);

    for name in symbols {
        let offset = obj.append_section_data(text, &[0xc0, 0x03, 0x5f, 0xd6], 4);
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

    obj.write()
        .expect("synthetic ELF serialization must succeed")
}

#[test]
fn discovers_and_ranks_symbols_from_synthetic_elf() {
    // Arrange
    let hook = "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi";
    let future_a18 = "_ZN7android7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS_19Android18FrameTokenE";
    let internal =
        "_ZN7android7Surface19queueBufferInternalEP13ANativeWindowP19ANativeWindowBufferi";
    let elf = build_synthetic_elf(&[
        "_ZN7android7Surface27hook_queueBuffer_DEPRECATEDEP13ANativeWindowP19ANativeWindowBuffer",
        "_ZN7android7Surface12queueBuffersERKNSt3__16vectorINS0_17BatchQueuedBufferENS1_9allocatorIS3_EEEE",
        "_ZN7android19BufferQueueProducer11queueBufferEiRKNS_22IGraphicBufferProducer16QueueBufferInputEPNS1_17QueueBufferOutputE",
        internal,
        future_a18,
        hook,
    ]);

    // Act
    let dynamic = discover_symbols_in_elf(&elf).expect("synthetic ELF should parse");
    let with_fallback = resolve_candidates_from_bytes(&elf);

    // Assert
    let dynamic_names: Vec<&str> = dynamic.iter().map(ResolvedSymbol::name).collect();
    assert_eq!(dynamic_names, vec![hook, future_a18, internal]);
    assert!(dynamic.iter().all(|s| {
        s.source() == ResolutionSource::Dynamic
            && s.address().is_some()
            && s.file_offset().is_some()
    }));

    assert_eq!(with_fallback[0].name(), hook);
    assert_eq!(with_fallback[0].source(), ResolutionSource::Dynamic);
    assert_eq!(with_fallback[1].name(), future_a18);
    assert_eq!(with_fallback[1].source(), ResolutionSource::Dynamic);
    assert_eq!(with_fallback[2].name(), internal);
    assert_eq!(with_fallback[2].source(), ResolutionSource::Dynamic);
    assert!(with_fallback.len() > dynamic.len());
    assert!(
        with_fallback[3..]
            .iter()
            .all(|s| s.source() == ResolutionSource::Fallback)
    );

    let unique: HashSet<&str> = with_fallback.iter().map(ResolvedSymbol::name).collect();
    assert_eq!(unique.len(), with_fallback.len());
}

#[test]
fn discovers_unseen_future_overload_when_hook_is_absent() {
    // Arrange: simulate a future Android release where hook_queueBuffer is
    // inlined and only a new unseen queueBuffer overload is exported.
    let future_only = "_ZN7android7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS_20Android18BufferStateE";
    let elf = build_synthetic_elf(&[future_only]);

    // Act
    let candidates = resolve_candidates_from_bytes(&elf);

    // Assert: dynamic match is tried BEFORE all hardcoded fallbacks.
    assert_eq!(candidates[0].name(), future_only);
    assert_eq!(candidates[0].source(), ResolutionSource::Dynamic);
    assert_eq!(candidates[0].tier(), SymbolTier::QueueBufferGraphicBuffer);
    assert_eq!(candidates[1].source(), ResolutionSource::Fallback);
}
