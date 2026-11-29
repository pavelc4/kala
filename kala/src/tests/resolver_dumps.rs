//! Offline verification of dynamic `Surface::queueBuffer` symbol discovery
//! against real Android `libgui.so` firmware dumps (Android 12-17+).
//!
//! Run with:
//! ```bash
//! KALA_DUMP_DIR=/path/to/dumps cargo test resolver_dumps -- --ignored --nocapture
//! ```

use std::{env, fs, path::PathBuf};

use crate::resolver::{
    FALLBACK_QUEUE_BUFFER_SYMBOLS, ResolutionSource, SymbolTier, discover_symbols_in_path,
    resolve_candidates_for_path,
};

#[test]
#[ignore = "requires local Android libgui.so dumps via KALA_DUMP_DIR"]
fn resolves_all_valid_android_libgui_dumps() {
    let dir = PathBuf::from(
        env::var("KALA_DUMP_DIR").expect("set KALA_DUMP_DIR to a folder containing *.so dumps"),
    );

    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("KALA_DUMP_DIR must be readable")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("so"))
        .collect();
    entries.sort();

    assert!(
        !entries.is_empty(),
        "no .so files found in {}",
        dir.display()
    );

    for path in entries {
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>");
        let is_corrupt_fixture = filename.contains("corrupt");

        match discover_symbols_in_path(&path) {
            Ok(dynamic) if !dynamic.is_empty() => {
                assert!(
                    !is_corrupt_fixture,
                    "corrupt fixture unexpectedly yielded dynamic symbols: {filename}"
                );
                let top = &dynamic[0];
                assert_eq!(top.source(), ResolutionSource::Dynamic);
                assert!(top.address().is_some());
                assert!(top.file_offset().is_some());
                assert!(
                    top.tier() <= SymbolTier::QueueBufferOther,
                    "unexpected top tier {:?} for {filename}",
                    top.tier()
                );

                println!(
                    "[PASS dynamic] {filename} -> {} matches | #1 [{:?} @ {:#x}] {}",
                    dynamic.len(),
                    top.tier(),
                    top.address().unwrap_or(0),
                    top.name()
                );
                for (idx, sym) in dynamic.iter().enumerate() {
                    println!(
                        "    #{idx}: [{:?} @ {:#x}] {}",
                        sym.tier(),
                        sym.address().unwrap_or(0),
                        sym.name()
                    );
                }

                let full = resolve_candidates_for_path(&path);
                assert_eq!(full[0].name(), top.name());
                assert_eq!(full[0].source(), ResolutionSource::Dynamic);
            }
            Ok(_) | Err(_) => {
                let fallback = resolve_candidates_for_path(&path);
                assert_eq!(fallback.len(), FALLBACK_QUEUE_BUFFER_SYMBOLS.len());
                assert!(
                    fallback
                        .iter()
                        .all(|s| s.source() == ResolutionSource::Fallback)
                );
                println!(
                    "[PASS fallback] {filename} -> fell back to {} hardcoded defaults (#1: {})",
                    fallback.len(),
                    fallback[0].name()
                );
                assert!(
                    is_corrupt_fixture,
                    "expected dynamic discovery to succeed for valid dump {filename}"
                );
            }
        }
    }
}
