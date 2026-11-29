//! Dynamic ELF symbol resolver for `android::Surface::queueBuffer`.
//!
//! Android refactors `libgui.so`'s `Surface::queueBuffer` overloads across
//! releases (e.g. `ANativeWindowBuffer*` in AOSP 9-15, `sp<GraphicBuffer>&&`
//! in Android 16, `SurfaceQueueBufferInput` and `queueBufferImpl` in Android 17).
//!
//! Instead of relying solely on a hardcoded table of mangled C++ names, this
//! module inspects the target ELF's `.dynsym` and `.symtab` tables first,
//! ranks every matching `android::Surface` queue-buffer entry point by ABI
//! compatibility with the eBPF probe (`ctx.arg(1)`), and appends the hardcoded
//! defaults as a fallback if dynamic discovery fails or yields no attachable
//! symbol.

use std::{
    borrow::Cow,
    fs::File,
    io,
    os::fd::AsRawFd,
    path::Path,
    ptr::{self, NonNull},
    slice,
    sync::OnceLock,
};

use object::{Object, ObjectSection, ObjectSymbol, SymbolKind};
use thiserror::Error;

use crate::logging::{
    kala_debug, kala_debug_enabled, kala_info, kala_trace, kala_trace_enabled, kala_warn,
};

const TARGET: &str = "kala_ebpf::resolver";

/// Default path to Android's 64-bit `libgui.so` shared library.
pub const DEFAULT_LIBGUI_PATH: &str = "/system/lib64/libgui.so";

/// Hardcoded fallback symbols tried if dynamic ELF inspection fails or
/// returns no attachable candidate.
///
/// Ordered from the most stable C-API trampoline (`hook_queueBuffer`) down to
/// version-specific C++ overloads spanning Android 9 through Android 17.
pub const FALLBACK_QUEUE_BUFFER_SYMBOLS: &[&str] = &[
    // C-API trampoline (static: arg(0)=ANativeWindow*, arg(1)=ANativeWindowBuffer*).
    "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi",
    // Direct member overloads taking raw ANativeWindowBuffer* (Android 9-15 / early 16).
    "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferi",
    "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferiPNS_24SurfaceQueueBufferOutputE",
    // Modern sp<GraphicBuffer> overloads (Android 15 QPR2-17).
    "_ZN7android7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS1_INS_5FenceEEEPNS_24SurfaceQueueBufferOutputE",
    "_ZN7android7Surface11queueBufferEONS_2spINS_13GraphicBufferEEEiPNS_24SurfaceQueueBufferOutputE",
    "_ZN7android7Surface11queueBufferERKNS_2spINS_13GraphicBufferEEERKNS_23SurfaceQueueBufferInputEPNS_24SurfaceQueueBufferOutputE",
    // Unified implementation called by queueBuffer overloads (Android 17+).
    "_ZN7android7Surface15queueBufferImplERKNS_2spINS_13GraphicBufferEEERKNS1_INS_5FenceEEEPKNS_23SurfaceQueueBufferInputEPNS_24SurfaceQueueBufferOutputE",
    // Interceptor worker (static: arg(0)=ANativeWindow*, arg(1)=ANativeWindowBuffer*).
    "_ZN7android7Surface19queueBufferInternalEP13ANativeWindowP19ANativeWindowBufferi",
];

// Cached resolution for the default system library path so attaching multiple
// PIDs parses `/system/lib64/libgui.so` only once per process.
// `OnceLock` is Rust's thread-safe lazy singleton (analogous to Python's
// `@functools.lru_cache(maxsize=1)` with built-in thread synchronization).
static DEFAULT_CANDIDATES: OnceLock<Vec<ResolvedSymbol>> = OnceLock::new();

/// Errors that can occur during dynamic ELF symbol discovery.
#[derive(Debug, Error)]
pub enum ResolveError {
    /// Reading the shared library from disk failed.
    #[error("failed to read shared library: {0}")]
    Io(#[from] io::Error),

    /// Parsing the ELF headers or symbol tables failed.
    #[error("failed to parse ELF binary: {0}")]
    Elf(#[from] object::Error),
}

/// Origin of a resolved symbol candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ResolutionSource {
    /// Discovered dynamically from the target ELF's `.dynsym` or `.symtab`.
    Dynamic,
    /// Supplied from [`FALLBACK_QUEUE_BUFFER_SYMBOLS`].
    Fallback,
}

/// Priority tier assigned to a `Surface` queue-buffer symbol.
///
/// Variants are ordered from highest priority (lowest discriminant) to lowest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SymbolTier {
    /// `Surface::hook_queueBuffer(ANativeWindow*, ANativeWindowBuffer*, ...)`.
    /// Static C trampoline whose `arg(1)` is always a raw `ANativeWindowBuffer*`.
    HookQueueBuffer,
    /// Any other non-deprecated `Surface::hook_queueBuffer` overload.
    HookQueueBufferGeneric,
    /// `Surface::queueBuffer(ANativeWindowBuffer*, ...)`.
    /// Non-static method whose `arg(1)` is a raw `ANativeWindowBuffer*`.
    QueueBufferRaw,
    /// `Surface::queueBuffer` overload taking `sp<GraphicBuffer>` in `arg(1)`.
    QueueBufferGraphicBuffer,
    /// `Surface::queueBufferImpl` taking `GraphicBuffer` or `ANativeWindowBuffer`.
    QueueBufferImpl,
    /// `Surface::queueBufferInternal(ANativeWindow*, ANativeWindowBuffer*, ...)`.
    QueueBufferInternal,
    /// Any other non-deprecated `Surface::queueBuffer` overload (future-proofing).
    QueueBufferOther,
    /// Hardcoded fallback symbol appended after dynamic candidates.
    HardcodedFallback,
}

/// A candidate symbol to attach the frame-time uprobe to.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ResolvedSymbol {
    // `Cow<'static, str>` avoids heap allocation for static fallback strings
    // while owning `String`s discovered dynamically from ELF files.
    name: Cow<'static, str>,
    source: ResolutionSource,
    tier: SymbolTier,
    address: Option<u64>,
    file_offset: Option<u64>,
}

impl ResolvedSymbol {
    /// Mangled C++ symbol name as it appears in the ELF symbol table.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether this candidate came from dynamic ELF parsing or static fallback.
    #[must_use]
    pub fn source(&self) -> ResolutionSource {
        self.source
    }

    /// Priority tier assigned by the symbol classifier.
    #[must_use]
    pub fn tier(&self) -> SymbolTier {
        self.tier
    }

    /// Symbol virtual address from the ELF table, if dynamically discovered.
    #[must_use]
    pub fn address(&self) -> Option<u64> {
        self.address
    }

    /// File offset in the ELF binary for direct uprobe attachment, if available.
    ///
    /// Passing this offset to Aya's `UProbeAttachLocation::AbsoluteOffset`
    /// avoids re-reading and re-parsing `libgui.so` on every `attach(pid)`.
    #[must_use]
    pub fn file_offset(&self) -> Option<u64> {
        self.file_offset
    }

    pub(crate) fn name_cow(&self) -> Cow<'static, str> {
        self.name.clone()
    }
}

/// Return the cached candidate list for [`DEFAULT_LIBGUI_PATH`].
///
/// Parses `/system/lib64/libgui.so` at most once per process; subsequent calls
/// return a borrowed slice with zero allocations.
#[must_use]
pub fn default_candidates() -> &'static [ResolvedSymbol] {
    DEFAULT_CANDIDATES.get_or_init(|| {
        kala_debug!(
            target: TARGET,
            "initializing cached symbol table for {DEFAULT_LIBGUI_PATH}"
        );
        resolve_candidates_for_path(Path::new(DEFAULT_LIBGUI_PATH))
    })
}

/// Resolve ordered uprobe symbol candidates for the ELF binary at `path`.
///
/// Dynamic ELF discovery runs first. Every matching symbol is ranked by
/// [`SymbolTier`], and any entries from [`FALLBACK_QUEUE_BUFFER_SYMBOLS`] not
/// already present are appended at the end. If reading or parsing `path`
/// fails, this returns the hardcoded fallback list directly.
///
/// # Arguments
///
/// * `path` - Filesystem path to `libgui.so`
///
/// # Returns
///
/// Non-empty, deduplicated vector of candidates ordered from highest to lowest
/// attachment priority.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use kala_ebpf::resolver::{ResolutionSource, resolve_candidates_for_path};
///
/// // A missing path gracefully falls back to the hardcoded defaults.
/// let candidates = resolve_candidates_for_path(Path::new("/nonexistent/libgui.so"));
/// assert!(!candidates.is_empty());
/// assert_eq!(candidates[0].source(), ResolutionSource::Fallback);
/// ```
#[must_use]
pub fn resolve_candidates_for_path(path: &Path) -> Vec<ResolvedSymbol> {
    let mut resolved = match discover_symbols_in_path(path) {
        Ok(found) if found.is_empty() => {
            kala_warn!(
                target: TARGET,
                "dynamic ELF discovery found 0 Surface::queueBuffer candidates in {}; using hardcoded fallback table",
                path.display()
            );
            found
        }
        Ok(found) => found,
        Err(err) => {
            kala_warn!(
                target: TARGET,
                "dynamic ELF discovery failed for {}: {err}; using hardcoded fallback table",
                path.display()
            );
            Vec::new()
        }
    };
    let dynamic_count = resolved.len();
    append_fallbacks(&mut resolved);
    let fallback_count = resolved.len() - dynamic_count;
    if let Some(top) = resolved.first() {
        kala_info!(
            target: TARGET,
            "resolved {} candidates for {} (dynamic={dynamic_count}, fallback={fallback_count}, top={}, tier={:?}, offset={:?})",
            resolved.len(),
            path.display(),
            top.name(),
            top.tier(),
            top.file_offset()
        );
    }
    resolved
}

/// Resolve ordered uprobe symbol candidates from raw ELF bytes with fallback.
///
/// Behaves identically to [`resolve_candidates_for_path`], operating on an
/// in-memory byte slice instead of reading from disk.
///
/// # Arguments
///
/// * `elf_bytes` - Raw contents of an ELF shared library
///
/// # Returns
///
/// Non-empty, deduplicated vector of candidates with dynamic matches first and
/// hardcoded fallbacks appended.
#[must_use]
pub fn resolve_candidates_from_bytes(elf_bytes: &[u8]) -> Vec<ResolvedSymbol> {
    let mut resolved = match discover_symbols_in_elf(elf_bytes) {
        Ok(found) if found.is_empty() => {
            kala_warn!(
                target: TARGET,
                "dynamic ELF discovery found 0 Surface::queueBuffer candidates in buffer ({} bytes); using hardcoded fallback table",
                elf_bytes.len()
            );
            found
        }
        Ok(found) => found,
        Err(err) => {
            kala_warn!(
                target: TARGET,
                "dynamic ELF discovery failed for buffer ({} bytes): {err}; using hardcoded fallback table",
                elf_bytes.len()
            );
            Vec::new()
        }
    };
    let dynamic_count = resolved.len();
    append_fallbacks(&mut resolved);
    let fallback_count = resolved.len() - dynamic_count;
    kala_debug!(
        target: TARGET,
        "resolved {} candidates from buffer ({} bytes, dynamic={dynamic_count}, fallback={fallback_count})",
        resolved.len(),
        elf_bytes.len()
    );
    resolved
}

/// Dynamically discover `android::Surface` queue-buffer symbols in `path`.
///
/// Maps the file read-only (`mmap`) to avoid copying a multi-megabyte shared
/// library onto the heap. Unlike [`resolve_candidates_for_path`], this returns
/// **only** dynamically discovered symbols without appending fallbacks, and
/// surfaces I/O or ELF parse errors.
///
/// # Arguments
///
/// * `path` - Filesystem path to an ELF shared object
///
/// # Returns
///
/// Ranked, deduplicated dynamic candidates found in the binary.
///
/// # Errors
///
/// Returns [`ResolveError::Io`] if `path` cannot be opened or mapped, or
/// [`ResolveError::Elf`] if the file is not a valid ELF binary.
pub fn discover_symbols_in_path(path: &Path) -> Result<Vec<ResolvedSymbol>, ResolveError> {
    kala_debug!(
        target: TARGET,
        "starting dynamic ELF discovery for {}",
        path.display()
    );
    let Some(mapped) = MappedFile::open(path)? else {
        return discover_symbols_in_elf(&[]);
    };
    discover_symbols_in_elf(mapped.as_bytes())
}

/// Read-only `mmap` guard that unmaps automatically on drop.
///
/// Android's `libgui.so` is 1.8-4.0 MiB and already resident in the kernel page
/// cache; mapping it read-only avoids copying the whole binary onto the heap
/// when only the ELF headers and dynamic symbol tables are inspected.
struct MappedFile {
    ptr: NonNull<libc::c_void>,
    len: usize,
}

impl MappedFile {
    fn open(path: &Path) -> io::Result<Option<Self>> {
        let file = File::open(path)?;
        let len = usize::try_from(file.metadata()?.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "file exceeds address space")
        })?;
        if len == 0 {
            kala_warn!(
                target: TARGET,
                "ELF file {} is empty (0 bytes)",
                path.display()
            );
            return Ok(None);
        }

        // SAFETY: `file` is an open readable fd, `len > 0`, and `MAP_PRIVATE`
        // + `PROT_READ` creates an isolated read-only mapping owned by `Self`.
        let addr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            kala_warn!(
                target: TARGET,
                "mmap failed for {} (len={len}): {err}",
                path.display()
            );
            return Err(err);
        }
        let ptr =
            NonNull::new(addr).ok_or_else(|| io::Error::other("mmap returned null pointer"))?;
        kala_debug!(
            target: TARGET,
            "mmap'd {} ({len} bytes read-only)",
            path.display()
        );
        Ok(Some(Self { ptr, len }))
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `ptr` is a valid read-only mapping of `len` bytes that stays
        // live until `Drop::drop` runs.
        unsafe { slice::from_raw_parts(self.ptr.as_ptr().cast::<u8>(), self.len) }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` came directly from a successful
        // `libc::mmap` call and are unmapped exactly once here.
        unsafe {
            libc::munmap(self.ptr.as_ptr(), self.len);
        }
        kala_trace!(target: TARGET, "munmap'd {} bytes", self.len);
    }
}

/// Dynamically discover `android::Surface` queue-buffer symbols in `elf_bytes`.
///
/// Scans both `.dynsym` (present on stripped Android system libraries) and
/// `.symtab` (if unstripped), keeps only defined text/function symbols, and
/// ranks matches deterministically.
///
/// # Arguments
///
/// * `elf_bytes` - Raw ELF file bytes
///
/// # Returns
///
/// Ranked, deduplicated dynamic candidates found in `elf_bytes`.
///
/// # Errors
///
/// Returns [`ResolveError::Elf`] if `elf_bytes` cannot be parsed as an ELF
/// object.
pub fn discover_symbols_in_elf(elf_bytes: &[u8]) -> Result<Vec<ResolvedSymbol>, ResolveError> {
    let file = match object::File::parse(elf_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            kala_warn!(
                target: TARGET,
                "ELF parse failed ({} bytes): {err}",
                elf_bytes.len()
            );
            return Err(err.into());
        }
    };
    kala_debug!(
        target: TARGET,
        "parsed ELF ({} bytes, arch={:?}, endian={:?}, is_64={})",
        elf_bytes.len(),
        file.architecture(),
        file.endianness(),
        file.is_64()
    );

    let debug_on = kala_debug_enabled!(target: TARGET);
    let trace_on = kala_trace_enabled!(target: TARGET);
    let mut scanned = 0usize;
    let mut ranked: Vec<(SymbolTier, u8, ResolvedSymbol)> = Vec::new();

    for sym in file.dynamic_symbols().chain(file.symbols()) {
        scanned += 1;
        if sym.kind() != SymbolKind::Text || !sym.is_definition() || sym.address() == 0 {
            if trace_on {
                log_non_attachable_symbol(&sym);
            }
            continue;
        }
        let Ok(name) = sym.name() else {
            continue;
        };
        if let Some((tier, sub_rank)) = classify_symbol(name) {
            let file_offset = sym.section_index().and_then(|idx| {
                let section = file.section_by_index(idx).ok()?;
                let (section_offset, _) = section.file_range()?;
                sym.address()
                    .checked_sub(section.address())?
                    .checked_add(section_offset)
            });
            if debug_on {
                log_matched_candidate(name, tier, sub_rank, sym.address(), file_offset);
            }
            ranked.push((
                tier,
                sub_rank,
                ResolvedSymbol {
                    name: Cow::Owned(name.to_owned()),
                    source: ResolutionSource::Dynamic,
                    tier,
                    address: Some(sym.address()),
                    file_offset,
                },
            ));
        } else if trace_on {
            log_rejected_symbol(name);
        }
    }

    let raw_matches = ranked.len();
    ranked.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.name.len().cmp(&b.2.name.len()))
            .then_with(|| a.2.name.cmp(&b.2.name))
    });
    ranked.dedup_by(|a, b| a.2.name == b.2.name);

    kala_debug!(
        target: TARGET,
        "ELF symbol scan complete (scanned={scanned}, raw_matches={raw_matches}, unique={})",
        ranked.len()
    );
    if trace_on {
        for (idx, (tier, sub_rank, sym)) in ranked.iter().enumerate() {
            kala_trace!(
                target: TARGET,
                "ranked[{idx}]: {} (tier={tier:?}, sub_rank={sub_rank}, vaddr={:?}, file_offset={:?})",
                sym.name(),
                sym.address(),
                sym.file_offset()
            );
        }
    }

    Ok(ranked.into_iter().map(|(_, _, sym)| sym).collect())
}

fn append_fallbacks(resolved: &mut Vec<ResolvedSymbol>) {
    resolved.reserve(FALLBACK_QUEUE_BUFFER_SYMBOLS.len());
    for &fallback in FALLBACK_QUEUE_BUFFER_SYMBOLS {
        if resolved.iter().any(|existing| existing.name() == fallback) {
            kala_trace!(
                target: TARGET,
                "fallback symbol already discovered dynamically, skipping duplicate: {fallback}"
            );
        } else {
            kala_trace!(target: TARGET, "appending fallback symbol: {fallback}");
            resolved.push(ResolvedSymbol {
                name: Cow::Borrowed(fallback),
                source: ResolutionSource::Fallback,
                tier: SymbolTier::HardcodedFallback,
                address: None,
                file_offset: None,
            });
        }
    }
}

/// Human-readable classification reason for trace logs when a Surface-related
/// symbol is excluded from uprobe candidates.
fn rejection_reason(symbol: &str) -> &'static str {
    if CLONE_SUFFIXES.iter().any(|suffix| symbol.contains(suffix)) {
        return "compiler_clone_suffix";
    }
    match parse_android_surface_method(symbol) {
        None => "non_surface_namespace",
        Some((method, _)) if method.contains("DEPRECATED") => "deprecated_method",
        Some(_) => "non_queue_buffer_method",
    }
}

#[cold]
#[inline(never)]
fn log_non_attachable_symbol(sym: &object::Symbol<'_, '_>) {
    if let Ok(name) = sym.name()
        && name.contains("queueBuffer")
    {
        kala_trace!(
            target: TARGET,
            "skipping non-attachable symbol {name} (kind={:?}, defined={}, vaddr={:#x})",
            sym.kind(),
            sym.is_definition(),
            sym.address()
        );
    }
}

#[cold]
#[inline(never)]
fn log_matched_candidate(
    name: &str,
    tier: SymbolTier,
    sub_rank: u8,
    vaddr: u64,
    file_offset: Option<u64>,
) {
    kala_debug!(
        target: TARGET,
        "matched candidate: {name} (tier={tier:?}, sub_rank={sub_rank}, vaddr={vaddr:#x}, file_offset={file_offset:?})"
    );
}

#[cold]
#[inline(never)]
fn log_rejected_symbol(name: &str) {
    if name.contains("queueBuffer") || name.contains("7Surface") {
        kala_trace!(
            target: TARGET,
            "rejected symbol {name} (reason={})",
            rejection_reason(name)
        );
    }
}

/// Compiler clone suffixes whose calling convention may drop or reorder
/// register arguments, making `ctx.arg(1)` unreliable for uprobe attachment.
const CLONE_SUFFIXES: &[&str] = &[".part.", ".isra.", ".constprop.", ".cold"];

/// Classify a mangled symbol name into a [`SymbolTier`] and secondary rank.
///
/// Returns `None` for non-`Surface` symbols, deprecated shims, batch methods
/// (`queueBuffers`), internal locked helpers, and compiler clones whose
/// calling convention may drop or reorder register arguments.
pub(crate) fn classify_symbol(symbol: &str) -> Option<(SymbolTier, u8)> {
    if CLONE_SUFFIXES.iter().any(|suffix| symbol.contains(suffix)) {
        return None;
    }

    match parse_android_surface_method(symbol)? {
        (method, _) if method.contains("DEPRECATED") => None,
        ("hook_queueBuffer", params)
            if params.starts_with("P13ANativeWindowP19ANativeWindowBuffer") =>
        {
            Some((SymbolTier::HookQueueBuffer, 0))
        }
        ("hook_queueBuffer", _) => Some((SymbolTier::HookQueueBufferGeneric, 0)),
        ("queueBuffer", params) if params.starts_with("P19ANativeWindowBuffer") => {
            Some((SymbolTier::QueueBufferRaw, 0))
        }
        ("queueBuffer", params) if params.contains("13GraphicBuffer") => {
            // Prefer `(const sp<GraphicBuffer>&, const sp<Fence>&, ...)`
            // because `hook_queueBuffer` delegates directly to it.
            let sub_rank = match params {
                p if p.contains("5Fence") => 0,
                p if p.starts_with("ONS_2sp") => 1,
                _ => 2,
            };
            Some((SymbolTier::QueueBufferGraphicBuffer, sub_rank))
        }
        ("queueBuffer", _) => Some((SymbolTier::QueueBufferOther, 0)),
        ("queueBufferImpl", params)
            if params.contains("13GraphicBuffer") || params.contains("19ANativeWindowBuffer") =>
        {
            Some((SymbolTier::QueueBufferImpl, 0))
        }
        ("queueBufferInternal", params)
            if params.starts_with("P13ANativeWindowP19ANativeWindowBuffer") =>
        {
            Some((SymbolTier::QueueBufferInternal, 0))
        }
        _ => None,
    }
}

/// Parse an Itanium C++ ABI nested-name symbol belonging to `android::Surface::<method>`.
///
/// Also accepts `android::gui::Surface::<method>` and inline ABI namespaces
/// such as `android::__1::Surface::<method>`. Returns `(method_name, params)`
/// without heap allocation.
pub(crate) fn parse_android_surface_method(symbol: &str) -> Option<(&str, &str)> {
    let mut rest = symbol
        .strip_prefix("_ZNK")
        .or_else(|| symbol.strip_prefix("_ZN"))?;

    let mut segments = [""; 4];
    let mut count = 0usize;

    while let Some(&first) = rest.as_bytes().first() {
        match first {
            b'E' => {
                let params = &rest[1..];
                return match &segments[..count] {
                    ["android", "Surface", method] => Some((method, params)),
                    ["android", ns, "Surface", method] if *ns == "gui" || ns.starts_with("__") => {
                        Some((method, params))
                    }
                    _ => None,
                };
            }
            b'0'..=b'9' if count < segments.len() => {
                let (ident, after_ident) = take_itanium_ident(rest)?;
                rest = skip_abi_tags(after_ident)?;
                segments[count] = ident;
                count += 1;
            }
            // Stop on templates (`I`), local names (`L`), std substitutions, or deeper scopes.
            _ => return None,
        }
    }

    None
}

/// Consume a `<decimal_len><ident>` Itanium ABI source-name component.
fn take_itanium_ident(input: &str) -> Option<(&str, &str)> {
    let digits_end = input.as_bytes().iter().position(|b| !b.is_ascii_digit())?;
    let len: usize = input[..digits_end].parse().ok().filter(|&n| n > 0)?;
    input[digits_end..].split_at_checked(len)
}

/// Skip zero or more Itanium C++ ABI tags (`B<len><tag>`) attached to an identifier.
fn skip_abi_tags(mut input: &str) -> Option<&str> {
    while let Some(after_b) = input.strip_prefix('B') {
        let (_, next) = take_itanium_ident(after_b)?;
        input = next;
    }
    Some(input)
}
