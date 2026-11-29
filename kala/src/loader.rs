//! Loads the embedded eBPF object and bumps the memlock rlimit.
//!
//! The rlimit bump is needed on kernels <5.11 that account eBPF maps
//! against `RLIMIT_MEMLOCK` (post-memcg accounting it's a no-op). We
//! do it lazily through `OnceLock` instead of a `#[ctor]` static so
//! the work is only done if a probe is actually started.

use std::{io, sync::OnceLock, time::Instant};

use aya::{Ebpf, include_bytes_aligned};

use crate::{
    error::Result,
    logging::{kala_debug, kala_debug_enabled, kala_error, kala_warn},
};

const TARGET: &str = "kala_ebpf::loader";

static MEMLOCK_BUMPED: OnceLock<()> = OnceLock::new();

/// Build a fresh [`Ebpf`] instance from the bytes embedded at compile
/// time. Each attach gets its own instance so the kernel can attribute
/// uprobe events to the right ring buffer without us doing per-task
/// keying inside the program.
pub fn load() -> Result<Ebpf> {
    MEMLOCK_BUMPED.get_or_init(bump_memlock);

    // The pre-built BPF object ships inside the crate as an asset, so
    // consumers don't need bpf-linker. Maintainers regenerate it with
    // KALA_REBUILD_BPF=1 (see build.rs).
    let bytes = include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/assets/kala-ebpf.bpf.o"
    ));
    let started = kala_debug_enabled!(target: TARGET).then(Instant::now);
    kala_debug!(
        target: TARGET,
        "loading embedded eBPF object (bytes={})",
        bytes.len()
    );

    match Ebpf::load(bytes) {
        Ok(bpf) => {
            if let Some(t0) = started {
                kala_debug!(
                    target: TARGET,
                    "loaded embedded eBPF object in {}us",
                    t0.elapsed().as_micros()
                );
            }
            Ok(bpf)
        }
        Err(err) => {
            kala_error!(
                target: TARGET,
                "failed to load embedded eBPF object (bytes={}): {err}",
                bytes.len()
            );
            Err(err.into())
        }
    }
}

/// Raise `RLIMIT_MEMLOCK` to infinity. The call may fail (e.g. without
/// `CAP_SYS_RESOURCE`) — we ignore the result because newer kernels
/// don't need it anyway, and on the kernels that do, the subsequent
/// `Ebpf::load` will produce a clearer error message.
fn bump_memlock() {
    let prev = if kala_debug_enabled!(target: TARGET) {
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `current` is a properly initialised `rlimit` struct whose
        // pointer is valid for the duration of `getrlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut current) };
        (rc == 0).then_some((current.rlim_cur, current.rlim_max))
    } else {
        None
    };

    let unlimited = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: `unlimited` is a properly initialised rlimit; setrlimit
    // takes a pointer to one. The kernel will either accept it or
    // return -1, both safe outcomes.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const unlimited) };
    if rc == 0 {
        if let Some((cur, max)) = prev {
            kala_debug!(
                target: TARGET,
                "raised RLIMIT_MEMLOCK to infinity (prev_cur={cur}, prev_max={max})"
            );
        } else {
            kala_debug!(target: TARGET, "raised RLIMIT_MEMLOCK to infinity");
        }
    } else {
        let err = io::Error::last_os_error();
        kala_warn!(
            target: TARGET,
            "setrlimit(RLIMIT_MEMLOCK, RLIM_INFINITY) failed: {err} (continuing; kernels >=5.11 use memcg)"
        );
    }
}
