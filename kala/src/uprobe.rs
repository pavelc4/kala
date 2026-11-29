//! Per-PID uprobe handle.
//!
//! Owns one [`aya::Ebpf`] instance and the uprobe program inside it.
//! On drop the program is automatically unloaded.

use std::num::NonZeroU32;

use aya::{
    Ebpf,
    maps::{MapData, RingBuf},
    programs::{
        UProbe,
        uprobe::{UProbeAttachLocation, UProbeScope},
    },
};

use crate::error::{ProbeError, Result};
use crate::loader;
use crate::resolver::{self, DEFAULT_LIBGUI_PATH};

const PROGRAM_NAME: &str = "kala_frame_probe";

pub struct QueueBufferProbe {
    bpf: Ebpf,
    /// Owned ring-buffer reader. Created once at attach: every pump
    /// re-mmaps two pages and re-raises kernel traffic if we rebuilt
    /// it per call, and a fresh reader re-reads the consumer cursor
    /// from the meta page anyway, so one persistent reader is both
    /// cheaper and simpler to reason about.
    ring: RingBuf<MapData>,
}

impl QueueBufferProbe {
    /// Attach a fresh eBPF program to the given PID.
    ///
    /// Uses dynamic ELF symbol discovery on [`DEFAULT_LIBGUI_PATH`] first and
    /// automatically falls back to [`resolver::FALLBACK_QUEUE_BUFFER_SYMBOLS`]
    /// if discovery fails or no dynamically discovered symbol can be attached.
    pub fn attach(pid: i32) -> Result<Self> {
        let target_pid = u32::try_from(pid)
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or(ProbeError::InvalidPid(pid))?;
        let scope = UProbeScope::OneProcess(target_pid);

        let mut bpf = loader::load()?;

        {
            let program: &mut UProbe = bpf
                .program_mut(PROGRAM_NAME)
                .ok_or(ProbeError::SymbolNotFound)?
                .try_into()?;
            program.load()?;
            attach_first_candidate(program, scope)?;
        }

        let ring = RingBuf::try_from(bpf.take_map("RING_BUF").ok_or(ProbeError::SymbolNotFound)?)?;

        Ok(Self { bpf, ring })
    }

    /// The persistent ring-buffer reader for polling/reading.
    pub fn ring(&mut self) -> &mut RingBuf<MapData> {
        &mut self.ring
    }
}

impl Drop for QueueBufferProbe {
    fn drop(&mut self) {
        if let Some(program) = self
            .bpf
            .program_mut(PROGRAM_NAME)
            .and_then(|p| TryInto::<&mut UProbe>::try_into(p).ok())
        {
            let _ = program.unload();
        }
    }
}

fn attach_first_candidate(program: &mut UProbe, scope: UProbeScope) -> Result<()> {
    let mut last_err = ProbeError::SymbolNotFound;
    for candidate in resolver::default_candidates() {
        let location = candidate.file_offset().map_or_else(
            || UProbeAttachLocation::Symbol(candidate.name()),
            UProbeAttachLocation::AbsoluteOffset,
        );
        match program.attach([location], DEFAULT_LIBGUI_PATH, scope) {
            Ok(_) => return Ok(()),
            Err(e) => last_err = ProbeError::from(e),
        }
    }
    Err(last_err)
}
