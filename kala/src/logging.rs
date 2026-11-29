//! Internal zero-cost logging facade supporting `tracing`, `log`, or compile-out.
//!
//! Each macro routes to:
//! * `tracing` when the default `tracing` feature is enabled (also wins when
//!   both `tracing` and `log` are enabled via Cargo feature unification, so
//!   events are never emitted twice),
//! * `log` when only the `log` feature is enabled, or
//! * a compile-time no-op when `--no-default-features` is used, while still
//!   type-checking format arguments so disabled builds stay warning-free.

// Rust's `#[macro_export]` would pollute the crate root's public API; instead
// we re-export these crate-private macros with `pub(crate) use` so only
// modules inside `kala-ebpf` can invoke them.

#[cfg(feature = "tracing")]
macro_rules! kala_error {
    (target: $target:expr, $($arg:tt)+) => {
        ::tracing::error!(target: $target, $($arg)+)
    };
}

#[cfg(all(feature = "log", not(feature = "tracing")))]
macro_rules! kala_error {
    (target: $target:expr, $($arg:tt)+) => {
        ::log::error!(target: $target, $($arg)+)
    };
}

#[cfg(not(any(feature = "tracing", feature = "log")))]
macro_rules! kala_error {
    (target: $target:expr, $($arg:tt)+) => {
        if false {
            let _ = ($target, format_args!($($arg)+));
        }
    };
}

#[cfg(feature = "tracing")]
macro_rules! kala_warn {
    (target: $target:expr, $($arg:tt)+) => {
        ::tracing::warn!(target: $target, $($arg)+)
    };
}

#[cfg(all(feature = "log", not(feature = "tracing")))]
macro_rules! kala_warn {
    (target: $target:expr, $($arg:tt)+) => {
        ::log::warn!(target: $target, $($arg)+)
    };
}

#[cfg(not(any(feature = "tracing", feature = "log")))]
macro_rules! kala_warn {
    (target: $target:expr, $($arg:tt)+) => {
        if false {
            let _ = ($target, format_args!($($arg)+));
        }
    };
}

#[cfg(feature = "tracing")]
macro_rules! kala_info {
    (target: $target:expr, $($arg:tt)+) => {
        ::tracing::info!(target: $target, $($arg)+)
    };
}

#[cfg(all(feature = "log", not(feature = "tracing")))]
macro_rules! kala_info {
    (target: $target:expr, $($arg:tt)+) => {
        ::log::info!(target: $target, $($arg)+)
    };
}

#[cfg(not(any(feature = "tracing", feature = "log")))]
macro_rules! kala_info {
    (target: $target:expr, $($arg:tt)+) => {
        if false {
            let _ = ($target, format_args!($($arg)+));
        }
    };
}

#[cfg(feature = "tracing")]
macro_rules! kala_debug {
    (target: $target:expr, $($arg:tt)+) => {
        ::tracing::debug!(target: $target, $($arg)+)
    };
}

#[cfg(all(feature = "log", not(feature = "tracing")))]
macro_rules! kala_debug {
    (target: $target:expr, $($arg:tt)+) => {
        ::log::debug!(target: $target, $($arg)+)
    };
}

#[cfg(not(any(feature = "tracing", feature = "log")))]
macro_rules! kala_debug {
    (target: $target:expr, $($arg:tt)+) => {
        if false {
            let _ = ($target, format_args!($($arg)+));
        }
    };
}

#[cfg(feature = "tracing")]
macro_rules! kala_trace {
    (target: $target:expr, $($arg:tt)+) => {
        ::tracing::trace!(target: $target, $($arg)+)
    };
}

#[cfg(all(feature = "log", not(feature = "tracing")))]
macro_rules! kala_trace {
    (target: $target:expr, $($arg:tt)+) => {
        ::log::trace!(target: $target, $($arg)+)
    };
}

#[cfg(not(any(feature = "tracing", feature = "log")))]
macro_rules! kala_trace {
    (target: $target:expr, $($arg:tt)+) => {
        if false {
            let _ = ($target, format_args!($($arg)+));
        }
    };
}

#[cfg(feature = "tracing")]
macro_rules! kala_debug_enabled {
    (target: $target:expr) => {
        ::tracing::enabled!(target: $target, ::tracing::Level::DEBUG)
    };
}

#[cfg(all(feature = "log", not(feature = "tracing")))]
macro_rules! kala_debug_enabled {
    (target: $target:expr) => {
        ::log::log_enabled!(target: $target, ::log::Level::Debug)
    };
}

#[cfg(not(any(feature = "tracing", feature = "log")))]
macro_rules! kala_debug_enabled {
    (target: $target:expr) => {{
        let _ = $target;
        false
    }};
}

#[cfg(feature = "tracing")]
macro_rules! kala_trace_enabled {
    (target: $target:expr) => {
        ::tracing::enabled!(target: $target, ::tracing::Level::TRACE)
    };
}

#[cfg(all(feature = "log", not(feature = "tracing")))]
macro_rules! kala_trace_enabled {
    (target: $target:expr) => {
        ::log::log_enabled!(target: $target, ::log::Level::Trace)
    };
}

#[cfg(not(any(feature = "tracing", feature = "log")))]
macro_rules! kala_trace_enabled {
    (target: $target:expr) => {{
        let _ = $target;
        false
    }};
}

// When both `tracing` and `log` are enabled via Cargo feature unification
// (e.g. `--all-features`), `tracing` handles emission to prevent duplicate
// records. Reference a `log` item at compile time so `cargo::unused_dependencies`
// stays silent with zero runtime cost.
#[cfg(all(feature = "tracing", feature = "log"))]
const _: () = {
    let _ = ::log::Level::Trace;
};

pub(crate) use {
    kala_debug, kala_debug_enabled, kala_error, kala_info, kala_trace, kala_trace_enabled,
    kala_warn,
};
