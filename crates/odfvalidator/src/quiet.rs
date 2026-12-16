//! Panics that are caught without printing.
//!
//! [`catch_quietly`] runs a closure and catches a panic in it. [`install`]
//! installs, once per process, a panic hook that wraps whatever hook was
//! there before. The hook stays silent only while the panicking thread is
//! inside [`catch_quietly`] and forwards every other panic to the previous
//! hook. The C ABI's entry points and the jobs on each validator's worker
//! thread run inside one, so while the hook is installed a panic either of
//! them catches never reaches the host's stderr.
//!
//! Nothing in this crate's Rust API installs the hook by itself: not
//! [`catch_quietly`], not [`crate::Validator`] and not its worker. A Rust
//! host that wants caught panics to print nothing calls [`install`] once at
//! startup, outside any panic hook. Without it, a panic the validator
//! catches is still caught and answered with an undetermined report (cause
//! `VALIDATOR_PANIC`), but the process panic hook runs for it and may
//! print. The C ABI installs the hook on its first guarded call; a C host
//! cannot be inside a Rust panic hook.
//!
//! Taking the process hook waits for any hook that is running. Installing
//! from a thread that a running hook waits for, for example a helper thread
//! the hook joins, would therefore never end; this is why nothing installs
//! the hook on its own.
//!
//! The hook is installed once. If Rust code later replaces the process
//! panic hook (`std::panic::set_hook`), a panic caught afterwards reaches
//! the new hook and may print. It is not installed again: doing that on
//! a worker, or for each job, could wait on a running host hook as above.

use std::any::Any;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Once;

thread_local! {
    /// How many [`catch_quietly`] calls the current thread is inside.
    static QUIET_DEPTH: Cell<u32> = const { Cell::new(0) };
}

static QUIET_HOOK: Once = Once::new();

/// Installs, once per process, the panic hook that keeps caught panics
/// quiet; see the [module docs](self). It wraps the previous hook. Later
/// calls do nothing.
///
/// Call it once at startup, from a thread that no running panic hook waits
/// for. It does nothing on a thread that is panicking, for example inside a
/// panic hook: the standard library refuses to change the hook there, and
/// that refusal would be a second panic, which aborts.
pub fn install() {
    if std::thread::panicking() {
        return;
    }
    QUIET_HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let quiet = QUIET_DEPTH
                .try_with(|depth| depth.get() > 0)
                .unwrap_or(false);
            if !quiet {
                previous(info);
            }
        }));
    });
}

struct QuietScope;

impl QuietScope {
    fn enter() -> Self {
        let _ = QUIET_DEPTH.try_with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for QuietScope {
    fn drop(&mut self) {
        let _ = QUIET_DEPTH.try_with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// Runs `body`. Returns its value, or `None` if it panicked; while the hook
/// of [`install`] is installed, the panic prints nothing. Nothing unwinds
/// out of this function, not even a panic in the dropped panic payload.
/// It does not install the hook.
///
/// The caller takes responsibility for unwind safety: state that `body`
/// mutated before it panicked must be discarded or known to be consistent.
pub fn catch_quietly<T>(body: impl FnOnce() -> T) -> Option<T> {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let _quiet = QuietScope::enter();
        body()
    }));
    match outcome {
        Ok(value) => Some(value),
        Err(payload) => {
            drop_payload(payload);
            None
        }
    }
}

/// A payload whose destructor panics must not unwind out either.
fn drop_payload(payload: Box<dyn Any + Send>) {
    let _quiet = QuietScope::enter();
    if let Err(nested) = catch_unwind(AssertUnwindSafe(move || drop(payload))) {
        std::mem::forget(nested);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_gives_none_and_the_scope_is_left() {
        assert_eq!(
            catch_quietly(|| -> u8 { panic!("controlled test panic") }),
            None
        );
        assert_eq!(catch_quietly(|| 3), Some(3));
        // The scope is left on unwinding too.
        assert_eq!(QUIET_DEPTH.with(Cell::get), 0);
    }
}
