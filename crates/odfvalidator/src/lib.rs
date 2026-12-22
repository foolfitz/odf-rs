//! Validation entry point for the `odfvalidator` product.
//!
//! This crate sits between the product's C ABI (`odfvalidator-capi`) and the
//! read-side crates. The C ABI depends on this crate only, so everything that
//! opens or reads a document lives here, under `unsafe_code = "forbid"`.
//!
//! The entry point is [`conformance_report`]: it checks a package against
//! the OpenDocument specification with the schemas embedded in this
//! executable, and classifies every finding by the disposition table
//! ([`disposition()`]). A [`Validator`] gives the same report on a worker
//! thread of its own, and keeps the compiled schemas between calls.

pub mod conformance;
pub mod disposition;
pub mod quiet;
mod worker;

pub use conformance::{
    ConformanceDiagnostic, ConformanceOptions, ConformanceReport, PartVerdict, Region,
    SchemaSelection, Severity, Status, UndeterminedKind, conformance_report,
};
pub use disposition::disposition;
pub use odf_relaxng::OdfVersion;
#[cfg(any(test, feature = "panic-injection"))]
pub use worker::PANIC_INJECTION_SUFFIX;
pub use worker::{CAUSE_WORKER_UNAVAILABLE, Validator, WORKER_STACK_BYTES};

use odf_package::limits::{ExecutionControl, ResourceLimits};
use odf_relaxng::SCHEMA_LOCK_REVISION;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// This crate's version. `odfvalidator-capi` carries the same version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The RELAX NG engine behind `odf-relaxng`, as `<crate> <version>
/// git:<first 12 characters of the commit>`. A test pins it to the package
/// resolved in `Cargo.lock`.
pub const ENGINE: &str = "relaxng 0.1.0 git:8a9fbb6900eb";

/// `odfvalidator <version>; engine <engine>; schemas <schema lock revision>`.
#[must_use]
pub fn version_string() -> String {
    format!("odfvalidator {VERSION}; engine {ENGINE}; schemas {SCHEMA_LOCK_REVISION}")
}

/// The conformance class to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conformance {
    /// A conforming document. Up to ODF 1.1, whose conformance clause allows
    /// foreign elements and attributes, they are filtered out before the
    /// schema check, as the ODF Toolkit validator does.
    Strict,
    /// An extended conforming document: elements and attributes in foreign
    /// namespaces are filtered out before the schema check.
    Extended,
}

/// The deadline callers use when they have no deadline of their own: the
/// fixed `default-v1` resource profile's.
#[must_use]
pub fn default_deadline() -> Duration {
    ResourceLimits::default().deadline
}

/// The report as compact JSON, for debugging. Field order is the struct
/// order, so the same report always renders to the same bytes.
#[must_use]
pub fn to_json(report: &ConformanceReport) -> String {
    serde_json::to_string(report).unwrap_or_else(|_| {
        r#"{"status":"undetermined","undeterminedKind":"other","diagnostics":[]}"#.to_owned()
    })
}

/// Lets another thread cancel the validation currently running under it.
///
/// Each [`conformance_report`] call, and each job on a [`Validator`]'s
/// worker, registers its own cancellation flag here for as long as it runs.
/// [`Canceller::cancel`] sets the flag of the running call, if there is
/// one. A cancel while nothing runs is **not** remembered: a late cancel of
/// a call that has just finished must not cancel the next, unrelated call.
///
/// A canceller serves one call at a time. Two calls running at once under the
/// same canceller can miss a cancel.
#[derive(Debug, Default)]
pub struct Canceller {
    current: Mutex<Option<Arc<AtomicBool>>>,
}

impl Canceller {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels the running validation, if any. Safe to call from any thread.
    pub fn cancel(&self) {
        if let Some(flag) = self.slot().as_ref() {
            flag.store(true, Ordering::Release);
        }
    }

    fn slot(&self) -> MutexGuard<'_, Option<Arc<AtomicBool>>> {
        // Nothing panics while the lock is held, but a poisoned slot still
        // holds a valid value.
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn register(&self, control: &ExecutionControl) -> Registration<'_> {
        *self.slot() = Some(control.cancellation_handle());
        Registration { canceller: self }
    }
}

/// Clears the canceller's slot when the call ends, including by unwinding.
struct Registration<'a> {
    canceller: &'a Canceller,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        *self.canceller.slot() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_reaches_only_the_registered_call() {
        let canceller = Canceller::new();
        // Nothing registered: a cancel is dropped, not remembered.
        canceller.cancel();
        let control = ExecutionControl::new(default_deadline());
        let registration = canceller.register(&control);
        assert!(control.check().is_ok());
        canceller.cancel();
        assert_eq!(control.check().unwrap_err().to_string(), "CANCELLED");
        drop(registration);
        assert!(canceller.slot().is_none());
        let next = ExecutionControl::new(default_deadline());
        canceller.cancel();
        let _next_registration = canceller.register(&next);
        assert!(next.check().is_ok());
    }

    #[test]
    fn engine_matches_the_locked_relaxng_crate() {
        let lock = include_str!("../../../Cargo.lock");
        let field = |entry: &'static str, name: &str| {
            entry
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{name} = \"")))
                .and_then(|rest| rest.strip_suffix('"'))
        };
        let packages = lock
            .split("[[package]]")
            .filter(|entry| entry.contains("\nname = \"relaxng\"\n"))
            .map(|entry| {
                let version = field(entry, "version").expect("a locked package has a version");
                // A git source ends in `#<the full commit>`.
                let source = field(entry, "source").expect("the engine is not a path dependency");
                let (_, commit) = source.rsplit_once('#').expect("the engine comes from git");
                (version, commit)
            })
            .collect::<Vec<_>>();
        assert_eq!(packages.len(), 1, "{packages:?}");
        let (version, commit) = packages[0];
        assert_eq!(commit.len(), 40, "{commit}");
        let source: serde_json::Value = serde_json::from_str(include_str!(
            "../../../third-party/licenses/crates/relaxng-0.1.0/UPSTREAM-SOURCE.json"
        ))
        .expect("the engine source record is valid JSON");
        assert_eq!(source["rev"], commit);
        assert_eq!(ENGINE, format!("relaxng {version} git:{}", &commit[..12]));
    }

    #[test]
    fn version_string_names_the_engine_and_the_schema_lock() {
        assert_eq!(
            version_string(),
            format!("odfvalidator {VERSION}; engine {ENGINE}; schemas 2026-12-22.1")
        );
    }
}
