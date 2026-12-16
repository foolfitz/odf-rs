//! Validation entry point for the `odfvalidator` product.
//!
//! This crate sits between the product's C ABI (`odfvalidator-capi`) and the
//! read-side crates. The C ABI depends on this crate only, so everything that
//! opens or reads a document lives here, under `unsafe_code = "forbid"`.
//!
//! The entry point is [`conformance_report`]: it checks a package against
//! the OpenDocument specification with the schemas embedded in this
//! executable, and classifies every finding by the disposition table
//! ([`disposition()`]).
//!
//! [`validate_path`] is **transitional**, until the C ABI moves to the
//! conformance report. It runs the package validation that guards edits
//! ([`validate_package`]) on a file named by path, and reads the fixed ODF
//! schemas from a caller-supplied repository root; a caller that has no
//! schema root gets a tool failure, never a verdict.

pub mod conformance;
pub mod disposition;

pub use conformance::{
    ConformanceDiagnostic, ConformanceOptions, ConformanceReport, PartVerdict, Region,
    SchemaSelection, Severity, Status, UndeterminedKind, conformance_report,
};
pub use disposition::disposition;

use odf_package::limits::{ExecutionControl, ResourceLimits};
use odf_validation::validation::validate_package;
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub use odf_validation::validation_diagnostic::{
    PackageValidationReport, ValidationCategory, ValidationCode, ValidationDiagnostic,
    ValidationProfile, ValidationResponse, ValidationSeverity,
};

/// This crate's version. `odfvalidator-capi` carries the same version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The RELAX NG engine behind `odf-relaxng`, as `<crate> <version>`. A test
/// pins it to the version resolved in `Cargo.lock`.
pub const ENGINE: &str = "oxixml-relaxng 0.1.2";

/// The `cause` of the tool failure returned when no schema root is given.
pub const CAUSE_SCHEMA_ROOT_UNSET: &str = "SCHEMA_ROOT_UNSET";

/// `odfvalidator <version>; engine <engine>`.
#[must_use]
pub fn version_string() -> String {
    format!("odfvalidator {VERSION}; engine {ENGINE}")
}

/// The conformance class to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conformance {
    /// Every element and attribute must be allowed by the ODF schema.
    Strict,
    /// Elements and attributes in foreign namespaces are filtered out
    /// before the schema check.
    Extended,
}

impl Conformance {
    /// The validation profile this conformance class runs as.
    #[must_use]
    pub const fn profile(self) -> ValidationProfile {
        match self {
            Self::Strict => ValidationProfile::StrictOdf,
            Self::Extended => ValidationProfile::ExtendedOdf,
        }
    }
}

/// The three outcomes a caller acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Validation completed and the document conforms.
    Valid,
    /// Validation completed and the document does not conform.
    Invalid,
    /// No trustworthy verdict: a tool failure, a resource limit, a
    /// cancellation, or a missing schema.
    Undetermined,
}

/// Classifies a response. Anything other than a completed report is
/// [`Verdict::Undetermined`].
#[must_use]
pub fn verdict(response: &ValidationResponse) -> Verdict {
    match &response.report {
        Some(report) if response.ok && !response.tool_failure => {
            if report.valid {
                Verdict::Valid
            } else {
                Verdict::Invalid
            }
        }
        _ => Verdict::Undetermined,
    }
}

/// Every diagnostic of a response: the response-level ones (a tool failure
/// carries its diagnostics there), then the report's.
pub fn diagnostics(response: &ValidationResponse) -> impl Iterator<Item = &ValidationDiagnostic> {
    response.diagnostics.iter().chain(
        response
            .report
            .iter()
            .flat_map(|report| report.diagnostics.iter()),
    )
}

/// The deadline [`validate_path`] callers use when they have no deadline of
/// their own: the fixed `default-v1` resource profile's.
#[must_use]
pub fn default_deadline() -> Duration {
    ResourceLimits::default().deadline
}

/// A tool failure with `ODF_VALIDATOR_FAILURE` and the given cause. For
/// front ends that must answer without running validation at all (a bad
/// argument, a call from the wrong thread, a caught panic).
#[must_use]
pub fn validator_failure(cause: &str) -> ValidationResponse {
    tool_failure(ValidationCode::OdfValidatorFailure, cause)
}

fn tool_failure(code: ValidationCode, cause: &str) -> ValidationResponse {
    ValidationResponse::tool_failure(vec![
        ValidationDiagnostic::new(code, ValidationCategory::ToolFailure, None::<String>)
            .cause(Some(cause)),
    ])
}

/// The response as compact JSON, in the `validation-v1` shape `odf-tool
/// validate` prints. Field order is the struct order and diagnostics are
/// already sorted, so the same response always renders to the same bytes.
#[must_use]
pub fn to_json(response: &ValidationResponse) -> String {
    serde_json::to_string(response).unwrap_or_else(|_| {
        r#"{"protocolVersion":"validation-v1","ok":false,"toolFailure":true,"report":null,"diagnostics":[]}"#
            .to_owned()
    })
}

/// Lets another thread cancel the validation currently running under it.
///
/// Each [`validate_path`] call registers its own cancellation flag here for
/// as long as it runs. [`Canceller::cancel`] sets the flag of the running
/// call, if there is one. A cancel while nothing runs is **not** remembered:
/// a late cancel of a call that has just finished must not cancel the next,
/// unrelated call.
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

/// **Transitional.** Validates the package at `path` with the editing gate's
/// package validation.
///
/// - `schema_root` is a repository root holding `schemas/schema-lock.json`
///   and `schemas/odf/`, passed unchanged to [`validate_package`]. With
///   `None` nothing is opened and validation does not run: the answer is a
///   tool failure with `ODF_SCHEMA_ASSET_MISSING` and cause
///   [`CAUSE_SCHEMA_ROOT_UNSET`].
/// - A path that cannot be opened, or is not a regular file, is a tool
///   failure with `ODF_VALIDATOR_FAILURE` and cause `SOURCE_OPEN_FAILED`,
///   `SOURCE_STAT_FAILED`, or `SOURCE_NOT_REGULAR_FILE`.
/// - Resource limits are the fixed `default-v1` profile. `deadline` runs
///   from the start of this call; `canceller` can stop the call from another
///   thread.
#[must_use]
pub fn validate_path(
    path: &Path,
    schema_root: Option<&Path>,
    conformance: Conformance,
    deadline: Duration,
    canceller: &Canceller,
) -> ValidationResponse {
    let Some(schema_root) = schema_root else {
        return tool_failure(
            ValidationCode::OdfSchemaAssetMissing,
            CAUSE_SCHEMA_ROOT_UNSET,
        );
    };
    let control = ExecutionControl::new(deadline);
    let _registration = canceller.register(&control);
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(_) => return validator_failure("SOURCE_OPEN_FAILED"),
    };
    match file.metadata() {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return validator_failure("SOURCE_NOT_REGULAR_FILE"),
        Err(_) => return validator_failure("SOURCE_STAT_FAILED"),
    }
    validate_package(
        &mut file,
        schema_root,
        conformance.profile(),
        None,
        &ResourceLimits::default(),
        &control,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repository_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn fixture(relative: &str) -> PathBuf {
        repository_root().join("fixtures").join(relative)
    }

    const VALID: &str = "corpus/CORPUS-ODT-MIN.odt";
    const INVALID: &str = "invalid/INVALID-SCHEMA-ODT.odt";
    const FOREIGN: &str = "extended-conformance/EXTENDED-FOREIGN.odt";

    fn run(
        path: &Path,
        schema_root: Option<&Path>,
        conformance: Conformance,
    ) -> ValidationResponse {
        validate_path(
            path,
            schema_root,
            conformance,
            default_deadline(),
            &Canceller::new(),
        )
    }

    fn only_diagnostic(response: &ValidationResponse) -> &ValidationDiagnostic {
        let all = diagnostics(response).collect::<Vec<_>>();
        assert_eq!(all.len(), 1, "{}", to_json(response));
        all[0]
    }

    #[test]
    fn no_schema_root_is_a_tool_failure_without_touching_the_file() {
        // A path that does not exist proves nothing was opened: with a schema
        // root it would be SOURCE_OPEN_FAILED instead.
        for path in [fixture(VALID), fixture("absent/NO-SUCH-FILE.odt")] {
            let response = run(&path, None, Conformance::Strict);
            assert!(response.tool_failure);
            assert_eq!(verdict(&response), Verdict::Undetermined);
            let diagnostic = only_diagnostic(&response);
            assert_eq!(diagnostic.code, ValidationCode::OdfSchemaAssetMissing);
            assert_eq!(diagnostic.category, ValidationCategory::ToolFailure);
            assert_eq!(diagnostic.cause.as_deref(), Some(CAUSE_SCHEMA_ROOT_UNSET));
        }
    }

    #[test]
    fn valid_fixture_is_valid_against_the_repository_schemas() {
        let root = repository_root();
        let response = run(&fixture(VALID), Some(&root), Conformance::Strict);
        assert_eq!(verdict(&response), Verdict::Valid, "{}", to_json(&response));
        let report = response.report.as_ref().unwrap();
        assert_eq!(report.odf_version, "1.4");
        assert_eq!(
            report.package_media_type,
            "application/vnd.oasis.opendocument.text"
        );
        assert_eq!(diagnostics(&response).count(), 0);
    }

    #[test]
    fn invalid_fixture_is_invalid_with_a_schema_diagnostic() {
        let root = repository_root();
        let response = run(&fixture(INVALID), Some(&root), Conformance::Strict);
        assert_eq!(
            verdict(&response),
            Verdict::Invalid,
            "{}",
            to_json(&response)
        );
        assert!(
            diagnostics(&response).any(|d| d.code == ValidationCode::OdfSchemaInvalid),
            "{}",
            to_json(&response)
        );
    }

    #[test]
    fn conformance_selects_the_profile() {
        // Foreign content fails strict and passes extended; swapping the
        // mapping turns both assertions red.
        let root = repository_root();
        let strict = run(&fixture(FOREIGN), Some(&root), Conformance::Strict);
        let extended = run(&fixture(FOREIGN), Some(&root), Conformance::Extended);
        assert_eq!(verdict(&strict), Verdict::Invalid, "{}", to_json(&strict));
        assert_eq!(verdict(&extended), Verdict::Valid, "{}", to_json(&extended));
        assert_eq!(
            extended.report.as_ref().unwrap().profile,
            ValidationProfile::ExtendedOdf
        );
    }

    #[test]
    fn unreadable_path_is_a_tool_failure() {
        let root = repository_root();
        let response = run(
            &fixture("absent/NO-SUCH-FILE.odt"),
            Some(&root),
            Conformance::Strict,
        );
        assert_eq!(verdict(&response), Verdict::Undetermined);
        let diagnostic = only_diagnostic(&response);
        assert_eq!(diagnostic.code, ValidationCode::OdfValidatorFailure);
        assert_eq!(diagnostic.cause.as_deref(), Some("SOURCE_OPEN_FAILED"));
    }

    #[test]
    fn directory_path_is_a_tool_failure_not_a_document_verdict() {
        let root = repository_root();
        let response = run(&fixture("corpus"), Some(&root), Conformance::Strict);
        assert_eq!(verdict(&response), Verdict::Undetermined);
        let diagnostic = only_diagnostic(&response);
        assert_eq!(diagnostic.code, ValidationCode::OdfValidatorFailure);
        assert_eq!(diagnostic.cause.as_deref(), Some("SOURCE_NOT_REGULAR_FILE"));
    }

    #[test]
    fn deadline_reaches_the_validation() {
        let root = repository_root();
        let response = validate_path(
            &fixture(VALID),
            Some(&root),
            Conformance::Strict,
            Duration::ZERO,
            &Canceller::new(),
        );
        assert_eq!(verdict(&response), Verdict::Undetermined);
        let diagnostic = only_diagnostic(&response);
        assert_eq!(diagnostic.code, ValidationCode::OdfValidationResourceLimit);
        assert!(
            diagnostic
                .cause
                .as_deref()
                .is_some_and(|cause| cause.starts_with("DEADLINE_EXCEEDED")),
            "{}",
            to_json(&response)
        );
    }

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
    fn json_rendering_is_the_fixed_validation_v1_shape() {
        let response = run(&fixture(VALID), None, Conformance::Strict);
        assert_eq!(
            to_json(&response),
            concat!(
                r#"{"protocolVersion":"validation-v1","ok":false,"toolFailure":true,"report":null,"#,
                r#""diagnostics":[{"code":"ODF_SCHEMA_ASSET_MISSING","severity":"error","#,
                r#""category":"toolFailure","part":null,"line":null,"column":null,"#,
                r#""message":"A required fixed ODF schema asset is missing","schemaAssetId":null,"#,
                r#""validator":"rust","cause":"SCHEMA_ROOT_UNSET","subject":null}]}"#,
            )
        );
        let root = repository_root();
        let first = to_json(&run(&fixture(INVALID), Some(&root), Conformance::Strict));
        let second = to_json(&run(&fixture(INVALID), Some(&root), Conformance::Strict));
        assert_eq!(first, second);
    }

    #[test]
    fn engine_matches_the_locked_relaxng_crate() {
        let lock = include_str!("../../../Cargo.lock");
        let versions = lock
            .split("[[package]]")
            .filter(|entry| entry.contains("\nname = \"oxixml-relaxng\"\n"))
            .map(|entry| {
                entry
                    .lines()
                    .find_map(|line| line.strip_prefix("version = \""))
                    .and_then(|rest| rest.strip_suffix('"'))
                    .expect("a locked package has a version")
            })
            .collect::<Vec<_>>();
        assert_eq!(versions.len(), 1, "{versions:?}");
        assert_eq!(ENGINE, format!("oxixml-relaxng {}", versions[0]));
        assert_eq!(
            version_string(),
            format!("odfvalidator {VERSION}; engine {ENGINE}")
        );
    }
}
