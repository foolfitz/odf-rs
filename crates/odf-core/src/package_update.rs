use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::inspect::{InspectReport, inspect_package};
use crate::limits::{ExecutionControl, ResourceLimits};
use crate::operations::{
    OperationBatchMutation, OperationMutationReport, RepresentativeOperation,
    mutate_representative_operations,
};
use crate::projection::{DocumentProjection, TextTables, project_text_document, read_text_tables};
use crate::publish::{create_staging, ensure_output_absent, publish_staging};
use crate::repair::{
    OriginalXmlParts, RenamedStyle, RepairExecution, RepairMetric, RepairOperation,
    execute_repair_operation_with_parts, verify_repair_postconditions_with_parts,
};
use crate::request_path::RequestPath;
use crate::roundtrip::ContainerDifference;
use crate::semantic_compare::{SemanticDiffReport, compare_xml_semantics};
use crate::style_operations::{StyleMutationReport, StyleOperation, mutate_style_operations};
use crate::validation::{ValidationOdfVersion, validate_package};
use crate::validation_diagnostic::{PackageValidationReport, ValidationProfile};
use crate::workspace::{OpenedParent, Workspace};
use crate::xml::{ReplaceTextCase, XmlMutationReport, replace_bookmark_text};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use zip::{ZipArchive, ZipWriter};

const TARGET_PART: &str = "content.xml";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct HeaderNormalizations {
    utf8_flag: bool,
    data_descriptor: bool,
    deflate_level_hint: bool,
}

#[allow(clippy::too_many_arguments)]
fn classify_header_normalizations(
    name: &str,
    before_flags: u16,
    after_flags: u16,
    before_descriptor_bytes: u64,
    before_descriptor_present: bool,
    after_descriptor_bytes: u64,
    after_descriptor_present: bool,
    before_method: u16,
    after_method: u16,
) -> Option<HeaderNormalizations> {
    let delta = before_flags ^ after_flags;
    if delta & !(0x0800 | 0x0008 | 0x0006) != 0 {
        return None;
    }

    let deflate_level_hint = delta & 0x0006 != 0;
    if deflate_level_hint && (after_flags & 0x0006 != 0 || before_method != 8 || after_method != 8)
    {
        return None;
    }

    let utf8_flag = delta & 0x0800 != 0;
    if utf8_flag && !name.is_ascii() {
        return None;
    }

    let data_descriptor = delta & 0x0008 != 0;
    if data_descriptor
        && (before_flags & 0x0008 == 0
            || after_flags & 0x0008 != 0
            || !matches!(before_descriptor_bytes, 12 | 16)
            || !before_descriptor_present
            || after_descriptor_bytes != 0
            || after_descriptor_present)
    {
        return None;
    }

    Some(HeaderNormalizations {
        utf8_flag,
        data_descriptor,
        deflate_level_hint,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageUpdateReport {
    pub verdict: String,
    pub published: bool,
    pub source_path: String,
    pub output_path: String,
    pub source_unchanged: bool,
    pub content_xml_serialize_count: u64,
    pub source: InspectReport,
    pub output: InspectReport,
    pub xml_mutation: XmlMutationReport,
    pub semantic_diff: SemanticDiffReport,
    pub preservation: UpdatePreservationSummary,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePreservationSummary {
    pub target_part: String,
    pub target_entries_changed: u64,
    pub non_target_content_matched_entries: u64,
    pub non_target_raw_payload_matched_entries: u64,
    pub entry_structure_matched_entries: u64,
    pub manifest_equal: bool,
    pub archive_comment_equal: bool,
    pub classified_differences: Vec<ContainerDifference>,
    pub unclassified_diff_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageUpdatePlan {
    pub source_path: String,
    pub output_path: String,
    pub source_unchanged: bool,
    pub source: InspectReport,
    pub xml_mutation: XmlMutationReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatedPackageUpdateReport {
    pub update: PackageUpdateReport,
    pub validation: PackageValidationReport,
}

#[derive(Debug)]
pub struct RepresentativeOperationPlan {
    pub source_path: String,
    pub output_path: String,
    pub source_unchanged: bool,
    pub source: InspectReport,
    pub mutation: OperationBatchMutation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepresentativePackageUpdateReport {
    pub verdict: String,
    pub published: bool,
    pub source_path: String,
    pub output_path: String,
    pub source_unchanged: bool,
    pub content_xml_serialize_count: u64,
    pub source: InspectReport,
    pub output: InspectReport,
    pub operations: Vec<OperationMutationReport>,
    pub protected_semantic_sha256: String,
    pub preservation: UpdatePreservationSummary,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatedRepresentativePackageUpdateReport {
    pub update: RepresentativePackageUpdateReport,
    pub validation: PackageValidationReport,
}

#[derive(Debug, Clone, Copy)]
struct PostValidation<'a> {
    repository_root: &'a Path,
    profile: ValidationProfile,
    expected_version: Option<ValidationOdfVersion>,
}

#[derive(Debug)]
struct UpdateOutcome {
    update: PackageUpdateReport,
    validation: Option<PackageValidationReport>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    StagingCreate,
    Write,
    NoSpace,
    PostValidation,
    PublishRace,
    AtomicUnavailable,
    CancelBeforeWrite,
    CancelDuringCopy,
    CancelBeforePublish,
    DeadlineBeforeInspect,
    DeadlineDuringCopy,
    DeadlineBeforePublish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultSelector {
    None,
    #[cfg(test)]
    Selected(Fault),
}

#[derive(Debug, Clone, Copy)]
enum FaultPoint {
    StagingCreate,
    Write,
    NoSpace,
    PostValidation,
    PublishRace,
    AtomicUnavailable,
    CancelBeforeWrite,
    CancelDuringCopy,
    CancelBeforePublish,
    DeadlineBeforeInspect,
    DeadlineDuringCopy,
    DeadlineBeforePublish,
}

impl FaultSelector {
    fn is(self, _point: FaultPoint) -> bool {
        match self {
            Self::None => false,
            #[cfg(test)]
            Self::Selected(selected) => selected == _point.as_fault(),
        }
    }
}

#[cfg(test)]
impl FaultPoint {
    fn as_fault(self) -> Fault {
        match self {
            Self::StagingCreate => Fault::StagingCreate,
            Self::Write => Fault::Write,
            Self::NoSpace => Fault::NoSpace,
            Self::PostValidation => Fault::PostValidation,
            Self::PublishRace => Fault::PublishRace,
            Self::AtomicUnavailable => Fault::AtomicUnavailable,
            Self::CancelBeforeWrite => Fault::CancelBeforeWrite,
            Self::CancelDuringCopy => Fault::CancelDuringCopy,
            Self::CancelBeforePublish => Fault::CancelBeforePublish,
            Self::DeadlineBeforeInspect => Fault::DeadlineBeforeInspect,
            Self::DeadlineDuringCopy => Fault::DeadlineDuringCopy,
            Self::DeadlineBeforePublish => Fault::DeadlineBeforePublish,
        }
    }
}

pub fn update_content_xml(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    case: &ReplaceTextCase,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<PackageUpdateReport> {
    update_content_xml_inner(
        workspace,
        source_path,
        output_path,
        case,
        limits,
        control,
        FaultSelector::None,
        None,
    )
    .map(|report| report.update)
}

/// Completes structural validation on the same not-yet-published staging
/// descriptor, and only publishes (no-replace) once it passes.
#[allow(clippy::too_many_arguments)]
pub fn update_content_xml_validated(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    case: &ReplaceTextCase,
    repository_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<ValidationOdfVersion>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ValidatedPackageUpdateReport> {
    let outcome = update_content_xml_inner(
        workspace,
        source_path,
        output_path,
        case,
        limits,
        control,
        FaultSelector::None,
        Some(PostValidation {
            repository_root,
            profile,
            expected_version,
        }),
    )?;
    Ok(ValidatedPackageUpdateReport {
        update: outcome.update,
        validation: outcome
            .validation
            .ok_or_else(|| PackageError::code("POSTVALIDATE_REPORT_MISSING"))?,
    })
}

/// Fully parses the experimental text operation and produces the
/// candidate XML in memory, without creating staging or writing to the
/// filesystem.
pub fn plan_content_xml_update(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    case: &ReplaceTextCase,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<PackageUpdatePlan> {
    if source_path == output_path {
        return Err(PackageError::code("PATH_SOURCE_EQUALS_OUTPUT"));
    }
    if case.source != source_path.as_str() || case.output != output_path.as_str() {
        return Err(PackageError::code("CASE_PATH_MISMATCH"));
    }
    control.check()?;
    let mut source = workspace.open_source(source_path)?;
    let original_identity = source.identity;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != original_identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }

    // The parent and any existing output are checked read-only via
    // descriptors; the plan phase never creates any file.
    let parent = workspace.open_parent(output_path)?;
    ensure_output_absent(&parent)?;
    let original_content = read_part(&source.file, TARGET_PART, limits, control)?;
    let mutation = replace_bookmark_text(&original_content, case, control)?;

    let mut reopened = workspace.open_source(source_path)?;
    if reopened.identity != original_identity {
        return Err(PackageError::code("SOURCE_IDENTITY_CHANGED_DURING_PLAN"));
    }
    let after = inspect_package(&mut reopened.file, limits, control)?;
    if after.source_sha256 != before.source_sha256 {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_PLAN"));
    }
    ensure_output_absent(&parent)?;

    Ok(PackageUpdatePlan {
        source_path: source_path.as_str().to_owned(),
        output_path: output_path.as_str().to_owned(),
        source_unchanged: true,
        source: before,
        xml_mutation: mutation.report,
    })
}

/// Fully parses and applies the production operation in memory; the
/// plan phase never creates staging or output.
pub fn plan_representative_operation_update(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    operations: &[RepresentativeOperation],
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<RepresentativeOperationPlan> {
    if source_path == output_path {
        return Err(PackageError::code("PATH_SOURCE_EQUALS_OUTPUT"));
    }
    control.check()?;
    let mut source = workspace.open_source(source_path)?;
    let original_identity = source.identity;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != original_identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let parent = workspace.open_parent(output_path)?;
    ensure_output_absent(&parent)?;
    let original_content = read_part(&source.file, TARGET_PART, limits, control)?;
    let mutation = mutate_representative_operations(
        &original_content,
        &before.package_media_type,
        operations,
        control,
    )?;

    let mut reopened = workspace.open_source(source_path)?;
    if reopened.identity != original_identity {
        return Err(PackageError::code("SOURCE_IDENTITY_CHANGED_DURING_PLAN"));
    }
    let after = inspect_package(&mut reopened.file, limits, control)?;
    if after.source_sha256 != before.source_sha256 {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_PLAN"));
    }
    ensure_output_absent(&parent)?;
    Ok(RepresentativeOperationPlan {
        source_path: source_path.as_str().to_owned(),
        output_path: output_path.as_str().to_owned(),
        source_unchanged: true,
        source: before,
        mutation,
    })
}

/// The production operation completes all mutation, preservation
/// checks, and validation on the same staging artifact before
/// publishing.
#[allow(clippy::too_many_arguments)]
pub fn update_representative_operations_validated(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    operations: &[RepresentativeOperation],
    repository_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<ValidationOdfVersion>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ValidatedRepresentativePackageUpdateReport> {
    let (update, validation) = update_representative_operations_inner(
        workspace,
        source_path,
        output_path,
        operations,
        limits,
        control,
        FaultSelector::None,
        PostValidation {
            repository_root,
            profile,
            expected_version,
        },
    )?;
    Ok(ValidatedRepresentativePackageUpdateReport { update, validation })
}

/// Package update for a style operation (single operation; may rewrite
/// both content.xml and styles.xml).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StylePackageUpdateReport {
    pub verdict: String,
    pub published: bool,
    pub source_path: String,
    pub output_path: String,
    pub source_unchanged: bool,
    pub source: InspectReport,
    pub output: InspectReport,
    pub operations: Vec<StyleMutationReport>,
    pub rewritten_parts: Vec<String>,
    pub preservation: UpdatePreservationSummary,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedStylePackageUpdateReport {
    pub update: StylePackageUpdateReport,
    pub validation: PackageValidationReport,
}

/// The three-state verification verdict for a repair. `Undetermined`
/// means verification **did not complete** (for example, it timed out)
/// — it does not mean "non-compliant"; collapsing it into `Invalid`
/// would misreport the outcome.
///
/// `Undetermined` always carries a machine-readable cause, so callers
/// can distinguish "never attempted" from "attempted but did not
/// finish".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "verdict")]
pub enum ValidationVerdict {
    Valid,
    Invalid { error_codes: Vec<String> },
    Undetermined { cause: VerdictUndeterminedCause },
}

/// The vocabulary of causes, exhaustively covering every source of
/// `Undetermined`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictUndeterminedCause {
    /// The engine was never started: the total bytes of XML under test
    /// exceeded the size threshold.
    #[serde(rename = "VALIDATION_NOT_ATTEMPTED_SIZE_LIMIT")]
    NotAttemptedSizeLimit,
    /// The engine was started but did not finish within `verdict_of`'s
    /// budget.
    #[serde(rename = "VALIDATION_DEADLINE_BUDGET_EXCEEDED")]
    DeadlineBudgetExceeded,
    /// The plan phase never obtains a verdict, by design.
    #[serde(rename = "VALIDATION_NOT_ATTEMPTED_PLAN_PHASE")]
    NotAttemptedPlanPhase,
    /// The validator itself failed, so no trustworthy verdict was
    /// obtained.
    #[serde(rename = "VALIDATION_TOOL_FAILURE")]
    ToolFailure,
}

impl VerdictUndeterminedCause {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotAttemptedSizeLimit => "VALIDATION_NOT_ATTEMPTED_SIZE_LIMIT",
            Self::DeadlineBudgetExceeded => "VALIDATION_DEADLINE_BUDGET_EXCEEDED",
            Self::NotAttemptedPlanPhase => "VALIDATION_NOT_ATTEMPTED_PLAN_PHASE",
            Self::ToolFailure => "VALIDATION_TOOL_FAILURE",
        }
    }
}

/// The results of both preservation gates, plus related facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairPackageUpdateReport {
    pub verdict: String,
    pub published: bool,
    pub source_path: String,
    pub output_path: String,
    pub source: InspectReport,
    pub output: InspectReport,
    pub name: String,
    pub operation_version: u64,
    pub metric: RepairMetric,
    /// The declared set of parts the operation may rewrite; anything
    /// not listed here must be preserved byte-for-byte.
    pub declared_parts: Vec<String>,
    pub rewritten_parts: Vec<String>,
    pub preservation: UpdatePreservationSummary,
    /// Reported as observed; this is not itself a pass/fail gate.
    pub source_validation: ValidationVerdict,
    pub output_validation: ValidationVerdict,
    /// The error codes newly present in the output relative to the
    /// input, when a baseline is available; explicitly `None` when it
    /// is not.
    pub new_error_codes: Option<Vec<String>>,
    pub warnings: Vec<Diagnostic>,
}

/// The metric used for the size budget: the sum of uncompressed bytes
/// across the XML parts subject to schema validation (whichever are
/// present).
///
/// Computed from the actual streamed byte count
/// (`actual_uncompressed_bytes`), not the value the ZIP header declares.
fn validated_xml_bytes(report: &InspectReport) -> u64 {
    report
        .entries
        .iter()
        .filter(|entry| {
            // This is the budget metric used by the size threshold
            // below. Widening the set of parts subject to validation
            // would enlarge this metric, and the threshold was
            // calibrated against **this** definition of the metric —
            // the two must be re-evaluated together.
            crate::validation::PARTS_FOR_VERDICT_BUDGET
                .iter()
                .any(|(_, name)| *name == entry.name)
        })
        .map(|entry| entry.actual_uncompressed_bytes)
        .sum()
}

/// Best-effort attempt to obtain a verdict. Validation has its own
/// budget; timing out is recorded as `Undetermined` and **does not
/// fail the repair**.
///
/// The budget cannot be enforced mid-flight on the `FullEngine` path
/// (the engine call itself cannot be interrupted; a measured 60-second
/// deadline was observed to abort only after 346 seconds, and that
/// wall-clock leak would burn through an entire request's budget) — so
/// feasibility is judged from the byte count **before** the engine is
/// started, and the attempt is skipped entirely once that exceeds the
/// threshold.
fn verdict_of(
    source: &mut File,
    repository_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<ValidationOdfVersion>,
    limits: &ResourceLimits,
    validated_bytes: u64,
) -> ValidationVerdict {
    if validated_bytes > limits.verdict_attempt_max_xml_bytes {
        return ValidationVerdict::Undetermined {
            cause: VerdictUndeterminedCause::NotAttemptedSizeLimit,
        };
    }
    // The verdict is purely **informational**, and must not consume the
    // whole request's wall-clock budget — otherwise the guarantee that
    // "obtaining a verdict must not make repair unusable on large
    // documents" would be broken. It gets a quarter of the overall
    // deadline; timing out yields Undetermined.
    let budget = ExecutionControl::new(limits.deadline / 4);
    if source.seek(SeekFrom::Start(0)).is_err() {
        return ValidationVerdict::Undetermined {
            cause: VerdictUndeterminedCause::ToolFailure,
        };
    }
    let response = validate_package(
        source,
        repository_root,
        profile,
        expected_version,
        limits,
        &budget,
    );
    if response.tool_failure {
        // No trustworthy verdict was obtained — this must not be
        // reported as invalid. Timeouts are reported separately from
        // other failures.
        let deadline = response
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.cause.as_deref() == Some("DEADLINE_EXCEEDED"));
        return ValidationVerdict::Undetermined {
            cause: if deadline {
                VerdictUndeterminedCause::DeadlineBudgetExceeded
            } else {
                VerdictUndeterminedCause::ToolFailure
            },
        };
    }
    match response.report {
        None => ValidationVerdict::Undetermined {
            cause: VerdictUndeterminedCause::ToolFailure,
        },
        Some(report) if report.valid => ValidationVerdict::Valid,
        Some(report) => {
            let mut codes: Vec<String> = report
                .diagnostics
                .iter()
                .filter(|diagnostic| {
                    diagnostic.severity == crate::validation_diagnostic::ValidationSeverity::Error
                })
                .map(|diagnostic| diagnostic.code.as_str().to_owned())
                .collect();
            codes.sort_unstable();
            ValidationVerdict::Invalid { error_codes: codes }
        }
    }
}

fn codes_of(verdict: &ValidationVerdict) -> Option<&Vec<String>> {
    match verdict {
        ValidationVerdict::Invalid { error_codes } => Some(error_codes),
        _ => None,
    }
}

/// A **dedicated budget** for postconditions.
///
/// Postconditions need to project the input and the output once each,
/// for both the plan and the commit round; sharing the same deadline as
/// the repair itself would guarantee large documents time out. Timing
/// out here fails closed — postconditions are a gate, and deliberately
/// have no "undetermined" state (unlike the three-state `verdict_of`).
fn postcondition_control(limits: &ResourceLimits) -> ExecutionControl {
    ExecutionControl::for_limits(limits)
}

/// The first half of the preservation gate: the parts actually
/// rewritten must not escape the set the operation declared.
///
/// Enforced by both plan and commit, so plan can predict what commit
/// will do.
fn check_declared_parts(execution: &RepairExecution) -> Result<()> {
    let declared: BTreeSet<&str> = execution
        .declared_parts
        .iter()
        .map(String::as_str)
        .collect();
    match execution
        .rewritten
        .iter()
        .find(|(name, _)| !declared.contains(name.as_str()))
    {
        Some((undeclared, _)) => Err(PackageError::new(
            Diagnostic::error("REPAIR_PRESERVATION_VIOLATION").part(undeclared),
        )),
        None => Ok(()),
    }
}

fn read_additional_original_parts(
    source: &File,
    operation: &RepairOperation,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    operation
        .declared_parts()
        .into_iter()
        .filter(|name| name != TARGET_PART && name != "styles.xml")
        .map(|name| {
            read_part(source, &name, limits, control)
                .map(|bytes| (name.clone(), bytes))
                .map_err(|error| {
                    if error.diagnostic().code.as_str() == "TARGET_PART_COUNT_INVALID" {
                        PackageError::new(
                            Diagnostic::error("REPAIR_PRECONDITION_UNSUPPORTED").part(&name),
                        )
                    } else {
                        error
                    }
                })
        })
        .collect()
}

fn original_xml_parts<'a>(
    content: &'a [u8],
    styles: &'a [u8],
    additional: &'a [(String, Vec<u8>)],
) -> OriginalXmlParts<'a> {
    let mut originals = OriginalXmlParts::new([(TARGET_PART, content), ("styles.xml", styles)]);
    for (name, bytes) in additional {
        originals.insert(name, bytes);
    }
    originals
}

/// Plans a repair (dry-run: no staging is created, nothing is
/// published).
///
/// The precondition **does not require schema compliance**; the
/// improvement gate is decided right here, so the plan can preview the
/// delta.
pub fn plan_repair_operation(
    workspace: &Workspace,
    source_path: &RequestPath,
    operation: &RepairOperation,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<RepairMetric> {
    let mut source = workspace.open_source(source_path)?;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != source.identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let content = read_part(&source.file, TARGET_PART, limits, control)?;
    let styles = read_part(&source.file, "styles.xml", limits, control)?;
    let additional = read_additional_original_parts(&source.file, operation, limits, control)?;
    let originals = original_xml_parts(&content, &styles, &additional);
    // `before` comes from `inspect_package`, whose manifest has already
    // been cross-checked against the ZIP in both directions.
    let extras = if operation.needs_reference_corpus() {
        let declared: Vec<(String, String)> = before
            .manifest
            .file_entries
            .iter()
            .map(|e| (e.full_path.clone(), e.media_type.clone()))
            .collect();
        collect_extra_xml_parts(&source.file, &declared, limits, control)?
    } else {
        ExtraParts::default()
    };
    let execution = execute_repair_operation_with_parts(&originals, &extras, operation, control)?;
    // plan must predict commit: the declared-parts check and the
    // per-operation postconditions are enforced right here, otherwise
    // plan could succeed while commit fails.
    check_declared_parts(&execution)?;
    verify_repair_postconditions_with_parts(
        operation,
        &originals,
        &extras,
        &execution,
        &postcondition_control(limits),
    )?;
    if !execution
        .metric
        .direction
        .improved(execution.metric.before, execution.metric.after)
    {
        return Err(PackageError::code("REPAIR_METRIC_NOT_IMPROVED"));
    }
    Ok(execution.metric)
}

/// Commits a repair.
///
/// Differs from [`update_style_operations_validated`] in exactly two
/// ways: the precondition does not require the source to be compliant,
/// and the postcondition replaces "the output must be compliant" with
/// the preservation gates, with the validation verdict reported as
/// observed instead.
///
/// **This function is a thin wrapper that discards the rename pairs**:
/// callers that need the [`RenamedStyle`] sequence from the execution
/// that produced the artifact should use
/// [`update_repair_operation_validated_detailed`] instead. Both share
/// the same underlying implementation, so there is no risk of the two
/// paths drifting apart.
#[allow(clippy::too_many_arguments)]
pub fn update_repair_operation_validated(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    operation: &RepairOperation,
    repository_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<ValidationOdfVersion>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<RepairPackageUpdateReport> {
    update_repair_operation_validated_detailed(
        workspace,
        source_path,
        output_path,
        operation,
        repository_root,
        profile,
        expected_version,
        limits,
        control,
    )
    .map(|(report, _)| report)
}

/// Commits a repair, **plus** the rename pairs from the execution that
/// produced the artifact.
///
/// The returned [`RenamedStyle`] sequence is `RepairExecution.renamed`,
/// **in the order the engine produced them** — a postcondition on the
/// engine side checks `Vec` equality (sensitive to both order and
/// multiplicity), so what the caller sees must not be looser than what
/// the engine enforces; this must **not** be turned into a set or
/// reordered.
///
/// **Zero changes to `RepairPackageUpdateReport` or its serialized
/// shape**: the rename pairs travel in the second slot of the return
/// value, never entering the report, and [`RenamedStyle`] gets no serde
/// derive.
#[allow(clippy::too_many_arguments)]
pub fn update_repair_operation_validated_detailed(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    operation: &RepairOperation,
    repository_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<ValidationOdfVersion>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<(RepairPackageUpdateReport, Vec<RenamedStyle>)> {
    if source_path == output_path {
        return Err(PackageError::code("PATH_SOURCE_EQUALS_OUTPUT"));
    }
    control.check()?;
    let mut source = workspace.open_source(source_path)?;
    let original_identity = source.identity;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != original_identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }

    let source_validation = verdict_of(
        &mut source.file,
        repository_root,
        profile,
        expected_version,
        limits,
        validated_xml_bytes(&before),
    );

    let original_content = read_part(&source.file, TARGET_PART, limits, control)?;
    let original_styles = read_part(&source.file, "styles.xml", limits, control)?;
    let additional = read_additional_original_parts(&source.file, operation, limits, control)?;
    let originals = original_xml_parts(&original_content, &original_styles, &additional);
    // `before` comes from `inspect_package`, whose manifest has already
    // been cross-checked against the ZIP in both directions.
    let extras = if operation.needs_reference_corpus() {
        let declared: Vec<(String, String)> = before
            .manifest
            .file_entries
            .iter()
            .map(|e| (e.full_path.clone(), e.media_type.clone()))
            .collect();
        collect_extra_xml_parts(&source.file, &declared, limits, control)?
    } else {
        ExtraParts::default()
    };
    let execution = execute_repair_operation_with_parts(&originals, &extras, operation, control)?;

    // The improvement gate: strictly better, otherwise nothing is written.
    if !execution
        .metric
        .direction
        .improved(execution.metric.before, execution.metric.after)
    {
        return Err(PackageError::code("REPAIR_METRIC_NOT_IMPROVED"));
    }

    // The first half of the preservation gate, here: the parts actually
    // rewritten must not escape the declared set.
    check_declared_parts(&execution)?;

    // Per-operation postconditions. Given a dedicated budget; timing
    // out fails closed.
    verify_repair_postconditions_with_parts(
        operation,
        &originals,
        &extras,
        &execution,
        &postcondition_control(limits),
    )?;

    let replaced: Vec<(&str, &[u8])> = execution
        .rewritten
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    if replaced.is_empty() {
        return Err(PackageError::code("REPAIR_METRIC_NOT_IMPROVED"));
    }

    let parent = workspace.open_parent(output_path)?;
    ensure_output_absent(&parent)?;
    let (mut staging_file, mut staging) = create_staging(&parent)?;
    let staged_result = (|| {
        write_updated_archive(
            &source.file,
            &mut staging_file,
            &replaced,
            &before,
            control,
            FaultSelector::None,
        )?;
        staging_file
            .sync_all()
            .map_err(|_| PackageError::code("STAGING_SYNC_FAILED"))?;
        staging_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
        let after = inspect_package(&mut staging_file, limits, control)?;
        let expected: Vec<(&str, String)> = replaced
            .iter()
            .map(|(name, bytes)| (*name, sha256(bytes)))
            .collect();
        for (name, expected_sha256) in &expected {
            let staged = read_part(&staging_file, name, limits, control)?;
            if sha256(&staged) != *expected_sha256 {
                return Err(PackageError::code("TARGET_OUTPUT_BYTES_MISMATCH"));
            }
        }
        let expected_refs: Vec<(&str, &str)> = expected
            .iter()
            .map(|(name, sha)| (*name, sha.as_str()))
            .collect();
        // The second half of the preservation gate: a byte-for-byte
        // comparison of non-declared parts at the container level.
        let preservation = compare_update(&before, &after, &expected_refs)?;

        // Reported as observed — this does **not** fail just because
        // the output is non-compliant.
        let output_validation = verdict_of(
            &mut staging_file,
            repository_root,
            profile,
            expected_version,
            limits,
            validated_xml_bytes(&after),
        );
        let new_error_codes = match (codes_of(&source_validation), codes_of(&output_validation)) {
            (Some(before_codes), Some(after_codes)) => {
                let baseline: BTreeSet<&str> = before_codes.iter().map(String::as_str).collect();
                let mut added: Vec<String> = after_codes
                    .iter()
                    .filter(|code| !baseline.contains(code.as_str()))
                    .cloned()
                    .collect();
                added.sort_unstable();
                added.dedup();
                Some(added)
            }
            // Explicitly `None` when no baseline is available (either
            // side being Undetermined or Valid makes the comparison
            // meaningless).
            _ => None,
        };

        let original_again = inspect_package(&mut source.file, limits, control)?;
        if original_again.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }
        let mut reopened = workspace.open_source(source_path)?;
        if reopened.identity != original_identity {
            return Err(PackageError::code("SOURCE_IDENTITY_CHANGED_BEFORE_PUBLISH"));
        }
        let reopened_report = inspect_package(&mut reopened.file, limits, control)?;
        if reopened_report.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }
        let parent_again = workspace.open_parent(output_path)?;
        if parent_again.identity != parent.identity {
            return Err(PackageError::code("OUTPUT_PARENT_CHANGED_BEFORE_PUBLISH"));
        }
        ensure_output_absent(&parent)?;
        let warnings = publish_staging(&parent, &mut staging)?;
        Ok(RepairPackageUpdateReport {
            verdict: "PASS".to_owned(),
            published: true,
            source_path: source_path.as_str().to_owned(),
            output_path: output_path.as_str().to_owned(),
            source: before,
            output: after,
            name: operation.name().to_owned(),
            operation_version: operation.version(),
            metric: execution.metric.clone(),
            declared_parts: execution.declared_parts.clone(),
            rewritten_parts: replaced
                .iter()
                .map(|(name, _)| (*name).to_owned())
                .collect(),
            preservation,
            source_validation: source_validation.clone(),
            output_validation,
            new_error_codes,
            warnings,
        })
    })();
    match staged_result {
        // `renamed` comes from **the execution that produced the
        // artifact**, i.e. the `execution` from
        // `execute_repair_operation()` above — not the plan's
        // execution, and not any recomputation. The plan side goes
        // through `plan_repair_operation()`, which never reaches this
        // code.
        Ok(report) => Ok((report, execution.renamed)),
        Err(error) => match staging.cleanup() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(cleanup),
        },
    }
}

/// The package-layer entry point for read-only projection.
///
/// Only reads `content.xml` and `styles.xml`; never creates staging or
/// writes any part.
pub fn project_source_document(
    workspace: &Workspace,
    source_path: &RequestPath,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<DocumentProjection> {
    let mut source = workspace.open_source(source_path)?;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != source.identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let content = read_part(&source.file, TARGET_PART, limits, control)?;
    let styles = read_part(&source.file, "styles.xml", limits, control)?;
    project_text_document(&content, &styles, control)
}

/// The package-layer entry point for the read-only table grids.
///
/// Reads `content.xml` and `styles.xml` only; never creates staging or
/// writes any part.
pub fn project_source_tables(
    workspace: &Workspace,
    source_path: &RequestPath,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<TextTables> {
    let mut source = workspace.open_source(source_path)?;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != source.identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let content = read_part(&source.file, TARGET_PART, limits, control)?;
    let styles = read_part(&source.file, "styles.xml", limits, control)?;
    read_text_tables(&content, &styles, control)
}

/// Plans a sequence of style operations (dry-run: no staging is created,
/// nothing is published). Returns one report per operation, in order.
pub fn plan_style_operations_update(
    workspace: &Workspace,
    source_path: &RequestPath,
    operations: &[StyleOperation],
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<Vec<StyleMutationReport>> {
    let mut source = workspace.open_source(source_path)?;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != source.identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let content = read_part(&source.file, TARGET_PART, limits, control)?;
    let styles = read_part(&source.file, "styles.xml", limits, control)?;
    Ok(mutate_style_operations(&content, &styles, operations, control)?.reports)
}

#[allow(clippy::too_many_arguments)]
pub fn update_style_operations_validated(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    operations: &[StyleOperation],
    repository_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<ValidationOdfVersion>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ValidatedStylePackageUpdateReport> {
    const STYLES_PART: &str = "styles.xml";
    if source_path == output_path {
        return Err(PackageError::code("PATH_SOURCE_EQUALS_OUTPUT"));
    }
    control.check()?;
    let mut source = workspace.open_source(source_path)?;
    let original_identity = source.identity;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != original_identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let original_content = read_part(&source.file, TARGET_PART, limits, control)?;
    let original_styles = read_part(&source.file, STYLES_PART, limits, control)?;
    let outcome =
        mutate_style_operations(&original_content, &original_styles, operations, control)?;

    let mut replaced: Vec<(&str, &[u8])> = Vec::new();
    if let Some(bytes) = outcome.content_bytes.as_deref() {
        replaced.push((TARGET_PART, bytes));
    }
    if let Some(bytes) = outcome.styles_bytes.as_deref() {
        replaced.push((STYLES_PART, bytes));
    }
    if replaced.is_empty() {
        return Err(PackageError::code("OPERATION_POSTCONDITION_FAILED"));
    }

    let parent = workspace.open_parent(output_path)?;
    ensure_output_absent(&parent)?;
    let (mut staging_file, mut staging) = create_staging(&parent)?;
    let staged_result = (|| {
        write_updated_archive(
            &source.file,
            &mut staging_file,
            &replaced,
            &before,
            control,
            FaultSelector::None,
        )?;
        staging_file
            .sync_all()
            .map_err(|_| PackageError::code("STAGING_SYNC_FAILED"))?;
        staging_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
        let after = inspect_package(&mut staging_file, limits, control)?;
        let expected: Vec<(&str, String)> = replaced
            .iter()
            .map(|(name, bytes)| (*name, sha256(bytes)))
            .collect();
        for (name, expected_sha256) in &expected {
            let staged = read_part(&staging_file, name, limits, control)?;
            if sha256(&staged) != *expected_sha256 {
                return Err(PackageError::code("TARGET_OUTPUT_BYTES_MISMATCH"));
            }
        }
        let expected_refs: Vec<(&str, &str)> = expected
            .iter()
            .map(|(name, sha)| (*name, sha.as_str()))
            .collect();
        let preservation = compare_update(&before, &after, &expected_refs)?;

        staging_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
        let response = validate_package(
            &mut staging_file,
            repository_root,
            profile,
            expected_version,
            limits,
            control,
        );
        if response.tool_failure {
            return Err(PackageError::code("POSTVALIDATE_TOOL_FAILURE"));
        }
        let validation = response
            .report
            .ok_or_else(|| PackageError::code("POSTVALIDATE_REPORT_MISSING"))?;
        if !validation.valid {
            return Err(PackageError::code("POSTVALIDATE_DOCUMENT_INVALID"));
        }

        let original_again = inspect_package(&mut source.file, limits, control)?;
        if original_again.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }
        let mut reopened = workspace.open_source(source_path)?;
        if reopened.identity != original_identity {
            return Err(PackageError::code("SOURCE_IDENTITY_CHANGED_BEFORE_PUBLISH"));
        }
        let reopened_report = inspect_package(&mut reopened.file, limits, control)?;
        if reopened_report.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }
        let parent_again = workspace.open_parent(output_path)?;
        if parent_again.identity != parent.identity {
            return Err(PackageError::code("OUTPUT_PARENT_CHANGED_BEFORE_PUBLISH"));
        }
        ensure_output_absent(&parent)?;
        let warnings = publish_staging(&parent, &mut staging)?;
        Ok((
            StylePackageUpdateReport {
                verdict: "PASS".to_owned(),
                published: true,
                source_path: source_path.as_str().to_owned(),
                output_path: output_path.as_str().to_owned(),
                source_unchanged: true,
                source: before,
                output: after,
                operations: outcome.reports,
                rewritten_parts: replaced
                    .iter()
                    .map(|(name, _)| (*name).to_owned())
                    .collect(),
                preservation,
                warnings,
            },
            validation,
        ))
    })();
    match staged_result {
        Ok((update, validation)) => Ok(ValidatedStylePackageUpdateReport { update, validation }),
        Err(error) => match staging.cleanup() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(cleanup),
        },
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn update_representative_operations_inner(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    operations: &[RepresentativeOperation],
    limits: &ResourceLimits,
    control: &ExecutionControl,
    fault: FaultSelector,
    post_validation: PostValidation<'_>,
) -> Result<(RepresentativePackageUpdateReport, PackageValidationReport)> {
    if source_path == output_path {
        return Err(PackageError::code("PATH_SOURCE_EQUALS_OUTPUT"));
    }
    if fault.is(FaultPoint::DeadlineBeforeInspect) {
        return Err(PackageError::code("DEADLINE_EXCEEDED"));
    }
    control.check()?;
    let mut source = workspace.open_source(source_path)?;
    let original_identity = source.identity;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != original_identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let original_content = read_part(&source.file, TARGET_PART, limits, control)?;
    let mutation = mutate_representative_operations(
        &original_content,
        &before.package_media_type,
        operations,
        control,
    )?;

    let parent = workspace.open_parent(output_path)?;
    ensure_output_absent(&parent)?;
    if fault.is(FaultPoint::StagingCreate) {
        return Err(PackageError::code("STAGING_CREATE_FAILED"));
    }
    let (mut staging_file, mut staging) = create_staging(&parent)?;
    let staged_result = (|| {
        if fault.is(FaultPoint::CancelBeforeWrite) {
            return Err(PackageError::code("CANCELLED"));
        }
        if fault.is(FaultPoint::Write) {
            return Err(PackageError::code("WRITE_FAILED"));
        }
        if fault.is(FaultPoint::NoSpace) {
            return Err(PackageError::code("WRITE_NO_SPACE"));
        }
        write_updated_archive(
            &source.file,
            &mut staging_file,
            &[(TARGET_PART, mutation.bytes.as_slice())],
            &before,
            control,
            fault,
        )?;
        staging_file
            .sync_all()
            .map_err(|_| PackageError::code("STAGING_SYNC_FAILED"))?;
        if fault.is(FaultPoint::PostValidation) {
            return Err(PackageError::code("POSTVALIDATE_FAILED"));
        }
        staging_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
        let after = inspect_package(&mut staging_file, limits, control)?;
        let staged_content = read_part(&staging_file, TARGET_PART, limits, control)?;
        if sha256(&staged_content) != sha256(&mutation.bytes) {
            return Err(PackageError::code("TARGET_OUTPUT_BYTES_MISMATCH"));
        }
        let preservation =
            compare_update(&before, &after, &[(TARGET_PART, &sha256(&mutation.bytes))])?;

        staging_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
        let response = validate_package(
            &mut staging_file,
            post_validation.repository_root,
            post_validation.profile,
            post_validation.expected_version,
            limits,
            control,
        );
        if response.tool_failure {
            return Err(PackageError::code("POSTVALIDATE_TOOL_FAILURE"));
        }
        let validation = response
            .report
            .ok_or_else(|| PackageError::code("POSTVALIDATE_REPORT_MISSING"))?;
        if !validation.valid {
            return Err(PackageError::code("POSTVALIDATE_DOCUMENT_INVALID"));
        }

        let original_again = inspect_package(&mut source.file, limits, control)?;
        if original_again.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }
        let mut reopened = workspace.open_source(source_path)?;
        if reopened.identity != original_identity {
            return Err(PackageError::code("SOURCE_IDENTITY_CHANGED_BEFORE_PUBLISH"));
        }
        let reopened_report = inspect_package(&mut reopened.file, limits, control)?;
        if reopened_report.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }
        let parent_again = workspace.open_parent(output_path)?;
        if parent_again.identity != parent.identity {
            return Err(PackageError::code("OUTPUT_PARENT_CHANGED_BEFORE_PUBLISH"));
        }
        ensure_output_absent(&parent)?;
        if fault.is(FaultPoint::CancelBeforePublish) {
            return Err(PackageError::code("CANCELLED"));
        }
        if fault.is(FaultPoint::DeadlineBeforePublish) {
            return Err(PackageError::code("DEADLINE_EXCEEDED"));
        }
        if fault.is(FaultPoint::PublishRace) {
            create_competing_output(&parent)?;
        }
        if fault.is(FaultPoint::AtomicUnavailable) {
            return Err(PackageError::code("ATOMIC_PUBLISH_UNAVAILABLE"));
        }
        let warnings = publish_staging(&parent, &mut staging)?;
        Ok((
            RepresentativePackageUpdateReport {
                verdict: "PASS".to_owned(),
                published: true,
                source_path: source_path.as_str().to_owned(),
                output_path: output_path.as_str().to_owned(),
                source_unchanged: true,
                content_xml_serialize_count: 1,
                source: before,
                output: after,
                operations: mutation.reports,
                protected_semantic_sha256: mutation.protected_semantic_sha256,
                preservation,
                warnings,
            },
            validation,
        ))
    })();
    match staged_result {
        Ok(report) => Ok(report),
        Err(error) => match staging.cleanup() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(cleanup),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn update_content_xml_inner(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    case: &ReplaceTextCase,
    limits: &ResourceLimits,
    control: &ExecutionControl,
    fault: FaultSelector,
    post_validation: Option<PostValidation<'_>>,
) -> Result<UpdateOutcome> {
    if source_path == output_path {
        return Err(PackageError::code("PATH_SOURCE_EQUALS_OUTPUT"));
    }
    if case.source != source_path.as_str() || case.output != output_path.as_str() {
        return Err(PackageError::code("CASE_PATH_MISMATCH"));
    }
    if fault.is(FaultPoint::DeadlineBeforeInspect) {
        return Err(PackageError::code("DEADLINE_EXCEEDED"));
    }
    control.check()?;

    let mut source = workspace.open_source(source_path)?;
    let original_identity = source.identity;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != original_identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let original_content = read_part(&source.file, TARGET_PART, limits, control)?;
    let mutation = replace_bookmark_text(&original_content, case, control)?;

    let parent = workspace.open_parent(output_path)?;
    ensure_output_absent(&parent)?;
    if fault.is(FaultPoint::StagingCreate) {
        return Err(PackageError::code("STAGING_CREATE_FAILED"));
    }
    let (mut staging_file, mut staging) = create_staging(&parent)?;

    let staged_result = (|| {
        if fault.is(FaultPoint::CancelBeforeWrite) {
            return Err(PackageError::code("CANCELLED"));
        }
        if fault.is(FaultPoint::Write) {
            return Err(PackageError::code("WRITE_FAILED"));
        }
        if fault.is(FaultPoint::NoSpace) {
            return Err(PackageError::code("WRITE_NO_SPACE"));
        }
        write_updated_archive(
            &source.file,
            &mut staging_file,
            &[(TARGET_PART, mutation.bytes.as_slice())],
            &before,
            control,
            fault,
        )?;
        staging_file
            .sync_all()
            .map_err(|_| PackageError::code("STAGING_SYNC_FAILED"))?;

        if fault.is(FaultPoint::PostValidation) {
            return Err(PackageError::code("POSTVALIDATE_FAILED"));
        }
        staging_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
        let after = inspect_package(&mut staging_file, limits, control)?;
        let staged_content = read_part(&staging_file, TARGET_PART, limits, control)?;
        if sha256(&staged_content) != sha256(&mutation.bytes) {
            return Err(PackageError::code("TARGET_OUTPUT_BYTES_MISMATCH"));
        }
        let semantic_diff =
            compare_xml_semantics(&original_content, &staged_content, Some(case), control)?;
        let preservation =
            compare_update(&before, &after, &[(TARGET_PART, &sha256(&mutation.bytes))])?;

        let validation = if let Some(config) = post_validation {
            staging_file
                .seek(SeekFrom::Start(0))
                .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
            let response = validate_package(
                &mut staging_file,
                config.repository_root,
                config.profile,
                config.expected_version,
                limits,
                control,
            );
            if response.tool_failure {
                return Err(PackageError::code("POSTVALIDATE_TOOL_FAILURE"));
            }
            let report = response
                .report
                .ok_or_else(|| PackageError::code("POSTVALIDATE_REPORT_MISSING"))?;
            if !report.valid {
                return Err(PackageError::code("POSTVALIDATE_DOCUMENT_INVALID"));
            }
            Some(report)
        } else {
            None
        };

        let original_again = inspect_package(&mut source.file, limits, control)?;
        if original_again.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }
        let mut reopened = workspace.open_source(source_path)?;
        if reopened.identity != original_identity {
            return Err(PackageError::code("SOURCE_IDENTITY_CHANGED_BEFORE_PUBLISH"));
        }
        let reopened_report = inspect_package(&mut reopened.file, limits, control)?;
        if reopened_report.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }

        let parent_again = workspace.open_parent(output_path)?;
        if parent_again.identity != parent.identity {
            return Err(PackageError::code("OUTPUT_PARENT_CHANGED_BEFORE_PUBLISH"));
        }
        ensure_output_absent(&parent)?;
        if fault.is(FaultPoint::CancelBeforePublish) {
            return Err(PackageError::code("CANCELLED"));
        }
        if fault.is(FaultPoint::DeadlineBeforePublish) {
            return Err(PackageError::code("DEADLINE_EXCEEDED"));
        }
        if fault.is(FaultPoint::PublishRace) {
            create_competing_output(&parent)?;
        }
        if fault.is(FaultPoint::AtomicUnavailable) {
            return Err(PackageError::code("ATOMIC_PUBLISH_UNAVAILABLE"));
        }
        let warnings = publish_staging(&parent, &mut staging)?;

        Ok(UpdateOutcome {
            update: PackageUpdateReport {
                verdict: "PASS".to_owned(),
                published: true,
                source_path: source_path.as_str().to_owned(),
                output_path: output_path.as_str().to_owned(),
                source_unchanged: true,
                content_xml_serialize_count: 1,
                source: before,
                output: after,
                xml_mutation: mutation.report,
                semantic_diff,
                preservation,
                warnings,
            },
            validation,
        })
    })();

    match staged_result {
        Ok(report) => Ok(report),
        Err(error) => match staging.cleanup() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(cleanup),
        },
    }
}

/// The closed classification rule for "is this an XML media type".
///
/// For a manifest-declared media type string: take the substring before
/// the first `;`, trim leading and trailing ASCII whitespace, and
/// lowercase it using ASCII case folding. The result counts as an XML
/// media type **if and only if** it equals `text/xml`, equals
/// `application/xml`, or ends in `+xml` (per RFC 7303 §9 / RFC 6839
/// §4.1).
///
/// **Normalization only ever widens what counts as XML** (case,
/// parameters) — it only ever pushes an entry toward the fail-closed
/// side (scanned, or rejected by name), never toward the residual side.
///
/// This rule replaces earlier byte-content heuristics: classification
/// is answered by the package's own manifest, not by an entry's raw
/// bytes — distinguishing XML from non-XML over an unbounded byte space
/// was not a tractable approach.
pub(crate) fn is_xml_media_type(declared: &str) -> bool {
    // **ASCII whitespace, not Unicode whitespace.** `str::trim()` would
    // also strip U+00A0, U+3000, and similar — meaning a value like
    // `"\u{00A0}text/xml"` would end up trimmed and matched — but the
    // rule this implements is specifically "trim leading and trailing
    // **ASCII** whitespace", so the implementation must follow the rule
    // literally rather than delegating to Rust's broader definition of
    // whitespace.
    let head = declared
        .split(';')
        .next()
        .unwrap_or("")
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .to_ascii_lowercase();
    head == "text/xml" || head == "application/xml" || head.ends_with("+xml")
}

/// Splits entries other than `content.xml` / `styles.xml` into two
/// categories, based on the **manifest declaration**.
///
/// The classification source is the package's own
/// `META-INF/manifest.xml`, **not the entry's bytes**. Earlier attempts
/// used byte-content heuristics; distinguishing XML from non-XML by
/// content alone did not converge on a sound rule, so this reads the
/// declared media type from the manifest instead.
///
/// **Manifest absence or incompleteness never reaches this function.**
/// `plan` / `commit` have already gone through `inspect_package` ->
/// `validate_manifest` before calling this: a missing manifest yields
/// `ODF_MANIFEST_ENTRY_COUNT_INVALID`, an entry present in the ZIP but
/// absent from the manifest yields `ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED`,
/// and an entry declared in the manifest but absent from the ZIP yields
/// `ODF_MANIFEST_RESOURCE_MISSING`. **The declarations this function
/// reads have therefore always already been cross-checked in both
/// directions.** The contract has **zero fallback arms** — there is no
/// path that falls back to guessing when the manifest is unavailable.
///
/// **The archive is opened only once**: rebuilding a `ZipArchive` per
/// entry would be O(N^2) for N entries.
fn collect_extra_xml_parts(
    source: &File,
    manifest: &[(String, String)],
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ExtraParts> {
    let declared: std::collections::BTreeMap<&str, &str> = manifest
        .iter()
        .map(|(path, media)| (path.as_str(), media.as_str()))
        .collect();

    let mut reader = source
        .try_clone()
        .map_err(|_| PackageError::code("SOURCE_CLONE_FAILED"))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_SEEK_FAILED"))?;
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;

    let targets: Vec<usize> = (0..archive.len()).collect();

    let mut out = ExtraParts::default();
    for index in targets {
        control.check()?;
        let name = archive
            .file_names()
            .nth(index)
            .map(str::to_owned)
            .unwrap_or_default();
        let is_declared_xml = declared
            .get(name.as_str())
            .is_some_and(|m| is_xml_media_type(m));

        // ---- Every entry is classified the same way; `content.xml` and
        // `styles.xml` are the only exception.
        //
        // An earlier version unconditionally excluded five well-known
        // names from the corpus before this loop, regardless of whether
        // the manifest declared them as XML. That was unsound: if a
        // manifest legitimately declares `mimetype`,
        // `META-INF/manifest.xml`, or a directory entry as an XML media
        // type under the classification rule, it should be scanned like
        // any other declared-XML entry. Silently excluding it instead
        // means it never enters the corpus, never produces a diagnostic,
        // and never fails the operation — undercounting references,
        // which can let a still-referenced style get deleted as unused.
        //
        // `content.xml` and `styles.xml` remain unconditionally excluded
        // here, and that exclusion is correct: callers already read them
        // separately and fold their tokens into the corpus once each, so
        // their tokens are already present regardless of how this
        // function classifies them.
        //
        // The other three names are excluded only when they are *not*
        // declared as XML. An empirical survey of a real-world corpus
        // found `META-INF/manifest.xml` self-declared as XML in a small
        // minority of documents and never for `mimetype` or directory
        // entries; including those documents only ever grows the corpus,
        // which — given the monotonicity of this scan (a bigger corpus
        // can only delete less) — only makes deletion more conservative,
        // never less safe.
        //
        // A narrower fix that still special-cased all three names
        // ("exclude them only when not declared as XML") is not enough
        // either, because the contract for this scan is "always attempt
        // every entry": an entry excluded up front never even reaches
        // the undeclared-entry arm, which shrinks the corpus and pushes
        // toward deleting *more* — the dangerous direction. The same
        // construction that demonstrates the original bug (a candidate
        // name that appears only inside a self-declared-XML manifest's
        // `full-path` attribute) still applies when the manifest is
        // *not* declared as XML, so that narrower fix does not close the
        // gap.
        //
        // Hence every entry now goes through the same classification,
        // with `content.xml` / `styles.xml` as the only exception, for
        // the contractual reason above: callers already read them and
        // run `conservative_tokens` on each once, so their tokens are
        // already present in the corpus regardless; postconditions take
        // the same path (recomputed from the original styles tree and
        // content).
        if name == TARGET_PART || name == "styles.xml" {
            continue;
        }

        let Ok(mut entry) = archive.by_index(index) else {
            // This failure arm is covered by the same classification
            // discipline as above. An earlier version unconditionally
            // `continue`d here, so an entry declared as XML that could
            // not be retrieved would **silently** drop out of the
            // corpus — again undercounting references, in the dangerous
            // direction. In practice `inspect_package` has already
            // decompressed and verified every entry beforehand, so this
            // is hard to reach — but hard to reach is not the same as
            // unreachable.
            if is_declared_xml {
                out.declared_xml
                    .push((name, Err(UnreadableReason::ReadFailed)));
            }
            continue;
        };
        if entry.size() > limits.max_entry_uncompressed_bytes {
            // Declared as XML but exceeds the per-entry size limit, so
            // it cannot be read; this falls into the rejection domain
            // below.
            if is_declared_xml {
                out.declared_xml.push((
                    name,
                    Err(UnreadableReason::ResourceLimit {
                        actual: entry.size(),
                        allowed: limits.max_entry_uncompressed_bytes,
                    }),
                ));
            }
            continue;
        }
        let mut bytes = Vec::new();
        if entry.read_to_end(&mut bytes).is_err() {
            if is_declared_xml {
                out.declared_xml
                    .push((name, Err(UnreadableReason::ReadFailed)));
            }
            continue;
        }
        if is_declared_xml {
            out.declared_xml.push((name, Ok(bytes)));
        } else {
            out.undeclared.push(bytes);
        }
    }
    Ok(out)
}

/// The two ways an entry's payload can fail to be retrieved at all.
///
/// **This enum does not enumerate every possible rejection reason**
/// upstream of it. An earlier version of this doc comment claimed that,
/// while also omitting the dozen codes actually reachable on the parse
/// arm and carrying a `ParseRejected` variant that was never
/// constructed anywhere in the workspace. That variant has been
/// removed: errors on the parse arm are carried verbatim by their
/// underlying codes in `repair.rs`, without going through this type.
///
/// The two variants are **deliberately different categories**:
/// exceeding the per-entry size limit is a **resource condition**, the
/// same nature as the `LIMIT_ENTRY_SIZE_EXCEEDED` that `read_part()`
/// returns for `content.xml`; a corrupted compression stream is a
/// **document quality** issue, matching `REPAIR_XML_PART_UNREADABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadableReason {
    /// Exceeded the per-entry resource limit. **A resource condition**,
    /// carrying the boundary values.
    ResourceLimit { actual: u64, allowed: u64 },
    /// ZIP decompression failed, or the entry could not be retrieved.
    /// **A document-quality issue.**
    ReadFailed,
}

/// The two categories of extra entries produced by classification.
///
/// **The two are deliberately not equal in status**: `declared_xml` is
/// the domain a completeness guarantee **covers** — if any single entry
/// in it cannot be read, the whole operation is rejected by name;
/// `undeclared` **carries no such guarantee** — it is included when
/// readable (only ever shrinking the corpus otherwise, which is the
/// safe direction) and simply skipped when it is not.
#[derive(Debug, Default)]
pub struct ExtraParts {
    pub declared_xml: Vec<(String, std::result::Result<Vec<u8>, UnreadableReason>)>,
    pub undeclared: Vec<Vec<u8>>,
}

pub(crate) fn read_part(
    source: &File,
    part: &str,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<Vec<u8>> {
    let mut reader = source
        .try_clone()
        .map_err(|_| PackageError::code("SOURCE_CLONE_FAILED"))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_SEEK_FAILED"))?;
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    let indexes: Vec<_> = archive
        .file_names()
        .enumerate()
        .filter_map(|(index, name)| (name == part).then_some(index))
        .collect();
    if indexes.len() != 1 {
        return Err(PackageError::new(
            Diagnostic::error("TARGET_PART_COUNT_INVALID")
                .part(part)
                .boundary("targetPartCount", indexes.len() as u64, 1),
        ));
    }
    let mut file = archive
        .by_index(indexes[0])
        .map_err(|_| PackageError::new(Diagnostic::error("TARGET_PART_READ_FAILED").part(part)))?;
    if file.size() > limits.max_entry_uncompressed_bytes {
        return Err(PackageError::new(
            Diagnostic::error("LIMIT_ENTRY_SIZE_EXCEEDED")
                .part(part)
                .boundary(
                    "entryUncompressedBytes",
                    file.size(),
                    limits.max_entry_uncompressed_bytes,
                ),
        ));
    }
    let capacity = usize::try_from(file.size())
        .map_err(|_| PackageError::new(Diagnostic::error("TARGET_PART_SIZE_INVALID").part(part)))?;
    let mut output = Vec::with_capacity(capacity);
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        control.check()?;
        let count = file.read(&mut buffer).map_err(|_| {
            PackageError::new(Diagnostic::error("TARGET_PART_READ_FAILED").part(part))
        })?;
        if count == 0 {
            break;
        }
        output.extend_from_slice(&buffer[..count]);
        if output.len() as u64 > limits.max_entry_uncompressed_bytes {
            return Err(PackageError::new(
                Diagnostic::error("LIMIT_ENTRY_SIZE_EXCEEDED")
                    .part(part)
                    .boundary(
                        "entryActualUncompressedBytes",
                        output.len() as u64,
                        limits.max_entry_uncompressed_bytes,
                    ),
            ));
        }
    }
    if output.len() as u64 != file.size() {
        return Err(PackageError::new(
            Diagnostic::error("TARGET_PART_SIZE_MISMATCH").part(part),
        ));
    }
    Ok(output)
}

fn write_updated_archive(
    source: &File,
    staging: &mut File,
    parts: &[(&str, &[u8])],
    before: &InspectReport,
    control: &ExecutionControl,
    fault: FaultSelector,
) -> Result<()> {
    let mut reader = source
        .try_clone()
        .map_err(|_| PackageError::code("SOURCE_CLONE_FAILED"))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_SEEK_FAILED"))?;
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    let archive_comment: Box<[u8]> = archive.comment().to_vec().into_boxed_slice();
    staging
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
    let mut writer = ZipWriter::new(staging);
    let mut matched = vec![0_u64; parts.len()];

    for index in 0..archive.len() {
        control.check()?;
        let file = archive
            .by_index(index)
            .map_err(|_| PackageError::code("ZIP_DECODER_ENTRY_ERROR"))?;
        let raw = before
            .raw
            .entries
            .get(index)
            .ok_or_else(|| PackageError::code("ZIP_DECODER_ENTRY_COUNT_MISMATCH"))?;
        if file.name() != raw.name {
            return Err(PackageError::code("ZIP_DECODER_METADATA_MISMATCH"));
        }
        let source_system = zip::System::from((raw.version_made_by >> 8) as u8);
        let replacement = parts
            .iter()
            .position(|(part_name, _)| *part_name == file.name());
        if let Some(index) = replacement {
            matched[index] += 1;
            let name = file.name().to_owned();
            let mut options = file.options().system(source_system).into_full_options();
            if !file.comment().is_empty() {
                options = options.with_file_comment(file.comment());
            }
            writer
                .start_file(name, options)
                .map_err(|_| PackageError::code("TARGET_ENTRY_START_FAILED"))?;
            writer
                .write_all(parts[index].1)
                .map_err(|_| PackageError::code("WRITE_FAILED"))?;
        } else if file.is_dir() {
            let name = file.name().to_owned();
            let mut options = file.options().system(source_system).into_full_options();
            if !file.comment().is_empty() {
                options = options.with_file_comment(file.comment());
            }
            writer
                .add_directory(name, options)
                .map_err(|_| PackageError::code("DIRECTORY_ENTRY_WRITE_FAILED"))?;
        } else {
            writer
                .raw_copy_file(file)
                .map_err(|_| PackageError::code("RAW_COPY_FAILED"))?;
        }
        if fault.is(FaultPoint::CancelDuringCopy) {
            return Err(PackageError::code("CANCELLED"));
        }
        if fault.is(FaultPoint::DeadlineDuringCopy) {
            return Err(PackageError::code("DEADLINE_EXCEEDED"));
        }
    }
    if matched.iter().any(|count| *count != 1) {
        return Err(PackageError::code("TARGET_PART_COUNT_INVALID"));
    }
    writer
        .set_raw_comment(archive_comment)
        .map_err(|_| PackageError::code("ARCHIVE_COMMENT_WRITE_FAILED"))?;
    writer
        .finish()
        .map_err(|_| PackageError::code("ZIP_FINISH_FAILED"))?;
    Ok(())
}

fn compare_update(
    before: &InspectReport,
    after: &InspectReport,
    expected_parts: &[(&str, &str)],
) -> Result<UpdatePreservationSummary> {
    if before.entries.len() != after.entries.len()
        || before.raw.entries.len() != after.raw.entries.len()
    {
        return Err(PackageError::code("PRESERVE_ENTRY_COUNT_MISMATCH"));
    }
    if before.package_media_type != after.package_media_type || before.manifest != after.manifest {
        return Err(PackageError::code("PRESERVE_MANIFEST_MISMATCH"));
    }
    if before.raw.archive_comment_bytes != after.raw.archive_comment_bytes
        || before.raw.archive_comment_sha256 != after.raw.archive_comment_sha256
    {
        return Err(PackageError::code("PRESERVE_ARCHIVE_COMMENT_MISMATCH"));
    }

    let mut target_entries_changed = 0_u64;
    let mut non_target_content_matched_entries = 0_u64;
    let mut non_target_raw_payload_matched_entries = 0_u64;
    for (left, right) in before.entries.iter().zip(&after.entries) {
        if left.order != right.order
            || left.name != right.name
            || left.kind != right.kind
            || left.compression_method != right.compression_method
        {
            return Err(PackageError::new(
                Diagnostic::error("PRESERVE_ENTRY_STRUCTURE_MISMATCH").part(&left.name),
            ));
        }
        if let Some((_, expected_sha256)) = expected_parts
            .iter()
            .find(|(part_name, _)| *part_name == left.name)
        {
            if right.content_sha256 != *expected_sha256
                || left.content_sha256 == right.content_sha256
            {
                return Err(PackageError::code("TARGET_ENTRY_CHANGE_MISMATCH"));
            }
            target_entries_changed += 1;
            continue;
        }
        if left.crc32 != right.crc32
            || left.compressed_bytes != right.compressed_bytes
            || left.uncompressed_bytes != right.uncompressed_bytes
            || left.actual_uncompressed_bytes != right.actual_uncompressed_bytes
            || left.content_sha256 != right.content_sha256
        {
            return Err(PackageError::new(
                Diagnostic::error("PRESERVE_CONTENT_MISMATCH").part(&left.name),
            ));
        }
        non_target_content_matched_entries += 1;
        if left.raw_payload_sha256 != right.raw_payload_sha256 {
            return Err(PackageError::new(
                Diagnostic::error("PRESERVE_RAW_PAYLOAD_MISMATCH").part(&left.name),
            ));
        }
        non_target_raw_payload_matched_entries += 1;
    }
    if target_entries_changed != expected_parts.len() as u64 {
        return Err(PackageError::code("TARGET_PART_COUNT_INVALID"));
    }

    let mut classified = BTreeSet::new();
    if before.source_sha256 != after.source_sha256 {
        classified.insert("WHOLE_ARCHIVE_CHANGED");
    }
    if before.source_bytes != after.source_bytes {
        classified.insert("WHOLE_ARCHIVE_SIZE_CHANGED");
    }
    if before.raw.central_directory_offset != after.raw.central_directory_offset
        || before.raw.central_directory_bytes != after.raw.central_directory_bytes
        || before.raw.central_directory_sha256 != after.raw.central_directory_sha256
    {
        classified.insert("CENTRAL_DIRECTORY_REBUILT");
    }

    for (left, right) in before.raw.entries.iter().zip(&after.raw.entries) {
        let header_normalizations = classify_header_normalizations(
            &left.name,
            left.flags,
            right.flags,
            left.data_descriptor_bytes,
            left.data_descriptor_sha256.is_some(),
            right.data_descriptor_bytes,
            right.data_descriptor_sha256.is_some(),
            left.compression_method,
            right.compression_method,
        );
        if left.central_index != right.central_index
            || left.local_order != right.local_order
            || left.name != right.name
            || left.compression_method != right.compression_method
            || (left.flags != right.flags && header_normalizations.is_none())
            || left.modified_time != right.modified_time
            || left.modified_date != right.modified_date
            || left.central_extra_sha256 != right.central_extra_sha256
            || left.local_extra_sha256 != right.local_extra_sha256
            || left.entry_comment_sha256 != right.entry_comment_sha256
        {
            return Err(PackageError::new(
                Diagnostic::error("PRESERVE_CONTAINER_UNCLASSIFIED_DIFF").part(&left.name),
            ));
        }
        let header_normalizations = header_normalizations.unwrap_or_default();
        if header_normalizations.utf8_flag {
            classified.insert("UTF8_FLAG_NORMALIZATION");
        }
        if header_normalizations.data_descriptor {
            classified.insert("DATA_DESCRIPTOR_NORMALIZATION");
        }
        if header_normalizations.deflate_level_hint {
            classified.insert("DEFLATE_LEVEL_HINT_NORMALIZATION");
        }
        if left.version_made_by != right.version_made_by
            || left.version_needed != right.version_needed
            || left.local_version_needed != right.local_version_needed
        {
            classified.insert("VERSION_HEADER_NORMALIZATION");
        }
        if left.internal_attributes != right.internal_attributes
            || left.external_attributes != right.external_attributes
        {
            classified.insert("FILE_ATTRIBUTE_NORMALIZATION");
        }
        if left.local_header_offset != right.local_header_offset
            || left.data_start != right.data_start
        {
            classified.insert("ENTRY_OFFSET_SHIFT");
        }
        if left.central_record_sha256 != right.central_record_sha256
            || left.local_record_sha256 != right.local_record_sha256
        {
            classified.insert("HEADER_SERIALIZATION");
        }
        if expected_parts
            .iter()
            .any(|(part_name, _)| *part_name == left.name)
        {
            if left.crc32 == right.crc32
                || left.raw_payload_sha256 == right.raw_payload_sha256
                || right.uncompressed_bytes == 0
            {
                return Err(PackageError::code("TARGET_RAW_CHANGE_MISMATCH"));
            }
            if !header_normalizations.data_descriptor
                && (left.data_descriptor_sha256 != right.data_descriptor_sha256
                    || left.data_descriptor_bytes != right.data_descriptor_bytes)
            {
                return Err(PackageError::code("PRESERVE_CONTAINER_UNCLASSIFIED_DIFF"));
            }
            classified.insert("TARGET_ENTRY_REWRITTEN");
        } else if left.crc32 != right.crc32
            || left.compressed_bytes != right.compressed_bytes
            || left.uncompressed_bytes != right.uncompressed_bytes
            || left.raw_payload_sha256 != right.raw_payload_sha256
            || (!header_normalizations.data_descriptor
                && (left.data_descriptor_sha256 != right.data_descriptor_sha256
                    || left.data_descriptor_bytes != right.data_descriptor_bytes))
        {
            return Err(PackageError::new(
                Diagnostic::error("PRESERVE_CONTAINER_UNCLASSIFIED_DIFF").part(&left.name),
            ));
        }
    }

    Ok(UpdatePreservationSummary {
        target_part: expected_parts
            .iter()
            .map(|(part_name, _)| *part_name)
            .collect::<Vec<_>>()
            .join("+"),
        target_entries_changed,
        non_target_content_matched_entries,
        non_target_raw_payload_matched_entries,
        entry_structure_matched_entries: before.entries.len() as u64,
        manifest_equal: true,
        archive_comment_equal: true,
        classified_differences: classified
            .into_iter()
            .map(|code| ContainerDifference {
                code: code.to_owned(),
                classification: "EXPECTED_SINGLE_ENTRY_UPDATE".to_owned(),
            })
            .collect(),
        unclassified_diff_count: 0,
    })
}

#[cfg(not(test))]
fn create_competing_output(parent: &OpenedParent) -> Result<()> {
    use rustix::fs::{Mode, OFlags, openat};
    openat(
        &parent.fd,
        parent.leaf.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )
    .map(drop)
    .map_err(|_| PackageError::code("FAULT_INJECTION_SETUP_FAILED"))
}

#[cfg(test)]
fn create_competing_output(parent: &OpenedParent) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::process::Command;

    let target = format!(
        "/proc/{}/fd/{}/{}",
        std::process::id(),
        parent.fd.as_raw_fd(),
        parent.leaf
    );
    let status = Command::new("/usr/bin/python3")
        .args([
            "-c",
            "import os,sys; fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.close(fd)",
            target.as_str(),
        ])
        .status()
        .map_err(|_| PackageError::code("TEST_RACE_PROCESS_FAILED"))?;
    if !status.success() {
        return Err(PackageError::code("TEST_RACE_PROCESS_FAILED"));
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::{
        CellRangeOperation, OperationPrecondition, PresentationTextOperation,
        RepresentativeOperation, ScalarValue, TextBlockOperation,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST: AtomicU64 = AtomicU64::new(0);

    /// The serde representation of the cause vocabulary matches its
    /// public string, and `Undetermined` can never be constructed
    /// without a cause.
    #[test]
    fn verdict_cause_vocabulary_matches_public_strings() {
        let causes = [
            VerdictUndeterminedCause::NotAttemptedSizeLimit,
            VerdictUndeterminedCause::DeadlineBudgetExceeded,
            VerdictUndeterminedCause::NotAttemptedPlanPhase,
            VerdictUndeterminedCause::ToolFailure,
        ];
        for cause in causes {
            let verdict = ValidationVerdict::Undetermined { cause };
            let json = serde_json::to_value(&verdict).unwrap();
            assert_eq!(
                json,
                serde_json::json!({ "verdict": "undetermined", "cause": cause.as_str() })
            );
        }
        assert_eq!(
            serde_json::to_value(ValidationVerdict::Valid).unwrap(),
            serde_json::json!({ "verdict": "valid" })
        );
    }

    // ================= Collection-layer coverage =================
    //
    // A mutation test showed that short-circuiting
    // `collect_extra_xml_parts` to always return an empty corpus left
    // the entire test suite green: every other test exercising this
    // classification logic constructed `ExtraParts` by hand and called
    // `execute_repair_operation` directly, completely bypassing
    // `collect_extra_xml_parts` itself.
    //
    // The tests below feed a real ZIP through the collection layer
    // directly, to close that gap.

    /// Builds a minimal package: `mimetype`, `content.xml`,
    /// `styles.xml`, `META-INF/manifest.xml`, plus any extra entries
    /// the caller specifies.
    use std::io::Cursor;
    use zip::CompressionMethod;
    const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
    const STYLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
    const TEXT_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";

    fn package_for_collector(extra: &[(&str, &[u8])]) -> PathBuf {
        write_package(package_bytes_for_collector(
            extra,
            CompressionMethod::Deflated,
        ))
    }

    fn write_package(bytes: Vec<u8>) -> PathBuf {
        let path = test_dir().join("source.odt");
        fs::write(&path, bytes).unwrap();
        path
    }

    fn package_bytes_for_collector(
        extra: &[(&str, &[u8])],
        extra_method: CompressionMethod,
    ) -> Vec<u8> {
        use zip::write::SimpleFileOptions;
        let mut cursor = Cursor::new(Vec::new());
        let mut writer = ZipWriter::new(&mut cursor);
        writer
            .start_file(
                "mimetype",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
        writer
            .write_all(b"application/vnd.oasis.opendocument.text")
            .unwrap();
        for (name, bytes) in [
            ("content.xml", b"<c/>".as_slice()),
            ("styles.xml", b"<s/>".as_slice()),
            ("META-INF/manifest.xml", b"<m n=\"WW8Num1\"/>".as_slice()),
        ] {
            writer
                .start_file(name, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        for (name, bytes) in extra {
            if name.ends_with('/') {
                writer
                    .add_directory(name.trim_end_matches('/'), SimpleFileOptions::default())
                    .unwrap();
            } else {
                writer
                    .start_file(
                        *name,
                        SimpleFileOptions::default().compression_method(extra_method),
                    )
                    .unwrap();
                writer.write_all(bytes).unwrap();
            }
        }
        writer.finish().unwrap();
        cursor.into_inner()
    }

    fn collect(
        path: &Path,
        declared: &[(&str, &str)],
        limits: &ResourceLimits,
    ) -> Result<ExtraParts> {
        let manifest: Vec<(String, String)> = declared
            .iter()
            .map(|(n, m)| ((*n).to_owned(), (*m).to_owned()))
            .collect();
        let file = File::open(path).unwrap();
        collect_extra_xml_parts(&file, &manifest, limits, &ExecutionControl::default())
    }

    fn declared_names(parts: &ExtraParts) -> Vec<String> {
        parts.declared_xml.iter().map(|(n, _)| n.clone()).collect()
    }

    /// If any of the three special names is declared as XML, it must
    /// **not** be silently dropped.
    ///
    /// An earlier version's up-front filter excluded them
    /// unconditionally. A real-world corpus survey found
    /// `META-INF/manifest.xml` self-declared as XML in a handful of
    /// documents, so this is not a purely theoretical case.
    #[test]
    fn collection_layer_must_not_silently_drop_xml_declared_special_names() {
        let path = package_for_collector(&[("Junk/", b"")]);
        let parts = collect(
            &path,
            &[
                ("mimetype", "text/xml"),
                ("META-INF/manifest.xml", "text/xml"),
                ("Junk/", "text/xml"),
            ],
            &ResourceLimits::default(),
        )
        .unwrap();
        let names = declared_names(&parts);
        for expected in ["mimetype", "META-INF/manifest.xml", "Junk/"] {
            assert!(
                names.iter().any(|n| n == expected),
                "{expected} is declared as XML, so it must be in the declared-XML set; got {names:?}"
            );
        }
    }

    /// Control case: when the same three special names are **not**
    /// declared as XML, they go into the **undeclared arm** — they are
    /// not simply dropped.
    ///
    /// The contract for this scan is "always attempt every entry". A
    /// narrower fix that only rescued these names into the
    /// declared-XML set while still excluding them from the undeclared
    /// arm would still shrink the corpus, pushing toward deleting more
    /// — the dangerous direction.
    #[test]
    fn special_names_not_declared_as_xml_go_to_the_undeclared_arm() {
        let path = package_for_collector(&[("Junk/", b"")]);
        let parts = collect(
            &path,
            &[
                ("mimetype", "application/octet-stream"),
                ("META-INF/manifest.xml", "application/octet-stream"),
                ("Junk/", "application/octet-stream"),
            ],
            &ResourceLimits::default(),
        )
        .unwrap();
        assert!(
            declared_names(&parts).is_empty(),
            "not declared as XML, so it must not be in the declared-XML set"
        );
        assert_eq!(
            parts.undeclared.len(),
            3,
            "but they must be in the undeclared arm -- the contract requires attempting every entry; dropping them would shrink the corpus and lead to over-deletion"
        );
        assert!(
            parts
                .undeclared
                .iter()
                .any(|b| b.windows(8).any(|w| w == b"WW8Num1\"")),
            "the manifest's `full-path` attribute value must actually make it into the corpus"
        );
    }

    /// `content.xml` / `styles.xml` **remain unconditionally excluded
    /// here, and that is correct**: callers read them separately and
    /// fold their tokens into the corpus through a different path. A
    /// real-world corpus survey found both declared as `text/xml`
    /// across every document checked.
    #[test]
    fn content_and_styles_are_not_double_collected_even_when_declared_as_xml() {
        let path = package_for_collector(&[]);
        let parts = collect(
            &path,
            &[("content.xml", "text/xml"), ("styles.xml", "text/xml")],
            &ResourceLimits::default(),
        )
        .unwrap();
        assert!(
            declared_names(&parts).is_empty(),
            "`content.xml` / `styles.xml` must not be collected twice"
        );
        // But the rest of the package's entries (`mimetype`, the
        // manifest) are still attempted, per the always-attempt
        // contract.
        assert_eq!(parts.undeclared.len(), 2);
        assert!(
            parts
                .undeclared
                .iter()
                .all(|b| b != b"<c/>" && b != b"<s/>"),
            "the excluded entries must be exactly those two, and nothing else"
        );
    }

    /// The collection layer's three push decisions.
    ///
    /// This test catches a mutation that short-circuits
    /// `collect_extra_xml_parts` into always returning an empty corpus.
    #[test]
    fn collection_layer_classification_and_payload_arms() {
        let path = package_for_collector(&[
            ("extra.xml", br#"<?xml version="1.0"?><r n="WW8Num1"/>"#),
            ("extra.rdf", br#"<?xml version="1.0"?><r/>"#),
            ("extra.bin", b"\x00\x01\x02"),
        ]);
        let parts = collect(
            &path,
            &[
                ("extra.xml", "text/xml"),
                ("extra.rdf", "application/rdf+xml"),
                ("extra.bin", "application/octet-stream"),
            ],
            &ResourceLimits::default(),
        )
        .unwrap();
        let names = declared_names(&parts);
        // **Order is pinned down too**: reversing the collection order
        // would pass this test unless the order is checked explicitly.
        // `declared_xml` is a `Vec`, and its order determines which
        // entry gets named in `detail` when multiple declared-XML parts
        // are simultaneously unreadable; the contract requires this to
        // be **deterministic**.
        assert_eq!(
            names,
            vec!["extra.xml".to_owned(), "extra.rdf".to_owned()],
            "exactly the two entries the classification rule counts as XML, in archive order (the `+xml` suffix counts too)"
        );
        assert!(
            parts
                .declared_xml
                .iter()
                .all(|(_, payload)| payload.is_ok()),
            "all three must have their bytes read successfully"
        );
        // `extra.bin` plus `mimetype` plus the manifest (the latter two
        // are not declared as XML in this test).
        assert_eq!(
            parts.undeclared.len(),
            3,
            "everything not declared as XML goes into the undeclared arm"
        );
        assert!(
            parts
                .undeclared
                .iter()
                .any(|b| *b == vec![0x00, 0x01, 0x02])
        );
    }

    /// Whether the collection layer is actually invoked on the
    /// production path.
    ///
    /// `needs_reference_corpus()` is the **only** switch in `plan` /
    /// `commit` that decides whether to build the whole-package
    /// reference corpus. If it always returned `false`,
    /// `collect_extra_xml_parts` would never be called on the
    /// production path at all, silently emptying the whole-package
    /// reference-scan domain — the dangerous direction, since an empty
    /// corpus deletes the most. This is the only test that exercises
    /// the real end-to-end path.
    ///
    /// No other test in the workspace calls `plan_repair_operation` /
    /// `update_repair_operation_validated` with
    /// `DeleteUnusedConvertedNamedStyles`; every other test feeds
    /// `execute_repair_operation` directly, bypassing this gate
    /// entirely. A minimal package shared by both entry points: the
    /// candidate `WW8Num1`'s **only** reference lives in an extra part.
    /// If the corpus is built, it survives (2 before, 1 after); if not,
    /// it gets deleted (0 after).
    fn package_for_corpus_gate() -> PathBuf {
        use zip::write::SimpleFileOptions;
        // The candidate `WW8Num1`'s **only** reference lives in an
        // extra part. If the corpus is built, it survives (2 before, 1
        // after); if not, it gets deleted (0 after).
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}"><office:styles><style:style style:name="WW8Num1" style:family="paragraph"/><style:style style:name="WW_TextBody" style:family="paragraph"/></office:styles></office:document-styles>"#
        );
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body><office:text><text:p>x</text:p></office:text></office:body></office:document-content>"#
        );
        let mime = "application/vnd.oasis.opendocument.text";
        let manifest = format!(
            r#"<?xml version="1.0"?><m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><m:file-entry m:full-path="/" m:media-type="{mime}"/><m:file-entry m:full-path="content.xml" m:media-type="text/xml"/><m:file-entry m:full-path="styles.xml" m:media-type="text/xml"/><m:file-entry m:full-path="extra.xml" m:media-type="text/xml"/></m:manifest>"#
        );
        let root = test_dir();
        fs::create_dir(root.join("output")).unwrap();
        {
            let mut writer = ZipWriter::new(File::create(root.join("input.odt")).unwrap());
            writer
                .start_file(
                    "mimetype",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(mime.as_bytes()).unwrap();
            for (name, bytes) in [
                ("content.xml", content.as_bytes()),
                ("styles.xml", styles.as_bytes()),
                (
                    "extra.xml",
                    br#"<?xml version="1.0"?><r n="WW8Num1"/>"#.as_slice(),
                ),
                ("META-INF/manifest.xml", manifest.as_bytes()),
            ] {
                writer
                    .start_file(name, SimpleFileOptions::default())
                    .unwrap();
                writer.write_all(bytes).unwrap();
            }
            writer.finish().unwrap();
        }
        root
    }

    #[test]
    fn production_path_must_actually_build_the_corpus() {
        let root = package_for_corpus_gate();
        let workspace = Workspace::open(&root).unwrap();
        let metric = plan_repair_operation(
            &workspace,
            &RequestPath::parse("input.odt").unwrap(),
            &RepairOperation::DeleteUnusedConvertedNamedStyles,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .expect("planning a legal source must not fail");
        assert_eq!(metric.before, 2, "two fingerprint candidates");
        assert_eq!(
            metric.after, 1,
            "`WW8Num1`'s only reference lives in an extra part -- if the production path does not \
             actually build the corpus, it gets counted as unreferenced and deleted (after becomes \
             0). This pins down whether the `needs_reference_corpus()` gate actually takes effect \
             on the production path"
        );
    }

    #[test]
    fn missing_declared_settings_part_is_named_on_plan_and_commit() {
        let root = package_for_corpus_gate();
        let workspace = Workspace::open(&root).unwrap();
        let source = RequestPath::parse("input.odt").unwrap();
        let plan_error = plan_repair_operation(
            &workspace,
            &source,
            &RepairOperation::BindDocumentSettings,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(
            plan_error.diagnostic().code,
            "REPAIR_PRECONDITION_UNSUPPORTED"
        );
        assert_eq!(
            plan_error.diagnostic().part.as_deref(),
            Some("settings.xml")
        );

        let commit_error = update_repair_operation_validated(
            &workspace,
            &source,
            &RequestPath::parse("output/missing-settings.odt").unwrap(),
            &RepairOperation::BindDocumentSettings,
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
            ValidationProfile::StrictOdf,
            None,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(
            commit_error.diagnostic().code,
            "REPAIR_PRECONDITION_UNSUPPORTED"
        );
        assert_eq!(
            commit_error.diagnostic().part.as_deref(),
            Some("settings.xml")
        );
    }

    /// The same gate, on the commit side.
    ///
    /// [`production_path_must_actually_build_the_corpus`] only exercises
    /// one of the two production entry points (`plan_repair_operation`
    /// and `update_repair_operation_validated`). Disabling the
    /// equivalent gate on the commit side left every test green, so
    /// this test covers it explicitly.
    ///
    /// A repair's precondition does **not** require schema compliance,
    /// so the same minimal package used on the plan side can be reused
    /// here without constructing a compliant document.
    #[test]
    fn commit_side_must_also_actually_build_the_corpus() {
        let root = package_for_corpus_gate();
        let workspace = Workspace::open(&root).unwrap();
        let report = update_repair_operation_validated(
            &workspace,
            &RequestPath::parse("input.odt").unwrap(),
            &RequestPath::parse("output/out.odt").unwrap(),
            &RepairOperation::DeleteUnusedConvertedNamedStyles,
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
            ValidationProfile::StrictOdf,
            None,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .expect("committing a legal source must not fail");
        assert_eq!(report.metric.before, 2, "two fingerprint candidates");
        assert_eq!(
            report.metric.after, 1,
            "`WW8Num1`'s only reference lives in an extra part -- if the commit side does not \
             actually build the corpus, it gets counted as unreferenced and deleted (after \
             becomes 0). plan and commit must not give different answers for the same document"
        );
    }

    /// Both construction points for `UnreadableReason::ReadFailed`.
    ///
    /// Reverting either failure arm (`by_index`, or `read_to_end`) back
    /// to a silent `continue` left every test green — neither arm had
    /// test coverage. One of the two is a documented behavior change
    /// (turning a silent skip into a named failure for the `by_index`
    /// arm) that had no test enforcing it.
    ///
    /// Both cases corrupt the raw ZIP bytes directly, since the `zip`
    /// writer's own API cannot produce a broken entry: one corrupts the
    /// local file header signature (`by_index` fails to retrieve it),
    /// the other alters a STORED entry's payload without updating its
    /// CRC (`read_to_end` fails on an EOF mismatch).
    #[test]
    fn collection_layer_has_two_read_failed_construction_points() {
        // ---- (1) `read_to_end` failure: STORED payload does not match its CRC
        let payload = b"AAAAAAAAAAAAAAAA";
        let mut bytes = package_bytes_for_collector(
            &[("broken.xml", payload.as_slice())],
            CompressionMethod::Stored,
        );
        let at = bytes
            .windows(payload.len())
            .position(|w| w == payload.as_slice())
            .expect("the STORED payload must appear verbatim in the bytes");
        bytes[at] = b'B';
        let parts = collect(
            &write_package(bytes),
            &[("broken.xml", "text/xml")],
            &ResourceLimits::default(),
        )
        .unwrap();
        assert_eq!(
            parts.declared_xml,
            vec![("broken.xml".to_owned(), Err(UnreadableReason::ReadFailed))],
            "declared as XML but decompression/CRC fails, so it must be named -- not silently skipped"
        );

        // ---- (2) `by_index` failure: the local file header signature is corrupted
        let mut bytes = package_bytes_for_collector(
            &[("ghost.xml", b"<r/>".as_slice())],
            CompressionMethod::Stored,
        );
        // Find `ghost.xml`'s local header (the name length and name
        // start 26 bytes after the signature).
        let at = bytes
            .windows(4)
            .position(|w| w == b"PK\x03\x04")
            .map(|first| {
                let mut cursor = first;
                loop {
                    let name_at = cursor + 30;
                    let len = u16::from_le_bytes([bytes[cursor + 26], bytes[cursor + 27]]) as usize;
                    if &bytes[name_at..name_at + len] == b"ghost.xml" {
                        break cursor;
                    }
                    cursor += 1 + bytes[cursor + 1..]
                        .windows(4)
                        .position(|w| w == b"PK\x03\x04")
                        .expect("the next local header must be found");
                }
            })
            .expect("the local header must be found");
        bytes[at + 3] = 0x05; // `PK\x03\x04` -> `PK\x03\x05`
        let parts = collect(
            &write_package(bytes),
            &[("ghost.xml", "text/xml")],
            &ResourceLimits::default(),
        )
        .unwrap();
        assert_eq!(
            parts.declared_xml,
            vec![("ghost.xml".to_owned(), Err(UnreadableReason::ReadFailed))],
            "declared as XML but `by_index` cannot retrieve it, so it must be named -- not silently skipped"
        );

        // ---- (3) **Control case**: the same broken entry must be
        // silently skipped when it is **not** declared as XML.
        //
        // A mutation that makes both arms always name the failure
        // (ignoring `is_declared_xml`) survived every other test — only
        // the declared-XML side of this branch had coverage. Always
        // naming the failure would reject an otherwise legal document
        // (one with a single broken non-XML entry) outright; that is
        // fail-closed in direction, but contradicts the contract for
        // undeclared entries, which is "carries no guarantee, skip on
        // failure".
        let mut bytes = package_bytes_for_collector(
            &[("ghost.xml", b"<r/>".as_slice())],
            CompressionMethod::Stored,
        );
        let at = bytes
            .windows(4)
            .position(|w| w == b"PK\x03\x04")
            .map(|first| {
                let mut cursor = first;
                loop {
                    let name_at = cursor + 30;
                    let len = u16::from_le_bytes([bytes[cursor + 26], bytes[cursor + 27]]) as usize;
                    if &bytes[name_at..name_at + len] == b"ghost.xml" {
                        break cursor;
                    }
                    cursor += 1 + bytes[cursor + 1..]
                        .windows(4)
                        .position(|w| w == b"PK\x03\x04")
                        .expect("the next local header must be found");
                }
            })
            .expect("the local header must be found");
        bytes[at + 3] = 0x05;
        let parts = collect(
            &write_package(bytes),
            &[("ghost.xml", "application/octet-stream")],
            &ResourceLimits::default(),
        )
        .expect("an entry not declared as XML that cannot be retrieved must not fail the whole operation");
        assert!(
            parts.declared_xml.is_empty(),
            "not declared as XML, so it must not be in the declared-XML set (the undeclared arm carries no guarantee)"
        );
        // `mimetype` and the manifest already go into the undeclared
        // arm under the always-attempt contract; the broken
        // `ghost.xml` cannot have its bytes retrieved, so it is **not**
        // among them.
        assert_eq!(parts.undeclared.len(), 2, "only mimetype and the manifest");
        assert!(
            !parts.undeclared.iter().any(|b| b == b"<r/>"),
            "an entry whose bytes cannot be retrieved must not appear in the undeclared arm"
        );

        // ---- (4) The same guard, on the `read_to_end` arm.
        //
        // Case (3) above only exercises the `by_index` arm; the
        // `is_declared_xml` guard on the `read_to_end` arm — the same
        // function, the same kind of mutation, ten lines away — had no
        // coverage of its own. Constructed here: a STORED payload that
        // does not match its CRC (`read_to_end` fails on an EOF
        // mismatch), and **not** declared as XML, so it must be
        // silently skipped rather than rejecting the whole document.
        let payload = b"AAAAAAAAAAAAAAAA";
        let mut bytes = package_bytes_for_collector(
            &[("broken2.xml", payload.as_slice())],
            CompressionMethod::Stored,
        );
        let at = bytes
            .windows(payload.len())
            .position(|w| w == payload.as_slice())
            .expect("the STORED payload must appear verbatim in the bytes");
        bytes[at] = b'B';
        let parts = collect(
            &write_package(bytes),
            &[("broken2.xml", "application/octet-stream")],
            &ResourceLimits::default(),
        )
        .expect("an entry not declared as XML that fails to decompress must not fail the whole operation");
        assert!(
            parts.declared_xml.is_empty(),
            "not declared as XML, so it must not be in the declared-XML set (the undeclared arm carries no guarantee)"
        );
    }

    /// The **strictness of the comparison** used for the per-entry
    /// size limit.
    ///
    /// A mutation changing `>` to `>=` left every test green: existing
    /// tests pinned down the boundary **values** (that `actual` /
    /// `allowed` are filled in correctly) but not the comparison
    /// itself, so an entry exactly at the limit would be misjudged as
    /// over the limit and the whole document rejected. The direction is
    /// fail-closed (a false rejection, not a false deletion), but it is
    /// still a defect.
    #[test]
    fn entry_exactly_at_the_per_entry_limit_must_not_be_rejected() {
        let payload = vec![b'x'; 32];
        let limits = ResourceLimits {
            max_entry_uncompressed_bytes: 32,
            ..ResourceLimits::default()
        };
        let path = package_for_collector(&[("edge.xml", &payload)]);
        let parts = collect(&path, &[("edge.xml", "text/xml")], &limits).unwrap();
        assert_eq!(parts.declared_xml.len(), 1);
        assert!(
            parts.declared_xml[0].1.is_ok(),
            "**exactly at** the limit is not over the limit -- the comparison is `>`, not `>="
        );
        // Control case: one byte more must be rejected.
        let path = package_for_collector(&[("edge.xml", &[b'x'; 33])]);
        let parts = collect(&path, &[("edge.xml", "text/xml")], &limits).unwrap();
        assert_eq!(
            parts.declared_xml[0].1,
            Err(UnreadableReason::ResourceLimit {
                actual: 33,
                allowed: 32
            })
        );
    }

    /// The `control.check()?` at the top of the collection loop.
    ///
    /// Removing it left every test green — the collection layer's only
    /// point that checks for cancellation or timeout had no test
    /// coverage at all.
    #[test]
    fn collection_loop_must_check_cancellation() {
        let path = package_for_collector(&[("extra.xml", br#"<?xml version="1.0"?><r/>"#)]);
        let manifest: Vec<(String, String)> = vec![("extra.xml".to_owned(), "text/xml".to_owned())];
        let control = ExecutionControl::default();
        control
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);
        let file = File::open(&path).unwrap();
        let error = collect_extra_xml_parts(&file, &manifest, &ResourceLimits::default(), &control)
            .expect_err("the collection layer must stop immediately once cancelled");
        assert_eq!(error.diagnostic().code.as_str(), "CANCELLED");
    }

    /// The **construction** of the `ResourceLimit` variant.
    ///
    /// It is possible to exercise the reporting logic by directly
    /// constructing `ResourceLimit { actual: 9, allowed: 8 }`, which
    /// bypasses the line that actually produces it. This test pins
    /// down what values that line fills in.
    #[test]
    fn exceeding_the_per_entry_limit_carries_correct_boundary_values() {
        let payload = vec![b'x'; 64];
        let path = package_for_collector(&[("big.xml", &payload)]);
        let limits = ResourceLimits {
            max_entry_uncompressed_bytes: 32,
            ..ResourceLimits::default()
        };
        let parts = collect(&path, &[("big.xml", "text/xml")], &limits).unwrap();
        assert_eq!(parts.declared_xml.len(), 1);
        assert_eq!(
            parts.declared_xml[0].1,
            Err(UnreadableReason::ResourceLimit {
                actual: 64,
                allowed: 32
            }),
            "the boundary values must be **this entry's actual size** and **the current limit**"
        );
    }

    fn test_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "odf-rs-package-update-test-{}-{}",
            std::process::id(),
            NEXT_TEST.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn fixture_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/preservation")
    }

    fn setup_from(
        fixture_directory: &Path,
        case_name: &str,
    ) -> (PathBuf, ReplaceTextCase, Vec<u8>) {
        let root = test_dir();
        fs::create_dir(root.join("output")).unwrap();
        let case: ReplaceTextCase = serde_json::from_slice(
            &fs::read(
                fixture_directory
                    .join("cases")
                    .join(format!("{case_name}.json")),
            )
            .unwrap(),
        )
        .unwrap();
        let bytes = fs::read(fixture_directory.join(&case.source)).unwrap();
        fs::write(root.join(&case.source), &bytes).unwrap();
        (root, case, bytes)
    }

    fn setup(case_name: &str) -> (PathBuf, ReplaceTextCase, Vec<u8>) {
        setup_from(&fixture_root(), case_name)
    }

    fn operations_fixture_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/operations/corpus")
    }

    fn setup_operations_odt() -> (PathBuf, Vec<u8>) {
        let root = test_dir();
        fs::create_dir(root.join("output")).unwrap();
        let bytes = fs::read(operations_fixture_root().join("OPERATIONS-ODT-MIN.odt")).unwrap();
        fs::write(root.join("input.odt"), &bytes).unwrap();
        (root, bytes)
    }

    fn setup_operations_family(fixture: &str, source_name: &str) -> (PathBuf, Vec<u8>) {
        let root = test_dir();
        fs::create_dir(root.join("output")).unwrap();
        let bytes = fs::read(operations_fixture_root().join(fixture)).unwrap();
        fs::write(root.join(source_name), &bytes).unwrap();
        (root, bytes)
    }

    fn text_hash(value: &str) -> String {
        let encoded = serde_json::to_string(value).unwrap();
        sha256(format!("{{\"text\":{encoded}}}").as_bytes())
    }

    fn text_operation(anchor: &str, before: &str, after: &str) -> RepresentativeOperation {
        RepresentativeOperation::ReplaceTextBlock(TextBlockOperation {
            anchor: anchor.to_owned(),
            text: after.to_owned(),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: text_hash(before),
            },
        })
    }

    fn staging_names(root: &Path) -> Vec<String> {
        fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".odf-rs-stage-"))
            .collect()
    }

    fn legacy_raw_copy_all(source: &Path, output: &Path) {
        let source = File::open(source).unwrap();
        let mut archive = ZipArchive::new(source).unwrap();
        let archive_comment: Box<[u8]> = archive.comment().to_vec().into_boxed_slice();
        let output = File::create(output).unwrap();
        let mut writer = ZipWriter::new(output);
        for index in 0..archive.len() {
            let file = archive.by_index(index).unwrap();
            writer.raw_copy_file(file).unwrap();
        }
        writer.set_raw_comment(archive_comment).unwrap();
        writer.finish().unwrap();
    }

    #[test]
    fn fixed_seven_fixtures_all_change_only_content_xml() {
        for name in [
            "PRESERVATION-ODT",
            "PRESERVATION-ODS",
            "PRESERVATION-ODP",
            "PRESERVATION-MEDIA",
            "PRESERVATION-ALIEN",
            "PRESERVATION-UNICODE",
            "PRESERVATION-LARGE-CONTENT",
        ] {
            let (root, case, source_bytes) = setup(name);
            let workspace = Workspace::open(&root).unwrap();
            let report = update_content_xml(
                &workspace,
                &RequestPath::parse(&case.source).unwrap(),
                &RequestPath::parse(&case.output).unwrap(),
                &case,
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            )
            .unwrap_or_else(|error| panic!("{name}: {error:?}"));
            assert!(report.published, "{name}");
            assert_eq!(report.semantic_diff.expected_deltas, 1, "{name}");
            assert_eq!(report.preservation.unclassified_diff_count, 0, "{name}");
            assert_eq!(fs::read(root.join(&case.source)).unwrap(), source_bytes);
            assert!(root.join(&case.output).is_file());
            assert!(staging_names(&root).is_empty());
            drop(workspace);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn plan_is_read_only_and_fully_validates_target_and_precondition() {
        let (root, case, source_bytes) = setup("PRESERVATION-ODT");
        let workspace = Workspace::open(&root).unwrap();
        let plan = plan_content_xml_update(
            &workspace,
            &RequestPath::parse(&case.source).unwrap(),
            &RequestPath::parse(&case.output).unwrap(),
            &case,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert!(plan.source_unchanged);
        assert_eq!(plan.xml_mutation.matches, 1);
        assert_eq!(
            plan.xml_mutation.before_text_sha256,
            case.before_text_sha256
        );
        assert_eq!(plan.xml_mutation.after_text_sha256, case.after_text_sha256);
        assert_eq!(fs::read(root.join(&case.source)).unwrap(), source_bytes);
        assert!(!root.join(&case.output).exists());
        assert_eq!(fs::read_dir(root.join("output")).unwrap().count(), 0);
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn commit_completes_schema_and_postcondition_validation_before_publishing() {
        let (root, case, source_bytes) = setup("PRESERVATION-ODT");
        let workspace = Workspace::open(&root).unwrap();
        let report = update_content_xml_validated(
            &workspace,
            &RequestPath::parse(&case.source).unwrap(),
            &RequestPath::parse(&case.output).unwrap(),
            &case,
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
            ValidationProfile::StrictOdf,
            Some(ValidationOdfVersion::V1_4),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert!(report.update.published);
        assert!(report.validation.valid);
        assert!(report.validation.schema_valid);
        assert_eq!(report.update.xml_mutation.matches, 1);
        assert_eq!(fs::read(root.join(&case.source)).unwrap(), source_bytes);
        assert!(root.join(&case.output).is_file());
        assert_eq!(fs::read_dir(root.join("output")).unwrap().count(), 1);
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn old_all_raw_copy_strategy_is_rejected_by_an_independent_inspector() {
        let (root, case, _) = setup("PRESERVATION-ODT");
        let source = root.join(&case.source);
        let output = root.join("output/legacy-control.odt");
        legacy_raw_copy_all(&source, &output);

        let mut output_file = File::open(output).unwrap();
        let error = inspect_package(
            &mut output_file,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "ZIP_ENTRY_UNIX_TYPE_MISMATCH");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ascii_entry_only_allows_narrow_utf8_and_descriptor_classification() {
        let correction_root = fixture_root().parent().unwrap().join("preservation-odp-v2");
        let (root, case, source_bytes) = setup_from(&correction_root, "PRESERVATION-ODP-v2");
        let workspace = Workspace::open(&root).unwrap();
        let report = update_content_xml(
            &workspace,
            &RequestPath::parse(&case.source).unwrap(),
            &RequestPath::parse(&case.output).unwrap(),
            &case,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert!(
            report
                .preservation
                .classified_differences
                .iter()
                .any(|item| {
                    item.code == "UTF8_FLAG_NORMALIZATION"
                        && item.classification == "EXPECTED_SINGLE_ENTRY_UPDATE"
                })
        );
        assert!(
            report
                .preservation
                .classified_differences
                .iter()
                .any(|item| {
                    item.code == "DATA_DESCRIPTOR_NORMALIZATION"
                        && item.classification == "EXPECTED_SINGLE_ENTRY_UPDATE"
                })
        );
        assert_eq!(report.preservation.unclassified_diff_count, 0);
        assert_eq!(fs::read(root.join(&case.source)).unwrap(), source_bytes);
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn descriptor_narrow_classification_rejects_reverse_missing_evidence_and_other_flags() {
        let classify = |before_flags,
                        after_flags,
                        before_bytes,
                        before_present,
                        after_bytes,
                        after_present| {
            classify_header_normalizations(
                "styles.xml",
                before_flags,
                after_flags,
                before_bytes,
                before_present,
                after_bytes,
                after_present,
                8,
                8,
            )
        };

        assert_eq!(
            classify(0x0808, 0, 16, true, 0, false),
            Some(HeaderNormalizations {
                utf8_flag: true,
                data_descriptor: true,
                deflate_level_hint: false,
            })
        );
        assert!(classify(0, 0x0008, 0, false, 16, true).is_none());
        assert!(classify(0x0008, 0, 0, false, 0, false).is_none());
        assert!(classify(0x0008, 0, 16, true, 12, true).is_none());
        assert!(classify(0x0009, 0, 16, true, 0, false).is_none());
        assert!(
            classify_header_normalizations("非ASCII.xml", 0x0800, 0, 0, false, 0, false, 8, 8)
                .is_none()
        );
    }

    /// Five single-defect red constructions covering the applicability
    /// precondition and clauses 1, 2, and 3 (clause 3 split into its
    /// before/after sides), plus one green control case. These exercise
    /// the **deployed** `classify_header_normalizations()` function
    /// directly, not a transcribed copy used elsewhere.
    #[test]
    fn deflate_level_hint_five_red_cases_and_one_green_on_the_deployed_classifier() {
        let emitted = |before: u16, after: u16, before_method: u16, after_method: u16| {
            matches!(
                classify_header_normalizations(
                    "styles.xml",
                    before,
                    after,
                    0,
                    false,
                    0,
                    false,
                    before_method,
                    after_method,
                ),
                Some(h) if h.deflate_level_hint
            )
        };
        // red: premise (delta & L == 0)
        assert!(!emitted(0x0000, 0x0000, 8, 8));
        // red: condition 1 (a foreign bit in delta) -- the XOR delta 0x0003 carries bit 0
        assert!(!emitted(0x0003, 0x0000, 8, 8));
        // red: condition 2 (a level bit is gained)
        assert!(!emitted(0x0000, 0x0002, 8, 8));
        // red: condition 3, before side
        assert!(!emitted(0x0002, 0x0000, 0, 8));
        // red: condition 3, after side
        assert!(!emitted(0x0002, 0x0000, 8, 0));
        // green control: all four hold
        assert!(emitted(0x0002, 0x0000, 8, 8));
        // The green control case does not trigger the other two normalization fields.
        assert_eq!(
            classify_header_normalizations("styles.xml", 0x0002, 0, 0, false, 0, false, 8, 8),
            Some(HeaderNormalizations {
                utf8_flag: false,
                data_descriptor: false,
                deflate_level_hint: true,
            })
        );
        // Only a transition from present to absent is allowed -- an
        // `after` value that still carries a level bit untouched by
        // the delta is also rejected.
        assert!(
            classify_header_normalizations("styles.xml", 0x0006, 0x0004, 0, false, 0, false, 8, 8)
                .is_none()
        );
        // When the precondition is false, other bits are classified
        // exactly as before: a pure UTF-8-flag delta is still
        // classified the same way.
        assert_eq!(
            classify_header_normalizations("styles.xml", 0x0800, 0, 0, false, 0, false, 0, 0),
            Some(HeaderNormalizations {
                utf8_flag: true,
                data_descriptor: false,
                deflate_level_hint: false,
            })
        );
    }

    /// Sets general-purpose flag bits 1-2 in place on raw ZIP bytes: at
    /// both the local file header (flag at +6, method at +8, name
    /// length at +26, name at +30) and the central directory header
    /// (flag at +8, method at +10, name length at +28, name at +46),
    /// touching only entries for which `select(name, method)` is true;
    /// the member payload is left untouched, byte for byte.
    fn set_level_bits(bytes: &[u8], select: impl Fn(&str, u16) -> bool) -> (Vec<u8>, usize) {
        let mut out = bytes.to_vec();
        let mut touched = 0;
        let layouts: [(&[u8], usize, usize, usize, usize); 2] = [
            (b"PK\x03\x04", 6, 8, 26, 30),
            (b"PK\x01\x02", 8, 10, 28, 46),
        ];
        for (signature, flag_at, method_at, name_len_at, name_at) in layouts {
            let mut index = 0;
            while index + name_at <= out.len() {
                if out[index..index + 4] != *signature {
                    index += 1;
                    continue;
                }
                let read_u16 = |at: usize| u16::from_le_bytes([out[at], out[at + 1]]);
                let method = read_u16(index + method_at);
                let name_len = usize::from(read_u16(index + name_len_at));
                let name =
                    String::from_utf8_lossy(&out[index + name_at..index + name_at + name_len])
                        .into_owned();
                if select(&name, method) {
                    let flags = read_u16(index + flag_at);
                    let updated = flags | 0x0006;
                    if updated != flags {
                        out[index + flag_at..index + flag_at + 2]
                            .copy_from_slice(&updated.to_le_bytes());
                        touched += 1;
                    }
                }
                index += 4;
            }
        }
        (out, touched)
    }

    /// End-to-end: a source that is byte-for-byte identical to
    /// `PRESERVATION-ODT` **except for flag bits 1-2 on its Deflate members**
    /// must succeed through `update_content_xml`, with
    /// `DEFLATE_LEVEL_HINT_NORMALIZATION` actually appearing in
    /// `classified_differences` — closing a gap where the classifier
    /// field could be correct while `compare_update()` fails to emit
    /// it, or only a single fixture ever exercises this path.
    /// The same bit set on a **stored** (method 0) member must still
    /// yield `PRESERVE_CONTAINER_UNCLASSIFIED_DIFF` (this
    /// classification is not extended beyond method 8).
    #[test]
    fn deflate_level_hint_end_to_end_emission_with_stored_member_still_rejected() {
        let (root, case, source_bytes) = setup("PRESERVATION-ODT");
        let (patched, touched) = set_level_bits(&source_bytes, |_, method| method == 8);
        assert!(
            touched >= 2,
            "PRESERVATION-ODT has at least one Deflate member, one at the local header and one at the central directory"
        );
        assert_ne!(patched, source_bytes);
        fs::write(root.join(&case.source), &patched).unwrap();
        let workspace = Workspace::open(&root).unwrap();
        let report = update_content_xml(
            &workspace,
            &RequestPath::parse(&case.source).unwrap(),
            &RequestPath::parse(&case.output).unwrap(),
            &case,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert!(
            report
                .preservation
                .classified_differences
                .iter()
                .any(|item| item.code == "DEFLATE_LEVEL_HINT_NORMALIZATION"),
            "{:?}",
            report.preservation.classified_differences
        );
        assert_eq!(report.preservation.unclassified_diff_count, 0);
        assert_eq!(fs::read(root.join(&case.source)).unwrap(), patched);
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();

        // Red case: the same bit set on a stored member (the
        // thumbnail) must not be permitted by the classifier.
        let (root, case, source_bytes) = setup("PRESERVATION-ODT");
        let (patched, touched) = set_level_bits(&source_bytes, |name, method| {
            method == 0 && name == "Thumbnails/thumbnail.png"
        });
        assert_eq!(
            touched, 2,
            "the thumbnail member, one at local and one at central"
        );
        fs::write(root.join(&case.source), &patched).unwrap();
        let workspace = Workspace::open(&root).unwrap();
        let error = update_content_xml(
            &workspace,
            &RequestPath::parse(&case.source).unwrap(),
            &RequestPath::parse(&case.output).unwrap(),
            &case,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "PRESERVE_CONTAINER_UNCLASSIFIED_DIFF");
        assert_eq!(fs::read(root.join(&case.source)).unwrap(), patched);
        assert!(!root.join(&case.output).exists());
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    /// The `replace_text_block` / `set_cell_range_values` /
    /// `replace_text_frame_text` operations go through
    /// `update_representative_operations_validated` ->
    /// `update_representative_operations_inner`, a path that had never
    /// been exercised against a source with level bits set; only
    /// `create_paragraph_style` via `update_style_operations_validated`
    /// had been. The three tests below each take that operation's
    /// existing passing-test literal, set flag bits 1-2 on **every
    /// Deflate member** of the operations corpus's minimal fixtures, and
    /// require commit to succeed, validation to pass, and
    /// `DEFLATE_LEVEL_HINT_NORMALIZATION` to appear in
    /// `classified_differences`. Red case: reverting the mask in
    /// `classify_header_normalizations` to `!(0x0800 | 0x0008)` makes
    /// all three fail with `PRESERVE_CONTAINER_UNCLASSIFIED_DIFF`.
    fn representative_commit_with_level_bits(
        fixture: &str,
        source_name: &str,
        operation: RepresentativeOperation,
    ) {
        let (root, source_bytes) = setup_operations_family(fixture, source_name);
        let (patched, touched) = set_level_bits(&source_bytes, |_, method| method == 8);
        assert!(
            touched >= 2,
            "{fixture} has at least one Deflate member, one at the local header and one at the central directory"
        );
        assert_ne!(patched, source_bytes);
        fs::write(root.join(source_name), &patched).unwrap();
        let output_name = format!("output/result.{}", source_name.rsplit_once('.').unwrap().1);
        let workspace = Workspace::open(&root).unwrap();
        let report = match update_representative_operations_validated(
            &workspace,
            &RequestPath::parse(source_name).unwrap(),
            &RequestPath::parse(&output_name).unwrap(),
            &[operation],
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
            ValidationProfile::StrictOdf,
            Some(ValidationOdfVersion::V1_4),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        ) {
            Ok(report) => report,
            Err(error) => panic!(
                "{fixture}: representative commit with level bits on every Deflate member must succeed, got {error}"
            ),
        };
        assert!(report.update.published, "{fixture}");
        assert!(report.validation.valid, "{fixture}");
        assert_eq!(report.update.operations.len(), 1, "{fixture}");
        assert!(
            report.update.operations[0].target_postcondition,
            "{fixture}"
        );
        assert!(
            report.update.operations[0].preservation_postcondition,
            "{fixture}"
        );
        assert!(
            report
                .update
                .preservation
                .classified_differences
                .iter()
                .any(|item| item.code == "DEFLATE_LEVEL_HINT_NORMALIZATION"),
            "{fixture}: {:?}",
            report.update.preservation.classified_differences
        );
        assert_eq!(
            report.update.preservation.unclassified_diff_count, 0,
            "{fixture}"
        );
        assert_eq!(
            fs::read(root.join(source_name)).unwrap(),
            patched,
            "{fixture}"
        );
        assert!(root.join(&output_name).is_file(), "{fixture}");
        assert!(staging_names(&root).is_empty(), "{fixture}");
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn level_bits_via_representative_path_replace_text_block_odt() {
        representative_commit_with_level_bits(
            "OPERATIONS-ODT-MIN.odt",
            "input.odt",
            text_operation("section-summary", "原始執行摘要", "核准後摘要"),
        );
    }

    #[test]
    fn level_bits_via_representative_path_set_cell_range_values_ods() {
        representative_commit_with_level_bits(
            "OPERATIONS-ODS-MIN.ods",
            "input.ods",
            RepresentativeOperation::SetCellRangeValues(CellRangeOperation {
                sheet_name: "資料".to_owned(),
                range: "A2:B3".to_owned(),
                values: vec![
                    vec![
                        ScalarValue::String("新甲".to_owned()),
                        ScalarValue::Number("2.5".to_owned()),
                    ],
                    vec![
                        ScalarValue::Boolean(false),
                        ScalarValue::String("新乙".to_owned()),
                    ],
                ],
                precondition: OperationPrecondition {
                    expected_matches: 1,
                    expected_value_sha256:
                        "2b7e81954d8eb257ce602aa25afff7a674b1dd5561ece5390c9d717e21ea9527"
                            .to_owned(),
                },
            }),
        );
    }

    #[test]
    fn level_bits_via_representative_path_replace_text_frame_text_odp() {
        representative_commit_with_level_bits(
            "OPERATIONS-ODP-MIN.odp",
            "input.odp",
            RepresentativeOperation::ReplaceTextFrameText(PresentationTextOperation {
                slide_name: "summary-slide".to_owned(),
                frame_name: "summary-text".to_owned(),
                text: "level bits 投影片候選".to_owned(),
                precondition: OperationPrecondition {
                    expected_matches: 1,
                    expected_value_sha256:
                        "1d807f7cc4568889e81f591f01583a8027808ad030ff2b12cb3c9a5b7d6d6a59"
                            .to_owned(),
                },
            }),
        );
    }

    /// The same domain, predicate, and expected counts used to validate
    /// the acceptance criteria for the header-normalization rules, but
    /// exercised directly against the **deployed**
    /// `classify_header_normalizations()` rather than a transcribed
    /// copy. The domain constants, names, descriptor configurations,
    /// and expected counts are taken verbatim from that original
    /// measurement; the `pin` classifier (`classify_pin`) is
    /// transcribed verbatim from it too, and serves only as a fixed
    /// comparison baseline for one sub-case.
    /// 34,359,738,368 census points, taking roughly a minute in release
    /// mode, hence `#[ignore]` — run it explicitly and archive the
    /// output when landing changes:
    /// `cargo test -p odf-core --release --lib instruments_one_two_three_domains_rerun_on_the_deployed_classifier -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn instruments_one_two_three_domains_rerun_on_the_deployed_classifier() {
        const ASCII_NAME: &str = "styles.xml";
        const NON_ASCII_NAME: &str = "非ASCII.xml";
        const DESC4: [(u64, bool, u64, bool); 4] = [
            (16, true, 0, false),
            (12, true, 0, false),
            (0, false, 0, false),
            (16, true, 16, true),
        ];
        const DESC6: [(u64, bool, u64, bool); 6] = [
            (16, true, 0, false),
            (12, true, 0, false),
            (0, false, 0, false),
            (16, true, 16, true),
            (13, true, 0, false),
            (16, false, 0, false),
        ];
        /// The pin-side classifier, transcribed verbatim from the
        /// original measurement.
        fn classify_pin(
            name: &str,
            before_flags: u16,
            after_flags: u16,
            before_descriptor_bytes: u64,
            before_descriptor_present: bool,
            after_descriptor_bytes: u64,
            after_descriptor_present: bool,
        ) -> Option<(bool, bool)> {
            let delta = before_flags ^ after_flags;
            if delta & !(0x0800 | 0x0008) != 0 {
                return None;
            }
            let utf8_flag = delta & 0x0800 != 0;
            if utf8_flag && !name.is_ascii() {
                return None;
            }
            let data_descriptor = delta & 0x0008 != 0;
            if data_descriptor
                && (before_flags & 0x0008 == 0
                    || after_flags & 0x0008 != 0
                    || !matches!(before_descriptor_bytes, 12 | 16)
                    || !before_descriptor_present
                    || after_descriptor_bytes != 0
                    || after_descriptor_present)
            {
                return None;
            }
            Some((utf8_flag, data_descriptor))
        }
        fn emitted(r: Option<HeaderNormalizations>) -> bool {
            matches!(r, Some(h) if h.deflate_level_hint)
        }
        fn rhs_literal(
            delta: u16,
            after_flags: u16,
            before_method: u16,
            after_method: u16,
        ) -> bool {
            delta & 0x0006 != 0
                && delta & !(0x0800 | 0x0008 | 0x0006) == 0
                && after_flags & 0x0006 == 0
                && before_method == 8
                && after_method == 8
        }
        #[allow(clippy::too_many_arguments)]
        fn rhs_charitable(
            name: &str,
            before_flags: u16,
            after_flags: u16,
            bdb: u64,
            bdp: bool,
            adb: u64,
            adp: bool,
            before_method: u16,
            after_method: u16,
        ) -> bool {
            let delta = before_flags ^ after_flags;
            if !rhs_literal(delta, after_flags, before_method, after_method) {
                return false;
            }
            if delta & 0x0800 != 0 && !name.is_ascii() {
                return false;
            }
            if delta & 0x0008 != 0
                && (before_flags & 0x0008 == 0
                    || after_flags & 0x0008 != 0
                    || !matches!(bdb, 12 | 16)
                    || !bdp
                    || adb != 0
                    || adp)
            {
                return false;
            }
            true
        }

        // (i) Exhaustive census with methods fixed at (8, 8): does
        // emission match both the literal predicate and the more
        // charitable one?
        let names = [ASCII_NAME, NON_ASCII_NAME];
        let (mut points, mut lit_mismatch, mut cha_mismatch) = (0u64, 0u64, 0u64);
        for delta in 0u32..=0xFFFF {
            let delta = delta as u16;
            for after in 0u32..=0xFFFF {
                let after = after as u16;
                let before = after ^ delta;
                for &(bdb, bdp, adb, adp) in DESC4.iter() {
                    for name in names.iter() {
                        points += 1;
                        let observed = emitted(classify_header_normalizations(
                            name, before, after, bdb, bdp, adb, adp, 8, 8,
                        ));
                        if observed != rhs_literal(delta, after, 8, 8) {
                            lit_mismatch += 1;
                        }
                        if observed != rhs_charitable(name, before, after, bdb, bdp, adb, adp, 8, 8)
                        {
                            cha_mismatch += 1;
                        }
                    }
                }
            }
        }
        println!("   c1a census points          : {points}   [target 34359738368]");
        println!("   c1a mismatches (literal)   : {lit_mismatch}   [target 835584]");
        println!("   c1a mismatches (charitable): {cha_mismatch}   [target 0]");
        assert_eq!(points, 34_359_738_368);
        assert_eq!(lit_mismatch, 835_584);
        assert_eq!(cha_mismatch, 0);

        // (ii-a) The precondition-false path: the deployed classifier
        // vs the pin classifier must agree at every point, and the
        // level hint must never fire.
        let names3 = [ASCII_NAME, NON_ASCII_NAME, "mimetype"];
        let methods = [0u16, 8, 1, 9, 0xFFFF];
        let (mut points, mut diffs, mut hint_ever) = (0u64, 0u64, false);
        for delta in 0u32..=0xFFFF {
            let delta = delta as u16;
            if delta & 0x0006 != 0 {
                continue;
            }
            for after in 0u16..=0x000F {
                let before = after ^ delta;
                for name in names3.iter() {
                    for &(bdb, bdp, adb, adp) in DESC6.iter() {
                        for &bm in methods.iter() {
                            for &am in methods.iter() {
                                points += 1;
                                let pin = classify_pin(name, before, after, bdb, bdp, adb, adp);
                                let landed = classify_header_normalizations(
                                    name, before, after, bdb, bdp, adb, adp, bm, am,
                                );
                                if let Some(h) = landed
                                    && h.deflate_level_hint
                                {
                                    hint_ever = true;
                                }
                                if pin != landed.map(|h| (h.utf8_flag, h.data_descriptor)) {
                                    diffs += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        println!(
            "   points {points} [target 117964800], differences {diffs} [target 0], \
              deflate_level_hint ever set: {hint_ever} [must be false]"
        );
        assert_eq!(points, 117_964_800);
        assert_eq!(diffs, 0);
        assert!(!hint_ever);

        // (iii) The method axis: an exhaustive sweep checking that the
        // function's behavior depends only on whether method equals 8.
        let deltas: [u16; 10] = [
            0x0000, 0x0002, 0x0004, 0x0006, 0x0008, 0x000A, 0x0800, 0x0802, 0x080E, 0x0001,
        ];
        let afters: [u16; 6] = [0x0000, 0x0002, 0x0004, 0x0006, 0x0008, 0x000A];
        // (name, before, after, descriptor) tuple used by the method-axis sweep below.
        type MethodSweepTuple = (&'static str, u16, u16, (u64, bool, u64, bool));
        let mut tuples: Vec<MethodSweepTuple> = Vec::new();
        for &delta in deltas.iter() {
            for &after in afters.iter() {
                for &d in DESC4.iter() {
                    for name in names.iter() {
                        tuples.push((name, after ^ delta, after, d));
                    }
                }
            }
        }
        println!(
            "   remaining-argument tuples: {} [target 480]",
            tuples.len()
        );
        assert_eq!(tuples.len(), 480);
        let (mut fn_m8, mut fn_8m) = (0u64, 0u64);
        for m in 0u32..=0xFFFF {
            let m = m as u16;
            let (mut eq_m8, mut eq_8m) = (true, true);
            for &(name, before, after, (bdb, bdp, adb, adp)) in tuples.iter() {
                let base =
                    classify_header_normalizations(name, before, after, bdb, bdp, adb, adp, 8, 8);
                if classify_header_normalizations(name, before, after, bdb, bdp, adb, adp, m, 8)
                    != base
                {
                    eq_m8 = false;
                }
                if classify_header_normalizations(name, before, after, bdb, bdp, adb, adp, 8, m)
                    != base
                {
                    eq_8m = false;
                }
            }
            if eq_m8 != (m == 8) {
                fn_m8 += 1;
            }
            if eq_8m != (m == 8) {
                fn_8m += 1;
            }
        }
        println!("   Faithful: function-equality (m,8)/(8,m) = {fn_m8} / {fn_8m} [target 0 / 0]");
        assert_eq!((fn_m8, fn_8m), (0, 0));
    }

    #[test]
    fn existing_output_and_all_faults_fail_closed() {
        let (root, case, source_bytes) = setup("PRESERVATION-ODT");
        fs::write(root.join(&case.output), b"existing").unwrap();
        let workspace = Workspace::open(&root).unwrap();
        let error = update_content_xml(
            &workspace,
            &RequestPath::parse(&case.source).unwrap(),
            &RequestPath::parse(&case.output).unwrap(),
            &case,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "OUTPUT_EXISTS");
        assert_eq!(fs::read(root.join(&case.output)).unwrap(), b"existing");
        assert_eq!(fs::read(root.join(&case.source)).unwrap(), source_bytes);
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fault_matrix_cleans_up_staging_and_leaves_source_unchanged() {
        let cases = [
            (Fault::StagingCreate, "STAGING_CREATE_FAILED"),
            (Fault::Write, "WRITE_FAILED"),
            (Fault::NoSpace, "WRITE_NO_SPACE"),
            (Fault::PostValidation, "POSTVALIDATE_FAILED"),
            (Fault::AtomicUnavailable, "ATOMIC_PUBLISH_UNAVAILABLE"),
            (Fault::CancelBeforeWrite, "CANCELLED"),
            (Fault::CancelDuringCopy, "CANCELLED"),
            (Fault::CancelBeforePublish, "CANCELLED"),
            (Fault::DeadlineBeforeInspect, "DEADLINE_EXCEEDED"),
            (Fault::DeadlineDuringCopy, "DEADLINE_EXCEEDED"),
            (Fault::DeadlineBeforePublish, "DEADLINE_EXCEEDED"),
        ];
        for (fault, expected) in cases {
            let (root, case, source_bytes) = setup("PRESERVATION-ODT");
            let workspace = Workspace::open(&root).unwrap();
            let error = update_content_xml_inner(
                &workspace,
                &RequestPath::parse(&case.source).unwrap(),
                &RequestPath::parse(&case.output).unwrap(),
                &case,
                &ResourceLimits::default(),
                &ExecutionControl::default(),
                FaultSelector::Selected(fault),
                None,
            )
            .unwrap_err();
            assert_eq!(error.to_string(), expected, "{fault:?}");
            assert_eq!(fs::read(root.join(&case.source)).unwrap(), source_bytes);
            assert!(!root.join(&case.output).exists(), "{fault:?}");
            assert!(staging_names(&root).is_empty(), "{fault:?}");
            drop(workspace);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn independent_process_publish_race_does_not_overwrite_competitor() {
        let (root, case, source_bytes) = setup("PRESERVATION-ODT");
        let workspace = Workspace::open(&root).unwrap();
        let error = update_content_xml_inner(
            &workspace,
            &RequestPath::parse(&case.source).unwrap(),
            &RequestPath::parse(&case.output).unwrap(),
            &case,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
            FaultSelector::Selected(Fault::PublishRace),
            None,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "OUTPUT_RACE");
        assert_eq!(fs::read(root.join(&case.output)).unwrap(), Vec::<u8>::new());
        assert_eq!(fs::read(root.join(&case.source)).unwrap(), source_bytes);
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn representative_plan_is_read_only_and_reports_target_and_postcondition() {
        let (root, source_bytes) = setup_operations_odt();
        let workspace = Workspace::open(&root).unwrap();
        let operation = text_operation("section-summary", "原始執行摘要", "核准後摘要");
        let plan = plan_representative_operation_update(
            &workspace,
            &RequestPath::parse("input.odt").unwrap(),
            &RequestPath::parse("output/result.odt").unwrap(),
            &[operation],
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();

        assert!(plan.source_unchanged);
        assert_eq!(plan.mutation.reports.len(), 1);
        assert_eq!(
            plan.mutation.reports[0].matched_target,
            "bookmark:section-summary"
        );
        assert_eq!(plan.mutation.reports[0].changed_count, 1);
        assert!(plan.mutation.reports[0].target_postcondition);
        assert!(plan.mutation.reports[0].preservation_postcondition);
        assert_eq!(fs::read(root.join("input.odt")).unwrap(), source_bytes);
        assert!(!root.join("output/result.odt").exists());
        assert_eq!(fs::read_dir(root.join("output")).unwrap().count(), 0);
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn representative_commit_publishes_exactly_one_complete_artifact_after_validation() {
        let (root, source_bytes) = setup_operations_odt();
        let workspace = Workspace::open(&root).unwrap();
        let operation = text_operation("section-summary", "原始執行摘要", "核准後摘要");
        let report = update_representative_operations_validated(
            &workspace,
            &RequestPath::parse("input.odt").unwrap(),
            &RequestPath::parse("output/result.odt").unwrap(),
            &[operation],
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
            ValidationProfile::StrictOdf,
            Some(ValidationOdfVersion::V1_4),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();

        assert!(report.update.published);
        assert!(report.validation.valid);
        assert_eq!(report.update.content_xml_serialize_count, 1);
        assert_eq!(report.update.operations.len(), 1);
        assert_eq!(report.update.operations[0].changed_count, 1);
        assert!(report.update.operations[0].target_postcondition);
        assert!(report.update.operations[0].preservation_postcondition);
        assert_eq!(report.update.preservation.unclassified_diff_count, 0);
        assert_eq!(fs::read(root.join("input.odt")).unwrap(), source_bytes);
        assert!(root.join("output/result.odt").is_file());
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn representative_batch_publishes_nothing_if_any_entry_is_stale() {
        let (root, source_bytes) = setup_operations_odt();
        let workspace = Workspace::open(&root).unwrap();
        let operations = [
            text_operation("section-summary", "原始執行摘要", "核准後摘要"),
            text_operation("section-details", "錯誤的舊值", "核准後明細"),
        ];
        let error = update_representative_operations_inner(
            &workspace,
            &RequestPath::parse("input.odt").unwrap(),
            &RequestPath::parse("output/result.odt").unwrap(),
            &operations,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
            FaultSelector::None,
            PostValidation {
                repository_root: &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
                profile: ValidationProfile::StrictOdf,
                expected_version: Some(ValidationOdfVersion::V1_4),
            },
        )
        .unwrap_err();

        assert_eq!(error.to_string(), "TARGET_BEFORE_HASH_MISMATCH");
        assert_eq!(fs::read(root.join("input.odt")).unwrap(), source_bytes);
        assert!(!root.join("output/result.odt").exists());
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn representative_fault_matrix_cleans_up_staging_and_leaves_source_unchanged() {
        let cases = [
            (Fault::StagingCreate, "STAGING_CREATE_FAILED"),
            (Fault::Write, "WRITE_FAILED"),
            (Fault::NoSpace, "WRITE_NO_SPACE"),
            (Fault::PostValidation, "POSTVALIDATE_FAILED"),
            (Fault::AtomicUnavailable, "ATOMIC_PUBLISH_UNAVAILABLE"),
            (Fault::CancelBeforeWrite, "CANCELLED"),
            (Fault::CancelDuringCopy, "CANCELLED"),
            (Fault::CancelBeforePublish, "CANCELLED"),
            (Fault::DeadlineBeforeInspect, "DEADLINE_EXCEEDED"),
            (Fault::DeadlineDuringCopy, "DEADLINE_EXCEEDED"),
            (Fault::DeadlineBeforePublish, "DEADLINE_EXCEEDED"),
        ];
        for (fault, expected) in cases {
            let (root, source_bytes) = setup_operations_odt();
            let workspace = Workspace::open(&root).unwrap();
            let operation = text_operation("section-summary", "原始執行摘要", "核准後摘要");
            let error = update_representative_operations_inner(
                &workspace,
                &RequestPath::parse("input.odt").unwrap(),
                &RequestPath::parse("output/result.odt").unwrap(),
                &[operation],
                &ResourceLimits::default(),
                &ExecutionControl::default(),
                FaultSelector::Selected(fault),
                PostValidation {
                    repository_root: &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
                    profile: ValidationProfile::StrictOdf,
                    expected_version: Some(ValidationOdfVersion::V1_4),
                },
            )
            .unwrap_err();
            assert_eq!(error.to_string(), expected, "{fault:?}");
            assert_eq!(fs::read(root.join("input.odt")).unwrap(), source_bytes);
            assert!(!root.join("output/result.odt").exists(), "{fault:?}");
            assert!(staging_names(&root).is_empty(), "{fault:?}");
            drop(workspace);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn representative_shared_faults_across_three_families_all_publish_nothing() {
        let families = [
            (
                "ODT",
                "OPERATIONS-ODT-MIN.odt",
                "input.odt",
                RepresentativeOperation::ReplaceTextBlock(TextBlockOperation {
                    anchor: "section-summary".to_owned(),
                    text: "故障前候選".to_owned(),
                    precondition: OperationPrecondition {
                        expected_matches: 1,
                        expected_value_sha256:
                            "7ba57ae07a91cc0ea41055a4b09a434d47d724b33eb5200c6e5ffee7efc24f73"
                                .to_owned(),
                    },
                }),
            ),
            (
                "ODS",
                "OPERATIONS-ODS-MIN.ods",
                "input.ods",
                RepresentativeOperation::SetCellRangeValues(CellRangeOperation {
                    sheet_name: "資料".to_owned(),
                    range: "A2:B3".to_owned(),
                    values: vec![
                        vec![
                            ScalarValue::String("新甲".to_owned()),
                            ScalarValue::Number("2.5".to_owned()),
                        ],
                        vec![
                            ScalarValue::Boolean(false),
                            ScalarValue::String("新乙".to_owned()),
                        ],
                    ],
                    precondition: OperationPrecondition {
                        expected_matches: 1,
                        expected_value_sha256:
                            "2b7e81954d8eb257ce602aa25afff7a674b1dd5561ece5390c9d717e21ea9527"
                                .to_owned(),
                    },
                }),
            ),
            (
                "ODP",
                "OPERATIONS-ODP-MIN.odp",
                "input.odp",
                RepresentativeOperation::ReplaceTextFrameText(PresentationTextOperation {
                    slide_name: "summary-slide".to_owned(),
                    frame_name: "summary-text".to_owned(),
                    text: "故障前投影片候選".to_owned(),
                    precondition: OperationPrecondition {
                        expected_matches: 1,
                        expected_value_sha256:
                            "1d807f7cc4568889e81f591f01583a8027808ad030ff2b12cb3c9a5b7d6d6a59"
                                .to_owned(),
                    },
                }),
            ),
        ];
        let faults = [
            (Fault::Write, "WRITE_FAILED"),
            (Fault::NoSpace, "WRITE_NO_SPACE"),
            (Fault::PostValidation, "POSTVALIDATE_FAILED"),
            (Fault::AtomicUnavailable, "ATOMIC_PUBLISH_UNAVAILABLE"),
            (Fault::CancelBeforePublish, "CANCELLED"),
            (Fault::DeadlineBeforePublish, "DEADLINE_EXCEEDED"),
        ];

        for (family, fixture, source_name, operation) in families {
            for (fault, expected) in faults {
                let (root, source_bytes) = setup_operations_family(fixture, source_name);
                let workspace = Workspace::open(&root).unwrap();
                let error = update_representative_operations_inner(
                    &workspace,
                    &RequestPath::parse(source_name).unwrap(),
                    &RequestPath::parse(&format!(
                        "output/result.{}",
                        source_name.rsplit_once('.').unwrap().1
                    ))
                    .unwrap(),
                    std::slice::from_ref(&operation),
                    &ResourceLimits::default(),
                    &ExecutionControl::default(),
                    FaultSelector::Selected(fault),
                    PostValidation {
                        repository_root: &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
                        profile: ValidationProfile::StrictOdf,
                        expected_version: Some(ValidationOdfVersion::V1_4),
                    },
                )
                .unwrap_err();
                assert_eq!(error.to_string(), expected, "{family}/{fault:?}");
                assert_eq!(fs::read(root.join(source_name)).unwrap(), source_bytes);
                assert_eq!(fs::read_dir(root.join("output")).unwrap().count(), 0);
                assert!(staging_names(&root).is_empty(), "{family}/{fault:?}");
                drop(workspace);
                fs::remove_dir_all(root).unwrap();
            }
        }
    }

    #[test]
    fn representative_publish_race_does_not_overwrite_competitor() {
        let (root, source_bytes) = setup_operations_odt();
        let workspace = Workspace::open(&root).unwrap();
        let operation = text_operation("section-summary", "原始執行摘要", "核准後摘要");
        let error = update_representative_operations_inner(
            &workspace,
            &RequestPath::parse("input.odt").unwrap(),
            &RequestPath::parse("output/result.odt").unwrap(),
            &[operation],
            &ResourceLimits::default(),
            &ExecutionControl::default(),
            FaultSelector::Selected(Fault::PublishRace),
            PostValidation {
                repository_root: &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
                profile: ValidationProfile::StrictOdf,
                expected_version: Some(ValidationOdfVersion::V1_4),
            },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "OUTPUT_RACE");
        assert_eq!(
            fs::read(root.join("output/result.odt")).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(fs::read(root.join("input.odt")).unwrap(), source_bytes);
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod xml_media_type_classification_tests {
    use super::is_xml_media_type;

    /// The classification rule is three lines, **tested line by
    /// line**: two exact-match cases, one suffix case, and two
    /// normalization cases.
    ///
    /// This finite rule replaces an older byte-signature table that
    /// claimed eleven rows but actually covered sixteen cases, with
    /// row-order sensitivity and prefix-collision hazards.
    /// Classification is no longer answered by an entry's bytes.
    #[test]
    fn xml_media_type_rule_tested_line_by_line() {
        // The two exact-match lines
        assert!(is_xml_media_type("text/xml"));
        assert!(is_xml_media_type("application/xml"));
        // The suffix line (RFC 6839 §4.1 structured syntax suffix)
        assert!(is_xml_media_type("application/rdf+xml"));
        assert!(is_xml_media_type("image/svg+xml"));
        // Normalization: parameters and case. This can only **widen**
        // what counts as XML, pushing toward the fail-closed side.
        assert!(is_xml_media_type("TEXT/XML"));
        assert!(is_xml_media_type("text/xml; charset=utf-8"));
        assert!(
            is_xml_media_type("  text/xml  "),
            "ASCII whitespace must be trimmed"
        );
        // The rule specifies ASCII whitespace; `str::trim()` would
        // also strip Unicode whitespace, which is not the same thing.
        assert!(
            !is_xml_media_type("\u{00A0}text/xml"),
            "U+00A0 is not ASCII whitespace"
        );
        assert!(
            !is_xml_media_type("text/xml\u{3000}"),
            "U+3000 is not ASCII whitespace"
        );
        // Not XML
        for m in [
            "image/png",
            "application/binary",
            "",
            "application/octet-stream",
            "text/xmlish",
            "xml",
            "application/vnd.sun.star.oleobject",
        ] {
            assert!(!is_xml_media_type(m), "{m} is not an XML media type");
        }
    }

    /// The `+xml` check must be a **suffix** match, not a substring
    /// containment check — a `re.match`-style bug like this has
    /// previously caused `application/rdf+xml` to be miscounted as
    /// non-XML.
    #[test]
    fn suffix_match_is_not_substring_containment() {
        assert!(
            !is_xml_media_type("application/xml+zip"),
            "`+xml` in the middle does not count"
        );
        assert!(is_xml_media_type("application/atom+xml"));
    }
}
