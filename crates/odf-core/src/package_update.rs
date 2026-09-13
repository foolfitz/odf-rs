use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::inspect::{InspectReport, inspect_package};
use crate::limits::{ExecutionControl, ResourceLimits};
use crate::operations::{
    OperationBatchMutation, OperationMutationReport, RepresentativeOperation,
    mutate_representative_operations,
};
use crate::projection::{DocumentProjection, project_text_document};
use crate::publish::{create_staging, ensure_output_absent, publish_staging};
use crate::repair::{
    RenamedStyle, RepairExecution, RepairMetric, RepairOperation, execute_repair_operation,
    verify_repair_postconditions,
};
use crate::request_path::RequestPath;
use crate::roundtrip::ContainerDifference;
use crate::semantic_compare::{SemanticDiffReport, compare_xml_semantics};
use crate::style_operations::{StyleMutationReport, StyleOperation, mutate_style_operation};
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
    if deflate_level_hint
        && (after_flags & 0x0006 != 0 || before_method != 8 || after_method != 8)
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

/// 在同一個尚未發布的staging descriptor完成Phase 3 validation，通過後才no-replace publish。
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

/// 完整解析實驗性文字操作並在記憶體產生候選XML，但不建立staging或寫入filesystem。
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

    // parent與既有output只以descriptor讀取檢查；plan階段不建立任何檔案。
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

/// 在記憶體完整解析與套用正式operation；plan階段不建立staging或output。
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

/// 正式operation在同一staging artifact完成全部修改、preservation與validation後才發布。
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

/// ADR-0020：樣式操作的 package 更新（單一操作；可重寫 content.xml 與 styles.xml）。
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
    pub operation: StyleMutationReport,
    pub rewritten_parts: Vec<String>,
    pub preservation: UpdatePreservationSummary,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedStylePackageUpdateReport {
    pub update: StylePackageUpdateReport,
    pub validation: PackageValidationReport,
}

/// ADR-0029：修復的驗證判定三態。`Undetermined` 表示驗證**未能完成**
/// （例如逾時），不是「不合規」——把它折疊成 `Invalid` 會是謊報。
///
/// ADR-0031 §2.2：`Undetermined` 必帶機器可讀的 cause，使「沒去驗」與
/// 「驗不完」對呼叫端可區分。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "verdict")]
pub enum ValidationVerdict {
    Valid,
    Invalid { error_codes: Vec<String> },
    Undetermined { cause: VerdictUndeterminedCause },
}

/// ADR-0031 §2.2 的 cause 詞彙，窮盡 `Undetermined` 的全部來源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictUndeterminedCause {
    /// 未啟動引擎：受驗 XML bytes 總和超過 §2.1 門檻。
    #[serde(rename = "VALIDATION_NOT_ATTEMPTED_SIZE_LIMIT")]
    NotAttemptedSizeLimit,
    /// 已啟動引擎，於 `verdict_of` 預算內未完成。
    #[serde(rename = "VALIDATION_DEADLINE_BUDGET_EXCEEDED")]
    DeadlineBudgetExceeded,
    /// plan 階段依設計不取得判定（ADR-0031 §2.2 的明文化）。
    #[serde(rename = "VALIDATION_NOT_ATTEMPTED_PLAN_PHASE")]
    NotAttemptedPlanPhase,
    /// 驗證器自身失敗，未取得可信判定。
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

/// ADR-0029 §2.3 的兩道 gate 結果與相關事實。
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
    /// `G-1` 的宣告集合；未列於此者必須逐 byte 保留。
    pub declared_parts: Vec<String>,
    pub rewritten_parts: Vec<String>,
    pub preservation: UpdatePreservationSummary,
    /// ADR-0029 §2.4：如實回報，非通過條件。
    pub source_validation: ValidationVerdict,
    pub output_validation: ValidationVerdict,
    /// 基準線可得時，輸出相對輸入新增的 error 碼；不可得時為 `None`（明示）。
    pub new_error_codes: Option<Vec<String>>,
    pub warnings: Vec<Diagnostic>,
}

/// ADR-0031 §2.1 的度量：受 schema 驗證的 XML part（存在者）未壓縮 bytes 總和。
///
/// 以串流實測值（`actual_uncompressed_bytes`）計，不信 ZIP 宣告值。
fn validated_xml_bytes(report: &InspectReport) -> u64 {
    report
        .entries
        .iter()
        .filter(|entry| {
            // 域 7（ADR-0031 §2.1 的預算度量）。放寬任一驗證域都會放大它，
            // 而 512 KiB 門檻是對**當時的**度量定義校準的——兩者必須同批評估。
            crate::validation::PARTS_FOR_VERDICT_BUDGET
                .iter()
                .any(|(_, name)| *name == entry.name)
        })
        .map(|entry| entry.actual_uncompressed_bytes)
        .sum()
}

/// ADR-0029 §2.4：best-effort 取得判定。驗證有自己的預算，逾時記
/// `Undetermined` 而**不使 repair 失敗**。
///
/// ADR-0031 §2.1：預算在 `FullEngine` 路徑上無法事中強制（引擎呼叫不可中斷，
/// 實測 60 秒 deadline 中止於 346 秒，wall-clock 洩漏會燒穿整個 request）——
/// 故於啟動引擎**之前**以受驗 bytes 預判可行性，超過門檻即不嘗試。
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
    // ADR-0029 §2.4：判定只供**回報**，不得吃掉整個 request 的 wall-clock 預算，
    // 否則「取得判定的成本不得使 repair 對大文件不可用」這條就落空。
    // 取整體 deadline 的四分之一；逾時即 Undetermined。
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
        // 未取得可信判定——不得冒充 invalid。逾時與其他失敗分開回報（ADR-0031 §2.2）。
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

/// ADR-0030 §2.5.2：後置條件的**專屬預算**。
///
/// 後置條件需投影輸入與輸出各一次，plan 與 commit 各一輪；與修復本身共用
/// 同一個 deadline 會使大文件必然逾時。逾時即 fail closed——後置條件是把關，
/// 不得有「無法判定」態（與 `verdict_of` 的三態刻意不同）。
fn postcondition_control(limits: &ResourceLimits) -> ExecutionControl {
    ExecutionControl::for_limits(limits)
}

/// `G-1` 的前半：實際重寫的 part 不得逸出操作宣告的集合。
///
/// plan 與 commit 皆行使，使 plan 能預測 commit。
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

/// ADR-0029：修復的 plan（dry-run，不建 staging、不發布）。
///
/// 前置**不含 schema 合規**（§2.2）；`G-2` 於此即判定，使 plan 能預告 delta。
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
    // `D-5`：`before` 來自 `inspect_package`，其 manifest 已與 ZIP 雙向對帳過。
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
    let execution = execute_repair_operation(&content, &styles, &extras, operation, control)?;
    // plan 必須預測 commit：G-1 的宣告集合檢查與逐操作後置條件在此即行使，
    // 否則會出現「plan 成功、commit 失敗」的不一致（ADR-0029 §10.1 的同型坑）。
    check_declared_parts(&execution)?;
    verify_repair_postconditions(
        operation,
        &content,
        &styles,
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

/// ADR-0029：修復的 commit。
///
/// 與 [`update_style_operation_validated`] 的差異只有兩處：
/// 前置不要求來源合規；後置以 `G-1`＋`G-2` 取代「輸出必須合規」，
/// 驗證判定改為如實回報。
///
/// **本函式是丟棄改名對的薄 wrapper**（ADR-0084 §影響面）：呼叫端若需要
/// 「產生 artifact 的那一次執行」之 [`RenamedStyle`] 序列，走
/// [`update_repair_operation_validated_detailed`]。兩者共用同一份實作，
/// 故不存在「兩條路各自演化」的同步債。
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

/// ADR-0084 §2.1：修復的 commit，**外加**產生 artifact 的那一次執行之改名對。
///
/// 回傳的 [`RenamedStyle`] 序列即 `RepairExecution.renamed`，**順序照引擎產出**
/// ——`ADR-0079` §2.5 後置條件 3 是 `Vec` 相等（順序與重數敏感），呼叫端可見站
/// 補的那一塊不得比引擎站鬆，故此處**不得**改為集合或重新排序。
///
/// **`RepairPackageUpdateReport` 與其序列化面零改動**：改名對走回傳值的第二格，
/// 不進 report、不為 [`RenamedStyle`] 加任何 serde derive（ADR-0084 §2.4 第 7 項）。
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
    // `D-5`：`before` 來自 `inspect_package`，其 manifest 已與 ZIP 雙向對帳過。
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
    let execution = execute_repair_operation(
        &original_content,
        &original_styles,
        &extras,
        operation,
        control,
    )?;

    // `G-2`：嚴格改善，否則零寫入。
    if !execution
        .metric
        .direction
        .improved(execution.metric.before, execution.metric.after)
    {
        return Err(PackageError::code("REPAIR_METRIC_NOT_IMPROVED"));
    }

    // `G-1` 的前半在此：實際重寫的 part 不得逸出宣告集合。
    check_declared_parts(&execution)?;

    // ADR-0030 §2.5：逐操作後置條件。專屬預算，逾時 fail closed（§2.5.2）。
    verify_repair_postconditions(
        operation,
        &original_content,
        &original_styles,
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
        // `G-1` 的後半：container 層對非宣告 part 逐 byte 比對。
        let preservation = compare_update(&before, &after, &expected_refs)?;

        // ADR-0029 §2.4：如實回報，**不**因輸出不合規而失敗。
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
            // 基準線不可得（任一端 Undetermined／Valid 對比不成立）即明示 None。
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
        // ADR-0084 §2.1：`renamed` 取自**產生 artifact 的那一次**執行，即上方
        // `execute_repair_operation()` 的 `execution`——不是 plan 那一次，
        // 也不是任何重算。`plan` 側走 `plan_repair_operation()`，不經此處。
        Ok(report) => Ok((report, execution.renamed)),
        Err(error) => match staging.cleanup() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(cleanup),
        },
    }
}

/// ADR-0023：唯讀投影的 package 層入口。
///
/// 只讀 `content.xml` 與 `styles.xml`，不建 staging、不寫任何 part。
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

/// ADR-0020：樣式操作的 plan（dry-run，不建 staging、不發布）。
pub fn plan_style_operation_update(
    workspace: &Workspace,
    source_path: &RequestPath,
    operation: &StyleOperation,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<StyleMutationReport> {
    let mut source = workspace.open_source(source_path)?;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != source.identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    let content = read_part(&source.file, TARGET_PART, limits, control)?;
    let styles = read_part(&source.file, "styles.xml", limits, control)?;
    Ok(mutate_style_operation(&content, &styles, operation, control)?.report)
}

#[allow(clippy::too_many_arguments)]
pub fn update_style_operation_validated(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    operation: &StyleOperation,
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
    let outcome = mutate_style_operation(&original_content, &original_styles, operation, control)?;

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
                operation: outcome.report,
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

/// **裁決 `D-2`**：「XML media type」的封閉規則 `R`。
///
/// 對 manifest 宣告的 media type 字串：取第一個 `;` 之前的片段、去前後 ASCII 空白、
/// ASCII 小寫化；該片段屬 XML media type **若且唯若**它等於 `text/xml`、
/// 等於 `application/xml`、或以 `+xml` 結尾（RFC 7303 §9／RFC 6839 §4.1）。
///
/// **正規化只會放寬 XML 判定**（大小寫、參數），即只會把 entry 推向
/// 「掃描或具名拒絕」的 fail-closed 側，不會推向殘餘側。
///
/// 本規則取代了先前三個版本的 byte 啟發式與 ADR-0076 初版的附錄 F 簽章表。
/// **裁決 `D-1` 廢表**：分類不再由 entry 的 bytes 回答，改由 package 自己的
/// manifest 回答——四輪覆核打穿的正是「在無界 byte 空間上區分 XML 與非 XML」。
pub(crate) fn is_xml_media_type(declared: &str) -> bool {
    // **ASCII 空白，不是 Unicode 空白**（送審 `A1`）。`str::trim()` 另移除
    // U+00A0、U+3000 等——實測 `"\u{00A0}text/xml"` 在舊式下回 true，而 `D-2`
    // 本文寫的是「去除前後 **ASCII** 空白」。**本文與實作不相等即是本批反覆的病灶**，
    // 故改實作以從文，不改文——`R` 的三行是覆核者要枚舉的有限對象，
    // 放寬它等於把枚舉物件變成「Rust 認定的空白集合」這個外部定義。
    let head = declared
        .split(';')
        .next()
        .unwrap_or("")
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .to_ascii_lowercase();
    head == "text/xml" || head == "application/xml" || head.ends_with("+xml")
}

/// **裁決 `D-1`–`D-4`**：`content.xml`／`styles.xml` 之外的 entry，依 **manifest 宣告**
/// 分成兩類回傳。
///
/// 分類來源是 package 自己的 `META-INF/manifest.xml`，**不是 entry 的 bytes**。
/// 四輪覆核打穿了三個 byte 啟發式，第四輪兩位覆核者獨立判定該路線不收斂；
/// 裁決 `D-1` 因此廢除整張簽章表。
///
/// **`D-5`：manifest 缺席或不完整到不了這裡。** `plan`／`commit` 在呼叫本函式之前
/// 都已過 `inspect_package` → `validate_manifest`，其中 manifest 缺席即
/// `ODF_MANIFEST_ENTRY_COUNT_INVALID`、ZIP 有而 manifest 無即
/// `ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED`、manifest 有而 ZIP 無即
/// `ODF_MANIFEST_RESOURCE_MISSING`。**本函式讀到的宣告永遠是已雙向對帳過的。**
/// 故本契約**零 fallback 臂**——沒有「manifest 不可用時回去猜」這條路。
///
/// **archive 只開一次**（既有教訓）：逐 entry 重建 `ZipArchive` 對 N 個 entry 是 O(N²)。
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
        let is_declared_xml = declared.get(name.as_str()).is_some_and(|m| is_xml_media_type(m));

        // ---- **確認輪 `A1`：前置 filter 曾是 `D-3` 的第三個去向。**
        //
        // 舊版在進迴圈之前先以名字**無條件**剔除五類，**不看它是否被宣告為 XML**。
        // 兩位覆核者獨立端到端構造證實：manifest 若把 `mimetype`、
        // `META-INF/manifest.xml` 或目錄 entry 依規則 `R` 宣告為 XML，
        // 它們既不入語料、也不發診斷、也不使操作失敗——正是 `D-3` 宣稱不存在的
        // 那個去向，且方向是危險側（少算引用 ⇒ 誤刪）。覆核者 b 以「候選名只出現在
        // 自宣告為 XML 的 manifest 的 `full-path` 屬性裡」構造出實際誤刪。
        //
        // **`content.xml`／`styles.xml` 仍無條件剔除，而且那是對的**：呼叫端已
        // 自行讀入它們並在 selector 內併入語料（`conservative_tokens` 各跑一次），
        // 故它們的 token **本來就在**語料裡，二分對它們以另一條路成立。
        // 母體實測 6,422 次（3,211 份各兩個）皆屬此類。
        //
        // 其餘三類改為**只有在未被宣告為 XML 時才剔除**。母體實測：
        // `META-INF/manifest.xml` 自宣告為 XML 者 **11 份**、`mimetype` 與目錄 **0**
        // （`EXP-P7-034` 的 `H4`）。那 11 份改為入語料 ⇒ 語料只增 ⇒ 依 `D-4` 的
        // 單調性只會**少刪**，方向安全。
        // **剔除只剩一類，而且它有契約理由。** 初版的修法是「未被宣告為 XML 時才剔除
        // 三類名字」；那**仍然不對**，因為 `D-4` 的條文寫的是「**一律嘗試**」，
        // 而被剔除者連無宣稱臂都進不去 ⇒ 語料變小 ⇒ **多刪**，方向是危險側。
        // 覆核者 b 用來構造誤刪的那條路（候選名只出現在 manifest 的 `full-path`
        // 屬性裡）在「manifest **未**被宣告為 XML」時同樣成立，初版的修法接不住。
        //
        // 現在**每一個 entry 都走同一條分類**，只有 `content.xml`／`styles.xml`
        // 例外——而那是有契約理由的：呼叫端已自行讀入它們，
        // `unreferenced_converted_named_styles()` 開頭即對兩者各跑一次
        // `conservative_tokens`，故它們的 token **本來就在**語料裡，二分對它們
        // 以另一條路成立；後置條件也走同一條路（以原始 styles 樹與 content 重算）。
        if name == TARGET_PART || name == "styles.xml" {
            continue;
        }

        let Ok(mut entry) = archive.by_index(index) else {
            // **`D-3` 的二分也涵蓋收集層。** 舊版對這一臂無條件 `continue`，
            // 於是一個宣告為 XML 的 entry 若在此取不到，會**靜默**離開語料——
            // 那正是 `D-3` 宣稱不存在的第三個去向，且方向是危險側（少算引用 ⇒ 誤刪）。
            // 落地 `F-1` (b1) 時查獲；`inspect_package` 已先逐 entry 解壓核驗，
            // 故實務上難達，但**難達不是沒有臂**。
            if is_declared_xml {
                out.declared_xml.push((name, Err(UnreadableReason::ReadFailed)));
            }
            continue;
        };
        if entry.size() > limits.max_entry_uncompressed_bytes {
            // 宣告為 XML 卻超出單 entry 上限 ⇒ 讀不了 ⇒ `D-3` 的拒絕域。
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
                out.declared_xml.push((name, Err(UnreadableReason::ReadFailed)));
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

/// `D-3` 的 payload 臂：**bytes 根本沒拿到**時的兩種去向。
///
/// **本 enum 不是「`D-3` 的拒絕原因枚舉」**——裁決 `F-1` 撤回了那個宣稱。
/// 舊 doc 這樣寫，而它同時漏列 parse 臂實際可達的十二個碼、又帶著一個
/// **全 workspace 從未被建構**的 `ParseRejected` 變體（惰性註冊）。
/// `F-1` 刪除該變體：parse 臂的錯誤由 `repair.rs` 逐字承載底層碼，不經本型別。
///
/// 兩個變體的**類別刻意不同**（裁決 `F-2`）：超出單 entry 上限是**資源條件**，
/// 與 `content.xml` 走 `read_part()` 時得到的 `LIMIT_ENTRY_SIZE_EXCEEDED` 同性質；
/// 壓縮流損壞是**文件性質**，`REPAIR_XML_PART_UNREADABLE` 對它為真。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadableReason {
    /// 超出單 entry 資源上限。**資源條件**，帶邊界值。
    ResourceLimit { actual: u64, allowed: u64 },
    /// ZIP 解壓失敗或該 entry 取不到。**文件性質。**
    ReadFailed,
}

/// `D-3`／`D-4` 的兩類 entry。
///
/// **兩者的地位刻意不同**：`declared_xml` 是完整性宣稱**所及**的域，
/// 其中任何一個讀不了即整個操作具名拒絕；`undeclared` **不承載任何宣稱**，
/// 讀得到就納入（只會少刪，`D-4` 的單調性），讀不到就略過。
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

    /// ADR-0031 §2.2：cause 詞彙的 serde 表徵與公開字串一致，
    /// 且 `Undetermined` 依構造不可能無 cause。
    #[test]
    fn verdict_cause詞彙與公開字串對齊() {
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

    // ================= 確認輪 `A1`／`A2`：**收集層**的紅路徑 =================
    //
    // 兩位覆核者獨立指出：`(b1)`／`(b2)`／`(b3)` 三條紅路徑**全部**以手工建構的
    // `ExtraParts` 直呼 `execute_repair_operation`，**完全繞過** `collect_extra_xml_parts`。
    // 覆核者 b 的變異證據：把該函式短路成「永遠回空語料」，
    // **477 個 repo 測試全綠**。二分跨兩個檔案，而只有一半有東西守著。
    //
    // 以下測試直接餵一個真的 ZIP 給收集層。

    /// 建一個最小 package：`mimetype`、`content.xml`、`styles.xml`、
    /// `META-INF/manifest.xml`，加上呼叫端指定的額外 entry。
    use std::io::Cursor;
    use zip::CompressionMethod;
    const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
    const STYLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
    const TEXT_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";

    fn package_for_collector(extra: &[(&str, &[u8])]) -> PathBuf {
        write_package(package_bytes_for_collector(extra, CompressionMethod::Deflated))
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
            writer.start_file(name, SimpleFileOptions::default()).unwrap();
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

    fn collect(path: &Path, declared: &[(&str, &str)], limits: &ResourceLimits) -> Result<ExtraParts> {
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

    /// **`A1` 的紅路徑**：三類名字若被宣告為 XML，**不得**被靜默剔除。
    ///
    /// 舊版的前置 filter 無條件剔除它們。母體實測 `META-INF/manifest.xml`
    /// 自宣告為 XML 者 **11 份**（`EXP-P7-034` 的 `H4`），故這不是理論構造。
    #[test]
    fn adr0076_a1_收集層對宣告為xml的三類名字不得靜默剔除() {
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
                "{expected} 被宣告為 XML 就必須進 `D-3` 的域，實得 {names:?}"
            );
        }
    }

    /// 反向控制：**未**被宣告為 XML 時，同樣三類名字進**無宣稱臂**——不是被丟掉。
    ///
    /// `D-4` 的條文是「**一律嘗試**」。初版修法只把它們從宣告域救回來，
    /// 未宣告時照樣剔除，於是語料變小 ⇒ **多刪**，方向是危險側。
    /// 覆核者 b 的誤刪構造在「manifest 未被宣告為 XML」時同樣成立。
    #[test]
    fn adr0076_a1_未宣告為xml時三類名字進無宣稱臂() {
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
        assert!(declared_names(&parts).is_empty(), "未宣告為 XML ⇒ 不進宣告域");
        assert_eq!(
            parts.undeclared.len(),
            3,
            "但必須進無宣稱臂——`D-4` 寫的是「一律嘗試」，丟掉它們會使語料變小 ⇒ 多刪"
        );
        assert!(
            parts
                .undeclared
                .iter()
                .any(|b| b.windows(8).any(|w| w == b"WW8Num1\"")),
            "manifest 的 `full-path` 屬性值必須真的進得了語料"
        );
    }

    /// `content.xml`／`styles.xml` **仍無條件剔除，而且那是對的**：
    /// 呼叫端另行讀入它們並在 selector 內併入語料，二分對它們以另一條路成立。
    /// 母體實測 6,422 次（3,211 份各兩個）都宣告為 `text/xml`。
    #[test]
    fn adr0076_a1_content與styles即使宣告為xml也不重複收() {
        let path = package_for_collector(&[]);
        let parts = collect(
            &path,
            &[("content.xml", "text/xml"), ("styles.xml", "text/xml")],
            &ResourceLimits::default(),
        )
        .unwrap();
        assert!(declared_names(&parts).is_empty(), "`content.xml`／`styles.xml` 不重複收");
        // 但 package 內的其餘 entry（`mimetype`、manifest）仍照 `D-4` 一律嘗試。
        assert_eq!(parts.undeclared.len(), 2);
        assert!(
            parts.undeclared.iter().all(|b| b != b"<c/>" && b != b"<s/>"),
            "被剔除的必須恰為那兩個，不是別的"
        );
    }

    /// **`A2` 的紅路徑**：收集層的三個 push 決策。
    ///
    /// 這一條殺得掉覆核者 b 的 M2 變異（把 `collect_extra_xml_parts` 短路成回空語料）。
    #[test]
    fn adr0076_a2_收集層的分類與payload臂() {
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
        // **順序也釘住**（delta 輪覆核者 a 的 `B5`：把收集順序反轉，零轉紅）。
        // `declared_xml` 是 `Vec`，其順序決定「多個宣告 XML part 同時不可讀時，
        // `detail` 指名哪一個」；§2.1 表對 `D-4` 寫「讀通即納入（**決定性**）」。
        assert_eq!(
            names,
            vec!["extra.xml".to_owned(), "extra.rdf".to_owned()],
            "`R` 判為 XML 的恰兩個，且順序為 archive 順序（`+xml` 後綴也算）"
        );
        assert!(
            parts.declared_xml.iter().all(|(_, payload)| payload.is_ok()),
            "三個都讀得到 bytes"
        );
        // `extra.bin` ＋ `mimetype` ＋ manifest（後兩者本測試未宣告為 XML）。
        assert_eq!(parts.undeclared.len(), 3, "未宣告為 XML 者一律進無宣稱臂");
        assert!(parts.undeclared.iter().any(|b| *b == vec![0x00, 0x01, 0x02]));
    }

    /// **delta 輪覆核者 a 的 `A2` 的紅路徑**：生產路徑上「收集層有沒有被呼叫」。
    ///
    /// 覆核者把 `needs_reference_corpus()` 改成恆 `false`——那是 `plan`／`commit` 裡
    /// **唯一**決定要不要建全封裝引用語料的開關——**484 個測試零轉紅**。
    /// 改成 `false` 之後 `collect_extra_xml_parts` 在生產路徑上一次都不會被呼叫，
    /// `ADR-0074` §2.3 課的全封裝掃描域整個消失，方向是**危險側**（語料為空 ⇒ 刪最多），
    /// 而且這條是端到端的真路徑。
    ///
    /// 根因可查：全工作區**沒有任何測試**以 `DeleteUnusedConvertedNamedStyles`
    /// 呼叫 `plan_repair_operation`／`update_repair_operation_validated`——
    /// 所有測試都直餵 `execute_repair_operation`。§4 1(b1) 說「驗收的閱讀範圍是
    /// **兩個檔案**」；本測試顯示它其實是**三個站點**，第三個是那一行 gate。
    /// 兩個入口共用的最小 package：候選 `WW8Num1` 的**唯一**引用在一個 extra part 裡。
    /// 語料有建 ⇒ 它存活（before 2、after 1）；語料沒建 ⇒ 它被刪（after 0）。
    fn package_for_corpus_gate() -> PathBuf {
        use zip::write::SimpleFileOptions;
        // 候選 `WW8Num1` 的**唯一**引用在一個 extra part 裡。
        // 語料有建 ⇒ 它存活（before 2、after 1）；語料沒建 ⇒ 它被刪（after 0）。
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
                ("extra.xml", br#"<?xml version="1.0"?><r n="WW8Num1"/>"#.as_slice()),
                ("META-INF/manifest.xml", manifest.as_bytes()),
            ] {
                writer.start_file(name, SimpleFileOptions::default()).unwrap();
                writer.write_all(bytes).unwrap();
            }
            writer.finish().unwrap();
        }
        root
    }

    #[test]
    fn adr0076_a2_生產路徑必須真的建語料() {
        let root = package_for_corpus_gate();
        let workspace = Workspace::open(&root).unwrap();
        let metric = plan_repair_operation(
            &workspace,
            &RequestPath::parse("input.odt").unwrap(),
            &RepairOperation::DeleteUnusedConvertedNamedStyles,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .expect("合法來源的 plan 不得失敗");
        assert_eq!(metric.before, 2, "兩個指紋候選");
        assert_eq!(
            metric.after, 1,
            "`WW8Num1` 的唯一引用在 extra part 裡——生產路徑若沒真的建語料，\
             它會被算成零引用而遭刪（after 變 0）。這一條釘住的是 \
             `needs_reference_corpus()` 那一行 gate 有沒有在生產路徑上生效"
        );
    }

    /// **裁決 `G-4.3`：`X2` —— commit 側的同一道 gate。**
    ///
    /// `adr0076_a2_生產路徑必須真的建語料` 的 doc 自己點名**兩個**入口
    /// （`plan_repair_operation` 與 `update_repair_operation_validated`），
    /// 而它只測了一個。第九輪覆核者 a 實測：把 commit 側那一行 gate 斷開，
    /// 全部測試零轉紅——**孿生站點只有一半被守著，不對稱無可辯護**。
    ///
    /// `repair` 的前置**不要求 schema 合規**（ADR-0029 §2.2），
    /// 故此處可用與 plan 側同一份最小 package，不必造合規文件。
    #[test]
    fn adr0076_g4_commit側也必須真的建語料() {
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
        .expect("合法來源的 commit 不得失敗");
        assert_eq!(report.metric.before, 2, "兩個指紋候選");
        assert_eq!(
            report.metric.after, 1,
            "`WW8Num1` 的唯一引用在 extra part 裡——commit 側若沒真的建語料，\
             它會被算成零引用而遭刪（after 變 0）。plan 與 commit 對同一份文件\
             不得給出不同答案"
        );
    }

    /// **delta 輪覆核者 b 的 `B1` 的紅路徑**：兩個 `ReadFailed` 建構點。
    ///
    /// 覆核者以變異證實兩者都零覆蓋——`by_index` 失敗臂改回靜默 `continue`、
    /// `read_to_end` 失敗臂同樣處理，**各自零轉紅**。而其中一條正是本 ADR
    /// 表頭明列的三項行為變更之一（`by_index` 由靜默改為具名失敗）：
    /// 一項自稱承重的行為變更，卻沒有任何機械守著。
    ///
    /// 兩個構造都在 ZIP bytes 上動手，因為 `zip` 的 writer 產不出壞掉的 entry：
    /// 一個把 local file header 的簽章打壞（`by_index` 讀不到），
    /// 一個把 STORED entry 的 payload 改掉而不動 CRC（`read_to_end` 在 EOF 對不上）。
    #[test]
    fn adr0076_b1_收集層兩個read_failed建構點() {
        // ---- (1) `read_to_end` 失敗：STORED payload 與 CRC 不符
        let payload = b"AAAAAAAAAAAAAAAA";
        let mut bytes = package_bytes_for_collector(
            &[("broken.xml", payload.as_slice())],
            CompressionMethod::Stored,
        );
        let at = bytes
            .windows(payload.len())
            .position(|w| w == payload.as_slice())
            .expect("STORED payload 必須以原樣出現在 bytes 裡");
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
            "宣告為 XML 而解壓／CRC 失敗 ⇒ 具名，不得靜默略過"
        );

        // ---- (2) `by_index` 失敗：local file header 簽章被打壞
        let mut bytes =
            package_bytes_for_collector(&[("ghost.xml", b"<r/>".as_slice())], CompressionMethod::Stored);
        // 找到 `ghost.xml` 的 local header（簽章後第 26 bytes 起是檔名長度與檔名）。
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
                    cursor += 1
                        + bytes[cursor + 1..]
                            .windows(4)
                            .position(|w| w == b"PK\x03\x04")
                            .expect("必須找得到下一個 local header");
                }
            })
            .expect("必須找得到 local header");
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
            "宣告為 XML 而 `by_index` 取不到 ⇒ 具名，不得靜默略過"
        );

        // ---- (3) **反向控制**：同一個壞掉的 entry，**未**宣告為 XML 時必須靜默略過。
        //
        // 變異普查的存活者 `C10`：把這兩條臂改成「不看 `is_declared_xml`，一律具名」，
        // 40 項裡它是唯一一個真正的測試缺口——`D-3`／`D-4` 的分界在這兩條臂上
        // **只有宣告側被測過**。一律具名會使一份合法文件（帶一個壞掉的非 XML entry）
        // 整份被拒，方向雖是 fail-closed，但與 `D-4`「不承載宣稱、讀不通即略過」相反。
        let mut bytes =
            package_bytes_for_collector(&[("ghost.xml", b"<r/>".as_slice())], CompressionMethod::Stored);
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
                    cursor += 1
                        + bytes[cursor + 1..]
                            .windows(4)
                            .position(|w| w == b"PK\x03\x04")
                            .expect("必須找得到下一個 local header");
                }
            })
            .expect("必須找得到 local header");
        bytes[at + 3] = 0x05;
        let parts = collect(
            &write_package(bytes),
            &[("ghost.xml", "application/octet-stream")],
            &ResourceLimits::default(),
        )
        .expect("未宣告為 XML 者取不到 ⇒ 不得使整份失敗");
        assert!(
            parts.declared_xml.is_empty(),
            "未宣告為 XML ⇒ 不得進宣告域（`D-4` 不承載宣稱）"
        );
        // `mimetype` 與 manifest 依 `D-4` 的「一律嘗試」本來就會進無宣稱臂；
        // 壞掉的 `ghost.xml` 取不到 bytes，故**不在**其中。
        assert_eq!(parts.undeclared.len(), 2, "只有 mimetype 與 manifest");
        assert!(
            !parts.undeclared.iter().any(|b| b == b"<r/>"),
            "取不到 bytes 的 entry 不得出現在無宣稱臂"
        );

        // ---- (4) **裁決 `G-4.3` 的 `C10c`**：`read_to_end` 那一臂的**同一個圍欄**。
        //
        // 第九輪覆核者 a 指出：(3) 只走了 `by_index` 那一臂，而
        // `read_to_end` 臂的 `is_declared_xml` 圍欄零測試——同函式、同變異、相鄰十行。
        // 構造：STORED payload 與 CRC 不符（`read_to_end` 在 EOF 對不上），
        // 且**未**宣告為 XML ⇒ 必須靜默略過，不得使整份被拒。
        let payload = b"AAAAAAAAAAAAAAAA";
        let mut bytes = package_bytes_for_collector(
            &[("broken2.xml", payload.as_slice())],
            CompressionMethod::Stored,
        );
        let at = bytes
            .windows(payload.len())
            .position(|w| w == payload.as_slice())
            .expect("STORED payload 必須以原樣出現在 bytes 裡");
        bytes[at] = b'B';
        let parts = collect(
            &write_package(bytes),
            &[("broken2.xml", "application/octet-stream")],
            &ResourceLimits::default(),
        )
        .expect("未宣告為 XML 者解壓失敗 ⇒ 不得使整份失敗");
        assert!(
            parts.declared_xml.is_empty(),
            "未宣告為 XML ⇒ 不得進宣告域（`D-4` 不承載宣稱）"
        );
    }

    /// **delta 輪覆核者 b 的 `B2` 的紅路徑**：單 entry 上限的**比較嚴格性**。
    ///
    /// 覆核者以 `>` → `>=` 的變異證實零轉紅：既有測試釘的是邊界**值**
    /// （`actual`／`allowed` 填對），不是比較本身，故恰好等於上限的 entry
    /// 會被誤判為超限而整份被拒。方向是 fail-closed（誤拒非誤刪），但仍是缺陷。
    #[test]
    fn adr0076_b2_恰好等於單entry上限者不得被拒() {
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
            "**恰好等於**上限不是超限——判準是 `>` 不是 `>=`"
        );
        // 反向控制：多一個 byte 就必須拒。
        let path = package_for_collector(&[("edge.xml", &vec![b'x'; 33])]);
        let parts = collect(&path, &[("edge.xml", "text/xml")], &limits).unwrap();
        assert_eq!(
            parts.declared_xml[0].1,
            Err(UnreadableReason::ResourceLimit {
                actual: 33,
                allowed: 32
            })
        );
    }

    /// **delta 輪覆核者 b 的 `B6` 的紅路徑**：收集迴圈頂端的 `control.check()?`。
    ///
    /// 覆核者以「移除它」的變異證實零轉紅——取消／逾時在收集層的唯一即時檢查點
    /// 沒有任何紅路徑。
    #[test]
    fn adr0076_b6_收集迴圈必須檢查取消() {
        let path = package_for_collector(&[("extra.xml", br#"<?xml version="1.0"?><r/>"#)]);
        let manifest: Vec<(String, String)> =
            vec![("extra.xml".to_owned(), "text/xml".to_owned())];
        let control = ExecutionControl::default();
        control
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);
        let file = File::open(&path).unwrap();
        let error = collect_extra_xml_parts(&file, &manifest, &ResourceLimits::default(), &control)
            .expect_err("已取消時收集層必須立刻停下");
        assert_eq!(error.diagnostic().code.as_str(), "CANCELLED");
    }

    /// **`A2` 的紅路徑**：`ResourceLimit` 變體的**建構**——
    /// `(b3)` 的紅路徑是直餵 `ResourceLimit { actual: 9, allowed: 8 }`，
    /// 跳過了產生它的那一行。本測試釘住那一行填的是哪兩個數。
    #[test]
    fn adr0076_a2_超出單entry上限時帶出正確邊界值() {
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
            "邊界值必須是**這個 entry 的實際大小**與**當下的上限**"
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
            .join("fixtures/phase2")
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

    fn phase5_fixture_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/phase5/corpus")
    }

    fn setup_phase5_odt() -> (PathBuf, Vec<u8>) {
        let root = test_dir();
        fs::create_dir(root.join("output")).unwrap();
        let bytes = fs::read(phase5_fixture_root().join("P5-ODT-MIN.odt")).unwrap();
        fs::write(root.join("input.odt"), &bytes).unwrap();
        (root, bytes)
    }

    fn setup_phase5_family(fixture: &str, source_name: &str) -> (PathBuf, Vec<u8>) {
        let root = test_dir();
        fs::create_dir(root.join("output")).unwrap();
        let bytes = fs::read(phase5_fixture_root().join(fixture)).unwrap();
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
    fn package_update_固定七份fixture全數只改content_xml() {
        for name in [
            "P2-ODT",
            "P2-ODS",
            "P2-ODP",
            "P2-MEDIA",
            "P2-ALIEN",
            "P2-UNICODE",
            "P2-LARGE-CONTENT",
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
    fn package_update_plan只讀且完整驗證目標與precondition() {
        let (root, case, source_bytes) = setup("P2-ODT");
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
    fn package_update_commit在發布前完成schema與postcondition驗證() {
        let (root, case, source_bytes) = setup("P2-ODT");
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
    fn package_update_舊版全raw_copy策略會被獨立inspector拒絕() {
        let (root, case, _) = setup("P2-ODT");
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
    fn package_update_ascii_entry只允許utf8與descriptor窄分類() {
        let correction_root = fixture_root().parent().unwrap().join("phase2-corrections");
        let (root, case, source_bytes) = setup_from(&correction_root, "P2-ODP-v2");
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
    fn package_update_descriptor窄分類拒絕反向缺證據與其他flag() {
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

    /// ADR-0089 §3 判準 2：§2.1 的適用前提與第 1、2、3 款各有一個**單缺陷**紅構造
    /// （第 3 款拆 before／after 兩側），另加一個綠對照。六組引數逐字沿用
    /// `probes/2026-08-30d-adr-0080-acceptance-instruments/instruments.rs` 之
    /// `instrument_iv_red_constructions()`（含其修正後的條件 1 紅案 `after=0x0000`）；
    /// 但受檢者是**落地的** `classify_header_normalizations()`，不是量具內的轉寫複本
    /// （ADR-0089 `Y20`(ii) 所登錄的落差，本測試把判準 2 這一段補到落地函式上）。
    #[test]
    fn adr0089_deflate_level_hint五紅一綠於落地分類器() {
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
        // red: condition 1 (a foreign bit in delta) —— 差集 0x0003 帶 bit 0
        assert!(!emitted(0x0003, 0x0000, 8, 8));
        // red: condition 2 (a level bit is gained)
        assert!(!emitted(0x0000, 0x0002, 8, 8));
        // red: condition 3, before side
        assert!(!emitted(0x0002, 0x0000, 0, 8));
        // red: condition 3, after side
        assert!(!emitted(0x0002, 0x0000, 8, 0));
        // green control: all four hold
        assert!(emitted(0x0002, 0x0000, 8, 8));
        // 綠對照不觸動 ADR-0008／0009 的兩欄
        assert_eq!(
            classify_header_normalizations("styles.xml", 0x0002, 0, 0, false, 0, false, 8, 8),
            Some(HeaderNormalizations {
                utf8_flag: false,
                data_descriptor: false,
                deflate_level_hint: true,
            })
        );
        // §2.1 第 2 款：只准由有變無——after 帶 delta 未觸及的另一個 level bit 亦拒
        assert!(classify_header_normalizations("styles.xml", 0x0006, 0x0004, 0, false, 0, false, 8, 8).is_none());
        // 前提為假的路徑逐位元不變（§2.2 收窄後的主張）：純 ADR-0008 差集仍照舊分類
        assert_eq!(
            classify_header_normalizations("styles.xml", 0x0800, 0, 0, false, 0, false, 0, 0),
            Some(HeaderNormalizations {
                utf8_flag: true,
                data_descriptor: false,
                deflate_level_hint: false,
            })
        );
    }

    /// 對 ZIP bytes 就地設起 general purpose flag bits 1–2：local file header
    /// （flag 於 +6、method 於 +8、名稱長度於 +26、名稱於 +30）與 central directory
    /// header（flag 於 +8、method 於 +10、名稱長度於 +28、名稱於 +46）兩處，只動
    /// `select(name, method)` 為真的 entry；成員 payload 一個 byte 不動。
    /// 同 `probes/2026-08-30b-fa-level-bits-corpus-reach/fa_reach.py` 之 `flip(..., "set")`。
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
                let name = String::from_utf8_lossy(&out[index + name_at..index + name_at + name_len])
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

    /// ADR-0089 §2.1 的端到端：一份**除了 Deflate 成員的 flag bits 1–2 之外**與 `P2-ODT`
    /// 逐 byte 相同的來源，`update_content_xml` 落地後必須成功，且
    /// `DEFLATE_LEVEL_HINT_NORMALIZATION` 確實進入 `classified_differences`——
    /// 這是工單 `T-0089-4`／`T-0089-5` 具名的洞（分類器欄位正確而 `compare_update()`
    /// 不發射、或只有單一 `apply` fixture 被觀察）在單元層的機器訊號。
    /// 同一位元設在 **stored**（method 0）成員上，仍回 `PRESERVE_CONTAINER_UNCLASSIFIED_DIFF`
    /// （§2.1 第 3 款、§2.4 第 5 項：不擴大至 method 8 以外）。
    #[test]
    fn adr0089_deflate_level_hint端到端發射且stored成員仍拒() {
        let (root, case, source_bytes) = setup("P2-ODT");
        let (patched, touched) = set_level_bits(&source_bytes, |_, method| method == 8);
        assert!(touched >= 2, "P2-ODT 至少有一個 Deflate 成員，local＋central 各一處");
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

        // 紅案：同一位元設在 stored 成員（縮圖）上，分類器不得放行。
        let (root, case, source_bytes) = setup("P2-ODT");
        let (patched, touched) =
            set_level_bits(&source_bytes, |name, method| method == 0 && name == "Thumbnails/thumbnail.png");
        assert_eq!(touched, 2, "縮圖成員 local＋central 各一處");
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

    /// 工單 `T-0089-7`：ADR-0089 判準 5 只以 `create_paragraph_style` 經
    /// `update_style_operation_validated` 見證過 level bits 設起的來源；
    /// `replace_text_block`／`set_cell_range_values`／`replace_text_frame_text` 走的是
    /// `update_representative_operations_validated` → `update_representative_operations_inner`
    /// 這條路，從未在 level bits 設起的來源上被觀察。下列三個測試各取該 operation
    /// 既有通過測試的 literal，對 phase 5 三族 MIN fixture 的**每個 Deflate 成員**設起
    /// flag bits 1–2，要求 commit 成功、驗證通過，且 `DEFLATE_LEVEL_HINT_NORMALIZATION`
    /// 出現在 `classified_differences`。紅案：把 `classify_header_normalizations` 的遮罩
    /// 退回 `!(0x0800 | 0x0008)`，三者皆以 `PRESERVE_CONTAINER_UNCLASSIFIED_DIFF` 失敗。
    fn representative_commit_with_level_bits(
        fixture: &str,
        source_name: &str,
        operation: RepresentativeOperation,
    ) {
        let (root, source_bytes) = setup_phase5_family(fixture, source_name);
        let (patched, touched) = set_level_bits(&source_bytes, |_, method| method == 8);
        assert!(touched >= 2, "{fixture} 至少有一個 Deflate 成員，local＋central 各一處");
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
        assert!(report.update.operations[0].target_postcondition, "{fixture}");
        assert!(report.update.operations[0].preservation_postcondition, "{fixture}");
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
        assert_eq!(report.update.preservation.unclassified_diff_count, 0, "{fixture}");
        assert_eq!(fs::read(root.join(source_name)).unwrap(), patched, "{fixture}");
        assert!(root.join(&output_name).is_file(), "{fixture}");
        assert!(staging_names(&root).is_empty(), "{fixture}");
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn adr0089_level_bits經representative路徑_replace_text_block_odt() {
        representative_commit_with_level_bits(
            "P5-ODT-MIN.odt",
            "input.odt",
            text_operation("section-summary", "原始執行摘要", "核准後摘要"),
        );
    }

    #[test]
    fn adr0089_level_bits經representative路徑_set_cell_range_values_ods() {
        representative_commit_with_level_bits(
            "P5-ODS-MIN.ods",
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
    fn adr0089_level_bits經representative路徑_replace_text_frame_text_odp() {
        representative_commit_with_level_bits(
            "P5-ODP-MIN.odp",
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

    /// ADR-0089 §3 判準 1 (a)、1 (b)、3 (a) 的**同一域、同一述詞、同一期望數**，
    /// 但受檢者是**落地的** `classify_header_normalizations()`——量具
    /// `probes/2026-08-30d-adr-0080-acceptance-instruments/instruments.rs` 跑的是轉寫複本
    /// （ADR-0089 `Y20`(ii)）。域常數、名稱、descriptor 組態與期望數逐字沿用該量具；
    /// pin 側分類器（`classify_pin`）自該量具逐字轉錄，只作判準 3 (a) 的比較基準。
    /// 34,359,738,368 個普查點，release 約一分多鐘，故 `#[ignore]`，落地批以
    /// `cargo test -p odf-core --release --lib adr0089_量具 -- --ignored --nocapture` 執行並封存輸出。
    #[test]
    #[ignore]
    fn adr0089_量具一二三之域對落地分類器重跑() {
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
        /// pin 側（commit `9d7cef6` 之 `package_update.rs:38-73`）的轉錄，逐字自量具。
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
        fn rhs_literal(delta: u16, after_flags: u16, before_method: u16, after_method: u16) -> bool {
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

        // (i) 判準 1 (a)：charitable 普查，methods 固定 (8,8)。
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
                        if observed != rhs_charitable(name, before, after, bdb, bdp, adb, adp, 8, 8) {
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

        // (ii-a) 判準 3 (a)：前提假路徑，落地分類器 vs pin，逐點相同且 hint 從未設起。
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

        // (iii) 判準 1 (b)：method 軸型別遍歷，函數等值讀法。
        let deltas: [u16; 10] = [
            0x0000, 0x0002, 0x0004, 0x0006, 0x0008, 0x000A, 0x0800, 0x0802, 0x080E, 0x0001,
        ];
        let afters: [u16; 6] = [0x0000, 0x0002, 0x0004, 0x0006, 0x0008, 0x000A];
        let mut tuples: Vec<(&str, u16, u16, (u64, bool, u64, bool))> = Vec::new();
        for &delta in deltas.iter() {
            for &after in afters.iter() {
                for &d in DESC4.iter() {
                    for name in names.iter() {
                        tuples.push((name, after ^ delta, after, d));
                    }
                }
            }
        }
        println!("   remaining-argument tuples: {} [target 480]", tuples.len());
        assert_eq!(tuples.len(), 480);
        let (mut fn_m8, mut fn_8m) = (0u64, 0u64);
        for m in 0u32..=0xFFFF {
            let m = m as u16;
            let (mut eq_m8, mut eq_8m) = (true, true);
            for &(name, before, after, (bdb, bdp, adb, adp)) in tuples.iter() {
                let base = classify_header_normalizations(name, before, after, bdb, bdp, adb, adp, 8, 8);
                if classify_header_normalizations(name, before, after, bdb, bdp, adb, adp, m, 8) != base {
                    eq_m8 = false;
                }
                if classify_header_normalizations(name, before, after, bdb, bdp, adb, adp, 8, m) != base {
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
    fn package_update_既有output與fault全部fail_closed() {
        let (root, case, source_bytes) = setup("P2-ODT");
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
    fn package_update_fault_matrix清除staging且不改來源() {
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
            let (root, case, source_bytes) = setup("P2-ODT");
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
    fn package_update_獨立process_publish_race不覆寫競爭者() {
        let (root, case, source_bytes) = setup("P2-ODT");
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
    fn representative_plan只讀且回報目標與postcondition() {
        let (root, source_bytes) = setup_phase5_odt();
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
    fn representative_commit在驗證後只發布一個完整artifact() {
        let (root, source_bytes) = setup_phase5_odt();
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
    fn representative_batch任一stale時整批零發布() {
        let (root, source_bytes) = setup_phase5_odt();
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
    fn representative_fault_matrix清除staging且不改來源() {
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
            let (root, source_bytes) = setup_phase5_odt();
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
    fn representative_phase5三族共同fault皆零發布() {
        let families = [
            (
                "ODT",
                "P5-ODT-MIN.odt",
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
                "P5-ODS-MIN.ods",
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
                "P5-ODP-MIN.odp",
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
                let (root, source_bytes) = setup_phase5_family(fixture, source_name);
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
    fn representative_publish_race不覆寫競爭者() {
        let (root, source_bytes) = setup_phase5_odt();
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
mod verdict_d2_tests {
    use super::is_xml_media_type;

    /// **裁決 `D-10`**：規則 `R` 是三行，**逐行測試**（等值二、後綴一、正規化二）。
    ///
    /// 這是覆核者要枚舉的有限對象之一。它取代了 ADR-0076 初版的附錄 F 簽章表
    /// ——那張表宣稱十一列、實為十六情形，且有 row-order 敏感性與前綴碰撞面。
    /// **`D-1` 廢表**：分類不再由 bytes 回答。
    #[test]
    fn d2_規則r逐行() {
        // 等值兩行
        assert!(is_xml_media_type("text/xml"));
        assert!(is_xml_media_type("application/xml"));
        // 後綴一行（RFC 6839 §4.1 結構化語法後綴）
        assert!(is_xml_media_type("application/rdf+xml"));
        assert!(is_xml_media_type("image/svg+xml"));
        // 正規化：參數與大小寫。**只會放寬**，即只推向 fail-closed 側。
        assert!(is_xml_media_type("TEXT/XML"));
        assert!(is_xml_media_type("text/xml; charset=utf-8"));
        assert!(is_xml_media_type("  text/xml  "), "ASCII 空白要去");
        // **送審 `A1` 的紅路徑**：`D-2` 說 ASCII 空白；`str::trim()` 會多吃 Unicode 空白。
        assert!(!is_xml_media_type("\u{00A0}text/xml"), "U+00A0 不是 ASCII 空白");
        assert!(!is_xml_media_type("text/xml\u{3000}"), "U+3000 不是 ASCII 空白");
        // 非 XML
        for m in ["image/png", "application/binary", "", "application/octet-stream",
                  "text/xmlish", "xml", "application/vnd.sun.star.oleobject"] {
            assert!(!is_xml_media_type(m), "{m} 不是 XML media type");
        }
    }

    /// `+xml` 的判定必須是**後綴**，不是包含——`re.match` 式的錯誤在入帳方
    /// 自己的量測腳本上發生過一次（`application/rdf+xml` 被誤算成非 XML）。
    #[test]
    fn d2_後綴不是包含() {
        assert!(!is_xml_media_type("application/xml+zip"), "`+xml` 在中間不算");
        assert!(is_xml_media_type("application/atom+xml"));
    }
}
