use super::sha256_hex;
use super::{
    ApplyMode, ApplyRequest, AssetInventory, CellRangeArguments, CellRangeTarget,
    CreateStyleArguments, CreateStylePreconditions, MAX_STDOUT_BYTES, PROTOCOL_VERSION,
    PresentationTextTarget, ProductionOperationPreconditions, ProtocolCode, ProtocolFailure,
    ProtocolRequest, Provenance, READ_CONTRACT_INSPECT, READ_CONTRACT_PROJECT,
    READ_CONTRACT_VALIDATE, ReanchorArguments, RepairRequest, ScalarOperationValue,
    StyleAssignmentArguments, StyleNamePreconditions, StyleOperationTarget, TextBlockTarget,
    TextOperationArguments, ToolInfo, canonical_sha256, parse_request, serialize_error,
    verify_assets,
};
#[cfg(feature = "protocol-test-operation")]
use super::{ExperimentalOperationArguments, ExperimentalOperationPreconditions};
use odf_core::{
    CellRangeOperation, ExecutionControl, InspectReport, OperationMutationReport,
    OperationPrecondition, PackageError, PackageValidationReport, PresentationTextOperation,
    ReplaceTextCase, RepresentativeOperation, RequestPath, ResourceCondition, ResourceLimits,
    ScalarValue, SourceIdentity, TextBlockOperation, ValidationCategory, ValidationCode,
    ValidationDiagnostic, ValidationOdfVersion, ValidationProfile, Workspace,
    canonical_finite_number, classify_resource_code, detect_content_odf_version, inspect_package,
    plan_representative_operation_update, source_fingerprint, update_content_xml_validated,
    update_representative_operations_validated, validate_package,
};
use odf_core::{
    RenamedStyle, RepairOperation, StyleFamily, ValidationVerdict, diagnose_package_error,
    plan_repair_operation, project_source_document, update_repair_operation_validated_detailed,
};
use odf_core::{
    StyleMutationReport, StyleOperation, StylePropertyAssignment, plan_style_operation_update,
    update_style_operation_validated,
};
#[cfg(feature = "protocol-test-operation")]
use odf_core::{TextAnchor, plan_content_xml_update};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::path::Path;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SuccessResponse<'a> {
    protocol_version: u64,
    request_id: &'a str,
    status: &'static str,
    action: &'static str,
    tool: ToolInfo,
    source: SourceSummary,
    result: Value,
    diagnostics: Vec<ValidationDiagnostic>,
    provenance: &'a Provenance,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SourceSummary {
    path: String,
    bytes: u64,
    sha256: String,
    media_type: String,
    odf_version: String,
}

pub fn run_protocol(workspace_root: &Path, assets_root: &Path, input: &[u8]) -> (u8, Vec<u8>) {
    let assets = match verify_assets(assets_root) {
        Ok(value) => value,
        Err(error) => return (error.exit, serialize_error(&error, None)),
    };
    let request = match parse_request(input) {
        Ok(value) => value,
        Err(error) => {
            return (
                error.exit,
                serialize_error(&error, Some(&assets.provenance)),
            );
        }
    };
    match execute(workspace_root, assets_root, &assets, &request) {
        Ok(response) => serialize_success(&request, &assets.provenance, response),
        Err(error) => (
            error.exit,
            serialize_error(&error, Some(&assets.provenance)),
        ),
    }
}

#[cfg(feature = "protocol-test-operation")]
pub fn run_protocol_test_fault(assets_root: &Path, input: &[u8], fault: &str) -> (u8, Vec<u8>) {
    let assets = match verify_assets(assets_root) {
        Ok(value) => value,
        Err(error) => return (error.exit, serialize_error(&error, None)),
    };
    let request = match parse_request(input) {
        Ok(value) => value,
        Err(error) => {
            return (
                error.exit,
                serialize_error(&error, Some(&assets.provenance)),
            );
        }
    };
    let mut failure = match fault {
        "response-limit" => ProtocolFailure::new(
            ProtocolCode::ResourceResponseLimit,
            "Response exceeded the fixed byte limit",
        ),
        "deadline" => ProtocolFailure::new(
            ProtocolCode::ResourceDeadlineExceeded,
            "Processing exceeded the fixed deadline",
        ),
        "cancel" => {
            let failure =
                ProtocolFailure::new(ProtocolCode::ResourceCancelled, "Processing was cancelled");
            failure
        }
        "postcondition" => ProtocolFailure::new(
            ProtocolCode::OperationPostconditionFailed,
            "An operation postcondition did not hold",
        ),
        "tool-io" => ProtocolFailure::new(
            ProtocolCode::ToolIoFailure,
            "The tool could not complete a trusted I/O operation",
        ),
        "internal" => ProtocolFailure::new(
            ProtocolCode::ToolInternalFailure,
            "The tool could not produce a trustworthy response",
        ),
        _ => ProtocolFailure::invalid_request(),
    };
    failure = failure.context(request.request_id(), Some(request.action()));
    (
        failure.exit,
        serialize_error(&failure, Some(&assets.provenance)),
    )
}

struct ExecutionSuccess {
    source: SourceSummary,
    result: Value,
    diagnostics: Vec<ValidationDiagnostic>,
}

const CONTENT_PART: &str = "content.xml";
const STYLES_PART: &str = "styles.xml";
const PROJECT_AND_REPAIR_PARTS: &[&str] = &[CONTENT_PART, STYLES_PART];

enum SourcePartRequirement<'a> {
    AtLeastOne,
    All(&'a [&'a str]),
}

fn source_has_part(inspection: &InspectReport, part: &str) -> bool {
    inspection.entries.iter().any(|entry| entry.name == part)
}

fn source_document_invalid_failure() -> ProtocolFailure {
    ProtocolFailure::new(
        ProtocolCode::SourceDocumentInvalid,
        "Source document does not satisfy the package policy",
    )
}

fn source_part_absent_failure(part: &str) -> ProtocolFailure {
    let mut failure = ProtocolFailure::new(
        ProtocolCode::SourcePartAbsent,
        "The source document does not contain a part this action requires",
    );
    failure.diagnostics = vec![
        ValidationDiagnostic::new(
            ValidationCode::OdfSourcePartAbsent,
            ValidationCategory::Package,
            Some(part),
        )
        .warning(),
    ];
    failure
}

/// ADR-0045 修訂 3：每個 action 只做一次 part 存在性前置檢查。
fn require_source_parts(
    inspection: &InspectReport,
    requirement: SourcePartRequirement<'_>,
) -> Result<(), ProtocolFailure> {
    let content_exists = source_has_part(inspection, CONTENT_PART);
    let styles_exists = source_has_part(inspection, STYLES_PART);
    match requirement {
        SourcePartRequirement::AtLeastOne => {
            if content_exists || styles_exists {
                Ok(())
            } else {
                Err(source_document_invalid_failure())
            }
        }
        SourcePartRequirement::All(required) => {
            if !content_exists && !styles_exists {
                return Err(source_document_invalid_failure());
            }
            required
                .iter()
                .find(|part| !source_has_part(inspection, part))
                .map_or(Ok(()), |part| Err(source_part_absent_failure(part)))
        }
    }
}

/// 該 operation 是否需要 `styles.xml`。
///
/// **判準是實際讀取行為，不是 registry 的 `part` 欄位**：後者是文件用、
/// 無任何程式碼讀取，且已與行為分歧（`create_paragraph_style` 宣告
/// `styles.xml`，但 `plan_style_operation_update()` 無條件讀取兩個 part）。
/// 涵蓋性由 `adr0045_apply必要part分類涵蓋registry的每個production操作` 釘住。
fn operation_requires_styles(name: &str) -> bool {
    matches!(
        name,
        "set_style_properties" | "create_paragraph_style" | "reanchor_paragraph_style"
    )
}

fn apply_required_parts(request: &ApplyRequest) -> Vec<&'static str> {
    let styles_required = request
        .operations
        .iter()
        .any(|operation| operation_requires_styles(operation.name.as_str()));
    if styles_required {
        vec![CONTENT_PART, STYLES_PART]
    } else {
        vec![CONTENT_PART]
    }
}

fn execute(
    workspace_root: &Path,
    assets_root: &Path,
    assets: &AssetInventory,
    request: &ProtocolRequest,
) -> Result<ExecutionSuccess, ProtocolFailure> {
    let context =
        |failure: ProtocolFailure| failure.context(request.request_id(), Some(request.action()));
    let workspace = Workspace::open(workspace_root).map_err(|_| {
        context(ProtocolFailure::new(
            ProtocolCode::ToolIoFailure,
            "The tool could not access its trusted workspace",
        ))
    })?;
    let source_path = RequestPath::parse(request.source()).map_err(|_| {
        context(ProtocolFailure::new(
            ProtocolCode::PolicyPathRejected,
            "A request path was rejected by policy",
        ))
    })?;
    let mut source = workspace
        .open_source(&source_path)
        .map_err(|error| context(core_failure(&error)))?;
    let source_identity = source.identity;
    let limits = ResourceLimits::default();
    let control = ExecutionControl::for_limits(&limits);
    // ADR-0057 §3.2：**指紋比對先於結構判定**，對所有 action 一致。
    // inspection 成功時沿用它已算出的值（零額外雜湊）；失敗時才獨立重算——
    // 該路徑本來就要失敗，多一次雜湊只發生在失敗側。
    let inspection = inspect_package(&mut source.file, &limits, &control);
    let fingerprint = match &inspection {
        Ok(report) => report.source_sha256.clone(),
        Err(_) => source_fingerprint(&mut source.file, &limits, &control)
            .map(|(digest, _)| digest)
            .map_err(|error| context(core_failure(&error)))?,
    };
    if fingerprint != request.expected_source_sha256() {
        return Err(context(ProtocolFailure::new(
            ProtocolCode::SourceHashMismatch,
            "Source fingerprint does not match the request",
        )));
    }
    // ADR-0057 §3.1：`validate` **不因結構失敗提前返回**——core 的
    // `inspection_failure()` fallback（`validation.rs:171`）會產出完整判定。
    // 其餘四個 action 確實需要一份可用的套件才能動工，維持原行為。
    let inspection = match inspection {
        Ok(report) => Some(report),
        Err(error) => {
            if !matches!(request, ProtocolRequest::Validate(_)) {
                return Err(context(core_failure(&error)));
            }
            None
        }
    };

    match request {
        ProtocolRequest::Inspect(_) => inspect_success(
            &mut source.file,
            source_path.as_str(),
            inspection.expect(INSPECTION_PRESENT),
            &limits,
            &control,
        ),
        ProtocolRequest::Project(request) => project_success(
            &workspace,
            &mut source.file,
            &source_path,
            inspection.as_ref().expect(INSPECTION_PRESENT),
            request.options.offset,
            &limits,
            &control,
        ),
        ProtocolRequest::Validate(request) => validate_success(
            &mut source.file,
            assets_root,
            source_path.as_str(),
            inspection.as_ref(),
            request.options.validation_profile,
            request.options.odf_version.as_deref(),
            &limits,
            &control,
        ),
        ProtocolRequest::Repair(request) => repair_success(
            &workspace,
            &mut source.file,
            assets_root,
            &source_path,
            inspection.as_ref().expect(INSPECTION_PRESENT),
            request,
            &limits,
            &control,
        ),
        ProtocolRequest::Apply(request) => apply_success(
            &workspace,
            &mut source.file,
            assets_root,
            assets,
            &source_path,
            source_identity,
            inspection.as_ref().expect(INSPECTION_PRESENT),
            request,
            &limits,
            &control,
        ),
    }
    .map_err(context)
}

struct PreparedApply {
    plan_sha256: String,
    mutations: PreparedMutations,
    operations: Vec<Value>,
    validation: PackageValidationReport,
}

enum PreparedMutations {
    Experimental(Vec<ReplaceTextCase>),
    Representative(Vec<RepresentativeOperation>),
    Style(Box<StyleOperation>),
}

#[allow(clippy::too_many_arguments)]
fn apply_success(
    workspace: &Workspace,
    source: &mut std::fs::File,
    assets_root: &Path,
    assets: &AssetInventory,
    source_path: &RequestPath,
    source_identity: SourceIdentity,
    inspection: &InspectReport,
    request: &ApplyRequest,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ExecutionSuccess, ProtocolFailure> {
    let output_path = RequestPath::parse(&request.output).map_err(|_| {
        ProtocolFailure::new(
            ProtocolCode::PolicyPathRejected,
            "A request path was rejected by policy",
        )
    })?;
    let validation = validate_source_for_apply(
        source,
        assets_root,
        request.options.validation_profile,
        request.options.odf_version.as_deref(),
        limits,
        control,
    )?;
    // ADR-0045 §2.3：**文件真的 invalid 時的行為不在本 ADR 範圍內**。
    // 故 part 前置檢查必須排在驗證 gate**之後**——排在前面會使
    // 「既 schema-invalid 又缺 part」的文件改回 `SOURCE_PART_ABSENT`，
    // 那是登錄範圍外的翻面（`EXP-P7-014` 首跑在 `CORPUS-ALIEN.odt` 上量到 2 格）。
    require_source_parts(
        inspection,
        SourcePartRequirement::All(&apply_required_parts(request)),
    )?;
    let prepared = prepare_apply(
        workspace,
        source_path,
        &output_path,
        source_identity,
        assets,
        request,
        validation,
        limits,
        control,
    )?;

    if request.options.mode == ApplyMode::Plan {
        return Ok(ExecutionSuccess {
            source: source_summary(
                source_path.as_str(),
                inspection,
                &prepared.validation.odf_version,
            ),
            result: json!({
                "kind": "apply",
                "mode": "plan",
                "planSha256": prepared.plan_sha256,
                "wouldPublish": false,
                "operations": prepared.operations
            }),
            diagnostics: prepared.validation.diagnostics,
        });
    }

    if request.expected_plan_sha256.as_deref() != Some(prepared.plan_sha256.as_str()) {
        return Err(ProtocolFailure::new(
            ProtocolCode::PlanHashMismatch,
            "Commit does not match the approved canonical plan",
        ));
    }
    let (operations, output, post_validation) = match prepared.mutations {
        PreparedMutations::Experimental(cases) => {
            if cases.len() != 1 {
                return Err(ProtocolFailure::new(
                    ProtocolCode::OperationUnsupported,
                    "The experimental operation supports one planned mutation per commit",
                ));
            }
            let report = update_content_xml_validated(
                workspace,
                source_path,
                &output_path,
                &cases[0],
                assets_root,
                request.options.validation_profile,
                parse_odf_version(request.options.odf_version.as_deref()),
                limits,
                control,
            )
            .map_err(|error| operation_failure(&error))?;
            let operations = mark_operations_applied(prepared.operations);
            (operations, report.update.output, report.validation)
        }
        PreparedMutations::Style(operation) => {
            let report = update_style_operation_validated(
                workspace,
                source_path,
                &output_path,
                &operation,
                assets_root,
                request.options.validation_profile,
                parse_odf_version(request.options.odf_version.as_deref()),
                limits,
                control,
            )
            .map_err(|error| operation_failure(&error))?;
            let operations = mark_operations_applied(prepared.operations);
            (operations, report.update.output, report.validation)
        }
        PreparedMutations::Representative(operations) => {
            let report = update_representative_operations_validated(
                workspace,
                source_path,
                &output_path,
                &operations,
                assets_root,
                request.options.validation_profile,
                parse_odf_version(request.options.odf_version.as_deref()),
                limits,
                control,
            )
            .map_err(|error| operation_failure(&error))?;
            if report.update.operations.len() != prepared.operations.len() {
                return Err(ProtocolFailure::new(
                    ProtocolCode::ToolInternalFailure,
                    "The tool could not produce a trustworthy response",
                ));
            }
            let operations = mark_operations_applied(prepared.operations);
            (operations, report.update.output, report.validation)
        }
    };
    let result = json!({
        "kind": "apply",
        "mode": "commit",
        "planSha256": prepared.plan_sha256,
        "wouldPublish": true,
        "operations": operations,
        "output": {
            "path": output_path.as_str(),
            "bytes": output.source_bytes,
            "sha256": output.source_sha256,
            "mediaType": output.package_media_type,
            "validation": validation_summary(&post_validation)
        }
    });
    Ok(ExecutionSuccess {
        source: source_summary(
            source_path.as_str(),
            inspection,
            &prepared.validation.odf_version,
        ),
        result,
        diagnostics: post_validation.diagnostics,
    })
}

fn mark_operations_applied(operations: Vec<Value>) -> Vec<Value> {
    operations
        .into_iter()
        .map(|mut operation| {
            operation["status"] = json!("applied");
            operation["postcondition"] = json!("passed");
            operation
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn prepare_apply(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    source_identity: SourceIdentity,
    assets: &AssetInventory,
    request: &ApplyRequest,
    validation: PackageValidationReport,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<PreparedApply, ProtocolFailure> {
    #[allow(unused_mut)]
    let mut cases = Vec::new();
    let mut representative = Vec::new();
    let mut style_operations = Vec::new();
    #[allow(unused_mut)]
    let mut experimental_statuses = Vec::new();
    let mut normalized_operations = Vec::with_capacity(request.operations.len());
    for (_index, operation) in request.operations.iter().enumerate() {
        if !registered_operation(&operation.name, operation.operation_version) {
            return Err(ProtocolFailure::new(
                ProtocolCode::OperationUnsupported,
                "The requested operation is not registered",
            ));
        }
        let normalized = json!({
            "name": operation.name,
            "operationVersion": operation.operation_version,
            "target": operation.target,
            "arguments": operation.arguments,
            "preconditions": operation.preconditions
        });
        if let Some(value) = representative_operation(operation)? {
            representative.push(value);
            normalized_operations.push(normalized);
            continue;
        }
        if let Some(value) = style_operation(operation)? {
            style_operations.push(value);
            normalized_operations.push(normalized);
            continue;
        }

        #[cfg(feature = "protocol-test-operation")]
        {
            let target = operation
                .target
                .as_str()
                .ok_or_else(ProtocolFailure::invalid_request)?;
            let Some(target) = target.strip_prefix("bookmark:") else {
                return Err(ProtocolFailure::new(
                    ProtocolCode::OperationTargetMissing,
                    "The requested operation target does not exist",
                ));
            };
            if target.is_empty() {
                return Err(ProtocolFailure::new(
                    ProtocolCode::OperationTargetMissing,
                    "The requested operation target does not exist",
                ));
            }
            let arguments: ExperimentalOperationArguments = decode(&operation.arguments)?;
            let precondition: ExperimentalOperationPreconditions = decode(
                operation
                    .preconditions
                    .as_ref()
                    .ok_or_else(ProtocolFailure::invalid_request)?,
            )?;
            let replacement_hash = sha256_hex(arguments.replacement_text.as_bytes());
            let case = ReplaceTextCase {
                source: source_path.as_str().to_owned(),
                output: output_path.as_str().to_owned(),
                part: "content.xml".to_owned(),
                anchor: TextAnchor {
                    kind: "bookmark".to_owned(),
                    name: target.to_owned(),
                },
                expected_matches: precondition.expected_matches,
                before_text_sha256: precondition.current_text_sha256,
                replacement_text: arguments.replacement_text,
                after_text_sha256: replacement_hash,
            };
            let plan = plan_content_xml_update(
                workspace,
                source_path,
                output_path,
                &case,
                limits,
                control,
            )
            .map_err(|error| operation_failure(&error))?;
            experimental_statuses.push(json!({
                "index": _index,
                "name": operation.name,
                "operationVersion": operation.operation_version,
                "status": "planned",
                "normalizedOperation": normalized,
                "matchedTarget": operation.target,
                "matchCount": plan.xml_mutation.matches,
                "changedCount": 1,
                "changedPart": "content.xml",
                "currentValueSha256": plan.xml_mutation.before_text_sha256,
                "replacementValueSha256": plan.xml_mutation.after_text_sha256,
                "targetPostcondition": true,
                "preservationPostcondition": true,
                "postcondition": "pending"
            }));
            normalized_operations.push(normalized);
            cases.push(case);
        }
    }

    if !representative.is_empty() && !cases.is_empty() {
        return Err(ProtocolFailure::new(
            ProtocolCode::OperationUnsupported,
            "Experimental and production serializers cannot share one mutable XML part",
        ));
    }
    if !style_operations.is_empty()
        && (style_operations.len() != 1 || !representative.is_empty() || !cases.is_empty())
    {
        // ADR-0020 v1：樣式操作每個 request 僅限單一，且不得與其他操作混批。
        return Err(ProtocolFailure::new(
            ProtocolCode::OperationUnsupported,
            "Style operations must be the only operation in a request",
        ));
    }
    let (mutations, operation_statuses) = if let Some(style_operation) = style_operations.pop() {
        let report =
            plan_style_operation_update(workspace, source_path, &style_operation, limits, control)
                .map_err(|error| operation_failure(&error))?;
        let statuses = vec![style_operation_status(
            &report,
            &normalized_operations[0],
            "planned",
        )];
        (
            PreparedMutations::Style(Box::new(style_operation)),
            statuses,
        )
    } else if representative.is_empty() {
        (
            PreparedMutations::Experimental(cases),
            experimental_statuses,
        )
    } else {
        let plan = plan_representative_operation_update(
            workspace,
            source_path,
            output_path,
            &representative,
            limits,
            control,
        )
        .map_err(|error| operation_failure(&error))?;
        let statuses = plan
            .mutation
            .reports
            .iter()
            .zip(&normalized_operations)
            .map(|(report, normalized)| operation_status(report, normalized, "planned"))
            .collect();
        (PreparedMutations::Representative(representative), statuses)
    };

    let canonical_plan = json!({
        "operationRegistrySha256": assets.provenance.operation_registry_sha256,
        "operations": normalized_operations,
        "output": output_path.as_str(),
        "protocolSchemaSha256": assets.provenance.protocol_schema_sha256,
        "protocolVersion": PROTOCOL_VERSION,
        "resourceProfile": "experimental-default-v1",
        "resolvedOdfVersion": validation.odf_version.clone(),
        "schemaLockSha256": assets.provenance.schema_lock_sha256,
        "source": source_path.as_str(),
        "sourceIdentity": source_identity,
        "sourceSha256": validation.source_sha256.clone(),
        "validationProfile": request.options.validation_profile
    });
    let plan_sha256 = canonical_sha256(&canonical_plan)?;
    Ok(PreparedApply {
        plan_sha256,
        mutations,
        operations: operation_statuses,
        validation,
    })
}

fn operation_status(report: &OperationMutationReport, normalized: &Value, status: &str) -> Value {
    json!({
        "index": report.index,
        "name": report.name,
        "operationVersion": report.operation_version,
        "status": status,
        "normalizedOperation": normalized,
        "matchedTarget": report.matched_target,
        "matchCount": report.match_count,
        "changedCount": report.changed_count,
        "changedPart": report.changed_part,
        "currentValueSha256": report.current_value_sha256,
        "replacementValueSha256": report.replacement_value_sha256,
        "targetPostcondition": report.target_postcondition,
        "preservationPostcondition": report.preservation_postcondition,
        "postcondition": if status == "applied" { "passed" } else { "pending" }
    })
}

fn paragraph_path_anchor(anchor: &str) -> Result<Vec<usize>, ProtocolFailure> {
    anchor
        .split('/')
        .map(|part| {
            part.parse::<usize>()
                .map_err(|_| ProtocolFailure::invalid_request())
        })
        .collect()
}

fn style_assignment(arguments: StyleAssignmentArguments) -> StylePropertyAssignment {
    StylePropertyAssignment {
        property_key: arguments.property_key,
        property_value: arguments.property_value,
    }
}

/// ADR-0020：樣式操作的 request 解析（名稱不符時回 None 交給後續分派）。
fn style_operation(
    operation: &super::OperationRequest,
) -> Result<Option<StyleOperation>, ProtocolFailure> {
    let preconditions = operation
        .preconditions
        .as_ref()
        .ok_or_else(ProtocolFailure::invalid_request);
    match (operation.name.as_str(), operation.operation_version) {
        // ADR-0089 §2.3：六個 `apply` 側 production 操作各加一（第八處：本解析表）。
        // ADR-0090 §2.5：版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ 六個再各加一。
        ("set_style_properties", 7) => {
            let target: StyleOperationTarget = decode(&operation.target)?;
            let arguments: StyleAssignmentArguments = decode(&operation.arguments)?;
            let precondition: StyleNamePreconditions = decode(preconditions?)?;
            if target.document_family != "text" {
                return Err(ProtocolFailure::invalid_request());
            }
            match target.anchor_type.as_str() {
                "paragraph-path" => Ok(Some(StyleOperation::SetNodeProperty {
                    paragraph_path: paragraph_path_anchor(&target.anchor)?,
                    expected_style_name: precondition.expected_style_name,
                    assignment: style_assignment(arguments),
                })),
                "style-name" => {
                    if precondition.expected_style_name != target.anchor {
                        return Err(ProtocolFailure::invalid_request());
                    }
                    Ok(Some(StyleOperation::SetStyleProperty {
                        style_name: target.anchor,
                        assignment: style_assignment(arguments),
                    }))
                }
                _ => Err(ProtocolFailure::invalid_request()),
            }
        }
        ("create_paragraph_style", 3) => {
            let target: StyleOperationTarget = decode(&operation.target)?;
            let arguments: CreateStyleArguments = decode(&operation.arguments)?;
            let precondition: CreateStylePreconditions = decode(preconditions?)?;
            if target.document_family != "text"
                || target.anchor_type != "style-catalog"
                || !precondition.expected_absent
            {
                return Err(ProtocolFailure::invalid_request());
            }
            Ok(Some(StyleOperation::CreateParagraphStyle {
                style_name: target.anchor,
                parent_style_name: arguments.parent_style_name,
                properties: arguments
                    .style_properties
                    .into_iter()
                    .map(style_assignment)
                    .collect(),
            }))
        }
        ("reanchor_paragraph_style", 3) => {
            let target: StyleOperationTarget = decode(&operation.target)?;
            let arguments: ReanchorArguments = decode(&operation.arguments)?;
            let precondition: StyleNamePreconditions = decode(preconditions?)?;
            if target.document_family != "text" || target.anchor_type != "paragraph-path" {
                return Err(ProtocolFailure::invalid_request());
            }
            Ok(Some(StyleOperation::ReanchorParagraph {
                paragraph_path: paragraph_path_anchor(&target.anchor)?,
                expected_style_name: precondition.expected_style_name,
                style_name: arguments.style_name,
            }))
        }
        _ => Ok(None),
    }
}

/// 樣式操作的 status entry。current／replacement 兩個 sha256 欄位對樣式操作
/// 定義為 audit hash：matched target 與 mode（含 CoW 名）——非文字內容比對。
fn style_operation_status(report: &StyleMutationReport, normalized: &Value, status: &str) -> Value {
    let replacement_token = match &report.cow_style_name {
        Some(name) => format!("{}:{name}", report.mode),
        None => report.mode.clone(),
    };
    json!({
        "index": 0,
        "name": report.name,
        "operationVersion": report.operation_version,
        "status": status,
        "normalizedOperation": normalized,
        "matchedTarget": report.matched_target,
        "matchCount": 1,
        "changedCount": 1,
        "changedPart": report.changed_part,
        "currentValueSha256": sha256_hex(report.matched_target.as_bytes()),
        "replacementValueSha256": sha256_hex(replacement_token.as_bytes()),
        "targetPostcondition": report.target_postcondition,
        "preservationPostcondition": true,
        "postcondition": if status == "applied" { "passed" } else { "pending" }
    })
}

fn representative_operation(
    operation: &super::OperationRequest,
) -> Result<Option<RepresentativeOperation>, ProtocolFailure> {
    let precondition = || -> Result<OperationPrecondition, ProtocolFailure> {
        let value: ProductionOperationPreconditions = decode(
            operation
                .preconditions
                .as_ref()
                .ok_or_else(ProtocolFailure::invalid_request)?,
        )?;
        Ok(OperationPrecondition {
            expected_matches: value.expected_matches,
            expected_value_sha256: value.expected_value_sha256,
        })
    };
    match (operation.name.as_str(), operation.operation_version) {
        // ADR-0089 §2.3：三個 Phase 5 操作各加一（v1 → v2、v1 → v2、v2 → v3）。
        // ADR-0090 §2.5：版本路由改依 odfvalidator ⇒ 再各加一（v2 → v3、v2 → v3、v3 → v4）。
        ("replace_text_block", 3) => {
            let target: TextBlockTarget = decode(&operation.target)?;
            let arguments: TextOperationArguments = decode(&operation.arguments)?;
            Ok(Some(RepresentativeOperation::ReplaceTextBlock(
                TextBlockOperation {
                    anchor: target.anchor,
                    text: arguments.text,
                    precondition: precondition()?,
                },
            )))
        }
        ("set_cell_range_values", 3) => {
            let target: CellRangeTarget = decode(&operation.target)?;
            let arguments: CellRangeArguments = decode(&operation.arguments)?;
            let values = arguments
                .values
                .into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|value| match value {
                            ScalarOperationValue::String { value } => {
                                Ok(ScalarValue::String(value))
                            }
                            ScalarOperationValue::Number { value } => {
                                canonical_finite_number(&value.to_string())
                                    .map(ScalarValue::Number)
                                    .map_err(|_| ProtocolFailure::invalid_request())
                            }
                            ScalarOperationValue::Boolean { value } => {
                                Ok(ScalarValue::Boolean(value))
                            }
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Some(RepresentativeOperation::SetCellRangeValues(
                CellRangeOperation {
                    sheet_name: target.sheet_name,
                    range: target.range,
                    values,
                    precondition: precondition()?,
                },
            )))
        }
        ("replace_text_frame_text", 4) => {
            let target: PresentationTextTarget = decode(&operation.target)?;
            let arguments: TextOperationArguments = decode(&operation.arguments)?;
            Ok(Some(RepresentativeOperation::ReplaceTextFrameText(
                PresentationTextOperation {
                    slide_name: target.slide_name,
                    frame_name: target.frame_name,
                    text: arguments.text,
                    precondition: precondition()?,
                },
            )))
        }
        _ => Ok(None),
    }
}

fn decode<T: DeserializeOwned>(value: &Value) -> Result<T, ProtocolFailure> {
    serde_json::from_value(value.clone()).map_err(|_| ProtocolFailure::invalid_request())
}

fn validate_source_for_apply(
    source: &mut std::fs::File,
    assets_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<&str>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<PackageValidationReport, ProtocolFailure> {
    let response = validate_package(
        source,
        assets_root,
        profile,
        parse_odf_version(expected_version),
        limits,
        control,
    );
    if response.tool_failure {
        let mut failure = ProtocolFailure::new(
            ProtocolCode::ToolSchemaAssetFailure,
            "The validator could not produce a trustworthy verdict",
        );
        failure.diagnostics = response.diagnostics;
        return Err(failure);
    }
    let report = response.report.expect("completed validation has report");
    if !report.valid {
        let mut failure = ProtocolFailure::new(
            ProtocolCode::SourceDocumentInvalid,
            "Source document does not satisfy the selected validation profile",
        );
        failure.result = Some(json!({
            "kind": "validate",
            // `K-6`：唯讀 kind 的讀取契約版本戳。這是**第三個** `"kind": "validate"`
            // 送出點——ADR-0069 落地時只改了 `validate_success()` 內的兩個，於是
            // apply 拒絕路徑送出的 `validateResult` 缺 required 欄位，回應不合乎
            // 本 repo 自己的凍結 response schema（`adr-0069-rev1-review.md` 的 `A1`）。
            "readContractVersion": READ_CONTRACT_VALIDATE,
            "validation": validation_summary(&report)
        }));
        failure.diagnostics = report.diagnostics;
        return Err(failure);
    }
    Ok(report)
}

fn operation_failure(error: &PackageError) -> ProtocolFailure {
    match error.diagnostic().code.as_str() {
        "TARGET_MISSING" => ProtocolFailure::new(
            ProtocolCode::OperationTargetMissing,
            "The requested operation target does not exist",
        ),
        "TARGET_DUPLICATE" => ProtocolFailure::new(
            ProtocolCode::OperationTargetAmbiguous,
            "The requested operation target is ambiguous",
        ),
        "TARGET_BEFORE_HASH_MISMATCH" => ProtocolFailure::new(
            ProtocolCode::OperationPreconditionFailed,
            "An operation precondition did not match the source",
        ),
        "TARGET_NOT_SIMPLE_TEXT"
        | "TARGET_NOT_SIMPLE_CELL"
        | "TARGET_AUTO_GROW_HEIGHT_NOT_DISABLED" => ProtocolFailure::new(
            ProtocolCode::OperationTargetUnsupported,
            "The target contains a structure that the registered operation version does not support",
        ),
        "OPERATION_ARGUMENT_INVALID"
        | "OPERATION_COUNT_INVALID"
        | "OPERATION_NUMBER_INVALID"
        | "OPERATION_RANGE_INVALID"
        | "OPERATION_VALUE_INVALID" => ProtocolFailure::new(
            ProtocolCode::OperationArgumentInvalid,
            "The operation arguments do not satisfy the registered contract",
        ),
        "OPERATION_FAMILY_MISMATCH" => ProtocolFailure::new(
            ProtocolCode::OperationDocumentFamilyMismatch,
            "The operation does not support the source document family",
        ),
        "OPERATION_NO_CHANGE" => ProtocolFailure::new(
            ProtocolCode::OperationNoChange,
            "The operation would not change the selected canonical value",
        ),
        "OPERATION_TARGET_OVERLAP" => ProtocolFailure::new(
            ProtocolCode::OperationTargetOverlap,
            "Multiple operations selected an overlapping target",
        ),
        "OPERATION_POSTCONDITION_FAILED"
        | "OPERATION_PRESERVATION_FAILED"
        | "POSTVALIDATE_DOCUMENT_INVALID" => ProtocolFailure::new(
            ProtocolCode::OperationPostconditionFailed,
            "An operation postcondition did not hold",
        ),
        "OUTPUT_EXISTS"
        | "OUTPUT_RACE"
        | "SOURCE_CHANGED_DURING_PLAN"
        | "SOURCE_IDENTITY_CHANGED_DURING_PLAN"
        | "SOURCE_CHANGED_BEFORE_PUBLISH"
        | "SOURCE_IDENTITY_CHANGED_BEFORE_PUBLISH" => ProtocolFailure::new(
            ProtocolCode::PlanHashMismatch,
            "Commit does not match the approved canonical plan",
        ),
        "ATOMIC_PUBLISH_UNAVAILABLE" => ProtocolFailure::new(
            ProtocolCode::ToolIoFailure,
            "The platform could not provide atomic no-replace publish",
        ),
        // ADR-0055 §3.4：原本三條與 `core_failure()` 逐字等價的內嵌臂，
        // 收斂為共用分類。公開碼、訊息與診斷逐字不變（行為中性的去重）。
        code if classify_resource_code(code).is_some() => {
            resource_failure(classify_resource_code(code).expect("guard checked"), error)
        }
        // ADR-0020：樣式操作的診斷碼原樣穿透（只增不改）。
        "OPERATION_STYLE_PRECONDITION_MISMATCH" => ProtocolFailure::new(
            ProtocolCode::OperationStylePreconditionMismatch,
            "A style operation precondition did not match the source",
        ),
        "OPERATION_STYLE_NOT_FOUND" => ProtocolFailure::new(
            ProtocolCode::OperationStyleNotFound,
            "The referenced style does not exist",
        ),
        "OPERATION_STYLE_ALREADY_EXISTS" => ProtocolFailure::new(
            ProtocolCode::OperationStyleAlreadyExists,
            "A style with the requested name already exists",
        ),
        "OPERATION_STYLE_COW_EXHAUSTED" => ProtocolFailure::new(
            ProtocolCode::OperationStyleCowExhausted,
            "The copy-on-write style namespace is exhausted",
        ),
        "OPERATION_STYLE_TARGET_INVALID" => ProtocolFailure::new(
            ProtocolCode::OperationStyleTargetInvalid,
            "The style operation target path is invalid",
        ),
        "OPERATION_STYLE_KEY_UNSUPPORTED" => ProtocolFailure::new(
            ProtocolCode::OperationStyleKeyUnsupported,
            "The style property key is not supported",
        ),
        _ => ProtocolFailure::new(
            ProtocolCode::OperationPostconditionFailed,
            "The operation could not satisfy its fixed contract",
        ),
    }
}

fn registered_operation(name: &str, version: u64) -> bool {
    // ADR-0089 §2.3：六個 `apply` 側 production 操作因 header 分類放寬各加一；
    // 舊版一律 superseded，必須以未知 operation 拒絕。本表與 `active_capabilities()`、
    // registry `productionOperations` 之兩向一致由
    // `adr0089_apply_capabilities綁定registry的每個production操作` 釘住。
    // ADR-0090 §2.5：版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ 六個再各加一。
    matches!(
        (name, version),
        ("replace_text_block" | "set_cell_range_values", 3)
            // ADR-0013：ODP 只接受 v2；v1 已 superseded，必須以未知 operation 拒絕。
            // ADR-0089：v2 → v3。ADR-0090：v3 → v4。
            | ("replace_text_frame_text", 4)
            // ADR-0020：樣式操作 graduation（v1）；ADR-0089：v1 → v2；ADR-0090：v2 → v3。
            | ("set_style_properties", 7)
            | ("create_paragraph_style" | "reanchor_paragraph_style", 3)
    ) || (cfg!(feature = "protocol-test-operation")
        && name == "experimental_replace_text"
        && version == 0)
}

fn inspect_success(
    source: &mut std::fs::File,
    source_path: &str,
    inspection: InspectReport,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ExecutionSuccess, ProtocolFailure> {
    require_source_parts(&inspection, SourcePartRequirement::AtLeastOne)?;
    let odf_version = detect_content_odf_version(source, limits, control)
        .map_err(|error| core_failure(&error))?;
    let capabilities = json!({
        "actions": ["inspect", "project", "validate", "apply", "repair"],
        "operations": active_capabilities(),
        "repairOperations": active_repair_capabilities(),
        "odfVersions": odf_core::ValidationOdfVersion::ALL.iter().map(|v| v.as_str()).collect::<Vec<_>>(),
        "validationProfiles": ["strict-odf", "preservation-lab", "extended-odf"],
        "resourceProfile": "experimental-default-v1",
        // ADR-0069 `K-6`：三個唯讀 kind 各有一條讀取契約管道。以 `const` 承載，
        // 故任何升版**必然**動 response schema bytes ⇒ bundle 雜湊轉動 ⇒
        // `contract.json` 與歸類表戳記強制刷新。版本號焊在既有機器訊號上。
        "readContracts": {
            "inspect": READ_CONTRACT_INSPECT,
            "project": READ_CONTRACT_PROJECT,
            "validate": READ_CONTRACT_VALIDATE
        }
    });
    let result = json!({
        "kind": "inspect",
        "readContractVersion": READ_CONTRACT_INSPECT,
        "entryCount": inspection.entries.len(),
        "declaredUncompressedBytes": inspection.declared_total_uncompressed_bytes,
        "actualUncompressedBytes": inspection.actual_total_uncompressed_bytes,
        "capabilities": capabilities
    });
    Ok(ExecutionSuccess {
        source: source_summary(source_path, &inspection, &odf_version),
        result,
        diagnostics: Vec::new(),
    })
}

/// ADR-0025：單一窗格內 `nodes` 陣列的序列化 byte 預算。
///
/// 與 [`MAX_STDOUT_BYTES`]（4 MiB）的差額留給 response envelope
/// （`source`／`provenance`／`stats`／`window`／`diagnostics`）。
const PROJECTION_WINDOW_BUDGET_BYTES: usize = 3 * 1024 * 1024;

/// 依 byte 預算自 `offset` 起切出一個窗格（ADR-0025 §2.1）。
///
/// 回傳（窗格節點的 JSON、窗格序列化 bytes、`nextOffset`）。
/// 單一節點自身即超過預算時 fail closed，不截斷該節點（§2.4）。
fn projection_window(
    nodes: &[odf_core::ProjectionNode],
    offset: usize,
    budget: usize,
) -> Result<(Vec<Value>, usize, Option<usize>), ProtocolFailure> {
    let mut window = Vec::new();
    let mut used = 0usize;
    let mut index = offset;
    while index < nodes.len() {
        let encoded =
            serde_json::to_value(&nodes[index]).map_err(|_| internal_serialize_failure())?;
        let size = serde_json::to_vec(&encoded)
            .map_err(|_| internal_serialize_failure())?
            .len();
        if size > budget {
            return Err(ProtocolFailure::new(
                ProtocolCode::ProjectionNodeExceedsWindowBudget,
                "A single projection node exceeds the window byte budget",
            ));
        }
        // `+ 1` 為陣列分隔符的保守估計。
        if !window.is_empty() && used + size + 1 > budget {
            break;
        }
        used += size + 1;
        window.push(encoded);
        index += 1;
    }
    let next_offset = (index < nodes.len()).then_some(index);
    let bytes = serde_json::to_vec(&window)
        .map_err(|_| internal_serialize_failure())?
        .len();
    Ok((window, bytes, next_offset))
}

/// ADR-0029 §2.6：`repair` 的能力廣告，與 production 操作**分開列示**（`R-9`）。
fn active_repair_capabilities() -> Vec<Value> {
    // ADR-0029 §2.6.1：測試操作**不**進 capabilities，無論 build。
    vec![
        // ADR-0070 §4：帳本擴域使 `P-3` 的跨容器同鍵偽陽性拒絕轉為受理
        // ⇒ 接受面擴張 ⇒ v3。
        // ADR-0082 §2.3：分類表補成 part 對稱 ⇒ 接受面擴張 ⇒ v5。
        // ADR-0083 §2.4：分類表補至 172 列 ⇒ 接受面再擴張 ⇒ v6。
        // ADR-0089 §2.3：header 分類放寬（`DEFLATE_LEVEL_HINT_NORMALIZATION`）⇒ 接受面擴張 ⇒ v7。
        // ADR-0090 §2.5：版本路由改依 odfvalidator（R-1／R-2）⇒ 接受面擴張 ⇒ v8。
        json!({ "name": "delete_unused_automatic_styles", "operationVersion": 9 }),
        // ADR-0066 §3.4：第 9 款閘門使已接受的輸入轉為拒絕 ⇒ v3。
        // ADR-0068 §3.3：第 10 款，依 ADR-0067 §2.5「存疑即升版」⇒ v4。
        // ADR-0070 §3：帳本擴域使第二個以後容器內的巢狀載體改寫轉拒
        // ⇒ 接受面收縮 ⇒ v5。
        // ADR-0082 §2.3：同上，另加第 9 款閘門域自 35 列增為 40 列 ⇒ v7。
        // ADR-0083 §2.4：同上，第 9 款閘門域再自 40 列增為 63 列 ⇒ v8。
        // ADR-0089 §2.3：header 分類放寬 ⇒ 接受面擴張 ⇒ v9。
        // ADR-0090 §2.5：版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ v10。
        json!({ "name": "converge_duplicate_automatic_styles", "operationVersion": 12 }),
        // ADR-0079：第四個 production 修復操作，由 `testBuildOnly` 原型轉入。
        // ADR-0083 §2.4：改寫域擴大使發布的 artifact 相異 ⇒ v2。
        // ADR-0089 §2.3：header 分類放寬 ⇒ 接受面擴張 ⇒ v3。
        // ADR-0090 §2.5：版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ v4。
        json!({ "name": "rename_converted_named_styles", "operationVersion": 4 }),
        // ADR-0074 v1 於 2026-08-26 覆核後**撤下**；§2.5 於 2026-08-27 以 v2 復原
        // （`cc5eada`）並標 `production: true`。ADR-0087：廣告 v2——protocol 接受而
        // 未廣告，與廣告而不接受，同為不實陳述（ADR-0029 §2.6 `R-9`）；兩向一致由
        // `adr0087_repair_capabilities綁定registry的每個production修復操作` 釘住。
        // ADR-0089 §2.3：header 分類放寬 ⇒ 接受面擴張 ⇒ v3（§2.4 第 2 項：與升版同批更新）。
        // ADR-0090 §2.5：版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ v4。
        json!({ "name": "delete_unused_converted_named_styles", "operationVersion": 4 }),
    ]
}

/// ADR-0038 §2.5：判定**必須帶 profile**。
///
/// 三個 profile 並存後，`"verdict": "valid"` 若不說是依哪個一致性類別判定的，
/// 就是一個有歧義的字——而 `repair` 的契約明說判定要如實回報。
fn repair_verdict_json(verdict: &ValidationVerdict, profile: ValidationProfile) -> Value {
    let profile = profile.as_str();
    match verdict {
        ValidationVerdict::Valid => json!({ "verdict": "valid", "profile": profile }),
        ValidationVerdict::Invalid { error_codes } => {
            json!({ "verdict": "invalid", "errorCodes": error_codes, "profile": profile })
        }
        // ADR-0031 §2.2：`undetermined` 必帶 cause，「沒去驗」與「驗不完」可區分。
        ValidationVerdict::Undetermined { cause } => {
            json!({ "verdict": "undetermined", "cause": cause.as_str(), "profile": profile })
        }
    }
}

/// ADR-0029：修復。前置**不含 schema 合規**；gate 為 `G-1`＋`G-2`；
/// 驗證判定如實回報而非把關。
#[allow(clippy::too_many_arguments)]
fn repair_success(
    workspace: &Workspace,
    source: &mut std::fs::File,
    assets_root: &Path,
    source_path: &RequestPath,
    inspection: &InspectReport,
    request: &RepairRequest,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ExecutionSuccess, ProtocolFailure> {
    require_source_parts(
        inspection,
        SourcePartRequirement::All(PROJECT_AND_REPAIR_PARTS),
    )?;
    let odf_version = detect_content_odf_version(source, limits, control)
        .map_err(|error| core_failure(&error))?;
    let output_path = RequestPath::parse(&request.output).map_err(|_| {
        ProtocolFailure::new(
            ProtocolCode::PolicyPathRejected,
            "A request path was rejected by policy",
        )
    })?;
    let operation = parse_repair_operation(&request.operations[0])?;

    // plan：dry-run，含 G-2；不建 staging。
    let metric = plan_repair_operation(workspace, source_path, &operation, limits, control)
        .map_err(|error| repair_failure(&error))?;

    let normalized = json!({
        "index": 0,
        "name": operation.name(),
        "operationVersion": operation.version(),
        "status": "planned",
        "metric": {
            "name": metric.name,
            "direction": "decreasing",
            "before": metric.before,
            "after": metric.after
        },
        "declaredParts": operation.declared_parts()
    });

    // ADR-0029 §2.1 `R-7`：repair 的 canonical plan 含 kind，apply 的不動。
    let plan = json!({
        "kind": "repair",
        "protocolVersion": PROTOCOL_VERSION,
        "sourceSha256": inspection.source_sha256,
        "output": output_path.as_str(),
        "odfVersion": odf_version,
        "validationProfile": request.options.validation_profile,
        "resourceProfile": "experimental-default-v1",
        "operations": [normalized],
        "protocolSchemaSha256": env!("ODF_RS_PROTOCOL_SCHEMA_SHA256"),
        "operationRegistrySha256": env!("ODF_RS_OPERATION_REGISTRY_SHA256"),
        "schemaLockSha256": env!("ODF_RS_SCHEMA_LOCK_SHA256")
    });
    let plan_sha256 = canonical_sha256(&plan).map_err(|_| internal_serialize_failure())?;

    if matches!(request.options.mode, ApplyMode::Plan) {
        return Ok(ExecutionSuccess {
            source: source_summary(source_path.as_str(), inspection, &odf_version),
            result: json!({
                "kind": "repair",
                "mode": "plan",
                "planSha256": plan_sha256,
                "wouldPublish": false,
                "operations": [normalized],
                // ADR-0031 §2.2：plan 依設計不取得判定，cause 明文化。
                // ADR-0038 §2.5：判定必帶 `profile`——即使是「沒去驗」，
                // 也要說是**哪一個一致性類別**沒去驗。
                "sourceValidation": {
                    "verdict": "undetermined",
                    "cause": "VALIDATION_NOT_ATTEMPTED_PLAN_PHASE",
                    "profile": request.options.validation_profile.as_str()
                }
            }),
            diagnostics: Vec::new(),
        });
    }

    let expected = request.expected_plan_sha256.as_deref().unwrap_or_default();
    if expected != plan_sha256 {
        return Err(ProtocolFailure::new(
            ProtocolCode::PlanPreconditionMismatch,
            "The provided plan fingerprint does not match the recomputed plan",
        ));
    }

    // ADR-0084 §2.1：commit 走 detailed 變體，取回**產生 artifact 的那一次**執行之
    // 改名對。`plan` 那一次執行（上方 `plan_repair_operation`）的結果不進回應——
    // commit-only 之下「該次執行」的指涉唯一（§2.3 第 3 點）。
    let (report, renamed) = update_repair_operation_validated_detailed(
        workspace,
        source_path,
        &output_path,
        &operation,
        assets_root,
        request.options.validation_profile,
        parse_odf_version(request.options.odf_version.as_deref()),
        limits,
        control,
    )
    .map_err(|error| repair_failure(&error))?;

    let mut applied = normalized.clone();
    applied["status"] = json!("applied");
    applied["metric"]["after"] = json!(report.metric.after);
    // **順序照引擎產出**：`RepairExecution.renamed` 是 `Vec`，判準以序列恆等為準，
    // 故此處不得排序、不得去重。非改名操作恆為空序列 ⇒ `[]`（事實，非填充）。
    applied["renamed"] = Value::Array(
        renamed
            .iter()
            .map(|style| {
                json!({
                    "site": style.site,
                    "oldName": style.old_name,
                    "newName": style.new_name
                })
            })
            .collect(),
    );
    let mut result = json!({
        "kind": "repair",
        "mode": "commit",
        "planSha256": plan_sha256,
        "wouldPublish": true,
        "operations": [applied],
        "sourceValidation": repair_verdict_json(
            &report.source_validation,
            request.options.validation_profile,
        ),
        "outputValidation": repair_verdict_json(
            &report.output_validation,
            request.options.validation_profile,
        ),
        "baselineAvailable": report.new_error_codes.is_some(),
        "rewrittenParts": report.rewritten_parts,
        "output": {
            "path": report.output_path,
            "bytes": report.output.source_bytes,
            "sha256": report.output.source_sha256,
            "mediaType": "application/vnd.oasis.opendocument.text"
        }
    });
    if let Some(codes) = report.new_error_codes {
        result["newErrorCodes"] = json!(codes);
    }

    // ADR-0084 §2.1 的後置條件落在**最終回應值**上，且驗證與發出是同一個運算式：
    // `verified_renamed_projection` 以值接收 `result`，驗過即以同一值傳回，回傳值
    // 直接成為 `ExecutionSuccess.result`——驗證與發出之間沒有任何語句位置可改寫
    // `renamed`。`T-0088-5`：先前後置條件驗的是 `applied["renamed"]`，之後 `applied`
    // 才移入可變的 `result`，一句 `retain` 於此處與 `Ok(ExecutionSuccess {` 之間即
    // 無聲丟對而工作區、host 全綠。
    Ok(ExecutionSuccess {
        source: source_summary(source_path.as_str(), inspection, &odf_version),
        result: verified_renamed_projection(result, &renamed)?,
        diagnostics: Vec::new(),
    })
}

/// ADR-0084 §2.1：commit 回應之 `operations[0].renamed` 須逐項等於引擎產出的
/// `renamed`（序列恆等：長度、順序、`site`／`oldName`／`newName` 三欄）。
///
/// **以值傳入、以同一值傳回。** 呼叫端把回傳值直接放進 `ExecutionSuccess.result`，
/// 故「被驗證者」與「被發出者」是同一個值，不是同一個值的兩個時刻（`T-0088-5`）。
fn verified_renamed_projection(
    result: Value,
    renamed: &[RenamedStyle],
) -> Result<Value, ProtocolFailure> {
    let untrustworthy = || {
        ProtocolFailure::new(
            ProtocolCode::ToolInternalFailure,
            "The tool could not produce a trustworthy response",
        )
    };
    let serialized = result["operations"][0]["renamed"]
        .as_array()
        .ok_or_else(untrustworthy)?;
    let faithful = serialized.len() == renamed.len()
        && serialized.iter().zip(renamed).all(|(item, original)| {
            item["site"].as_str() == Some(original.site.as_str())
                && item["oldName"].as_str() == Some(original.old_name.as_str())
                && item["newName"].as_str() == Some(original.new_name.as_str())
        });
    if !faithful {
        return Err(untrustworthy());
    }
    Ok(result)
}

/// ADR-0032／ADR-0033：修復操作的 `target.styleFamily`。圍欄由
/// `projection.rs` 的 `NODE_SPECS`（ADR-0035）決定，schema 層已以 enum
/// 擋住其餘值。**投影涵蓋是該圍欄的必要而非充分條件**（ADR-0034 §2.7）——
/// 表中有的 family 未必可修，擴張仍需各自的操作 ADR。
/// ADR-0097 §2.5 (B)：`target.styleFamily` **依操作**解析。`converge` 與 `delete` 共用
/// `StyleFamily` 型別，但受理集不同——`delete` 永遠只認 `paragraph`／`text`；`converge`
/// 的受理集於 v12 契約面（schema enum、registry、README）落地之同一 slice 開到
/// `table-cell`。兩表分開寫、各有紅案，任一表被改動時另一表不跟著動。
fn repair_style_family(
    value: &Value,
    accepted: &[(&str, StyleFamily)],
) -> Result<StyleFamily, ProtocolFailure> {
    let requested = value
        .get("target")
        .and_then(|target| target.get("styleFamily"))
        .and_then(Value::as_str);
    accepted
        .iter()
        .find(|(name, _)| Some(*name) == requested)
        .map(|(_, family)| *family)
        .ok_or_else(ProtocolFailure::invalid_request)
}

/// `delete_unused_automatic_styles` 之受理集（ADR-0033 §2.5；ADR-0098 §2.1 擴到 `table-cell`）。
const DELETE_STYLE_FAMILIES: &[(&str, StyleFamily)] = &[
    ("paragraph", StyleFamily::Paragraph),
    ("text", StyleFamily::Text),
    ("table-cell", StyleFamily::TableCell),
];

/// `converge_duplicate_automatic_styles` 之受理集（ADR-0032 §2.10；ADR-0097 §2.1 於 v12
/// 契約面 slice 加入 `("table-cell", StyleFamily::TableCell)`）。
const CONVERGE_STYLE_FAMILIES: &[(&str, StyleFamily)] = &[
    ("paragraph", StyleFamily::Paragraph),
    ("text", StyleFamily::Text),
    ("table-cell", StyleFamily::TableCell),
];

fn parse_repair_operation(value: &Value) -> Result<RepairOperation, ProtocolFailure> {
    let sabotage = value
        .get("arguments")
        .and_then(|arguments| arguments.get("sabotagePart"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    match value.get("name").and_then(Value::as_str) {
        Some("delete_unused_automatic_styles") => {
            Ok(RepairOperation::DeleteUnusedAutomaticStyles {
                style_family: repair_style_family(value, DELETE_STYLE_FAMILIES)?,
            })
        }
        Some("converge_duplicate_automatic_styles") => {
            Ok(RepairOperation::ConvergeDuplicateAutomaticStyles {
                style_family: repair_style_family(value, CONVERGE_STYLE_FAMILIES)?,
            })
        }
        // ADR-0074：圍欄由**指紋**決定，不由 `style:family` 決定 ⇒ 不讀
        // `target.styleFamily`，request schema 內也沒有那個欄位。
        Some("delete_unused_converted_named_styles") => {
            Ok(RepairOperation::DeleteUnusedConvertedNamedStyles)
        }
        Some("experimental_drop_unused_paragraph_styles")
            if cfg!(feature = "protocol-test-operation") =>
        {
            Ok(RepairOperation::ExperimentalDropUnusedParagraphStyles {
                sabotage_part: sabotage,
            })
        }
        Some("rename_converted_named_styles") => Ok(RepairOperation::RenameConvertedNamedStyles),
        _ => Err(ProtocolFailure::invalid_request()),
    }
}

/// ADR-0029 `R-5`：`G-1`／`G-2` 失敗屬規格 07 §6 的類別 5（operation 失敗）。
fn repair_failure(error: &PackageError) -> ProtocolFailure {
    let code = error.diagnostic().code.as_str();
    match code {
        "REPAIR_PRESERVATION_VIOLATION" => {
            let mut failure = ProtocolFailure::new(
                ProtocolCode::RepairPreservationViolation,
                "The repair rewrote a part it did not declare",
            );
            failure.diagnostics = vec![diagnose_package_error(error)];
            failure
        }
        // ADR-0051 §3.4：本臂**不得附任何 validation diagnostic**。
        // 依據 ADR-0029 §2.3 `R-10`（收斂終止訊號非異常）與 ADR-0032
        // （`before=0` 是無病灶非失敗）：沒有任何東西不合格，沒有可為真的診斷。
        "REPAIR_METRIC_NOT_IMPROVED" => ProtocolFailure::new(
            ProtocolCode::RepairMetricNotImproved,
            "The declared repair metric did not improve",
        ),
        // ADR-0050 §3.2：document family 不符是 `apply` 面早有真碼的事實，
        // 依 ADR-0045 §5 準則 4 重用該碼而非新鑄，且**不附診斷**——
        // 公開碼本身已把事實說完，`cause` 只是同一句話的核心版本。
        // **本臂必須排在下面的 `REPAIR_*` 收攏臂之前**，否則會被吞掉。
        "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED" => ProtocolFailure::new(
            ProtocolCode::OperationDocumentFamilyMismatch,
            "The operation does not support the source document family",
        ),
        // ADR-0051 §3.1：收攏臂**不附 validation diagnostic**。
        //
        // ADR-0030 §10.1 第 3 項當初以 `cause` 帶原碼避免「未定位」（ADR-0027），
        // 但那個機制借走了形、沒帶走真值前提：`ODF_PACKAGE_INVALID`／`package`
        // 對這一臂**為假**——走到 operation 階段本身就證明 package gate 全過
        // （ADR-0029 §2.2 fail closed 且先行），發這則診斷與 repair 自己的
        // gate 順序自相矛盾。「哪個構造」改由下面的逐 cause 靜態訊息承載
        // （ADR-0051 §3.2；`spec/07` §5.1 明文不承諾一碼一訊息）。
        // **ADR-0076：本臂必須排在收攏臂之前。**
        //
        // 起草方於 ADR-0076 註冊了 `REPAIR_XML_ENCODING_UNSUPPORTED`，卻沒有在此加臂
        // ——而收攏臂的條件是 `code.starts_with("REPAIR_")`，**新碼正好以 `REPAIR_`
        // 開頭，於是被自己的收攏臂吃掉**，協定面看到的仍是
        // `REPAIR_PRECONDITION_UNSUPPORTED`。ADR 敘述與實際行為因此不相等。
        // 第五輪覆核者 b 的 `A2`；入帳方自程式碼確認。
        //
        // **教訓**：以前綴為條件的收攏臂，會靜默吸收此後每一個同前綴的新碼。
        // 新增 `REPAIR_*` 公開碼時**必須**同時在此加臂，否則註冊等於沒做。
        "REPAIR_XML_PART_UNREADABLE" => {
            let mut failure = ProtocolFailure::new(
                ProtocolCode::RepairXmlPartUnreadable,
                "The source declares an XML part this tool cannot read",
            );
            failure.diagnostics = vec![diagnose_package_error(error)];
            failure
        }
        code if code.starts_with("REPAIR_") => ProtocolFailure::new(
            ProtocolCode::RepairPreconditionUnsupported,
            repair_precondition_message(code, error.diagnostic().detail.as_deref()),
        ),
        // ADR-0055 §3.5：資源／控制類走 `core_failure()` 的形狀，**不**套下面
        // `_` 臂的「診斷為空就補一則」。
        //
        // 對取消附一則資源診斷並不為假（`spec/06` §5 的
        // `ODF_VALIDATION_RESOURCE_LIMIT` 明文涵蓋取消與 deadline），
        // 但 `validate`／`apply`／`project` 三面都不附；`repair` 獨獨附一則，
        // 會使同一條件依 `action` 得到不同形狀的 envelope。
        //
        // ADR-0055 §3.5.1：本臂同時攔下**操作階段**的資源類失敗
        // （現行走 `_` 臂並補一則為真的診斷），其診斷數由 1 變 0——
        // 這是一條有實際發生史的路徑（ADR-0031 §1.2 的 346 秒級 commit 逾時）。
        code if classify_resource_code(code).is_some() => core_failure(error),
        _ => {
            let mut failure = core_failure(error);
            if failure.diagnostics.is_empty() {
                failure.diagnostics = vec![diagnose_package_error(error)];
            }
            failure
        }
    }
}

/// ADR-0055 §3.4：資源／控制類條件 → 公開碼的**唯一**映射。
///
/// `Limit` 附一則帶具體邊界 `cause` 的診斷（ADR-0027）；
/// `Cancelled`／`DeadlineExceeded` **不附**——公開碼本身已把事實說完，
/// 且兩者都不是關於文件內容的陳述。
fn resource_failure(condition: ResourceCondition, error: &PackageError) -> ProtocolFailure {
    match condition {
        ResourceCondition::Cancelled => {
            ProtocolFailure::new(ProtocolCode::ResourceCancelled, "Processing was cancelled")
        }
        ResourceCondition::DeadlineExceeded => ProtocolFailure::new(
            ProtocolCode::ResourceDeadlineExceeded,
            "Processing exceeded the fixed deadline",
        ),
        ResourceCondition::Limit => {
            // ADR-0027：公開碼維持凍結，具體邊界經 diagnostics 的 cause 帶出。
            let mut failure = ProtocolFailure::new(
                ProtocolCode::ResourceValidationLimit,
                "Processing stopped at a fixed resource boundary",
            );
            failure.diagnostics = vec![diagnose_package_error(error)];
            failure
        }
    }
}

/// ADR-0023：唯讀投影。不建 staging、不寫任何 part。
/// ADR-0025：以 `offset` 起的 byte 預算窗格回傳。
#[allow(clippy::too_many_arguments)]
fn project_success(
    workspace: &Workspace,
    source: &mut std::fs::File,
    source_path: &RequestPath,
    inspection: &InspectReport,
    offset: usize,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ExecutionSuccess, ProtocolFailure> {
    require_source_parts(
        inspection,
        SourcePartRequirement::All(PROJECT_AND_REPAIR_PARTS),
    )?;
    let odf_version = detect_content_odf_version(source, limits, control)
        .map_err(|error| core_failure(&error))?;
    let projection = project_source_document(workspace, source_path, limits, control)
        .map_err(|error| core_failure(&error))?;

    let (window, projection_bytes, next_offset) =
        projection_window(&projection.nodes, offset, PROJECTION_WINDOW_BUDGET_BYTES)?;

    // ADR-0023 §2.6／ADR-0025 §2.3：`projectionBytes` 為**本窗格** nodes 陣列
    // 序列化後的 bytes；`stats.nodeCount` 仍為文件的節點總數。
    let mut stats =
        serde_json::to_value(&projection.stats).map_err(|_| internal_serialize_failure())?;
    stats["projectionBytes"] = json!(projection_bytes);

    let result = json!({
        "kind": "project",
        "readContractVersion": READ_CONTRACT_PROJECT,
        "documentFamily": "text",
        "window": {
            "offset": offset,
            "returnedNodeCount": window.len(),
            "nextOffset": next_offset
        },
        "nodes": window,
        "stats": stats
    });
    Ok(ExecutionSuccess {
        source: source_summary(source_path.as_str(), inspection, &odf_version),
        result,
        diagnostics: Vec::new(),
    })
}

fn internal_serialize_failure() -> ProtocolFailure {
    ProtocolFailure::new(
        ProtocolCode::ToolSerializeFailure,
        "The tool could not serialize its result",
    )
}

#[allow(clippy::too_many_arguments)]
/// ADR-0055 §3.3：`validate` 的 `resourceLimit` 臂**逐 cause 分派**。
///
/// 抽成獨立函式是為了讓它**可直餵測試**——協定面沒有取消的產生者
/// （`cancellation_handle()` 在 repo 內只有測試呼叫），
/// 也沒有 limits 注入點（`ResourceLimits::default()` 硬編碼於引擎內），
/// `CANCELLED` 這一格無法端到端。
///
/// 入參是 `diagnostics[0].cause`：依 ADR-0035 §2.5.1 的文法，
/// 以**第一個** `:` 切出核心碼再分類。
fn validation_resource_code(cause: Option<&str>) -> (ProtocolCode, &'static str) {
    match cause
        .map(|cause| cause.split_once(':').map_or(cause, |(code, _)| code))
        .and_then(classify_resource_code)
    {
        Some(ResourceCondition::DeadlineExceeded) => (
            ProtocolCode::ResourceDeadlineExceeded,
            "Validation exceeded the fixed deadline",
        ),
        Some(ResourceCondition::Cancelled) => {
            (ProtocolCode::ResourceCancelled, "Validation was cancelled")
        }
        // `Limit` 與**無法分類／缺 `cause`** 共用通用式公開碼：ADR-0027 已決定
        // `RESOURCE_VALIDATION_LIMIT` 對「觸及固定資源邊界」刻意不區分層，
        // 故它同時是 limit 群的真碼與本臂的 fallback。
        Some(ResourceCondition::Limit) | None => (
            ProtocolCode::ResourceValidationLimit,
            "Validation stopped at a fixed resource boundary",
        ),
    }
}

fn validate_success(
    source: &mut std::fs::File,
    assets_root: &Path,
    source_path: &str,
    inspection: Option<&InspectReport>,
    profile: ValidationProfile,
    expected_version: Option<&str>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ExecutionSuccess, ProtocolFailure> {
    let response = validate_package(
        source,
        assets_root,
        profile,
        parse_odf_version(expected_version),
        limits,
        control,
    );
    if response.tool_failure {
        let first = response.diagnostics.first();
        let (code, message) = if first
            .is_some_and(|diagnostic| diagnostic.category == ValidationCategory::ResourceLimit)
        {
            // ADR-0055 §3.3：**逐 cause 分派**，不再一律發 `RESOURCE_DEADLINE_EXCEEDED`。
            //
            // `resourceLimit` 依 ADR-0027 涵蓋四類（解壓量／壓縮比／deadline／取消），
            // 非 deadline 的三類在此曾被鑄成假碼。ADR-0057 讓 `validate` 的 package
            // 層失敗走完 `validate_package()` 之後，那條假話變成**自然可達**
            // （超 entry 數、超大、深巢狀 part 的真實文件都會走到）。
            //
            // 讀 `cause` 不是字串嗅探：`spec/06` §5 登錄 `cause` 的文法為
            // 「核心碼、單一 `:`、再接定位」，且明文指定它為具體邊界的承載欄位。
            // in-repo 先例：`verdict_of()` 已依 `cause == "DEADLINE_EXCEEDED"` 分派。
            //
            // **單則假設**：現行所有 tool_failure 回傳都是一元診斷向量，故讀首則。
            // 若日後出現多則 resourceLimit 診斷，本分派須重估（ADR-0055 §3.3）。
            validation_resource_code(first.and_then(|diagnostic| diagnostic.cause.as_deref()))
        } else {
            (
                ProtocolCode::ToolSchemaAssetFailure,
                "The validator could not produce a trustworthy verdict",
            )
        };
        let mut failure = ProtocolFailure::new(code, message);
        failure.diagnostics = response.diagnostics;
        return Err(failure);
    }
    let report = response.report.expect("completed validation has report");
    let summary = validation_summary(&report);
    if !report.valid {
        let mut failure = ProtocolFailure::new(
            ProtocolCode::SourceDocumentInvalid,
            "Source document does not satisfy the selected validation profile",
        );
        failure.result = Some(json!({
            "kind": "validate",
            "readContractVersion": READ_CONTRACT_VALIDATE,
            "validation": summary
        }));
        failure.diagnostics = report.diagnostics;
        return Err(failure);
    }
    Ok(ExecutionSuccess {
        // ADR-0057 §2.7 的不變量：inspection 失敗 ⇒ `inspection_failure()` 產出
        // `valid=false` ⇒ 走上面的 invalid 臂（error envelope 無 `source` 欄位）。
        // 故本臂的 `inspection` 必然是 `Some`。`T4` 釘住這條。
        source: source_summary(
            source_path,
            inspection.expect(INSPECTION_PRESENT),
            &report.odf_version,
        ),
        result: json!({
            "kind": "validate",
            "readContractVersion": READ_CONTRACT_VALIDATE,
            "validation": summary
        }),
        diagnostics: report.diagnostics,
    })
}

fn validation_summary(report: &PackageValidationReport) -> Value {
    json!({
        "valid": report.valid,
        "toolFailure": false,
        "profile": report.profile,
        "schemaValid": report.schema_valid,
        "preservationAssertionsPassed": report.preservation_assertions_passed,
        "diagnosticCount": report.diagnostics.len(),
        // ADR-0038 §2.4：一律存在。非 extended profile 下為零值——省略會使
        // 「不存在」與「濾了零個」對不知道 profile 的消費端不可區分。
        "filteredForeign": report.filtered_foreign,
        // ADR-0042 §6.1：已由 validation 產生端依 part 排序；此處只投影。
        "validatedParts": report.validated_parts
    })
}

fn source_summary(path: &str, inspection: &InspectReport, odf_version: &str) -> SourceSummary {
    SourceSummary {
        path: path.to_owned(),
        bytes: inspection.source_bytes,
        sha256: inspection.source_sha256.clone(),
        media_type: inspection.package_media_type.clone(),
        odf_version: odf_version.to_owned(),
    }
}

fn serialize_success(
    request: &ProtocolRequest,
    provenance: &Provenance,
    success: ExecutionSuccess,
) -> (u8, Vec<u8>) {
    let response = SuccessResponse {
        protocol_version: PROTOCOL_VERSION,
        request_id: request.request_id(),
        status: "success",
        action: request.action(),
        tool: ToolInfo::default(),
        source: success.source,
        result: success.result,
        diagnostics: success.diagnostics,
        provenance,
    };
    let mut bytes = match serde_json::to_vec(&response) {
        Ok(bytes) if bytes.len() < MAX_STDOUT_BYTES => bytes,
        _ => {
            let error = ProtocolFailure::new(
                ProtocolCode::ResourceResponseLimit,
                "Response exceeded the fixed byte limit",
            )
            .context(request.request_id(), Some(request.action()));
            return (error.exit, serialize_error(&error, Some(provenance)));
        }
    };
    bytes.push(b'\n');
    (0, bytes)
}

/// ADR-0051 §3.2：`REPAIR_PRECONDITION_UNSUPPORTED` 的逐 cause 靜態訊息表。
///
/// **對收攏臂的可達集合全函式**——14 個可達核心碼（10 個母體零觀測）
/// 皆有落點，未列者由 fallback 接住。
///
/// 措辭準則（ADR-0051 §3.2）：每一條必須**照觸發條件構造為真**，而非照
/// 「典型輸入」為真——`repair` 依 ADR-0029 不要求來源 schema 合規，故遊離的
/// `style:map`、`office:automatic-styles` 之外的 `style:style`、以及保守 token
/// 掃描的巧合命中都是可達輸入。
fn repair_precondition_message(code: &str, detail: Option<&str>) -> &'static str {
    match code {
        // α：來源構造使操作的前置條件不成立。公開碼對它們逐字為真。
        "REPAIR_CONDITIONAL_STYLE_UNSUPPORTED" => {
            "The source contains a conditional style map the repair cannot analyse statically"
        }
        "REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED" => {
            "The source contains a style whose parent style name matches an automatic style"
        }
        "REPAIR_STYLE_NAME_FAMILY_COLLISION" => {
            "The source reuses one automatic style name across style families"
        }
        "REPAIR_REFERENCE_OUTSIDE_PROJECTION" => {
            "The source uses an automatic style name in an attribute the repair cannot verify"
        }
        "REPAIR_STYLE_NAME_MISSING" => "The source declares an automatic style without a name",
        // ADR-0068 §3.2：第 10 款。**照觸發條件構造為真**——該款只在
        // 「目標 family 內同名多份定義」**且**「該名是本次改寫對之名」時觸發，
        // 故本句對每一個觸發它的輸入都為真。
        "REPAIR_DUPLICATE_STYLE_DEFINITION" => {
            "The source declares the same automatic style name more than once in the target style family"
        }
        // β：**來源側**投影建不起驗證基準。巢狀投影碼決定訊息。
        // 輸出側（`…_OUTPUT_PROJECTION_FAILED`，ADR-0051 §3.3）**不進本表**，
        // 與 γ 同走 fallback——它是缺陷不是來源特性。
        "REPAIR_POSTCONDITION_PROJECTION_FAILED" => {
            repair_source_projection_message(detail.unwrap_or_default())
        }
        // γ（七個後置條件碼，全部零觀測）、輸出側投影失敗、與 test-build 的
        // `REPAIR_SABOTAGE_PART_UNSUPPORTED`：fallback。
        //
        // 不為 γ 配專屬訊息：它們的 `error.code` 為假（ADR-0051 §2.2），
        // 配一條說「引擎產出不合格」的訊息會使 code 與 message 互相矛盾；
        // 且 γ 的「觸發即缺陷」定性未逐碼窮證，fallback 泛句是在 ADR-0051
        // §6 第 1 項裁定前**唯一保證為真**的選項。
        _ => "The repair operation refused the source or its own output",
    }
}

/// ADR-0051 §3.2 的 β 巢狀表。**與 `projection_source_unsupported_message()`
/// 同批維護**（同一組投影碼的兩張表，ADR-0048 §4.1.1 是另一張）。
///
/// 巢狀字母表**不封閉**，但自 ADR-0055 §3.1 起**不再含控制／資源類碼**：
/// `remap_projection_failure()` 對 `CANCELLED`／`DEADLINE_EXCEEDED`／`XML_LIMIT_*`
/// 原樣回傳，它們在 `repair_failure()` 由專屬臂接走並得到 `RESOURCE_*` 真碼。
/// 本表要接住的剩下 `XML_*` **格式**群（由 fallback 接住且為真，ADR-0055 §3.2）
/// 與未知的 `PROJECTION_*`。ADR-0051 §6 第 8 項已由 ADR-0055 結清。
fn repair_source_projection_message(detail: &str) -> &'static str {
    let code = detail
        .split_once(':')
        .map_or(detail, |(code, _locator)| code);
    match code {
        // ADR-0050 的 family 前置與投影用同一個謂詞且嚴格更早，故本列
        // 在輸入側**不可達**；保留只為全函式。兩處謂詞若分歧即恢復可達。
        "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED" => {
            "The repair cannot build a verification basis for this source document family"
        }
        "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE" => {
            "The source uses a table default cell style the repair cannot verify"
        }
        "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE" => {
            "The source contains a style reference the repair cannot classify"
        }
        "PROJECTION_ADDRESS_UNREPRESENTABLE" => {
            "The source contains a node address the repair cannot represent"
        }
        "PROJECTION_STYLE_CHAIN_TOO_DEEP" => {
            "The source contains a style chain deeper than the repair can verify"
        }
        "PROJECTION_STYLE_NAME_UNREPRESENTABLE" => {
            "The source contains a style name the repair cannot represent"
        }
        _ => "The repair cannot build a verification basis from the source",
    }
}

fn projection_source_unsupported_message(cause: &str) -> &'static str {
    let code = cause.split_once(':').map_or(cause, |(code, _locator)| code);
    match code {
        "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED" => {
            "The projection does not support the source document family"
        }
        "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE" => {
            "The projection does not support a table default cell style source"
        }
        "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE" => {
            "The projection cannot classify a style reference in the source"
        }
        "PROJECTION_ADDRESS_UNREPRESENTABLE" => {
            "The source contains a node address the projection cannot represent"
        }
        "PROJECTION_STYLE_CHAIN_TOO_DEEP" => {
            "The source contains a style chain deeper than the projection represents"
        }
        "PROJECTION_STYLE_NAME_UNREPRESENTABLE" => {
            "The source contains a style name the projection cannot represent"
        }
        _ => "The projection does not support the source document",
    }
}

/// ADR-0057 §3.1／§2.7：`validate` 以外的 action 在 inspection 失敗時已提前返回；
/// `validate` 的成功臂受 §2.7 的不變量保護。兩者皆使本 `expect` 不可達。
const INSPECTION_PRESENT: &str = "ADR-0057: non-validate actions return early on inspection failure; a valid document implies a successful inspection";

fn core_failure(error: &PackageError) -> ProtocolFailure {
    let code = error.diagnostic().code.as_str();
    // ADR-0055 §3.4：資源／控制類的判斷收斂為 odf-core 的單一分類。
    if let Some(condition) = classify_resource_code(code) {
        return resource_failure(condition, error);
    }
    if code.starts_with("PROJECTION_") {
        // ADR-0034 §2.7.1 第 5 項原本靠 diagnostic 的 `cause` 區分
        // 「來源特性未受支援」與「引擎壞了」。ADR-0048 的新公開碼已把
        // 這個區分說完；ADR-0049 又確認現有 validation diagnostic 沒有
        // 全欄位為真的賦值，因此這條臂不再建構 diagnostic。
        let cause = error
            .diagnostic()
            .detail
            .as_deref()
            .map_or_else(|| code.to_owned(), |locator| format!("{code}:{locator}"));
        return ProtocolFailure::new(
            ProtocolCode::ProjectionSourceUnsupported,
            projection_source_unsupported_message(&cause),
        );
    }
    ProtocolFailure::new(
        ProtocolCode::SourceDocumentInvalid,
        "Source document does not satisfy the package policy",
    )
}

/// ADR-0090 §2.2：受理集合自 `OdfVersion::ALL` 導出；request 解析（`validate_odf_version`）
/// 已以同一集合擋下其他值，故此處的 `unreachable!` 與其對偶。
fn parse_odf_version(value: Option<&str>) -> Option<ValidationOdfVersion> {
    let value = value?;
    Some(
        ValidationOdfVersion::ALL
            .iter()
            .copied()
            .find(|version| version.as_str() == value)
            .unwrap_or_else(|| unreachable!("request parser fixed version enum")),
    )
}

fn active_capabilities() -> Vec<Value> {
    #[allow(unused_mut)]
    // ADR-0089 §2.3：六個 `apply` 側 production 操作因 header 分類放寬各加一。
    // ADR-0090 §2.5：版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ 六個再各加一。
    let mut operations = vec![
        json!({"name": "replace_text_block", "operationVersion": 3}),
        json!({"name": "set_cell_range_values", "operationVersion": 3}),
        json!({"name": "replace_text_frame_text", "operationVersion": 4}),
        json!({"name": "set_style_properties", "operationVersion": 7}),
        json!({"name": "create_paragraph_style", "operationVersion": 3}),
        json!({"name": "reanchor_paragraph_style", "operationVersion": 3}),
    ];
    #[cfg(feature = "protocol-test-operation")]
    {
        operations.push(json!({
            "name": "experimental_replace_text",
            "operationVersion": 0
        }));
    }
    operations
}

#[cfg(test)]
mod tests {
    /// ADR-0098 §2.5 (B)：`repair_style_family` 依操作解析——`delete` 之表恰為三值
    /// `paragraph`／`text`／`table-cell` 且對 `table-cell` **受理**（ADR-0097 之拒絕見證翻面；
    /// 紅案：自表移除該項）；`converge` 之表自 v12 起亦受理 `table-cell`，兩表仍分開寫。
    #[test]
    #[allow(non_snake_case)]
    fn adr0098_delete之styleFamily解析受理table_cell且表恰三值() {
        use super::{parse_repair_operation, DELETE_STYLE_FAMILIES, CONVERGE_STYLE_FAMILIES};
        use serde_json::json;
        let names: Vec<&str> = DELETE_STYLE_FAMILIES.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["paragraph", "text", "table-cell"], "delete accepts exactly these three (ADR-0098 §2.1)");
        let delete = json!({"name": "delete_unused_automatic_styles", "target": {"styleFamily": "table-cell"}});
        assert!(parse_repair_operation(&delete).is_ok(), "delete × table-cell is accepted by the parser (ADR-0098 §2.5 (B))");
        for outside in ["table-row", "table-column", "table", "graphic"] {
            let request = json!({"name": "delete_unused_automatic_styles", "target": {"styleFamily": outside}});
            assert!(parse_repair_operation(&request).is_err(), "{outside} stays outside the fence");
        }
        let converge = json!({"name": "converge_duplicate_automatic_styles", "target": {"styleFamily": "table-cell"}});
        assert_eq!(parse_repair_operation(&converge).is_ok(), CONVERGE_STYLE_FAMILIES.iter().any(|(name, _)| *name == "table-cell"));
    }

    use super::*;
    use crate::protocol::{ErrorCategory, sha256_hex};
    use serde_json::Value;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn workspace() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "odf-rs-p4-engine-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let bytes = include_bytes!("../../../../fixtures/phase3/corpus/P3-ODT-1.4.odt");
        fs::write(path.join("sample.odt"), bytes).unwrap();
        path
    }

    #[cfg(feature = "protocol-test-operation")]
    fn apply_workspace() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "odf-rs-p4-apply-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("output")).unwrap();
        let bytes = include_bytes!("../../../../fixtures/phase2/P2-ODT.odt");
        fs::write(path.join("P2-ODT.odt"), bytes).unwrap();
        path
    }

    fn request(action: &str, sha256: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "protocolVersion": 1,
            "requestId": "p4-stdio",
            "action": action,
            "source": "sample.odt",
            "expectedSourceSha256": sha256,
            "options": if action == "validate" {
                json!({"validationProfile": "strict-odf", "odfVersion": "1.4"})
            } else {
                json!({})
            }
        }))
        .unwrap()
    }

    #[test]
    fn protocol_stdio_inspect與validate都只有單一json換行() {
        let root = workspace();
        let bytes = fs::read(root.join("sample.odt")).unwrap();
        for action in ["inspect", "validate"] {
            let (exit, stdout) = run_protocol(
                &root,
                &repository_root(),
                &request(action, &sha256_hex(&bytes)),
            );
            assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
            assert_eq!(stdout.last(), Some(&b'\n'));
            assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
            let value: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(value["status"], "success");
            assert_eq!(value["action"], action);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn protocol_error_hash_mismatch與malformed有固定context() {
        let root = workspace();
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &request("inspect", &"0".repeat(64)),
        );
        assert_eq!(exit, 3);
        let value: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["requestId"], "p4-stdio");
        assert_eq!(value["error"]["code"], "SOURCE_HASH_MISMATCH");

        let (exit, stdout) = run_protocol(&root, &repository_root(), b"{bad");
        assert_eq!(exit, 2);
        let value: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["requestId"], "unknown");
        assert_eq!(value["action"], Value::Null);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn protocol_capabilities只反映目前build註冊項目() {
        let operations = active_capabilities();
        #[cfg(feature = "protocol-test-operation")]
        assert_eq!(operations.len(), 7);
        #[cfg(not(feature = "protocol-test-operation"))]
        assert_eq!(operations.len(), 6);
        for name in [
            "replace_text_block",
            "set_cell_range_values",
            "replace_text_frame_text",
            "set_style_properties",
            "create_paragraph_style",
            "reanchor_paragraph_style",
        ] {
            assert!(operations.iter().any(|value| value["name"] == name));
        }
    }

    fn production_apply_workspace(fixture: &str, source: &str) -> (PathBuf, Vec<u8>) {
        let path = std::env::temp_dir().join(format!(
            "odf-rs-p5-apply-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("output")).unwrap();
        let bytes = fs::read(
            repository_root()
                .join("fixtures/phase5/corpus")
                .join(fixture),
        )
        .unwrap();
        fs::write(path.join(source), &bytes).unwrap();
        (path, bytes)
    }

    fn production_apply_request(
        source: &str,
        source_sha256: &str,
        output: &str,
        operation: Value,
        mode: &str,
        plan_sha256: Option<&str>,
    ) -> Value {
        let mut value = json!({
            "protocolVersion": 1,
            "requestId": "p5-apply",
            "action": "apply",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "output": output,
            "operations": [operation],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": mode
            }
        });
        if let Some(hash) = plan_sha256 {
            value["expectedPlanSha256"] = json!(hash);
        }
        value
    }

    fn fixture_workspace(relative: &str) -> (PathBuf, Vec<u8>) {
        let root = std::env::temp_dir().join(format!(
            "odf-rs-adr0045-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("output")).unwrap();
        let source = fs::read(repository_root().join(relative)).unwrap();
        fs::write(root.join("source.odt"), &source).unwrap();
        (root, source)
    }

    fn simple_action_request(action: &str, source_sha256: &str) -> Value {
        json!({
            "protocolVersion": 1,
            "requestId": format!("adr0045-{action}"),
            "action": action,
            "source": "source.odt",
            "expectedSourceSha256": source_sha256,
            "options": {}
        })
    }

    fn repair_request(source_sha256: &str, mode: &str) -> Value {
        let mut request = json!({
            "protocolVersion": 1,
            "requestId": "adr0045-repair",
            "action": "repair",
            "source": "source.odt",
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [{
                "name": "delete_unused_automatic_styles",
                // ADR-0075：v3 → v4（family 判準收縮）。
                // ADR-0082 §2.3：v4 → v5（分類表補成 part 對稱，接受面擴張）。
                // ADR-0083 §2.4：v5 → v6（分類表補至 172 列，接受面再擴張）。
                // ADR-0089 §2.3：v6 → v7（header 分類放寬，接受面擴張）。
                // ADR-0090 §2.5：v7 → v8（版本路由改依 odfvalidator，接受面擴張）。
                // ADR-0098 §2.5：v8 → v9（受理 table-cell family，接受面擴張）。
                "operationVersion": 9,
                "target": {"styleFamily": "paragraph"},
                "arguments": {}
            }],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": mode
            }
        });
        if mode == "commit" {
            request["expectedPlanSha256"] = json!("0".repeat(64));
        }
        request
    }

    fn assert_source_part_absent(exit: u8, stdout: &[u8], expected_part: &str) -> Value {
        assert_eq!(exit, 3, "{}", String::from_utf8_lossy(stdout));
        let response: Value = serde_json::from_slice(stdout).unwrap();
        assert_eq!(response["error"]["code"], "SOURCE_PART_ABSENT");
        assert_eq!(response["error"]["category"], "document");
        assert_eq!(
            response["error"]["message"],
            "The source document does not contain a part this action requires"
        );
        assert_eq!(response["diagnostics"].as_array().unwrap().len(), 1);
        let diagnostic = &response["diagnostics"][0];
        assert_eq!(diagnostic["code"], "ODF_SOURCE_PART_ABSENT");
        assert_eq!(diagnostic["severity"], "warning");
        assert_eq!(diagnostic["category"], "package");
        assert_eq!(diagnostic["part"], expected_part);
        assert_eq!(diagnostic["cause"], Value::Null);
        assert_eq!(diagnostic["subject"], Value::Null);
        assert_eq!(diagnostic["line"], Value::Null);
        assert_eq!(diagnostic["column"], Value::Null);
        assert_eq!(diagnostic["schemaAssetId"], Value::Null);
        response
    }

    #[test]
    fn adr0045_單part合規文件inspect成功() {
        let (root, source) = fixture_workspace(
            "fixtures/package-crosschecks/REQUIRED-CONTENT-MISSING.odt",
        );
        let request = simple_action_request("inspect", &sha256_hex(&source));
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["status"], "success");
        assert_eq!(response["source"]["odfVersion"], "1.4");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn adr0045_project缺任一part皆回誠實碼與diagnostic五元組() {
        for (fixture, missing) in [
            (
                "fixtures/package-crosschecks/REQUIRED-CONTENT-MISSING.odt",
                "content.xml",
            ),
            (
                "fixtures/package-crosschecks/REQUIRED-STYLES-MISSING.odt",
                "styles.xml",
            ),
        ] {
            let (root, source) = fixture_workspace(fixture);
            let request = simple_action_request("project", &sha256_hex(&source));
            let (exit, stdout) = run_protocol(
                &root,
                &repository_root(),
                &serde_json::to_vec(&request).unwrap(),
            );
            assert_source_part_absent(exit, &stdout, missing);
            assert!(!root.join("output/result.odt").exists());
            assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn adr0045_apply樣式操作缺styles維持fail_closed並回誠實碼() {
        let (root, source) = fixture_workspace(
            "fixtures/package-crosschecks/REQUIRED-STYLES-MISSING.odt",
        );
        let request = production_apply_request(
            "source.odt",
            &sha256_hex(&source),
            "output/result.odt",
            json!({
                "name": "create_paragraph_style",
                "operationVersion": 3,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "style-catalog",
                    "anchor": "NewStyle"
                },
                "arguments": {
                    "styleProperties": [{
                        "propertyKey": "style:paragraph-properties/fo:text-align",
                        "propertyValue": "center"
                    }]
                },
                "preconditions": {"expectedAbsent": true}
            }),
            "plan",
            None,
        );
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_source_part_absent(exit, &stdout, "styles.xml");
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
        assert!(!root.join("output/result.odt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn adr0045_apply只讀content的操作不得誤要求styles() {
        let (root, source) = fixture_workspace(
            "fixtures/package-crosschecks/REQUIRED-STYLES-MISSING.odt",
        );
        let current = serde_json::to_vec(&json!({"text": "Phase 0 最小標題"})).unwrap();
        let request = production_apply_request(
            "source.odt",
            &sha256_hex(&source),
            "output/result.odt",
            json!({
                "name": "replace_text_block",
                "operationVersion": 3,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "bookmark",
                    "anchor": "P0HeadingAnchor"
                },
                "arguments": {"text": "更新標題"},
                "preconditions": {
                    "expectedMatches": 1,
                    "expectedValueSha256": sha256_hex(&current)
                }
            }),
            "plan",
            None,
        );
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["status"], "success");
        assert_eq!(response["result"]["wouldPublish"], false);
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
        assert!(!root.join("output/result.odt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn adr0045_repair版本偵測與read_part兩路徑同碼同diagnostic形狀() {
        let mut diagnostics = Vec::new();
        for (fixture, missing) in [
            (
                "fixtures/package-crosschecks/REQUIRED-CONTENT-MISSING.odt",
                "content.xml",
            ),
            (
                "fixtures/package-crosschecks/REQUIRED-STYLES-MISSING.odt",
                "styles.xml",
            ),
        ] {
            let (root, source) = fixture_workspace(fixture);
            for mode in ["plan", "commit"] {
                let request = repair_request(&sha256_hex(&source), mode);
                let (exit, stdout) = run_protocol(
                    &root,
                    &repository_root(),
                    &serde_json::to_vec(&request).unwrap(),
                );
                let response = assert_source_part_absent(exit, &stdout, missing);
                diagnostics.push(response["diagnostics"][0].clone());
                assert!(!root.join("output/result.odt").exists());
                assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
            }
            fs::remove_dir_all(root).unwrap();
        }
        for diagnostic in &mut diagnostics {
            diagnostic["part"] = Value::Null;
        }
        assert!(
            diagnostics.windows(2).all(|pair| pair[0] == pair[1]),
            "兩條舊失敗路徑此後只能在缺席 part 值上不同"
        );
    }

    #[test]
    fn adr0045_source_part_absent的exit與category固定() {
        for part in [CONTENT_PART, STYLES_PART] {
            let failure = source_part_absent_failure(part);
            assert_eq!(failure.exit, 3);
            assert_eq!(failure.category, ErrorCategory::Document);
            assert_eq!(failure.code, "SOURCE_PART_ABSENT");
        }
    }

    #[test]
    fn adr0045_target_part_count重複entry不得重映為part_absent() {
        let error = PackageError::new(
            odf_core::Diagnostic::error("TARGET_PART_COUNT_INVALID")
                .part(CONTENT_PART)
                .boundary("targetPartCount", 2, 1),
        );
        for failure in [
            core_failure(&error),
            operation_failure(&error),
            repair_failure(&error),
        ] {
            assert_ne!(failure.code, "SOURCE_PART_ABSENT");
            assert!(
                failure
                    .diagnostics
                    .iter()
                    .all(|diagnostic| diagnostic.code != ValidationCode::OdfSourcePartAbsent)
            );
        }
    }

    #[test]
    fn adr0048_0049_六個投影cause的公開碼訊息與envelope固定() {
        let cases = [
            (
                "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED",
                "The projection does not support the source document family",
            ),
            (
                "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE",
                "The projection does not support a table default cell style source",
            ),
            (
                "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE",
                "The projection cannot classify a style reference in the source",
            ),
            (
                "PROJECTION_ADDRESS_UNREPRESENTABLE",
                "The source contains a node address the projection cannot represent",
            ),
            (
                "PROJECTION_STYLE_CHAIN_TOO_DEEP",
                "The source contains a style chain deeper than the projection represents",
            ),
            (
                "PROJECTION_STYLE_NAME_UNREPRESENTABLE",
                "The source contains a style name the projection cannot represent",
            ),
        ];

        for (cause, message) in cases {
            let error = PackageError::code(cause);
            assert_eq!(
                diagnose_package_error(&error).code,
                ValidationCode::OdfPackageInvalid,
                "舊臂若仍呼叫 diagnose_package_error，會復活的就是這則假診斷"
            );
            let failure = core_failure(&error);
            assert_eq!(failure.code, "PROJECTION_SOURCE_UNSUPPORTED", "{cause}");
            assert_eq!(failure.message, message, "{cause}");
            assert_eq!(failure.exit, 3, "{cause}");
            assert_eq!(failure.category, ErrorCategory::Document, "{cause}");
            assert!(!failure.retryable, "{cause}");
            assert!(failure.diagnostics.is_empty(), "{cause}");
        }
    }

    #[test]
    fn adr0048_帶定位cause以第一個冒號前的核心碼選訊息() {
        let error = PackageError::new(
            odf_core::Diagnostic::error("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE")
                .detail("draw:rect@draw:style-name"),
        );
        let failure = core_failure(&error);
        assert_eq!(failure.code, "PROJECTION_SOURCE_UNSUPPORTED");
        assert_eq!(
            failure.message,
            "The projection cannot classify a style reference in the source"
        );
        assert_eq!(failure.exit, 3);
        assert_eq!(failure.category, ErrorCategory::Document);
        assert!(!failure.retryable);
        assert!(failure.diagnostics.is_empty());
    }

    /// ADR-0051 §3.2：訊息表對收攏臂的**可達集合全函式**。
    ///
    /// α 五碼含**零觀測**的 `REPAIR_STYLE_NAME_MISSING`（ADR-0048 §6.1 第 5 項
    /// 先例：矩陣不可達者以直餵覆蓋）。同時釘住**訊息互異**——ADR-0051 §5.1
    /// 第 6 項要求「同碼不同原因的訊息必須相異」。
    #[test]
    fn adr0051_收攏臂的alpha五碼各有互異且零診斷的訊息() {
        let cases = [
            (
                "REPAIR_CONDITIONAL_STYLE_UNSUPPORTED",
                "The source contains a conditional style map the repair cannot analyse statically",
            ),
            (
                "REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED",
                "The source contains a style whose parent style name matches an automatic style",
            ),
            (
                "REPAIR_STYLE_NAME_FAMILY_COLLISION",
                "The source reuses one automatic style name across style families",
            ),
            (
                "REPAIR_REFERENCE_OUTSIDE_PROJECTION",
                "The source uses an automatic style name in an attribute the repair cannot verify",
            ),
            (
                "REPAIR_STYLE_NAME_MISSING",
                "The source declares an automatic style without a name",
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (code, message) in cases {
            let error = PackageError::code(code);
            assert_eq!(
                diagnose_package_error(&error).code,
                ValidationCode::OdfPackageInvalid,
                "舊臂若仍呼叫 diagnose_package_error，會復活的就是這則假診斷"
            );
            let failure = repair_failure(&error);
            assert_eq!(failure.code, "REPAIR_PRECONDITION_UNSUPPORTED", "{code}");
            assert_eq!(failure.message, message, "{code}");
            assert_eq!(failure.exit, 5, "{code}");
            assert_eq!(failure.category, ErrorCategory::Operation, "{code}");
            assert!(failure.diagnostics.is_empty(), "{code}");
            assert!(seen.insert(failure.message), "訊息必須互異：{code}");
        }
    }

    /// ADR-0051 §3.2 的 β 巢狀表，含**帶動態定位**的 cause
    /// （§3.7 第 2 項登錄的損失：`&'static str` 裝不下定位，只能靠核心碼選訊息）。
    #[test]
    fn adr0051_beta六個巢狀投影碼各有訊息且以冒號前的碼選取() {
        let cases = [
            (
                "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED",
                "The repair cannot build a verification basis for this source document family",
            ),
            (
                "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE",
                "The source uses a table default cell style the repair cannot verify",
            ),
            (
                "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE",
                "The source contains a style reference the repair cannot classify",
            ),
            (
                "PROJECTION_ADDRESS_UNREPRESENTABLE",
                "The source contains a node address the repair cannot represent",
            ),
            (
                "PROJECTION_STYLE_CHAIN_TOO_DEEP",
                "The source contains a style chain deeper than the repair can verify",
            ),
            (
                "PROJECTION_STYLE_NAME_UNREPRESENTABLE",
                "The source contains a style name the repair cannot represent",
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (nested, message) in cases {
            for detail in [
                nested.to_owned(),
                format!("{nested}:draw:rect@draw:style-name"),
            ] {
                let error = PackageError::new(
                    odf_core::Diagnostic::error("REPAIR_POSTCONDITION_PROJECTION_FAILED")
                        .detail(detail.clone()),
                );
                let failure = repair_failure(&error);
                assert_eq!(failure.code, "REPAIR_PRECONDITION_UNSUPPORTED", "{detail}");
                assert_eq!(failure.message, message, "{detail}");
                assert!(failure.diagnostics.is_empty(), "{detail}");
            }
            assert!(seen.insert(message), "訊息必須互異：{nested}");
        }
    }

    /// ADR-0051 §3.2：γ 七碼、**輸出側投影失敗**（§3.3）、test-build 的
    /// sabotage 碼、以及任何未來新增的 `REPAIR_` 碼，一律落到為真的 fallback。
    ///
    /// 這一臂是 `starts_with("REPAIR_")` 的**開放前綴匹配**——fallback 為真
    /// 是本 ADR 成立的必要條件，不是便利。
    #[test]
    fn adr0051_gamma與輸出側投影失敗落到為真的fallback() {
        const FALLBACK: &str = "The repair operation refused the source or its own output";
        let codes = [
            "REPAIR_POSTCONDITION_INPUT_MISSING",
            "REPAIR_POSTCONDITION_STYLE_MODIFIED",
            "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_MISMATCH",
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE",
            "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED",
            "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH",
            "REPAIR_SABOTAGE_PART_UNSUPPORTED",
            "REPAIR_A_CODE_THAT_DOES_NOT_EXIST_YET",
        ];
        for code in codes {
            let failure = repair_failure(&PackageError::code(code));
            assert_eq!(failure.code, "REPAIR_PRECONDITION_UNSUPPORTED", "{code}");
            assert_eq!(failure.message, FALLBACK, "{code}");
            assert!(failure.diagnostics.is_empty(), "{code}");
        }
        // ADR-0051 §3.3：輸出側**必須**落 fallback，不得沿用 β 的「來源含有…」句
        // ——那會是一句關於來源的假話。本斷言即側別分離的釘樁。
        let error = PackageError::new(
            odf_core::Diagnostic::error("REPAIR_POSTCONDITION_OUTPUT_PROJECTION_FAILED")
                .detail("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE"),
        );
        let failure = repair_failure(&error);
        assert_eq!(failure.message, FALLBACK);
        assert!(failure.diagnostics.is_empty());
    }

    /// ADR-0051 §3.2「防漂移」：β 的巢狀表與 `project` 面的
    /// `projection_source_unsupported_message()`（ADR-0048 §4.1.1）**同批維護**。
    /// 任一表漏一碼，本測試即失敗。
    #[test]
    fn adr0051_兩張投影訊息表覆蓋同一組碼() {
        const PROJECTION_CODES: [&str; 6] = [
            "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED",
            "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE",
            "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE",
            "PROJECTION_ADDRESS_UNREPRESENTABLE",
            "PROJECTION_STYLE_CHAIN_TOO_DEEP",
            "PROJECTION_STYLE_NAME_UNREPRESENTABLE",
        ];
        let project_fallback = projection_source_unsupported_message("PROJECTION_NOT_IN_THE_TABLE");
        let repair_fallback = repair_source_projection_message("PROJECTION_NOT_IN_THE_TABLE");
        for code in PROJECTION_CODES {
            assert_ne!(
                projection_source_unsupported_message(code),
                project_fallback,
                "`project` 面漏列：{code}"
            );
            assert_ne!(
                repair_source_projection_message(code),
                repair_fallback,
                "`repair` 面漏列：{code}"
            );
        }
    }

    /// ADR-0051 §3.4：`REPAIR_METRIC_NOT_IMPROVED` 臂**不得附任何診斷**。
    /// 收斂終止訊號非異常（ADR-0029 §2.3 `R-10`），沒有可為真的診斷。
    #[test]
    fn adr0051_metric未改善臂恆零診斷() {
        let failure = repair_failure(&PackageError::code("REPAIR_METRIC_NOT_IMPROVED"));
        assert_eq!(failure.code, "REPAIR_METRIC_NOT_IMPROVED");
        assert_eq!(failure.exit, 5);
        assert!(
            failure.diagnostics.is_empty(),
            "終止訊號不是「有東西不合格」，附診斷即為假陳述"
        );
    }

    /// ADR-0051 §3.1／§3.2：`repair` 收攏臂**不再附診斷**，
    /// 「哪個構造」改由逐 cause 靜態 `error.message` 承載。
    ///
    /// 本測試取代 `adr0049_repair面的投影失敗仍保留repair外層cause()`——
    /// 檔案目的（同一份 fixture、同一條路徑）保留，斷言改指向新的承載者。
    #[test]
    fn adr0051_repair面的投影失敗以逐cause訊息承載且零診斷() {
        let (root, source) =
            fixture_workspace("fixtures/p7/projection/P7-PROJ-UNCLASSIFIED-REF.odt");
        let request = repair_request(&sha256_hex(&source), "plan");
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_eq!(exit, 5, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED");
        assert_eq!(
            response["error"]["message"],
            "The source contains a style reference the repair cannot classify",
            "逐 cause 訊息必須指出是哪一個構造"
        );
        assert_eq!(
            response["diagnostics"].as_array().unwrap().len(),
            0,
            "ADR-0051 §3.1：本臂不得再附 `ODF_PACKAGE_INVALID` 假診斷"
        );
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
        assert!(!root.join("output/result.odt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    /// ADR-0050 §3.2：`repair` 的 document family 不符改用 `apply` 面早有的真碼，
    /// 且**不附診斷**。
    ///
    /// 本測試同時是新臂的**排序漂移防護**：若該臂被移到 `REPAIR_*` 收攏臂之後，
    /// 碼會退回 `REPAIR_PRECONDITION_UNSUPPORTED` 並附一則
    /// `ODF_PACKAGE_INVALID`，本測試即失敗。
    #[test]
    fn adr0050_repair面的family不符用operation碼且零診斷() {
        for fixture in [
            "fixtures/phase5/corpus/P5-ODS-MIN.ods",
            "fixtures/phase5/corpus/P5-ODP-MIN.odp",
        ] {
            for operation in [
                "delete_unused_automatic_styles",
                "converge_duplicate_automatic_styles",
            ] {
                let (root, source) = fixture_workspace(fixture);
                let mut request = repair_request(&sha256_hex(&source), "plan");
                request["operations"][0]["name"] = json!(operation);
                // ADR-0033：delete 的 production 版本為 v2；
                // ADR-0066：converge 為 v3。**版本寫死在此處會使本測試在下一次
                // 升版時靜默改測 `PROTOCOL_INVALID_REQUEST`**（ADR-0066 落地時
                // 實際發生過），故由 `active_repair_capabilities()` 取。
                request["operations"][0]["operationVersion"] = active_repair_capabilities()
                    .into_iter()
                    .find(|entry| entry["name"] == operation)
                    .expect("能力廣告必列出這兩個操作")["operationVersion"]
                    .clone();
                let (exit, stdout) = run_protocol(
                    &root,
                    &repository_root(),
                    &serde_json::to_vec(&request).unwrap(),
                );
                let label = format!("{fixture} / {operation}");
                assert_eq!(exit, 5, "{label}: {}", String::from_utf8_lossy(&stdout));
                let response: Value = serde_json::from_slice(&stdout).unwrap();
                assert_eq!(
                    response["error"]["code"], "OPERATION_DOCUMENT_FAMILY_MISMATCH",
                    "{label}"
                );
                assert_eq!(response["error"]["category"], "operation", "{label}");
                assert_eq!(
                    response["diagnostics"].as_array().unwrap().len(),
                    0,
                    "{label}：公開碼已把事實說完，不得再附診斷"
                );
                assert!(!root.join("output/result.odt").exists(), "{label}");
                fs::remove_dir_all(root).unwrap();
            }
        }
    }

    /// ADR-0087：`repair` 的 capabilities 廣告與 registry `repairOperations` 中
    /// `production: true` 之列**兩向一致**（名稱＋`operationVersion`）。
    /// 少一個與多一個都要能失敗（同 ADR-0043 §8.6.1）。
    /// 紅案：`ADR-0074` §2.5 之 v2 於 registry 標 production、protocol 接受，
    /// 卻未被廣告——本測試落地前之樹即其紅案（`probes/2026-09-02a-t5-repair-capabilities-binding/`）。
    #[test]
    fn adr0087_repair_capabilities綁定registry的每個production修復操作() {
        let registry: Value = serde_json::from_slice(
            &fs::read(repository_root().join("schemas/operations/registry.json")).unwrap(),
        )
        .unwrap();
        let mut expected: Vec<(String, u64)> = registry["repairOperations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["production"].as_bool() == Some(true))
            .map(|entry| {
                (
                    entry["name"].as_str().unwrap().to_string(),
                    entry["operationVersion"].as_u64().unwrap(),
                )
            })
            .collect();
        expected.sort();
        let mut advertised: Vec<(String, u64)> = active_repair_capabilities()
            .iter()
            .map(|entry| {
                (
                    entry["name"].as_str().unwrap().to_string(),
                    entry["operationVersion"].as_u64().unwrap(),
                )
            })
            .collect();
        advertised.sort();
        assert_eq!(
            advertised, expected,
            "repair capabilities 與 registry 之 production 修復操作不一致：\
             廣告 protocol 會拒絕的操作、或不廣告 protocol 會接受的操作，皆為不實陳述（ADR-0029 §2.6 `R-9`）"
        );
    }


    /// ADR-0089 落地批：`apply` 側六筆升版曾漏掉 `registered_operation()` 這一處
    /// （request schema、`valid_operation_request()`、解析臂、capabilities 四處皆已升而
    /// 該表仍為舊版 ⇒ 每一 production `apply` 請求回 `OPERATION_UNSUPPORTED`）。
    /// 本測試把 `active_capabilities()`、`registered_operation()` 與 registry
    /// `productionOperations` 之 `production: true` 列**兩向**釘住（名稱＋`operationVersion`），
    /// 同 `adr0087_…` 對 `repair` 側之處置；並課每一筆的前一版必被拒。
    #[test]
    fn adr0089_apply_capabilities綁定registry的每個production操作() {
        let registry: Value = serde_json::from_slice(
            &fs::read(repository_root().join("schemas/operations/registry.json")).unwrap(),
        )
        .unwrap();
        let mut expected: Vec<(String, u64)> = registry["productionOperations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["production"].as_bool() == Some(true))
            .map(|entry| {
                (
                    entry["name"].as_str().unwrap().to_string(),
                    entry["operationVersion"].as_u64().unwrap(),
                )
            })
            .collect();
        expected.sort();
        assert!(!expected.is_empty(), "掃描域為空即為無效檢查");
        let mut advertised: Vec<(String, u64)> = active_capabilities()
            .iter()
            .filter(|entry| entry["name"] != "experimental_replace_text")
            .map(|entry| {
                (
                    entry["name"].as_str().unwrap().to_string(),
                    entry["operationVersion"].as_u64().unwrap(),
                )
            })
            .collect();
        advertised.sort();
        assert_eq!(
            advertised, expected,
            "apply capabilities 與 registry 之 production 操作不一致（ADR-0029 §2.6 `R-9` 同則）"
        );
        for (name, version) in &expected {
            assert!(
                registered_operation(name, *version),
                "registered_operation 必須接受 registry 宣告的 production 版本：{name} v{version}"
            );
            assert!(
                !registered_operation(name, version - 1),
                "registered_operation 必須拒絕前一版：{name} v{}",
                version - 1
            );
            assert!(
                !registered_operation(name, version + 1),
                "registered_operation 必須拒絕未註冊的下一版：{name} v{}",
                version + 1
            );
        }
    }

    /// 工單 `T-0087-5`／`T-0087-1`（`reviews/LEDGER.md` 缺陷工單池）共用的 fixture：
    /// 合規的 text 文件，兩個 part 齊全，投影閘門放行，四個 production 修復操作
    /// 的 `plan` 皆走到 parser 之後（成功或 `REPAIR_METRIC_NOT_IMPROVED`）。
    const T0087_CAPABILITY_FIXTURE: &str = "fixtures/p7/repair/P7-REPAIR-ORPHANS.odt";

    fn registry_json() -> Value {
        serde_json::from_slice(
            &fs::read(repository_root().join("schemas/operations/registry.json")).unwrap(),
        )
        .unwrap()
    }

    /// registry 某區段中 `production: true` 之列的 `(name, operationVersion)` 集合。
    fn registry_production_pairs(registry: &Value, section: &str) -> BTreeSet<(String, u64)> {
        registry[section]
            .as_array()
            .unwrap_or_else(|| panic!("registry 缺 `{section}` 區段"))
            .iter()
            .filter(|entry| entry["production"].as_bool() == Some(true))
            .map(|entry| {
                (
                    entry["name"].as_str().unwrap().to_string(),
                    entry["operationVersion"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    /// 能力廣告陣列（回應 JSON 內的 `operations`／`repairOperations`）之
    /// `(name, operationVersion)` 集合。
    fn advertised_pairs(entries: &Value, label: &str) -> BTreeSet<(String, u64)> {
        entries
            .as_array()
            .unwrap_or_else(|| panic!("回應的 `result.capabilities.{label}` 不是陣列：{entries}"))
            .iter()
            .map(|entry| {
                (
                    entry["name"].as_str().unwrap().to_string(),
                    entry["operationVersion"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    /// 以真實 `inspect` 請求走 `run_protocol`（`protocol` 子命令的入口），
    /// 回傳 `result.capabilities`——**呼叫端看到的那份**，不是組裝它的函式。
    fn inspect_capabilities_via_protocol(root: &PathBuf, source: &[u8]) -> Value {
        let request = simple_action_request("inspect", &sha256_hex(source));
        let (exit, stdout) = run_protocol(
            root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["status"], "success");
        assert_eq!(response["result"]["kind"], "inspect");
        response["result"]["capabilities"].clone()
    }

    /// 工單 `T-0087-5`：`adr0087_…`／`adr0089_…` 讀的是 `active_repair_capabilities()`／
    /// `active_capabilities()` 這兩個**函式**，不是 `inspect` 回應。組裝回應處若改為
    /// 字面 `[]`（或該函式改回空向量而回應組裝處另有來源），那兩個測試仍綠，
    /// 而呼叫端看不到任何操作。本測試自**回應 JSON** 讀 `result.capabilities.repairOperations`
    /// 與 `result.capabilities.operations`，與 registry `repairOperations`／`productionOperations`
    /// 之 `production: true` 列**兩向**相等（名稱＋`operationVersion`）。
    /// 少一個與多一個都要能失敗（同 ADR-0043 §8.6.1）。
    #[test]
    fn t0087_5_inspect回應的能力廣告兩向綁定registry的production列() {
        let registry = registry_json();
        // `testOperations` 的名稱（`experimental_replace_text`）於 test build 會進
        // `operations` 廣告（ADR-0029 §2.6.1 只把 repair 側的測試操作排除在外），
        // 其 registry 列為 `production: false`，故自 apply 側的比較集合中剔除；
        // repair 側**不**剔除——測試操作不得進 `repairOperations`，無論 build。
        let test_names: BTreeSet<String> = registry["testOperations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap().to_string())
            .collect();
        let expected_repair = registry_production_pairs(&registry, "repairOperations");
        let expected_apply = registry_production_pairs(&registry, "productionOperations");
        assert!(!expected_repair.is_empty(), "掃描域為空即為無效檢查");
        assert!(!expected_apply.is_empty(), "掃描域為空即為無效檢查");

        let (root, source) = fixture_workspace(T0087_CAPABILITY_FIXTURE);
        let capabilities = inspect_capabilities_via_protocol(&root, &source);
        let advertised_repair =
            advertised_pairs(&capabilities["repairOperations"], "repairOperations");
        let advertised_apply: BTreeSet<(String, u64)> =
            advertised_pairs(&capabilities["operations"], "operations")
                .into_iter()
                .filter(|(name, _)| !test_names.contains(name))
                .collect();
        assert_eq!(
            advertised_repair, expected_repair,
            "inspect 回應的 `repairOperations` 與 registry 之 production 修復操作不一致：\
             廣告 protocol 會拒絕的操作、或不廣告 protocol 會接受的操作，皆為不實陳述（ADR-0029 §2.6 `R-9`）"
        );
        assert_eq!(
            advertised_apply, expected_apply,
            "inspect 回應的 `operations` 與 registry 之 production 操作不一致（ADR-0029 §2.6 `R-9` 同則）"
        );
        fs::remove_dir_all(root).unwrap();
    }

    /// schema 內單一屬性是否允許某字串值（`const` 或 `enum`）。
    fn schema_property_allows(property: &Value, value: &str) -> bool {
        if let Some(constant) = property.get("const") {
            return constant == value;
        }
        if let Some(choices) = property.get("enum").and_then(Value::as_array) {
            return choices.iter().any(|choice| choice == value);
        }
        false
    }

    /// 工單 `T-0087-1`：第五個 production 修復操作若有 registry 列、`valid_repair_operation_request`
    /// 臂與廣告，卻沒有 `parse_repair_operation()` 臂，會被廣告而後每一筆請求都被拒。
    /// 本測試對 `inspect` 回應廣告的**每一個** repair 對送最小 `plan` 請求
    /// （`target` 依該對自己的 request schema 之 `required` 組成，值以 schema 的
    /// `const`／`enum` 核對，不猜），課回應碼既非 `PROTOCOL_INVALID_REQUEST` 亦非
    /// `OPERATION_UNSUPPORTED`——成功或 `REPAIR_METRIC_NOT_IMPROVED` 皆可，
    /// 斷言的是 parser 受理每一個被廣告的對。
    #[test]
    fn t0087_1_inspect廣告的每個repair對都被plan請求受理() {
        let (root, source) = fixture_workspace(T0087_CAPABILITY_FIXTURE);
        let capabilities = inspect_capabilities_via_protocol(&root, &source);
        let advertised = advertised_pairs(&capabilities["repairOperations"], "repairOperations");
        assert!(!advertised.is_empty(), "掃描域為空即為無效檢查");
        let source_sha256 = sha256_hex(&source);
        for (name, version) in &advertised {
            let label = format!("{name} v{version}");
            let schema_path = repository_root()
                .join("schemas/operations")
                .join(format!("{name}-v{version}.schema.json"));
            let schema: Value = serde_json::from_slice(
                &fs::read(&schema_path)
                    .unwrap_or_else(|error| panic!("{label}：被廣告的對必有 request schema（{error}）")),
            )
            .unwrap();
            let target_schema = &schema["properties"]["target"];
            let mut target = serde_json::Map::new();
            for key in target_schema["required"]
                .as_array()
                .unwrap_or_else(|| panic!("{label}：schema 的 `target` 缺 `required`"))
            {
                let key = key.as_str().unwrap();
                let value = match key {
                    "documentFamily" => "text",
                    "scope" => "document",
                    "styleFamily" => "paragraph",
                    other => panic!(
                        "{label}：schema 的 `target` 要求本測試不認得的欄位 `{other}`，請擴充本測試"
                    ),
                };
                assert!(
                    schema_property_allows(&target_schema["properties"][key], value),
                    "{label}：schema 不允許 `target.{key}` 為 {value:?}，本測試的最小請求需更新"
                );
                target.insert(key.to_string(), json!(value));
            }
            let request = json!({
                "protocolVersion": 1,
                "requestId": format!("t0087-1-{name}"),
                "action": "repair",
                "source": "source.odt",
                "expectedSourceSha256": source_sha256,
                "output": "output/result.odt",
                "operations": [{
                    "name": name,
                    "operationVersion": version,
                    "target": Value::Object(target),
                    "arguments": {}
                }],
                "options": {
                    "validationProfile": "strict-odf",
                    "odfVersion": "1.4",
                    "mode": "plan"
                }
            });
            let (exit, stdout) = run_protocol(
                &root,
                &repository_root(),
                &serde_json::to_vec(&request).unwrap(),
            );
            let response: Value = serde_json::from_slice(&stdout).unwrap();
            let code = response["error"]["code"].as_str();
            assert!(
                !matches!(
                    code,
                    Some("PROTOCOL_INVALID_REQUEST" | "OPERATION_UNSUPPORTED")
                ),
                "{label}：被廣告卻不被受理即為不實陳述（ADR-0029 §2.6 `R-9`）；exit {exit}，回應：{}",
                String::from_utf8_lossy(&stdout)
            );
            assert!(
                !root.join("output/result.odt").exists(),
                "{label}：plan 不得寫出 output"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    /// ADR-0045 §8.1 第 2 項的漂移防護：`apply_required_parts()` 以**操作名**
    /// 決定要哪些 part，而該清單與 registry 之間沒有任何機制相連
    /// ——registry 的 `part` 欄位無任何程式碼讀取（Rust 與 Python Host 皆不讀）。
    ///
    /// **本註解原本寫「registry 的 `part` 已與實際讀取行為分歧」，那個框架是錯的。**
    /// `part` 的語意是**可能改寫的 part 集合之上界**（`spec/08` §2.0.1），
    /// 不是讀取需求；讀取集合恆為其超集，兩者不同不構成分歧。
    /// 三個樣式操作各自只改寫其宣告的 part，卻都讀取兩個——
    /// 那是**設計**，不是漂移。真正缺的一直是那個語意的明文，現已登錄。
    /// 讀寫需求本身的登錄面在 `spec/07` §8.1。
    ///
    /// 故此處釘住 production 操作名的**完整集合**：新增操作時本測試必失敗，
    /// 迫使新增者為它的必要 part 做一次明示決定。
    /// 少一個名字與多一個名字**都要能失敗**（同 ADR-0043 §8.6.1）。
    #[test]
    fn adr0045_apply必要part分類涵蓋registry的每個production操作() {
        let registry: Value = serde_json::from_slice(
            &fs::read(repository_root().join("schemas/operations/registry.json")).unwrap(),
        )
        .unwrap();
        let mut names: Vec<String> = registry["productionOperations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names.dedup();

        let mut expected = vec![
            "create_paragraph_style",
            "reanchor_paragraph_style",
            "replace_text_block",
            "replace_text_frame_text",
            "set_cell_range_values",
            "set_style_properties",
        ];
        expected.sort();
        assert_eq!(
            names, expected,
            "production 操作集合改變了：請為新操作決定 apply_required_parts() 的分類"
        );

        // 需要 styles.xml 者恰為三個樣式操作（它們走 mutate_style_operation，
        // 該路徑無條件讀取兩個 part）。
        let styles_required: Vec<&str> = expected
            .iter()
            .copied()
            .filter(|name| operation_requires_styles(name))
            .collect();
        assert_eq!(
            styles_required,
            vec![
                "create_paragraph_style",
                "reanchor_paragraph_style",
                "set_style_properties"
            ]
        );

        // `spec/08` §2.0.1 ＋ `spec/07` §8.1 的繫結：engine 的必要 part
        // **恆為 registry `part` 宣告集合的超集**。
        //
        // 這條把「registry 的宣告」與「工具實際會據以拒絕的集合」接起來——
        // 在此之前兩者之間沒有任何機制相連，而 ADR-0045 之後 registry 的宣告
        // 已可被呼叫端誤讀成「這個操作只需要這些 part」。
        // **方向是單向的**：讀取需求可以多於改寫宣告，反過來不行
        // ——一個操作若會改寫某個 part 卻不要求它存在，那是真的錯。
        for entry in registry["productionOperations"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let declared: BTreeSet<&str> = entry["part"]
                .as_str()
                .expect("production 操作必須宣告 part")
                .split('|')
                .map(str::trim)
                .collect();
            let mut required: BTreeSet<&str> = BTreeSet::from([CONTENT_PART]);
            if operation_requires_styles(name) {
                required.insert(STYLES_PART);
            }
            assert!(
                declared.is_subset(&required),
                "{name} 宣告改寫 {declared:?}，但 engine 只要求 {required:?} 存在\
                 ——會改寫卻不要求存在的 part 是缺陷（spec/07 §8.1）"
            );
        }
    }

    #[test]
    fn adr0045_兩個part皆缺時保留真invalid行為() {
        let fixture = "fixtures/p7/extended/P7-EXT-BOTH-PARTS-ABSENT.odt";
        for action in ["inspect", "project"] {
            let (root, source) = fixture_workspace(fixture);
            let request = simple_action_request(action, &sha256_hex(&source));
            let (exit, stdout) = run_protocol(
                &root,
                &repository_root(),
                &serde_json::to_vec(&request).unwrap(),
            );
            assert_eq!(exit, 3, "{}", String::from_utf8_lossy(&stdout));
            let response: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(response["error"]["code"], "SOURCE_DOCUMENT_INVALID");
            assert!(response["diagnostics"].as_array().unwrap().is_empty());
            fs::remove_dir_all(root).unwrap();
        }

        let (root, source) = fixture_workspace(fixture);
        let request = repair_request(&sha256_hex(&source), "plan");
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_eq!(exit, 3, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["error"]["code"], "SOURCE_DOCUMENT_INVALID");
        assert!(response["diagnostics"].as_array().unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();

        let (root, source) = fixture_workspace(fixture);
        let request = production_apply_request(
            "source.odt",
            &sha256_hex(&source),
            "output/result.odt",
            json!({
                "name": "replace_text_block",
                "operationVersion": 3,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "bookmark",
                    "anchor": "section-summary"
                },
                "arguments": {"text": "不應執行"},
                "preconditions": {
                    "expectedMatches": 1,
                    "expectedValueSha256": "0".repeat(64)
                }
            }),
            "plan",
            None,
        );
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_eq!(exit, 3, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["error"]["code"], "SOURCE_DOCUMENT_INVALID");
        assert_eq!(response["diagnostics"][0]["code"], "ODF_PACKAGE_INVALID");
        assert_eq!(
            response["diagnostics"][0]["cause"],
            "ODF_DOCUMENT_PARTS_ABSENT"
        );
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
        assert!(!root.join("output/result.odt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn protocol_production三族皆由plan到commit且只另存() {
        let definitions = [
            (
                "P5-ODT-MIN.odt",
                "source.odt",
                "output/result.odt",
                json!({
                    "name": "replace_text_block",
                    "operationVersion": 3,
                    "target": {"documentFamily": "text", "anchorType": "bookmark", "anchor": "section-summary"},
                    "arguments": {"text": "核准後摘要"},
                    "preconditions": {"expectedMatches": 1, "expectedValueSha256": "7ba57ae07a91cc0ea41055a4b09a434d47d724b33eb5200c6e5ffee7efc24f73"}
                }),
            ),
            (
                "P5-ODS-MIN.ods",
                "source.ods",
                "output/result.ods",
                json!({
                    "name": "set_cell_range_values",
                    "operationVersion": 3,
                    "target": {"documentFamily": "spreadsheet", "sheetName": "資料", "range": "A2:B3"},
                    "arguments": {"values": [
                        [{"type": "string", "value": "甲"}, {"type": "number", "value": 2.5}],
                        [{"type": "boolean", "value": false}, {"type": "string", "value": "乙"}]
                    ]},
                    "preconditions": {"expectedMatches": 1, "expectedValueSha256": "2b7e81954d8eb257ce602aa25afff7a674b1dd5561ece5390c9d717e21ea9527"}
                }),
            ),
            (
                "P5-ODP-MIN.odp",
                "source.odp",
                "output/result.odp",
                json!({
                    "name": "replace_text_frame_text",
                    "operationVersion": 4,
                    "target": {"documentFamily": "presentation", "slideName": "summary-slide", "frameName": "summary-text"},
                    "arguments": {"text": "核准後投影片摘要"},
                    "preconditions": {"expectedMatches": 1, "expectedValueSha256": "1d807f7cc4568889e81f591f01583a8027808ad030ff2b12cb3c9a5b7d6d6a59"}
                }),
            ),
        ];
        for (fixture, source_name, output, operation) in definitions {
            let (root, source) = production_apply_workspace(fixture, source_name);
            let source_hash = sha256_hex(&source);
            let plan_request = production_apply_request(
                source_name,
                &source_hash,
                output,
                operation.clone(),
                "plan",
                None,
            );
            let (exit, stdout) = run_protocol(
                &root,
                &repository_root(),
                &serde_json::to_vec(&plan_request).unwrap(),
            );
            assert_eq!(exit, 0, "{}: {}", fixture, String::from_utf8_lossy(&stdout));
            let plan: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(plan["result"]["wouldPublish"], false);
            assert_eq!(plan["result"]["operations"][0]["matchCount"], 1);
            assert!(
                plan["result"]["operations"][0]["changedCount"]
                    .as_u64()
                    .unwrap()
                    >= 1
            );
            assert!(!root.join(output).exists());
            let plan_hash = plan["result"]["planSha256"].as_str().unwrap();

            let commit_request = production_apply_request(
                source_name,
                &source_hash,
                output,
                operation,
                "commit",
                Some(plan_hash),
            );
            let (exit, stdout) = run_protocol(
                &root,
                &repository_root(),
                &serde_json::to_vec(&commit_request).unwrap(),
            );
            assert_eq!(exit, 0, "{}: {}", fixture, String::from_utf8_lossy(&stdout));
            let commit: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(commit["result"]["operations"][0]["status"], "applied");
            assert_eq!(
                commit["result"]["operations"][0]["targetPostcondition"],
                true
            );
            assert_eq!(
                commit["result"]["operations"][0]["preservationPostcondition"],
                true
            );
            assert_eq!(commit["result"]["output"]["validation"]["valid"], true);
            assert_eq!(fs::read(root.join(source_name)).unwrap(), source);
            assert!(root.join(output).is_file());
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn adr0044_缺part的apply維持fail_closed具體錯誤碼() {
        // ADR-0044 §7.3：公開碼的轉譯發生在 protocol operation 邊界，故測試
        // 放在此層；ADR-0045 只翻誠實拒絕碼與 diagnostic，fail-closed 斷言不變。
        let root = std::env::temp_dir().join(format!(
            "odf-rs-adr0044-apply-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("output")).unwrap();
        let source = fs::read(repository_root().join(
            "fixtures/package-crosschecks/REQUIRED-CONTENT-MISSING.odt",
        ))
        .unwrap();
        fs::write(root.join("source.odt"), &source).unwrap();
        let request = production_apply_request(
            "source.odt",
            &sha256_hex(&source),
            "output/result.odt",
            json!({
                "name": "replace_text_block",
                "operationVersion": 3,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "bookmark",
                    "anchor": "section-summary"
                },
                "arguments": {"text": "不應執行"},
                "preconditions": {
                    "expectedMatches": 1,
                    "expectedValueSha256": "0".repeat(64)
                }
            }),
            "plan",
            None,
        );
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_source_part_absent(exit, &stdout, "content.xml");
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
        assert!(!root.join("output/result.odt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "protocol-test-operation")]
    fn apply_request(mode: &str, source_sha256: &str, plan_sha256: Option<&str>) -> Value {
        let mut value = json!({
            "protocolVersion": 1,
            "requestId": "p4-apply",
            "action": "apply",
            "source": "P2-ODT.odt",
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [{
                "name": "experimental_replace_text",
                "operationVersion": 0,
                "target": "bookmark:p2-target",
                "arguments": {"replacementText": "Phase 4 已修改"},
                "preconditions": {
                    "currentTextSha256": "c9db755bbe7cf30b53728173126e56ad64f32998da99fbae5956385dfedfa0da",
                    "expectedMatches": 1
                }
            }],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": mode
            }
        });
        if let Some(hash) = plan_sha256 {
            value["expectedPlanSha256"] = json!(hash);
        }
        value
    }

    #[cfg(feature = "protocol-test-operation")]
    #[test]
    fn protocol_apply_plan十次一致且commit才發布() {
        let root = apply_workspace();
        let source = fs::read(root.join("P2-ODT.odt")).unwrap();
        let source_hash = sha256_hex(&source);
        let request = serde_json::to_vec(&apply_request("plan", &source_hash, None)).unwrap();
        let mut hashes = Vec::new();
        for _ in 0..10 {
            let (exit, stdout) = run_protocol(&root, &repository_root(), &request);
            assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
            let value: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(value["result"]["wouldPublish"], false);
            hashes.push(value["result"]["planSha256"].as_str().unwrap().to_owned());
            assert!(!root.join("output/result.odt").exists());
            assert_eq!(fs::read_dir(root.join("output")).unwrap().count(), 0);
        }
        assert!(hashes.iter().all(|hash| hash == &hashes[0]));

        let commit =
            serde_json::to_vec(&apply_request("commit", &source_hash, Some(&hashes[0]))).unwrap();
        let (exit, stdout) = run_protocol(&root, &repository_root(), &commit);
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let value: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["result"]["mode"], "commit");
        assert_eq!(value["result"]["output"]["validation"]["valid"], true);
        assert!(root.join("output/result.odt").is_file());
        assert_eq!(fs::read(root.join("P2-ODT.odt")).unwrap(), source);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "protocol-test-operation")]
    #[test]
    fn protocol_apply第二筆失敗時第一筆零發布() {
        let root = apply_workspace();
        let source = fs::read(root.join("P2-ODT.odt")).unwrap();
        let source_hash = sha256_hex(&source);
        let mut request = apply_request("plan", &source_hash, None);
        let mut second = request["operations"][0].clone();
        second["target"] = json!("bookmark:missing-target");
        request["operations"].as_array_mut().unwrap().push(second);
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_eq!(exit, 5);
        let value: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["error"]["code"], "OPERATION_TARGET_MISSING");
        assert!(!root.join("output/result.odt").exists());
        assert_eq!(fs::read_dir(root.join("output")).unwrap().count(), 0);
        assert_eq!(fs::read(root.join("P2-ODT.odt")).unwrap(), source);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "protocol-test-operation")]
    #[test]
    fn protocol_error_受控fault只輸出固定公開envelope() {
        let request = request("inspect", &"0".repeat(64));
        let cases = [
            ("response-limit", 4, "RESOURCE_RESPONSE_LIMIT"),
            ("deadline", 4, "RESOURCE_DEADLINE_EXCEEDED"),
            ("cancel", 4, "RESOURCE_CANCELLED"),
            ("postcondition", 5, "OPERATION_POSTCONDITION_FAILED"),
            ("tool-io", 6, "TOOL_IO_FAILURE"),
            ("internal", 6, "TOOL_INTERNAL_FAILURE"),
        ];
        for (fault, expected_exit, expected_code) in cases {
            let (exit, stdout) = run_protocol_test_fault(&repository_root(), &request, fault);
            assert_eq!(exit, expected_exit);
            let value: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(value["requestId"], "p4-stdio");
            assert_eq!(value["action"], "inspect");
            assert_eq!(value["error"]["code"], expected_code);
            assert!(!String::from_utf8_lossy(&stdout).contains("/home/"));
        }
    }

    // ---- ADR-0025：投影分頁 ----

    fn projection_node(address: &str, properties: usize) -> odf_core::ProjectionNode {
        odf_core::ProjectionNode {
            address: address.to_owned(),
            kind: "paragraph".to_owned(),
            excerpt: "x".repeat(40),
            outline_level: None,
            style_name: Some("Standard".to_owned()),
            computed_properties: (0..properties)
                .map(|index| odf_core::ComputedStyleProperty {
                    property_key: format!("style:paragraph-properties/fo:margin-{index}"),
                    value: "0.5cm".to_owned(),
                    style: "Standard".to_owned(),
                    file: "styles.xml".to_owned(),
                    level: 0,
                    origin: "style".to_owned(),
                })
                .collect(),
        }
    }

    fn all_nodes(count: usize, properties: usize) -> Vec<odf_core::ProjectionNode> {
        (0..count)
            .map(|index| projection_node(&index.to_string(), properties))
            .collect()
    }

    /// ADR-0025 §3 `H3`：串接所有窗格等於未分頁的完整投影。
    #[test]
    fn adr0025_串接窗格等於完整投影() {
        let nodes = all_nodes(40, 3);
        for budget in [600usize, 1500, 4000, 20000] {
            let mut collected = Vec::new();
            let mut offset = 0usize;
            let mut windows = 0usize;
            loop {
                let (window, bytes, next) = projection_window(&nodes, offset, budget).unwrap();
                assert!(bytes <= budget || window.len() == 1, "budget={budget}");
                collected.extend(window);
                windows += 1;
                match next {
                    Some(next) => offset = next,
                    None => break,
                }
                assert!(windows < 200, "budget={budget} 未收斂");
            }
            let full = serde_json::to_value(&nodes).unwrap();
            assert_eq!(
                serde_json::Value::Array(collected),
                full,
                "budget={budget} 串接結果與完整投影不等"
            );
        }
    }

    /// ADR-0025 §3 `H4`：同輸入同 offset 為決定性。
    #[test]
    fn adr0025_同offset產生相同窗格() {
        let nodes = all_nodes(30, 4);
        for offset in [0usize, 5, 17] {
            let first = projection_window(&nodes, offset, 2000).unwrap();
            let second = projection_window(&nodes, offset, 2000).unwrap();
            assert_eq!(first, second, "offset={offset}");
        }
    }

    #[test]
    fn adr0025_單一節點超過預算即fail_closed() {
        let nodes = all_nodes(3, 200);
        let error = projection_window(&nodes, 0, 128).unwrap_err();
        assert_eq!(error.code, "PROJECTION_NODE_EXCEEDS_WINDOW_BUDGET");
    }

    #[test]
    fn adr0025_窗格塞得下時不分頁() {
        let nodes = all_nodes(10, 2);
        let (window, _, next) = projection_window(&nodes, 0, 1024 * 1024).unwrap();
        assert_eq!(window.len(), 10);
        assert_eq!(next, None);
    }

    #[test]
    fn adr0025_offset超過總數回傳空窗格() {
        let nodes = all_nodes(5, 2);
        let (window, _, next) = projection_window(&nodes, 99, 1024 * 1024).unwrap();
        assert!(window.is_empty());
        assert_eq!(next, None);
    }

    /// ADR-0055 §5.2 `T1`／`T2b`：`repair_failure()` 的資源／控制臂。
    ///
    /// **`T1`（`CANCELLED`）在協定面無法端到端**：`cancellation_handle()` 在
    /// repo 內只有測試呼叫者，且引擎內的 `ResourceLimits::default()` 是硬編碼、
    /// 無注入點（ADR-0055 §2.3）。故本鍵是**直餵**——它證明「若該狀態發生則
    /// 分派正確」，**不證明該狀態會發生**。ADR-0055 §6 第 4 項登錄了
    /// 「接上取消來源 vs 註記為 library-only」這個未決問題。
    ///
    /// `T2b` 釘的是 §3.5.1 補申報的行為變更：**操作階段**的 `CANCELLED`／
    /// `DEADLINE_EXCEEDED` 現行走 `_` 臂並補一則為真的資源診斷，本 ADR 後歸零，
    /// 與 `validate`／`apply`／`project` 三面拉平。
    #[test]
    fn adr0055_repair面的資源與控制類回真碼且形狀與其他面一致() {
        let cancelled = repair_failure(&PackageError::code("CANCELLED"));
        assert_eq!(cancelled.code, ProtocolCode::ResourceCancelled.as_str());
        assert_eq!(cancelled.category, ErrorCategory::Resource);
        assert!(
            cancelled.retryable,
            "spec/07 §5.1 登錄的唯一 retryable: true——重試正是唯一有意義的動作"
        );
        assert!(
            cancelled.diagnostics.is_empty(),
            "ADR-0055 §3.5.1：與其他三面拉平，不附診斷"
        );

        let deadline = repair_failure(&PackageError::code("DEADLINE_EXCEEDED"));
        assert_eq!(
            deadline.code,
            ProtocolCode::ResourceDeadlineExceeded.as_str()
        );
        assert!(!deadline.retryable);
        assert!(deadline.diagnostics.is_empty());

        for code in ["XML_LIMIT_DEPTH", "LIMIT_ENTRY_COUNT_EXCEEDED"] {
            let failure = repair_failure(&PackageError::code(code));
            assert_eq!(
                failure.code,
                ProtocolCode::ResourceValidationLimit.as_str(),
                "{code} 的真碼"
            );
            assert_eq!(
                failure.diagnostics.len(),
                1,
                "ADR-0027：具體邊界經 cause 帶出，limit 群必須附診斷"
            );
            assert_eq!(failure.diagnostics[0].cause.as_deref(), Some(code));
        }
    }

    /// **ADR-0076 `A2` 的紅路徑**：以前綴為條件的收攏臂會吸收同前綴的新碼。
    ///
    /// 這條測試存在的理由是一次實測：起草方註冊了新碼卻沒加臂，
    /// 而收攏臂 `code.starts_with("REPAIR_")` **靜默吃掉它**。
    /// 註冊一個公開碼而不在此加臂，等於沒註冊。
    #[test]
    fn adr0076_具名編碼碼不得被前綴收攏臂吸收() {
        let failure = repair_failure(&PackageError::new(
            odf_core::Diagnostic::error("REPAIR_XML_PART_UNREADABLE")
                .detail("UTF-16LE (BOM)"),
        ));
        assert_eq!(
            failure.code,
            ProtocolCode::RepairXmlPartUnreadable.as_str(),
            "新碼被 `REPAIR_` 收攏臂吸收了——註冊而不加臂等於沒註冊"
        );
        // 反向控制：其餘 `REPAIR_*` 仍走收攏臂。
        let other = repair_failure(&PackageError::code("REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"));
        assert_eq!(other.code, ProtocolCode::RepairPreconditionUnsupported.as_str());
    }

    /// 同一個 `match` 的**排序防護**：`REPAIR_` 收攏臂在資源臂之前，
    /// 而 XML **格式**群仍須落到 `_` 臂的 `SOURCE_DOCUMENT_INVALID`。
    ///
    /// 若資源臂被誤放到收攏臂之前，或謂詞誤收了格式群，本測試即失敗。
    #[test]
    fn adr0055_repair面的收攏臂與格式群不受資源臂影響() {
        let repair = repair_failure(&PackageError::code("REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"));
        assert_eq!(
            repair.code,
            ProtocolCode::RepairPreconditionUnsupported.as_str()
        );

        let malformed = repair_failure(&PackageError::code("XML_MALFORMED"));
        assert_eq!(malformed.code, ProtocolCode::SourceDocumentInvalid.as_str());
        assert_eq!(
            malformed.diagnostics.len(),
            1,
            "`_` 臂的補診斷行為不得被本 ADR 動到"
        );
    }

    /// ADR-0055 §5.2 `T4`／`T6`：`validate` 的 `resourceLimit` 臂逐 cause 分派。
    ///
    /// `T6` 是**回歸鍵**——`DEADLINE_EXCEEDED` 這一格現行就是對的，不得改壞。
    /// `T4`（`CANCELLED`）在協定面無產生者，故為直餵。
    /// limit 群另有自然 fixture 的端到端鍵，見
    /// `tests/host/test_resource_control_passthrough.py`。
    #[test]
    fn adr0055_validate的資源臂逐cause分派而非一律deadline() {
        assert_eq!(
            validation_resource_code(Some("DEADLINE_EXCEEDED")).0,
            ProtocolCode::ResourceDeadlineExceeded,
            "T6 回歸鍵：這一格本來就是對的"
        );
        assert_eq!(
            validation_resource_code(Some("CANCELLED")).0,
            ProtocolCode::ResourceCancelled
        );
        for cause in [
            "LIMIT_ENTRY_COUNT_EXCEEDED",
            "LIMIT_COMPRESSION_RATIO_EXCEEDED",
            "XML_LIMIT_DEPTH",
            // ADR-0035 §2.5.1 的文法：核心碼、單一 `:`、再接定位。
            "XML_LIMIT_DEPTH:styles.xml",
        ] {
            assert_eq!(
                validation_resource_code(Some(cause)).0,
                ProtocolCode::ResourceValidationLimit,
                "{cause} 不是 deadline"
            );
        }
        // fallback：缺 cause 或無法分類，一律通用式（ADR-0055 §3.3）。
        for cause in [None, Some("SOMETHING_NEW"), Some("")] {
            assert_eq!(
                validation_resource_code(cause).0,
                ProtocolCode::ResourceValidationLimit
            );
        }
    }

    /// `T-0088-5`：`verified_renamed_projection` 的述詞——長度、順序、三欄逐項——
    /// 與「驗過即以同一值傳回」。回應側的紅案（隔離 fixture 上的 M1）住在
    /// `tests/host/test_repair_rename_pairs.py::IsolatingRenamePairsTests`；本測試釘的是
    /// 搬到最終回應值上的那個述詞本身，不得被弱化成只比長度或只比集合。
    #[test]
    fn t0088_5_verified_renamed_projection逐項驗最終回應值並原值傳回() {
        let renamed = vec![
            RenamedStyle {
                site: "styles.xml|{urn:oasis:names:tc:opendocument:xmlns:style:1.0}style|paragraph|10".to_owned(),
                old_name: "WW_ISOLATING".to_owned(),
                new_name: "ConvertedStyle1".to_owned(),
            },
            RenamedStyle {
                site: "styles.xml|{urn:oasis:names:tc:opendocument:xmlns:style:1.0}style|paragraph|11".to_owned(),
                old_name: "WW_A2".to_owned(),
                new_name: "Readable_20_WW_20_2".to_owned(),
            },
        ];
        let pair = |style: &RenamedStyle| {
            json!({"site": style.site, "oldName": style.old_name, "newName": style.new_name})
        };
        let faithful = json!({
            "kind": "repair",
            "mode": "commit",
            "operations": [{"status": "applied", "renamed": [pair(&renamed[0]), pair(&renamed[1])]}]
        });
        assert_eq!(
            verified_renamed_projection(faithful.clone(), &renamed).unwrap(),
            faithful,
            "驗過的值須原樣傳回——回傳值即回應"
        );

        // 丟一對（M1 的形狀）、重排、改任一欄、整個欄位缺席：每一種都以
        // TOOL_INTERNAL_FAILURE 拒。
        let mut dropped = faithful.clone();
        dropped["operations"][0]["renamed"]
            .as_array_mut()
            .unwrap()
            .retain(|item| item["oldName"].as_str() != Some("WW_ISOLATING"));
        let reordered = json!({
            "operations": [{"renamed": [pair(&renamed[1]), pair(&renamed[0])]}]
        });
        let mut site_changed = faithful.clone();
        site_changed["operations"][0]["renamed"][0]["site"] = json!("styles.xml|x|paragraph|10");
        let mut old_changed = faithful.clone();
        old_changed["operations"][0]["renamed"][0]["oldName"] = json!("WW_A1");
        let mut new_changed = faithful.clone();
        new_changed["operations"][0]["renamed"][1]["newName"] = json!("ConvertedStyle2");
        let absent = json!({"operations": [{"status": "applied"}]});
        for (label, mutated) in [
            ("dropped", dropped),
            ("reordered", reordered),
            ("site", site_changed),
            ("oldName", old_changed),
            ("newName", new_changed),
            ("absent", absent),
        ] {
            let failure = verified_renamed_projection(mutated, &renamed).expect_err(label);
            assert_eq!(failure.code, "TOOL_INTERNAL_FAILURE", "{label}");
        }
    }

    /// ADR-0090 prototype: the live `inspect` capabilities advertise exactly `OdfVersion::ALL`.
    #[test]
    #[allow(non_snake_case)] // 判準 4 之測試名由 ADR-0090 §4.4 以 grep 錨點指認
    fn adr0090_inspect廣告的odfVersions等於ALL() {
        let (root, source) = fixture_workspace("fixtures/corpus/CORPUS-ODT-MIN.odt");
        let request = simple_action_request("inspect", &sha256_hex(&source));
        let (exit, stdout) = run_protocol(&root, &repository_root(), &serde_json::to_vec(&request).unwrap());
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        let advertised: Vec<&str> = response["result"]["capabilities"]["odfVersions"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        let all: Vec<&str> = odf_core::ValidationOdfVersion::ALL.iter().map(|v| v.as_str()).collect();
        assert_eq!(advertised, all);
        fs::remove_dir_all(root).unwrap();
    }

    /// T-0090-2: the fourth hand-written acceptance point (`parse_odf_version`) accepts exactly
    /// `OdfVersion::ALL`; a member it does not map hits its `unreachable!` and aborts.
    #[test]
    #[allow(non_snake_case)] // 判準 4 之測試名由 ADR-0090 §4.4 以 grep 錨點指認
    fn adr0090_engine_parse_odf_version受理集合等於ALL() {
        for v in odf_core::ValidationOdfVersion::ALL {
            assert_eq!(parse_odf_version(Some(v.as_str())), Some(*v), "{}", v.as_str());
        }
        assert_eq!(parse_odf_version(None), None);
    }
}
