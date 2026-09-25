use super::sha256_hex;
use super::{
    ApplyMode, ApplyRequest, AssetInventory, CellRangeArguments, CellRangeTarget,
    CreateStyleArguments, CreateStylePreconditions, MAX_STDOUT_BYTES, PROTOCOL_VERSION,
    PresentationTextTarget, ProductionOperationPreconditions, PropertyEncoding, ProtocolCode,
    ProtocolFailure, ProtocolRequest, Provenance, READ_CONTRACT_INSPECT, READ_CONTRACT_PROJECT,
    READ_CONTRACT_TABLES, READ_CONTRACT_VALIDATE, ReanchorArguments, RepairRequest,
    ScalarOperationValue, StyleAssignmentArguments, StyleNamePreconditions, StyleOperationTarget,
    TextBlockTarget, TextOperationArguments, ToolInfo, canonical_sha256, parse_request,
    repair_request_document_family, serialize_error, verify_assets,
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
    RenamedStyle, RepairOperation, StyleFamily, TextTables, ValidationVerdict,
    diagnose_package_error, plan_repair_operation, project_source_document, project_source_tables,
    update_repair_operation_validated_detailed,
};
use odf_core::{
    StyleMutationReport, StyleOperation, StylePropertyAssignment, plan_style_operations_update,
    update_style_operations_validated,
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
            ProtocolFailure::new(ProtocolCode::ResourceCancelled, "Processing was cancelled")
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

/// Each action performs exactly one part-existence precondition check.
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

/// Whether this operation needs `styles.xml`.
///
/// **The criterion is actual read behaviour, not the registry's `part` field**: the
/// latter is documentation only, read by no code, and has already drifted from behaviour
/// (`create_paragraph_style` declares `styles.xml`, but `plan_style_operations_update()`
/// unconditionally reads both parts). Coverage of every production operation is pinned
/// by a test below.
fn operation_requires_styles(name: &str) -> bool {
    matches!(
        name,
        "set_style_properties"
            | "create_paragraph_style"
            | "reanchor_paragraph_style"
            | "set_page_layout_properties"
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
    // Fingerprint comparison always runs before structural validation, consistently
    // across every action. When inspection succeeds, its already-computed value is
    // reused (zero extra hashing); only on failure is the fingerprint recomputed
    // independently — that path is going to fail anyway, so the extra hash only happens
    // on the failing side.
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
    // `validate` does **not** return early on a structural failure — core's
    // `inspection_failure()` fallback still produces a complete verdict. The other four
    // actions do need a usable package to proceed, so they keep the original behaviour.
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
            &request.options,
            &limits,
            &control,
        ),
        ProtocolRequest::Tables(request) => tables_success(
            &workspace,
            &mut source.file,
            &source_path,
            inspection.as_ref().expect(INSPECTION_PRESENT),
            &request.options,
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
    Style(Vec<StyleOperation>),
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
    // The part precondition check must run **after** the validation gate, not before.
    // Running it first would flip a document that is both schema-invalid and missing a
    // part over to `SOURCE_PART_ABSENT` instead, changing which code a caller sees for
    // documents that fail both checks at once.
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
        PreparedMutations::Style(operations) => {
            let report = update_style_operations_validated(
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
// The loop's index is only read from inside the `protocol-test-operation`
// feature-gated block below; with that feature disabled (the default), the
// index looks unused to clippy even though it is not.
#[allow(clippy::unused_enumerate_index)]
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
    if !style_operations.is_empty() && (!representative.is_empty() || !cases.is_empty()) {
        // Style operations run in order over content.xml and styles.xml together; they
        // cannot share a request with operations that rewrite a part on their own.
        return Err(ProtocolFailure::new(
            ProtocolCode::OperationUnsupported,
            "Style operations cannot share a request with other operations",
        ));
    }
    let (mutations, operation_statuses) = if !style_operations.is_empty() {
        let reports = plan_style_operations_update(
            workspace,
            source_path,
            &style_operations,
            limits,
            control,
        )
        .map_err(|error| operation_failure(&error))?;
        let statuses = reports
            .iter()
            .zip(&normalized_operations)
            .enumerate()
            .map(|(index, (report, normalized))| {
                style_operation_status(index, report, normalized, "planned")
            })
            .collect();
        (PreparedMutations::Style(style_operations), statuses)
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
        "resourceProfile": "default-v1",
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

/// Parses a style operation request (returns `None` on a name mismatch, deferring to
/// later dispatch).
fn style_operation(
    operation: &super::OperationRequest,
) -> Result<Option<StyleOperation>, ProtocolFailure> {
    let preconditions = operation
        .preconditions
        .as_ref()
        .ok_or_else(ProtocolFailure::invalid_request);
    match (operation.name.as_str(), operation.operation_version) {
        ("set_style_properties", 8) => {
            let target: StyleOperationTarget = decode(&operation.target)?;
            let arguments: super::SetStylePropertiesArguments = decode(&operation.arguments)?;
            let precondition: StyleNamePreconditions = decode(preconditions?)?;
            if target.document_family != "text" {
                return Err(ProtocolFailure::invalid_request());
            }
            let assignments = arguments
                .style_properties
                .into_iter()
                .map(style_assignment)
                .collect();
            match target.anchor_type.as_str() {
                "paragraph-path" => Ok(Some(StyleOperation::SetNodeProperty {
                    paragraph_path: paragraph_path_anchor(&target.anchor)?,
                    expected_style_name: precondition.expected_style_name,
                    assignments,
                })),
                "style-name" => {
                    if precondition.expected_style_name != target.anchor {
                        return Err(ProtocolFailure::invalid_request());
                    }
                    Ok(Some(StyleOperation::SetStyleProperty {
                        style_name: target.anchor,
                        assignments,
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
        ("set_page_layout_properties", 1) => {
            let target: StyleOperationTarget = decode(&operation.target)?;
            let arguments: super::SetPageLayoutPropertiesArguments = decode(&operation.arguments)?;
            let precondition: super::PageLayoutPreconditions = decode(preconditions?)?;
            if target.document_family != "text" || target.anchor_type != "master-page-name" {
                return Err(ProtocolFailure::invalid_request());
            }
            Ok(Some(StyleOperation::SetPageLayoutProperty {
                master_page_name: target.anchor,
                expected_page_layout_name: precondition.expected_page_layout_name,
                assignments: arguments
                    .page_layout_properties
                    .into_iter()
                    .map(style_assignment)
                    .collect(),
            }))
        }
        _ => Ok(None),
    }
}

/// A style operation's status entry. For style operations the `current`/`replacement`
/// sha256 fields are defined as audit hashes over the matched target and mode (including
/// the copy-on-write name), not as a comparison of text content.
fn style_operation_status(
    index: usize,
    report: &StyleMutationReport,
    normalized: &Value,
    status: &str,
) -> Value {
    let replacement_token = match &report.cow_style_name {
        Some(name) => format!("{}:{name}", report.mode),
        None => report.mode.clone(),
    };
    json!({
        "index": index,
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
            // The read contract version stamp for this read-only kind. This is the
            // **third** `"kind": "validate"` emission site — an earlier fix only touched
            // the two inside `validate_success()`, leaving the `validateResult` sent on
            // this apply-rejection path without a required field, so the response did
            // not conform to this repo's own frozen response schema.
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
        // Three arms that used to duplicate `core_failure()` verbatim have been
        // consolidated into a shared classification. The public code, message, and
        // diagnostics are unchanged — this is a behavior-neutral deduplication.
        code if classify_resource_code(code).is_some() => {
            resource_failure(classify_resource_code(code).expect("guard checked"), error)
        }
        // Style operation diagnostic codes pass through unchanged.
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
    // Only the current version of each of the seven `apply`-side production operations is
    // accepted; every earlier version must be rejected as an unknown operation. Two-way
    // agreement between this table, `active_capabilities()`, and the registry's
    // `productionOperations` is pinned by a test below.
    matches!(
        (name, version),
        ("replace_text_block" | "set_cell_range_values", 3)
            | ("replace_text_frame_text", 4)
            | ("set_style_properties", 8)
            | ("create_paragraph_style" | "reanchor_paragraph_style", 3)
            | ("set_page_layout_properties", 1)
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
        "actions": ["inspect", "project", "validate", "apply", "repair", "tables"],
        "operations": active_capabilities(),
        "repairOperations": active_repair_capabilities(),
        "odfVersions": odf_core::ValidationOdfVersion::ALL.iter().map(|v| v.as_str()).collect::<Vec<_>>(),
        "validationProfiles": ["strict-odf", "extended-odf"],
        "resourceProfile": "default-v1",
        // Each of the three read-only kinds has its own read contract channel. Because
        // the version is carried as a schema `const`, bumping it necessarily changes the
        // response schema bytes, which rotates the bundle hash and forces the stamps in
        // `contract.json` to be refreshed. The version
        // number is welded onto an existing, machine-checkable signal.
        "readContracts": {
            "inspect": READ_CONTRACT_INSPECT,
            "project": READ_CONTRACT_PROJECT,
            "validate": READ_CONTRACT_VALIDATE,
            "tables": READ_CONTRACT_TABLES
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

/// The serialized byte budget for the `nodes` array within a single window.
///
/// The gap between this and [`MAX_STDOUT_BYTES`] (4 MiB) is left for the response
/// envelope (`source`/`provenance`/`stats`/`window`/`diagnostics`).
const PROJECTION_WINDOW_BUDGET_BYTES: usize = 3 * 1024 * 1024;

/// Applies `project`'s `addresses`, `propertyKeys` and `effectiveIndents` options. Nodes
/// stay in document order. An address that names no projected node fails closed, so a
/// caller cannot mistake a node it asked for but did not get for one the document lacks.
/// Omitted indents are dropped here, before the window is cut, so the byte budget pages
/// through the smaller nodes.
fn filter_projection(
    mut nodes: Vec<odf_core::ProjectionNode>,
    options: &super::ProjectOptions,
) -> Result<Vec<odf_core::ProjectionNode>, ProtocolFailure> {
    if let Some(addresses) = &options.addresses {
        let wanted: std::collections::BTreeSet<&str> =
            addresses.iter().map(String::as_str).collect();
        nodes.retain(|node| wanted.contains(node.address.as_str()));
        if nodes.len() != wanted.len() {
            return Err(ProtocolFailure::new(
                ProtocolCode::ProjectionAddressNotFound,
                "A requested projection address names no projected node",
            ));
        }
    }
    if let Some(keys) = &options.property_keys {
        let wanted: std::collections::BTreeSet<&str> = keys.iter().map(String::as_str).collect();
        for node in &mut nodes {
            node.computed_properties
                .retain(|property| wanted.contains(property.property_key.as_str()));
        }
    }
    if options.effective_indents == super::EffectiveIndentsMode::Omit {
        for node in &mut nodes {
            node.effective_indents = None;
        }
    }
    Ok(nodes)
}

/// Cuts a window out of the projection starting at `offset`, within the byte budget.
///
/// Returns (the window's nodes as JSON, the window's serialized byte count,
/// `nextOffset`). If a single node alone exceeds the budget, this fails closed rather
/// than truncating that node.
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
        // `+ 1` is a conservative estimate for the array separator.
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

/// The `repair` action's capability advertisement, listed separately from production
/// operations.
fn active_repair_capabilities() -> Vec<Value> {
    // Test operations never appear in capabilities, regardless of the build.
    vec![
        json!({ "name": "delete_unused_automatic_styles", "operationVersion": 16 }),
        json!({ "name": "converge_duplicate_automatic_styles", "operationVersion": 21 }),
        json!({ "name": "delete_duplicate_automatic_style_definitions", "operationVersion": 2 }),
        json!({ "name": "bind_document_settings", "operationVersion": 1 }),
        json!({ "name": "complete_layout_grid", "operationVersion": 1 }),
        json!({ "name": "disable_external_leading_under_word_grid_metrics", "operationVersion": 1 }),
        json!({ "name": "rename_converted_named_styles", "operationVersion": 4 }),
        // This operation was pulled from production after a defect was found in an
        // earlier version and later restored under a fixed version (see the version
        // history in `valid_repair_operation_request()`). Advertising a version the
        // protocol does not accept, or accepting a version that is not advertised, are
        // both treated as false statements; two-way agreement with the registry is
        // pinned by a test below.
        json!({ "name": "delete_unused_converted_named_styles", "operationVersion": 4 }),
    ]
}

/// A verdict **must carry its profile**.
///
/// With three profiles coexisting, `"verdict": "valid"` without saying which conformance
/// class it was judged against is an ambiguous word — and the `repair` contract requires
/// the verdict to be reported honestly.
fn repair_verdict_json(verdict: &ValidationVerdict, profile: ValidationProfile) -> Value {
    let profile = profile.as_str();
    match verdict {
        ValidationVerdict::Valid => json!({ "verdict": "valid", "profile": profile }),
        ValidationVerdict::Invalid { error_codes } => {
            json!({ "verdict": "invalid", "errorCodes": error_codes, "profile": profile })
        }
        // `undetermined` must carry a cause, so "never attempted" and "attempted but
        // could not finish" stay distinguishable.
        ValidationVerdict::Undetermined { cause } => {
            json!({ "verdict": "undetermined", "cause": cause.as_str(), "profile": profile })
        }
    }
}

/// Repair. Preconditions **do not include schema compliance**; it is gated on
/// preservation and metric-improvement checks instead, and the validation verdict is
/// reported honestly rather than used as a gate.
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
    let requested_family = repair_request_document_family(&request.operations[0])
        .ok_or_else(ProtocolFailure::invalid_request)?;
    let source_family = match inspection.package_media_type.as_str() {
        "application/vnd.oasis.opendocument.text" => Some("text"),
        "application/vnd.oasis.opendocument.presentation" => Some("presentation"),
        _ => None,
    };
    if source_family != Some(requested_family) {
        return Err(ProtocolFailure::new(
            ProtocolCode::OperationDocumentFamilyMismatch,
            "The operation does not support the source document family",
        ));
    }
    let odf_version = detect_content_odf_version(source, limits, control)
        .map_err(|error| core_failure(&error))?;
    let output_path = RequestPath::parse(&request.output).map_err(|_| {
        ProtocolFailure::new(
            ProtocolCode::PolicyPathRejected,
            "A request path was rejected by policy",
        )
    })?;
    let operation = parse_repair_operation(&request.operations[0])?;

    // plan: a dry run that includes the preservation check, without creating staging.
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

    // Repair's canonical plan includes `kind`; apply's does not.
    let plan = json!({
        "kind": "repair",
        "protocolVersion": PROTOCOL_VERSION,
        "sourceSha256": inspection.source_sha256,
        "output": output_path.as_str(),
        "odfVersion": odf_version,
        "validationProfile": request.options.validation_profile,
        "resourceProfile": "default-v1",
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
                // `plan` deliberately does not obtain a verdict, so the cause is spelled
                // out explicitly. Even "not attempted" must still say which conformance
                // class was not attempted, since the verdict must carry a profile.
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

    // Commit uses the detailed variant, which returns the rename pairs from the run that
    // actually produced the artifact. The `plan` run's result (from
    // `plan_repair_operation` above) never enters the response, so on the commit-only
    // path "that run" refers to exactly one execution, unambiguously.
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
    // **Order follows the engine's output**: `RepairExecution.renamed` is a `Vec` and the
    // contract is sequence equality, so this must not be sorted or deduplicated. An
    // operation that never renames anything always produces an empty sequence, so `[]`
    // here is a fact, not a placeholder.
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
            "mediaType": inspection.package_media_type
        }
    });
    if let Some(codes) = report.new_error_codes {
        result["newErrorCodes"] = json!(codes);
    }

    // The postcondition below applies to the **final response value**, and verification
    // and emission are the same expression: `verified_renamed_projection` takes `result`
    // by value, returns that same value once verified, and the return value becomes
    // `ExecutionSuccess.result` directly — there is no statement between verification and
    // emission where `renamed` could be rewritten. An earlier version instead verified
    // `applied["renamed"]` before `applied` was moved into the mutable `result`; a single
    // stray `retain` call placed between there and the final `Ok(ExecutionSuccess { ... })`
    // could then silently drop it while the whole workspace and host suite stayed green.
    Ok(ExecutionSuccess {
        source: source_summary(source_path.as_str(), inspection, &odf_version),
        result: verified_renamed_projection(result, &renamed)?,
        diagnostics: Vec::new(),
    })
}

/// The commit response's `operations[0].renamed` must equal the engine's `renamed`
/// output item for item (sequence equality: length, order, and the `site`/`oldName`/
/// `newName` fields).
///
/// **Takes the value in, returns that same value.** The caller places the return value
/// directly into `ExecutionSuccess.result`, so "the thing verified" and "the thing
/// emitted" are the same value, not two snapshots of what was once the same value.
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

/// A repair operation's `target.styleFamily`. The fence is set by `projection.rs`'s
/// `NODE_SPECS`, with the schema layer additionally blocking every other value using an
/// enum. **Projection coverage is a necessary but not sufficient condition for this
/// fence** — a family being in that table does not mean it is repairable; widening the
/// fence still requires its own operation-specific decision.
///
/// `target.styleFamily` is resolved **per operation**. The three automatic-style
/// operations share the `StyleFamily` type but keep separate fences: convergence and
/// unused-style deletion accept six families, while duplicate-definition deletion is
/// limited to the four table families. Changing one table does not move the others.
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

/// The accepted set for `delete_unused_automatic_styles`.
const DELETE_STYLE_FAMILIES: &[(&str, StyleFamily)] = &[
    ("paragraph", StyleFamily::Paragraph),
    ("text", StyleFamily::Text),
    ("table-cell", StyleFamily::TableCell),
    ("table-row", StyleFamily::TableRow),
    ("table-column", StyleFamily::TableColumn),
    ("table", StyleFamily::Table),
];

/// The accepted set for `converge_duplicate_automatic_styles`.
const CONVERGE_STYLE_FAMILIES: &[(&str, StyleFamily)] = &[
    ("paragraph", StyleFamily::Paragraph),
    ("text", StyleFamily::Text),
    ("table-cell", StyleFamily::TableCell),
    ("table-row", StyleFamily::TableRow),
    ("table-column", StyleFamily::TableColumn),
    ("table", StyleFamily::Table),
];

/// The measured fence for duplicate-definition deletion. Supporting a
/// family requires evidence that its duplicate-name refusal occurs there;
/// projection coverage alone is not enough to widen this list.
///
/// `table-column` and `table` meet that bar: in real documents, generators
/// write the same automatic column style name, and the same automatic table
/// style name, more than once, and convergence refuses those documents while
/// the name stays doubly defined. A family convergence accepts without that
/// evidence stays outside this list.
const DEDUP_STYLE_FAMILIES: &[(&str, StyleFamily)] = &[
    ("table-cell", StyleFamily::TableCell),
    ("table-row", StyleFamily::TableRow),
    ("table-column", StyleFamily::TableColumn),
    ("table", StyleFamily::Table),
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
        // This operation's fence is determined by **fingerprint**, not by
        // `style:family`, so it never reads `target.styleFamily`; the request schema has
        // no such field for it either.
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
        Some("delete_duplicate_automatic_style_definitions") => {
            Ok(RepairOperation::DeleteDuplicateAutomaticStyleDefinitions {
                style_family: repair_style_family(value, DEDUP_STYLE_FAMILIES)?,
            })
        }
        Some("bind_document_settings") => Ok(RepairOperation::BindDocumentSettings),
        Some("complete_layout_grid") => Ok(RepairOperation::CompleteLayoutGrid),
        Some("disable_external_leading_under_word_grid_metrics") => {
            Ok(RepairOperation::DisableExternalLeadingUnderWordGridMetrics)
        }
        _ => Err(ProtocolFailure::invalid_request()),
    }
}

/// A preservation or metric-improvement gate failure is an operation failure.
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
        // This arm **must not carry any validation diagnostic**. A convergence
        // termination signal is not an anomaly, and `before=0` means there was no
        // pathology to begin with, not a failure — nothing here is nonconforming, so
        // there is no diagnostic that could be true.
        "REPAIR_METRIC_NOT_IMPROVED" => ProtocolFailure::new(
            ProtocolCode::RepairMetricNotImproved,
            "The declared repair metric did not improve",
        ),
        // A document-family mismatch already has a real code on the `apply` side; this
        // reuses that code rather than minting a new one, and deliberately carries **no**
        // diagnostic — the public code alone already states the fact, and `cause` would
        // just be the condensed form of the same sentence. **This arm must come before
        // the `REPAIR_*` catch-all arm below**, or it would be swallowed by it.
        "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED" => ProtocolFailure::new(
            ProtocolCode::OperationDocumentFamilyMismatch,
            "The operation does not support the source document family",
        ),
        // The catch-all arm below **must not carry a validation diagnostic** either.
        //
        // An earlier design used `cause` to carry the underlying code so a failure would
        // not go unlocated, but that borrowed the diagnostic's shape without its truth
        // precondition: `ODF_PACKAGE_INVALID`/`package` is **false** for this arm —
        // reaching the operation stage at all proves the package gate already passed (it
        // fails closed and runs first), so emitting that diagnostic would contradict
        // repair's own gate ordering. "Which construct" is instead carried by the
        // per-cause static messages below (the spec does not promise a one-to-one
        // code-to-message mapping). **This arm must come before the catch-all below.**
        //
        // A new public code was once registered without a matching arm added here, and
        // because the catch-all arm's condition is `code.starts_with("REPAIR_")` — and
        // the new code happened to start with `REPAIR_` too — it was silently absorbed by
        // that very catch-all, so the protocol kept reporting
        // `REPAIR_PRECONDITION_UNSUPPORTED` instead of the new code. The documented
        // behaviour and the actual behaviour diverged as a result.
        //
        // **Lesson**: a prefix-conditioned catch-all arm silently swallows every new code
        // sharing that prefix from then on. Adding a new `REPAIR_*` public code **must**
        // come with a matching arm here, or the registration accomplishes nothing.
        "REPAIR_XML_PART_UNREADABLE" => {
            let mut failure = ProtocolFailure::new(
                ProtocolCode::RepairXmlPartUnreadable,
                "The source declares an XML part this tool cannot read",
            );
            failure.diagnostics = vec![diagnose_package_error(error)];
            failure
        }
        "REPAIR_PRECONDITION_UNSUPPORTED"
            if error.diagnostic().part.as_deref() == Some("settings.xml") =>
        {
            ProtocolFailure::new(
                ProtocolCode::RepairPreconditionUnsupported,
                "The repair requires the package part settings.xml",
            )
        }
        code if code.starts_with("REPAIR_") => ProtocolFailure::new(
            ProtocolCode::RepairPreconditionUnsupported,
            repair_precondition_message(code, error.diagnostic().detail.as_deref()),
        ),
        // Resource/control conditions take the shape produced by `core_failure()` and
        // are **not** subject to the `_` arm's rule below of adding a diagnostic when
        // there are none.
        //
        // Attaching a resource diagnostic to a cancellation would not be false — the
        // spec's definition of that diagnostic explicitly covers both cancellation and
        // deadline — but `validate`/`apply`/`project` never attach one for this
        // condition, so `repair` alone attaching one would give the same condition a
        // differently shaped envelope depending on the action.
        //
        // This arm also intercepts resource failures during the **operation phase**
        // (which previously went through the `_` arm below and got a diagnostic added,
        // taking their diagnostic count from 1 to 0) — a path with a real incident behind
        // it, where a commit used to time out on the order of 346 seconds.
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

/// The **unique** mapping from resource/control conditions to public codes.
///
/// `Limit` carries one diagnostic with a concrete-boundary `cause`; `Cancelled` and
/// `DeadlineExceeded` carry **none** — the public code alone already states the fact,
/// and neither is a statement about document content.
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
            // The public code stays frozen; the concrete boundary is carried through the
            // diagnostic's cause instead.
            let mut failure = ProtocolFailure::new(
                ProtocolCode::ResourceValidationLimit,
                "Processing stopped at a fixed resource boundary",
            );
            failure.diagnostics = vec![diagnose_package_error(error)];
            failure
        }
    }
}

/// Read-only projection. Builds no staging and writes no part.
/// Returns a byte-budgeted window of the filtered nodes, starting at `offset`.
#[allow(clippy::too_many_arguments)]
fn project_success(
    workspace: &Workspace,
    source: &mut std::fs::File,
    source_path: &RequestPath,
    inspection: &InspectReport,
    options: &super::ProjectOptions,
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

    let nodes = filter_projection(projection.nodes, options)?;
    let (window, projection_bytes, next_offset) =
        projection_window(&nodes, options.offset, PROJECTION_WINDOW_BUDGET_BYTES)?;

    // `projectionBytes` is the serialized byte count of **this window's** nodes array;
    // `stats.nodeCount` remains the document's total node count.
    let mut stats =
        serde_json::to_value(&projection.stats).map_err(|_| internal_serialize_failure())?;
    stats["projectionBytes"] = json!(projection_bytes);

    // Filtering and the byte-budgeted cut operate on the inline shape. Encoding
    // therefore cannot move the window boundary or alter its reported byte count.
    let returned_node_count = window.len();
    let (nodes, property_table) = match options.property_encoding {
        PropertyEncoding::Inline => (window, None),
        PropertyEncoding::Table => {
            let (nodes, table) = encode_property_table(window)?;
            (nodes, Some(table))
        }
    };

    let mut result = json!({
        "kind": "project",
        "readContractVersion": READ_CONTRACT_PROJECT,
        "documentFamily": projection.document_family,
        "window": {
            "offset": options.offset,
            "returnedNodeCount": returned_node_count,
            "nextOffset": next_offset
        },
        "nodes": nodes,
        "stats": stats
    });
    if let Some(table) = property_table {
        result["propertyTable"] = Value::Array(table);
    }
    Ok(ExecutionSuccess {
        source: source_summary(source_path.as_str(), inspection, &odf_version),
        result,
        diagnostics: Vec::new(),
    })
}

/// Read-only table grids. Builds no staging and writes no part.
///
/// Every table is structurally validated first, so a conflict anywhere in the document
/// fails the request; only the tables inside the returned window are materialized.
#[allow(clippy::too_many_arguments)]
fn tables_success(
    workspace: &Workspace,
    source: &mut std::fs::File,
    source_path: &RequestPath,
    inspection: &InspectReport,
    options: &super::TablesOptions,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ExecutionSuccess, ProtocolFailure> {
    require_source_parts(
        inspection,
        SourcePartRequirement::All(PROJECT_AND_REPAIR_PARTS),
    )?;
    let odf_version = detect_content_odf_version(source, limits, control)
        .map_err(|error| core_failure(&error))?;
    let tables = project_source_tables(workspace, source_path, limits, control)
        .map_err(|error| tables_failure(&error))?;
    let selected = select_tables(&tables, options)?;
    let (window, next_offset) = tables_window(
        &tables,
        &selected,
        options.offset,
        PROJECTION_WINDOW_BUDGET_BYTES,
        control,
    )?;
    let mut window_summary = json!({
        "offset": options.offset,
        "returnedTableCount": window.len()
    });
    if let Some(next_offset) = next_offset {
        window_summary["nextOffset"] = json!(next_offset);
    }
    let result = json!({
        "kind": "tables",
        "readContractVersion": READ_CONTRACT_TABLES,
        "window": window_summary,
        "tables": window,
        "stats": { "tableCount": tables.len() }
    });
    Ok(ExecutionSuccess {
        source: source_summary(source_path.as_str(), inspection, &odf_version),
        result,
        diagnostics: Vec::new(),
    })
}

/// Indices of the tables `tables` returns, in document order. An address that names no
/// table fails closed, as `project`'s address filter does.
fn select_tables(
    tables: &TextTables,
    options: &super::TablesOptions,
) -> Result<Vec<usize>, ProtocolFailure> {
    let Some(addresses) = &options.addresses else {
        return Ok((0..tables.len()).collect());
    };
    let wanted: std::collections::BTreeSet<&str> = addresses.iter().map(String::as_str).collect();
    let selected: Vec<usize> = tables
        .addresses()
        .enumerate()
        .filter(|(_, address)| wanted.contains(address))
        .map(|(index, _)| index)
        .collect();
    if selected.len() != wanted.len() {
        return Err(ProtocolFailure::new(
            ProtocolCode::ProjectionAddressNotFound,
            "A requested table address names no table",
        ));
    }
    Ok(selected)
}

/// Cuts a window of whole tables out of `selected`, starting at `offset`, within the
/// byte budget. Returns the window's tables as JSON and `nextOffset`. A table whose
/// serialized grid alone exceeds the budget fails closed rather than being split.
fn tables_window(
    tables: &TextTables,
    selected: &[usize],
    offset: usize,
    budget: usize,
    control: &ExecutionControl,
) -> Result<(Vec<Value>, Option<usize>), ProtocolFailure> {
    let mut window = Vec::new();
    let mut used = 0usize;
    let mut index = offset;
    while index < selected.len() {
        let grid = tables
            .grid(selected[index], budget, control)
            .map_err(|error| tables_failure(&error))?;
        let encoded = serde_json::to_value(&grid).map_err(|_| internal_serialize_failure())?;
        let size = serde_json::to_vec(&encoded)
            .map_err(|_| internal_serialize_failure())?
            .len();
        if size > budget {
            return Err(window_budget_failure(&grid.address));
        }
        // `+ 1` is a conservative estimate for the array separator.
        if !window.is_empty() && used + size + 1 > budget {
            break;
        }
        used += size + 1;
        window.push(encoded);
        index += 1;
    }
    Ok((window, (index < selected.len()).then_some(index)))
}

fn window_budget_failure(address: &str) -> ProtocolFailure {
    ProtocolFailure::new(
        ProtocolCode::TableGridExceedsLimit,
        "A single table exceeds the window byte budget",
    )
    .with_message(format!(
        "Table {address} alone exceeds the window byte budget"
    ))
}

/// Maps the table reader's own two codes; every other core failure keeps the shared
/// mapping, so a document the reader cannot open fails exactly as it does for `project`.
///
/// Both codes carry a locator in the diagnostic's `detail`: `<kind>:<address>:<row>:<col>`
/// for a conflict and `<limit>:<address>` for a limit. Neither holds document content.
fn tables_failure(error: &PackageError) -> ProtocolFailure {
    let diagnostic = error.diagnostic();
    let detail = diagnostic.detail.as_deref().unwrap_or_default();
    match diagnostic.code.as_str() {
        "TABLE_GRID_CONFLICT" => {
            let failure = ProtocolFailure::new(
                ProtocolCode::TableGridConflict,
                "A table's cells cannot be laid out as one grid",
            );
            match detail.split(':').collect::<Vec<_>>()[..] {
                [kind, address, row, col] => failure.with_message(format!(
                    "Table {address} has a grid conflict ({kind}) at row {row}, column {col}"
                )),
                _ => failure,
            }
        }
        "TABLE_GRID_EXCEEDS_LIMIT" => {
            let failure = ProtocolFailure::new(
                ProtocolCode::TableGridExceedsLimit,
                "A table exceeds a fixed size limit",
            );
            let limit = odf_core::MAX_TABLE_GRID_POSITIONS;
            match detail.split_once(':') {
                Some(("grid-positions", address)) => failure.with_message(format!(
                    "Table {address} has more than {limit} grid positions"
                )),
                Some(("declared-columns", address)) => failure.with_message(format!(
                    "Table {address} declares more than {limit} columns"
                )),
                Some(("window-budget", address)) => window_budget_failure(address),
                _ => failure,
            }
        }
        _ => core_failure(error),
    }
}

/// Replace each node's inline property objects with window-local table ids.
/// Entries are assigned when first encountered, while every original
/// occurrence remains represented in the node's id sequence.
fn encode_property_table(window: Vec<Value>) -> Result<(Vec<Value>, Vec<Value>), ProtocolFailure> {
    let mut table = Vec::new();
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    let mut nodes = Vec::with_capacity(window.len());
    for node in window {
        let Value::Object(mut fields) = node else {
            return Err(internal_serialize_failure());
        };
        let Some(Value::Array(properties)) = fields.remove("computedProperties") else {
            return Err(internal_serialize_failure());
        };
        let mut ids = Vec::with_capacity(properties.len());
        for property in properties {
            let key = serde_json::to_string(&property).map_err(|_| internal_serialize_failure())?;
            let id = if let Some(id) = seen.get(&key) {
                *id
            } else {
                let id = table.len();
                seen.insert(key, id);
                table.push(property);
                id
            };
            ids.push(Value::from(id));
        }
        fields.insert("propertyIds".to_owned(), Value::Array(ids));
        nodes.push(Value::Object(fields));
    }
    Ok((nodes, table))
}

fn internal_serialize_failure() -> ProtocolFailure {
    ProtocolFailure::new(
        ProtocolCode::ToolSerializeFailure,
        "The tool could not serialize its result",
    )
}

#[allow(clippy::too_many_arguments)]
/// `validate`'s `resourceLimit` arm dispatches **per cause**.
///
/// Pulled out into its own function so it can be **fed directly by a test** — the
/// protocol side has no producer of cancellation (`cancellation_handle()` is only ever
/// called by tests in this repo) and no injection point for limits
/// (`ResourceLimits::default()` is hard-coded inside the engine), so the `CANCELLED` cell
/// cannot be reached end to end.
///
/// The input is `diagnostics[0].cause`: per the grammar, the core code is cut out at the
/// **first** `:` and then classified.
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
        // `Limit` and an **unclassifiable or missing `cause`** share the same generic
        // public code: `RESOURCE_VALIDATION_LIMIT` deliberately does not distinguish
        // layers for "a fixed resource boundary was hit", so it serves as both the true
        // code for the limit group and the fallback for this arm.
        Some(ResourceCondition::Limit) | None => (
            ProtocolCode::ResourceValidationLimit,
            "Validation stopped at a fixed resource boundary",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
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
            // Dispatches **per cause** rather than always emitting
            // `RESOURCE_DEADLINE_EXCEEDED`.
            //
            // The `resourceLimit` diagnostic covers four categories (decompressed size,
            // compression ratio, deadline, and cancellation); the three non-deadline
            // categories used to be minted as the wrong code here. Once `validate`'s
            // package-layer failure was routed all the way through `validate_package()`,
            // that wrong code became **naturally reachable** — real documents with too
            // many entries, oversized content, or deeply nested parts all hit it.
            //
            // Reading `cause` is not string sniffing: its grammar is registered as "core
            // code, a single `:`, then a locator", and it is explicitly documented as the
            // field that carries the concrete boundary. There is an in-repo precedent
            // too: `verdict_of()` already dispatches on `cause == "DEADLINE_EXCEEDED"`.
            //
            // **Single-diagnostic assumption**: every current `tool_failure` response is
            // a one-element diagnostic vector, so only the first is read. If a
            // multi-diagnostic `resourceLimit` case appears later, this dispatch needs
            // re-evaluating.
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
        // Invariant: an inspection failure makes `inspection_failure()` produce
        // `valid=false`, which takes the invalid arm above (whose error envelope has no
        // `source` field). So `inspection` here is necessarily `Some`; a test below pins
        // this down.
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
        "diagnosticCount": report.diagnostics.len(),
        // Always present. Zero under a non-extended profile — omitting it would make
        // "does not exist" and "filtered zero" indistinguishable to a consumer that does
        // not know which profile was used.
        "filteredForeign": report.filtered_foreign,
        // Already sorted by part on the validation-producing side; this just projects it.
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

/// The per-cause static message table for `REPAIR_PRECONDITION_UNSUPPORTED`.
///
/// **A total function over the catch-all arm's reachable set** — all 14 reachable core
/// codes (10 of which have zero observed occurrences in the corpus) have their own case;
/// anything not listed falls through to the fallback.
///
/// Wording rule: every message must be **true by construction of the triggering
/// condition**, not merely true of a "typical input" — `repair` does not require the
/// source to be schema-compliant, so a dangling `style:map`, a `style:style` outside
/// `office:automatic-styles`, and a coincidental hit from the conservative token scan are
/// all reachable inputs.
fn repair_precondition_message(code: &str, detail: Option<&str>) -> &'static str {
    match code {
        // Group one: the source's construction makes the operation's precondition fail.
        // The public code is true of them verbatim.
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
        // This one is true by construction of its triggering condition too — it only
        // fires when a target family has multiple definitions under one name **and**
        // that name is the one this rewrite pair targets, so the message holds for every
        // input that triggers it.
        "REPAIR_DUPLICATE_STYLE_DEFINITION" => {
            "The source declares the same automatic style name more than once in the target style family"
        }
        "REPAIR_DIVERGENT_DUPLICATE_STYLE_DEFINITION" => {
            "The source declares the same automatic style name more than once in the target style family with definitions that differ"
        }
        "REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW" => {
            "The source defines a duplicated automatic style name outside the container the repair inspects"
        }
        // Group two: the **source-side** projection cannot establish a verification
        // basis. A nested projection code picks the message. The output-side counterpart
        // does not appear in this table and falls through to the fallback along with
        // group three — an output-side failure is a defect, not a source characteristic.
        "REPAIR_POSTCONDITION_PROJECTION_FAILED" => {
            repair_source_projection_message(detail.unwrap_or_default())
        }
        // Group three (seven postcondition codes, all with zero observed occurrences),
        // the output-side projection failure, and the test-build-only
        // `REPAIR_SABOTAGE_PART_UNSUPPORTED`: all fall through to the fallback.
        //
        // Group three gets no dedicated message: unlike the groups above, their
        // underlying `error.code` is not proven true by construction, so a message
        // claiming "the engine produced a nonconforming result" would risk contradicting
        // the code; and since "triggering this means the engine is defective" has not
        // been exhaustively proven code by code, the generic fallback sentence is the
        // only option guaranteed to be true.
        _ => "The repair operation refused the source or its own output",
    }
}

/// The nested message table for the source-side projection-failure case above.
/// **Maintained together with `projection_source_unsupported_message()`** — two tables
/// over the same set of projection codes.
///
/// The nested code alphabet is **not closed**, but it no longer includes control/resource
/// codes: `remap_projection_failure()` passes `CANCELLED`/`DEADLINE_EXCEEDED`/
/// `XML_LIMIT_*` through unchanged, and `repair_failure()` picks those up in a dedicated
/// arm with their own true `RESOURCE_*` codes. What is left for this table to catch is
/// the remaining `XML_*` **format** group (caught by, and true of, the fallback) and
/// unknown `PROJECTION_*` codes.
fn repair_source_projection_message(detail: &str) -> &'static str {
    let code = detail
        .split_once(':')
        .map_or(detail, |(code, _locator)| code);
    match code {
        // The family precondition and the projection use the same predicate, and the
        // precondition runs strictly earlier, so this arm is **unreachable** from any
        // input; it is kept only to make the function total. If the two predicates ever
        // diverge, this arm becomes reachable again.
        "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED" => {
            "The repair cannot build a verification basis for this source document family"
        }
        "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE" => {
            "The source uses a table default cell style the repair cannot verify"
        }
        "PROJECTION_AMBIGUOUS_CARRIED_ROW_DEFAULT" => {
            "The source has an unstyled cell after a carried row default the repair cannot verify"
        }
        "PROJECTION_UNSUPPORTED_DRAWING_PAGE_TEXT_STYLE" => {
            "The source has drawing-page text or paragraph properties the repair cannot verify"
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
        "PROJECTION_AMBIGUOUS_CARRIED_ROW_DEFAULT" => {
            "The projection does not support an unstyled cell after a carried row default"
        }
        "PROJECTION_UNSUPPORTED_DRAWING_PAGE_TEXT_STYLE" => {
            "The projection does not support drawing-page text or paragraph properties"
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

/// Every action other than `validate` returns early on an inspection failure; `validate`'s
/// success arm is protected by the invariant that a valid document implies a successful
/// inspection. Both facts make this `expect` unreachable.
const INSPECTION_PRESENT: &str = "non-validate actions return early on inspection failure; a valid document implies a successful inspection";

fn core_failure(error: &PackageError) -> ProtocolFailure {
    let code = error.diagnostic().code.as_str();
    // Resource/control classification is consolidated into odf-core's single
    // classifier.
    if let Some(condition) = classify_resource_code(code) {
        return resource_failure(condition, error);
    }
    if code.starts_with("PROJECTION_") {
        // This used to rely on the diagnostic's `cause` to distinguish "an unsupported
        // source characteristic" from "the engine is broken". The distinction is now
        // fully captured by dedicated public codes, and no existing validation
        // diagnostic has an assignment that is true across every field, so this arm no
        // longer constructs a diagnostic.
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

/// The accepted set is derived from `OdfVersion::ALL`; request parsing
/// (`validate_odf_version`) already blocks every other value using the same set, so the
/// `unreachable!` below is that check's dual.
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
    let mut operations = vec![
        json!({"name": "replace_text_block", "operationVersion": 3}),
        json!({"name": "set_cell_range_values", "operationVersion": 3}),
        json!({"name": "replace_text_frame_text", "operationVersion": 4}),
        json!({"name": "set_style_properties", "operationVersion": 8}),
        json!({"name": "create_paragraph_style", "operationVersion": 3}),
        json!({"name": "reanchor_paragraph_style", "operationVersion": 3}),
        json!({"name": "set_page_layout_properties", "operationVersion": 1}),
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
    /// `repair_style_family` resolves per operation. Convergence and unused-style
    /// deletion have the six-family fence; definition deduplication has its measured
    /// four-family fence. The tables are written and tested separately.
    #[test]
    fn automatic_style_repairs_keep_their_operation_specific_family_fences() {
        use super::{
            CONVERGE_STYLE_FAMILIES, DEDUP_STYLE_FAMILIES, DELETE_STYLE_FAMILIES,
            parse_repair_operation,
        };
        use serde_json::json;
        let names: Vec<&str> = DELETE_STYLE_FAMILIES
            .iter()
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(
            names,
            [
                "paragraph",
                "text",
                "table-cell",
                "table-row",
                "table-column",
                "table"
            ],
            "delete accepts exactly these six"
        );
        let delete = json!({"name": "delete_unused_automatic_styles", "target": {"styleFamily": "table-cell"}});
        assert!(
            parse_repair_operation(&delete).is_ok(),
            "delete × table-cell is accepted by the parser"
        );
        let row = json!({"name": "delete_unused_automatic_styles", "target": {"styleFamily": "table-row"}});
        assert!(parse_repair_operation(&row).is_ok());
        let graphic =
            json!({"name": "delete_unused_automatic_styles", "target": {"styleFamily": "graphic"}});
        assert!(
            parse_repair_operation(&graphic).is_err(),
            "graphic stays outside the fence"
        );
        let converge_names: Vec<&str> = CONVERGE_STYLE_FAMILIES
            .iter()
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(
            converge_names,
            [
                "paragraph",
                "text",
                "table-cell",
                "table-row",
                "table-column",
                "table"
            ],
            "converge accepts exactly these six"
        );
        let converge = json!({"name": "converge_duplicate_automatic_styles", "target": {"styleFamily": "table-cell"}});
        assert_eq!(
            parse_repair_operation(&converge).is_ok(),
            CONVERGE_STYLE_FAMILIES
                .iter()
                .any(|(name, _)| *name == "table-cell")
        );
        let converge_row = json!({"name": "converge_duplicate_automatic_styles", "target": {"styleFamily": "table-row"}});
        assert!(parse_repair_operation(&converge_row).is_ok());

        let dedup_names: Vec<&str> = DEDUP_STYLE_FAMILIES.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            dedup_names,
            ["table-cell", "table-row", "table-column", "table"],
            "definition deduplication accepts exactly the four table families"
        );
        for (family, style_family) in [
            ("table-cell", StyleFamily::TableCell),
            ("table-row", StyleFamily::TableRow),
            ("table-column", StyleFamily::TableColumn),
            ("table", StyleFamily::Table),
        ] {
            let request = json!({"name": "delete_duplicate_automatic_style_definitions", "target": {"styleFamily": family}});
            assert_eq!(
                parse_repair_operation(&request).unwrap(),
                RepairOperation::DeleteDuplicateAutomaticStyleDefinitions { style_family },
                "definition deduplication × {family} must resolve to the {family} family"
            );
        }
        for family in ["paragraph", "text", "graphic"] {
            let request = json!({"name": "delete_duplicate_automatic_style_definitions", "target": {"styleFamily": family}});
            assert!(
                parse_repair_operation(&request).is_err(),
                "definition deduplication must still refuse {family}"
            );
        }
    }

    /// `table-column` and `table` each resolve to their own variant in convergence and
    /// unused-style deletion, and `graphic` stays refused by both.
    #[test]
    fn table_column_and_table_join_both_automatic_style_fences_and_graphic_stays_out() {
        use super::parse_repair_operation;
        use serde_json::json;
        for name in [
            "delete_unused_automatic_styles",
            "converge_duplicate_automatic_styles",
        ] {
            for (family, style_family) in [
                ("table-column", StyleFamily::TableColumn),
                ("table", StyleFamily::Table),
            ] {
                let expected = if name == "delete_unused_automatic_styles" {
                    RepairOperation::DeleteUnusedAutomaticStyles { style_family }
                } else {
                    RepairOperation::ConvergeDuplicateAutomaticStyles { style_family }
                };
                let request = json!({"name": name, "target": {"styleFamily": family}});
                assert_eq!(
                    parse_repair_operation(&request).unwrap(),
                    expected,
                    "{name} × {family} must resolve to the {family} family"
                );
            }
            let graphic = json!({"name": name, "target": {"styleFamily": "graphic"}});
            assert!(
                parse_repair_operation(&graphic).is_err(),
                "{name} must still refuse the graphic family"
            );
        }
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
        let bytes = include_bytes!("../../../../fixtures/validation/corpus/VALIDATION-ODT-1.4.odt");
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
        let bytes = include_bytes!("../../../../fixtures/preservation/PRESERVATION-ODT.odt");
        fs::write(path.join("PRESERVATION-ODT.odt"), bytes).unwrap();
        path
    }

    fn request(action: &str, sha256: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "protocolVersion": 1,
            "requestId": "stdio",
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
    fn protocol_stdio_inspect_and_validate_emit_a_single_json_line() {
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
    fn protocol_error_hash_mismatch_and_malformed_have_fixed_context() {
        let root = workspace();
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &request("inspect", &"0".repeat(64)),
        );
        assert_eq!(exit, 3);
        let value: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["requestId"], "stdio");
        assert_eq!(value["error"]["code"], "SOURCE_HASH_MISMATCH");

        let (exit, stdout) = run_protocol(&root, &repository_root(), b"{bad");
        assert_eq!(exit, 2);
        let value: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["requestId"], "unknown");
        assert_eq!(value["action"], Value::Null);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn protocol_capabilities_reflect_only_registered_build_items() {
        let operations = active_capabilities();
        #[cfg(feature = "protocol-test-operation")]
        assert_eq!(operations.len(), 8);
        #[cfg(not(feature = "protocol-test-operation"))]
        assert_eq!(operations.len(), 7);
        for name in [
            "replace_text_block",
            "set_cell_range_values",
            "replace_text_frame_text",
            "set_style_properties",
            "create_paragraph_style",
            "reanchor_paragraph_style",
            "set_page_layout_properties",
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
                .join("fixtures/operations/corpus")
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
            "odf-rs-protocol-fixture-{}-{}",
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
            "requestId": format!("protocol-action-{action}"),
            "action": action,
            "source": "source.odt",
            "expectedSourceSha256": source_sha256,
            "options": {}
        })
    }

    fn repair_request(source_sha256: &str, mode: &str) -> Value {
        let mut request = json!({
            "protocolVersion": 1,
            "requestId": "protocol-repair-request",
            "action": "repair",
            "source": "source.odt",
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [{
                "name": "delete_unused_automatic_styles",
                "operationVersion": 16,
                "target": {
                    "documentFamily": "text",
                    "scope": "document",
                    "styleFamily": "paragraph"
                },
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
    fn inspect_succeeds_for_a_single_part_compliant_document() {
        let (root, source) =
            fixture_workspace("fixtures/package-crosschecks/REQUIRED-CONTENT-MISSING.odt");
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
    fn project_missing_either_part_returns_honest_code_and_diagnostic_quintuple() {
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
    fn apply_style_operation_missing_styles_fails_closed_with_honest_code() {
        let (root, source) =
            fixture_workspace("fixtures/package-crosschecks/REQUIRED-STYLES-MISSING.odt");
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
    fn apply_content_only_operation_does_not_wrongly_require_styles() {
        let (root, source) =
            fixture_workspace("fixtures/package-crosschecks/REQUIRED-STYLES-MISSING.odt");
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
    fn repair_version_detection_and_read_part_paths_share_code_and_diagnostic_shape() {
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
            "these two failure paths must differ only in which part is absent"
        );
    }

    #[test]
    fn source_part_absent_has_fixed_exit_and_category() {
        for part in [CONTENT_PART, STYLES_PART] {
            let failure = source_part_absent_failure(part);
            assert_eq!(failure.exit, 3);
            assert_eq!(failure.category, ErrorCategory::Document);
            assert_eq!(failure.code, "SOURCE_PART_ABSENT");
        }
    }

    #[test]
    fn target_part_count_duplicate_entry_is_not_remapped_to_part_absent() {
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
    fn eight_projection_causes_have_fixed_public_code_message_and_envelope() {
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
                "PROJECTION_AMBIGUOUS_CARRIED_ROW_DEFAULT",
                "The projection does not support an unstyled cell after a carried row default",
            ),
            (
                "PROJECTION_UNSUPPORTED_DRAWING_PAGE_TEXT_STYLE",
                "The projection does not support drawing-page text or paragraph properties",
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
                "if the old arm still called diagnose_package_error, this false diagnostic would come back"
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
    fn located_cause_selects_message_by_core_code_before_first_colon() {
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

    /// The message table is a **total function over the catch-all arm's reachable set**.
    ///
    /// The five group-one codes include `REPAIR_STYLE_NAME_MISSING`, which has **zero
    /// observed occurrences** — an unreachable-by-matrix case covered by feeding it in
    /// directly instead. This also pins down that **messages are pairwise distinct**:
    /// two different causes sharing one code must not share a message.
    #[test]
    fn catch_all_arm_group_one_codes_have_distinct_messages_and_zero_diagnostics() {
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
                "if the old arm still called diagnose_package_error, this false diagnostic would come back"
            );
            let failure = repair_failure(&error);
            assert_eq!(failure.code, "REPAIR_PRECONDITION_UNSUPPORTED", "{code}");
            assert_eq!(failure.message, message, "{code}");
            assert_eq!(failure.exit, 5, "{code}");
            assert_eq!(failure.category, ErrorCategory::Operation, "{code}");
            assert!(failure.diagnostics.is_empty(), "{code}");
            assert!(
                seen.insert(failure.message),
                "messages must be pairwise distinct: {code}"
            );
        }
    }

    /// The nested table's causes carry a **dynamic locator**: a `&'static str` message
    /// cannot hold that locator, so the message is selected by the core code alone
    /// (the locator itself is a known, accepted loss here).
    #[test]
    fn group_two_nested_projection_codes_each_have_a_message_selected_by_core_code() {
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
                "PROJECTION_AMBIGUOUS_CARRIED_ROW_DEFAULT",
                "The source has an unstyled cell after a carried row default the repair cannot verify",
            ),
            (
                "PROJECTION_UNSUPPORTED_DRAWING_PAGE_TEXT_STYLE",
                "The source has drawing-page text or paragraph properties the repair cannot verify",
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
            assert!(
                seen.insert(message),
                "messages must be pairwise distinct: {nested}"
            );
        }
    }

    /// The seven group-three codes, the **output-side projection failure**, the
    /// test-build-only sabotage code, and any future `REPAIR_` code all fall through to
    /// a fallback message that must be true of every one of them.
    ///
    /// This arm is an **open prefix match** on `starts_with("REPAIR_")` — the fallback
    /// being true is a necessary condition for that design to hold, not a convenience.
    #[test]
    fn group_three_and_output_side_projection_failure_fall_through_to_a_true_fallback() {
        const FALLBACK: &str = "The repair operation refused the source or its own output";
        let codes = [
            "REPAIR_POSTCONDITION_INPUT_MISSING",
            "REPAIR_POSTCONDITION_STYLE_MODIFIED",
            "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_MISMATCH",
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE",
            "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED",
            "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH",
            "REPAIR_POSTCONDITION_GRID_MODE_MODIFIED",
            "REPAIR_SABOTAGE_PART_UNSUPPORTED",
            "REPAIR_A_CODE_THAT_DOES_NOT_EXIST_YET",
        ];
        for code in codes {
            let failure = repair_failure(&PackageError::code(code));
            assert_eq!(failure.code, "REPAIR_PRECONDITION_UNSUPPORTED", "{code}");
            assert_eq!(failure.message, FALLBACK, "{code}");
            assert!(failure.diagnostics.is_empty(), "{code}");
        }
        // The output-side case **must** fall through to the fallback; it must not reuse
        // the group-two "the source contains..." wording, which would be false of the
        // output side. This assertion pins down that separation.
        let error = PackageError::new(
            odf_core::Diagnostic::error("REPAIR_POSTCONDITION_OUTPUT_PROJECTION_FAILED")
                .detail("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE"),
        );
        let failure = repair_failure(&error);
        assert_eq!(failure.message, FALLBACK);
        assert!(failure.diagnostics.is_empty());
    }

    /// Anti-drift check: the group-two nested table and `project`'s own
    /// `projection_source_unsupported_message()` must be **maintained together**. If
    /// either table is missing a code, this test fails.
    #[test]
    fn both_projection_message_tables_cover_the_same_set_of_codes() {
        const PROJECTION_CODES: [&str; 8] = [
            "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED",
            "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE",
            "PROJECTION_AMBIGUOUS_CARRIED_ROW_DEFAULT",
            "PROJECTION_UNSUPPORTED_DRAWING_PAGE_TEXT_STYLE",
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
                "missing from the `project` table: {code}"
            );
            assert_ne!(
                repair_source_projection_message(code),
                repair_fallback,
                "missing from the `repair` table: {code}"
            );
        }
    }

    /// The `REPAIR_METRIC_NOT_IMPROVED` arm **must not carry any diagnostic**. A
    /// convergence termination signal is not an anomaly, so there is no diagnostic that
    /// could be true here.
    #[test]
    fn metric_not_improved_arm_always_has_zero_diagnostics() {
        let failure = repair_failure(&PackageError::code("REPAIR_METRIC_NOT_IMPROVED"));
        assert_eq!(failure.code, "REPAIR_METRIC_NOT_IMPROVED");
        assert_eq!(failure.exit, 5);
        assert!(
            failure.diagnostics.is_empty(),
            "a termination signal is not \"something is nonconforming\"; attaching a \
             diagnostic here would be a false statement"
        );
    }

    /// The `repair` catch-all arm **no longer carries a diagnostic**; "which construct"
    /// is now carried by the per-cause static `error.message` instead.
    ///
    /// This test replaces an earlier one that exercised the same fixture and the same
    /// path, with its assertion redirected to the new carrier.
    #[test]
    fn repair_projection_failure_is_carried_by_per_cause_message_with_zero_diagnostics() {
        let (root, source) =
            fixture_workspace("fixtures/projection/PROJECTION-UNCLASSIFIED-REF.odt");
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
            "the per-cause message must name which construct is at fault"
        );
        assert_eq!(
            response["diagnostics"].as_array().unwrap().len(),
            0,
            "this arm must no longer attach a false `ODF_PACKAGE_INVALID` diagnostic"
        );
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
        assert!(!root.join("output/result.odt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    /// A document-family mismatch in `repair` reuses the code `apply` already has for
    /// it, and carries **no** diagnostic.
    ///
    /// This test also guards against ordering drift for that arm: if it were moved after
    /// the `REPAIR_*` catch-all arm, the code would fall back to
    /// `REPAIR_PRECONDITION_UNSUPPORTED` with an `ODF_PACKAGE_INVALID` diagnostic
    /// attached, and this test would fail.
    #[test]
    fn repair_family_mismatch_uses_the_operation_code_with_zero_diagnostics() {
        for fixture in [
            "fixtures/operations/corpus/OPERATIONS-ODS-MIN.ods",
            "fixtures/operations/corpus/OPERATIONS-ODP-MIN.odp",
        ] {
            for operation in [
                "delete_unused_automatic_styles",
                "converge_duplicate_automatic_styles",
            ] {
                let (root, source) = fixture_workspace(fixture);
                let mut request = repair_request(&sha256_hex(&source), "plan");
                request["operations"][0]["name"] = json!(operation);
                // The version is read from `active_repair_capabilities()` rather than
                // hard-coded here — hard-coding it would make this test silently start
                // exercising `PROTOCOL_INVALID_REQUEST` instead on the next version
                // bump, which has happened for real before.
                request["operations"][0]["operationVersion"] = active_repair_capabilities()
                    .into_iter()
                    .find(|entry| entry["name"] == operation)
                    .expect("the capability advertisement must list both operations")["operationVersion"]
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
                    "{label}: the public code already states the fact; no diagnostic \
                     may be attached"
                );
                assert!(!root.join("output/result.odt").exists(), "{label}");
                fs::remove_dir_all(root).unwrap();
            }
        }

        let fixture = "fixtures/operations/corpus/OPERATIONS-ODP-MIN.odp";
        for (operation, version, style_family) in [
            ("delete_unused_converted_named_styles", 4, None),
            ("rename_converted_named_styles", 4, None),
            (
                "delete_duplicate_automatic_style_definitions",
                2,
                Some("table-cell"),
            ),
            ("bind_document_settings", 1, None),
            ("complete_layout_grid", 1, None),
            ("disable_external_leading_under_word_grid_metrics", 1, None),
        ] {
            let (root, source) = fixture_workspace(fixture);
            let mut request = repair_request(&sha256_hex(&source), "plan");
            request["operations"][0]["name"] = json!(operation);
            request["operations"][0]["operationVersion"] = json!(version);
            if let Some(style_family) = style_family {
                request["operations"][0]["target"]["styleFamily"] = json!(style_family);
            } else {
                request["operations"][0]["target"]
                    .as_object_mut()
                    .unwrap()
                    .remove("styleFamily");
            }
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
            assert_eq!(
                response["diagnostics"].as_array().unwrap().len(),
                0,
                "{label}"
            );
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn widened_repairs_accept_a_matching_presentation_request() {
        let fixture = "fixtures/operations/corpus/OPERATIONS-ODP-MIN.odp";
        for operation in [
            "delete_unused_automatic_styles",
            "converge_duplicate_automatic_styles",
        ] {
            let (root, source) = fixture_workspace(fixture);
            let mut request = repair_request(&sha256_hex(&source), "plan");
            request["operations"][0]["name"] = json!(operation);
            request["operations"][0]["operationVersion"] = active_repair_capabilities()
                .into_iter()
                .find(|entry| entry["name"] == operation)
                .unwrap()["operationVersion"]
                .clone();
            request["operations"][0]["target"]["documentFamily"] = json!("presentation");
            let (exit, stdout) = run_protocol(
                &root,
                &repository_root(),
                &serde_json::to_vec(&request).unwrap(),
            );
            let response: Value = serde_json::from_slice(&stdout).unwrap();
            assert_ne!(
                response["error"]["code"],
                "OPERATION_DOCUMENT_FAMILY_MISMATCH",
                "{operation}: {}",
                String::from_utf8_lossy(&stdout)
            );
            assert!(matches!(exit, 0 | 5));
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn repair_commit_reports_the_presentation_source_media_type() {
        let fixture = "fixtures/projection/SYN-PRESENTATION-NESTED-TEXT-DECOY.odp";
        let (root, source) = fixture_workspace(fixture);
        let mut plan = repair_request(&sha256_hex(&source), "plan");
        plan["operations"][0]["target"]["documentFamily"] = json!("presentation");
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&plan).unwrap(),
        );
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let plan_response: Value = serde_json::from_slice(&stdout).unwrap();

        let mut commit = repair_request(&sha256_hex(&source), "commit");
        commit["operations"][0]["target"]["documentFamily"] = json!("presentation");
        commit["expectedPlanSha256"] = plan_response["result"]["planSha256"].clone();
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&commit).unwrap(),
        );
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            response["result"]["output"]["mediaType"],
            "application/vnd.oasis.opendocument.presentation"
        );
        fs::remove_dir_all(root).unwrap();
    }

    /// `repair`'s capabilities advertisement agrees **both ways** (name plus
    /// `operationVersion`) with every `production: true` row in the registry's
    /// `repairOperations`. Both a missing row and an extra row must be able to fail this
    /// test. It has a known red case: a version once marked production in the registry
    /// and accepted by the protocol, but never advertised — the tree before this test
    /// existed failed to catch that gap.
    #[test]
    fn repair_capabilities_bind_every_production_repair_operation_in_registry() {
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
            "repair capabilities disagree with the registry's production repair \
             operations: advertising an operation the protocol would reject, or not \
             advertising one it would accept, are both false statements"
        );
    }

    /// A version bump to the six `apply`-side production operations once missed updating
    /// `registered_operation()`: the request schema, `valid_operation_request()`, the
    /// parse arm, and capabilities were all bumped while this table stayed on the old
    /// version, so every production `apply` request came back `OPERATION_UNSUPPORTED`.
    /// This test pins `active_capabilities()`, `registered_operation()`, and the
    /// registry's `productionOperations` `production: true` rows together **both ways**
    /// (name plus `operationVersion`), the same way the corresponding test above does
    /// for the `repair` side, and additionally requires that each row's previous version
    /// be rejected.
    #[test]
    fn apply_capabilities_bind_every_production_operation_in_registry() {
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
        assert!(
            !expected.is_empty(),
            "an empty scan domain would make this check vacuous"
        );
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
            "apply capabilities disagree with the registry's production operations"
        );
        for (name, version) in &expected {
            assert!(
                registered_operation(name, *version),
                "registered_operation must accept the production version declared by \
                 the registry: {name} v{version}"
            );
            assert!(
                !registered_operation(name, version - 1),
                "registered_operation must reject the previous version: {name} v{}",
                version - 1
            );
            assert!(
                !registered_operation(name, version + 1),
                "registered_operation must reject an unregistered next version: {name} v{}",
                version + 1
            );
        }
    }

    /// A fixture shared by several capability-binding tests below: a compliant text
    /// document with both parts present, past the projection gate, where all five
    /// production repair operations' `plan` reaches past the parser (either succeeding
    /// or returning `REPAIR_METRIC_NOT_IMPROVED`).
    const CAPABILITY_BINDING_FIXTURE: &str = "fixtures/repair/REPAIR-ORPHANS.odt";

    fn registry_json() -> Value {
        serde_json::from_slice(
            &fs::read(repository_root().join("schemas/operations/registry.json")).unwrap(),
        )
        .unwrap()
    }

    /// The `(name, operationVersion)` set of `production: true` rows in one registry
    /// section.
    fn registry_production_pairs(registry: &Value, section: &str) -> BTreeSet<(String, u64)> {
        registry[section]
            .as_array()
            .unwrap_or_else(|| panic!("registry is missing the `{section}` section"))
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

    /// The `(name, operationVersion)` set from a capability advertisement array (the
    /// response JSON's `operations`/`repairOperations`).
    fn advertised_pairs(entries: &Value, label: &str) -> BTreeSet<(String, u64)> {
        entries
            .as_array()
            .unwrap_or_else(|| {
                panic!("response's `result.capabilities.{label}` is not an array: {entries}")
            })
            .iter()
            .map(|entry| {
                (
                    entry["name"].as_str().unwrap().to_string(),
                    entry["operationVersion"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    /// Runs a real `inspect` request through `run_protocol` (the entry point used by the
    /// `protocol` subcommand) and returns `result.capabilities` — **the copy the caller
    /// actually sees**, not the function that assembles it.
    fn inspect_capabilities_via_protocol(root: &Path, source: &[u8]) -> Value {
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

    /// The two capability-binding tests above read the two **functions**
    /// `active_repair_capabilities()`/`active_capabilities()`, not the `inspect`
    /// response. If the response-assembly code were changed to a literal `[]` (or the
    /// function reverted to an empty vector while assembly took its input from
    /// elsewhere), those two tests would stay green while the caller sees no operations
    /// at all. This test instead reads `result.capabilities.repairOperations` and
    /// `result.capabilities.operations` from the **response JSON** and checks them
    /// **both ways** against the registry's `repairOperations`/`productionOperations`
    /// `production: true` rows (name plus `operationVersion`). A missing row and an
    /// extra row must both be able to fail this test.
    #[test]
    fn inspect_response_capability_advertisement_binds_registry_production_rows() {
        let registry = registry_json();
        // A test-build-only name (`experimental_replace_text`) does appear in the
        // `operations` advertisement in a test build, but its registry row is
        // `production: false`, so it is excluded from the apply-side comparison set.
        // It is **not** excluded on the repair side — test operations must never appear
        // in `repairOperations`, regardless of build.
        let test_names: BTreeSet<String> = registry["testOperations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap().to_string())
            .collect();
        let expected_repair = registry_production_pairs(&registry, "repairOperations");
        let expected_apply = registry_production_pairs(&registry, "productionOperations");
        assert!(
            !expected_repair.is_empty(),
            "an empty scan domain would make this check vacuous"
        );
        assert!(
            !expected_apply.is_empty(),
            "an empty scan domain would make this check vacuous"
        );

        let (root, source) = fixture_workspace(CAPABILITY_BINDING_FIXTURE);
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
            "the inspect response's `repairOperations` disagrees with the registry's \
             production repair operations: advertising an operation the protocol would \
             reject, or not advertising one it would accept, are both false statements"
        );
        assert_eq!(
            advertised_apply, expected_apply,
            "the inspect response's `operations` disagrees with the registry's \
             production operations"
        );
        fs::remove_dir_all(root).unwrap();
    }

    /// Whether a single schema property allows a given string value (`const` or `enum`).
    fn schema_property_value(property: &Value) -> Option<String> {
        if let Some(constant) = property.get("const").and_then(Value::as_str) {
            return Some(constant.to_owned());
        }
        property
            .get("enum")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    fn schema_property_allows(property: &Value, value: &str) -> bool {
        if let Some(constant) = property.get("const") {
            return constant == value;
        }
        if let Some(choices) = property.get("enum").and_then(Value::as_array) {
            return choices.iter().any(|choice| choice == value);
        }
        false
    }

    /// If a sixth production repair operation had a registry row, a
    /// `valid_repair_operation_request` arm, and an advertisement, but no
    /// `parse_repair_operation()` arm, it would be advertised and then every request for
    /// it would be rejected. This test sends a minimal `plan` request for **every** repair
    /// pair the `inspect` response advertises (`target` built from that pair's own
    /// request schema `required` list, with values checked against the schema's
    /// `const`/`enum` rather than guessed), and requires that the response code be
    /// neither `PROTOCOL_INVALID_REQUEST` nor `OPERATION_UNSUPPORTED` — success or
    /// `REPAIR_METRIC_NOT_IMPROVED` are both fine. What it asserts is that the parser
    /// accepts every advertised pair.
    #[test]
    fn every_advertised_repair_pair_is_accepted_by_a_plan_request() {
        let (root, source) = fixture_workspace(CAPABILITY_BINDING_FIXTURE);
        let capabilities = inspect_capabilities_via_protocol(&root, &source);
        let advertised = advertised_pairs(&capabilities["repairOperations"], "repairOperations");
        assert!(
            !advertised.is_empty(),
            "an empty scan domain would make this check vacuous"
        );
        let source_sha256 = sha256_hex(&source);
        for (name, version) in &advertised {
            let label = format!("{name} v{version}");
            let schema_path = repository_root()
                .join("schemas/operations")
                .join(format!("{name}-v{version}.schema.json"));
            let schema: Value =
                serde_json::from_slice(&fs::read(&schema_path).unwrap_or_else(|error| {
                    panic!("{label}: an advertised pair must have a request schema ({error})")
                }))
                .unwrap();
            let target_schema = &schema["properties"]["target"];
            let mut target = serde_json::Map::new();
            for key in target_schema["required"]
                .as_array()
                .unwrap_or_else(|| panic!("{label}: schema's `target` is missing `required`"))
            {
                let key = key.as_str().unwrap();
                if !matches!(key, "documentFamily" | "scope" | "styleFamily") {
                    panic!(
                        "{label}: schema's `target` requires a field this test does not \
                         recognize (`{key}`); extend this test"
                    );
                }
                let value = schema_property_value(&target_schema["properties"][key])
                    .unwrap_or_else(|| {
                        panic!(
                            "{label}: schema's `target.{key}` has neither a string const \
                             nor a non-empty enum"
                        )
                    });
                assert!(
                    schema_property_allows(&target_schema["properties"][key], &value),
                    "{label}: schema does not allow `target.{key}` to be {value:?}; this \
                     test's minimal request needs updating"
                );
                target.insert(key.to_string(), json!(value));
            }
            let short_name: String = name.chars().take(20).collect();
            let request = json!({
                "protocolVersion": 1,
                // Keep the request id within the protocol's 64-byte bound even
                // when an operation name itself is long.
                "requestId": format!("repair-pair-{version}-{short_name}"),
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
                "{label}: advertised but not accepted is a false statement; exit {exit}, response: {}",
                String::from_utf8_lossy(&stdout)
            );
            assert!(
                !root.join("output/result.odt").exists(),
                "{label}: plan must not write an output"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    /// Guards against drift: `apply_required_parts()` decides which parts are needed
    /// **by operation name**, and nothing mechanically links that list to the registry —
    /// no code (Rust or the Python Host) reads the registry's `part` field.
    ///
    /// The registry's `part` field means the **upper bound on the set of parts an
    /// operation may rewrite**, not a read requirement; the set of parts actually read is
    /// always a superset of it, and the two differing is not drift. Each of the three
    /// style operations rewrites only the part it declares, yet all three read both parts
    /// — that is by design, not drift.
    ///
    /// So this test pins down the **complete set** of production operation names: adding
    /// an operation makes this test fail, forcing whoever adds it to make an explicit
    /// decision about its required parts. Both a missing name and an extra name must be
    /// able to fail this test.
    #[test]
    fn apply_required_part_classification_covers_every_production_operation() {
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
            "set_page_layout_properties",
            "set_style_properties",
        ];
        expected.sort();
        assert_eq!(
            names, expected,
            "the production operation set changed: decide apply_required_parts()'s \
             classification for the new operation"
        );

        // Exactly the four style operations need styles.xml (they go through
        // mutate_style_operation, which unconditionally reads both parts).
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
                "set_page_layout_properties",
                "set_style_properties"
            ]
        );

        // The engine's required-parts set is **always a superset of the registry's
        // declared `part` set**.
        //
        // This connects "what the registry declares" to "the set the tool actually
        // rejects on" — nothing else links them, and a caller could otherwise
        // misread the registry's declaration as "this operation needs only these
        // parts". **The direction is one-way**: the read requirement may exceed the
        // rewrite declaration, but not the reverse — an operation that can rewrite a
        // part without requiring it to exist is a real bug.
        for entry in registry["productionOperations"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let declared: BTreeSet<&str> = entry["part"]
                .as_str()
                .expect("a production operation must declare part")
                .split('|')
                .map(str::trim)
                .collect();
            let mut required: BTreeSet<&str> = BTreeSet::from([CONTENT_PART]);
            if operation_requires_styles(name) {
                required.insert(STYLES_PART);
            }
            assert!(
                declared.is_subset(&required),
                "{name} declares it rewrites {declared:?}, but the engine only requires \
                 {required:?} to exist — rewriting a part without requiring its \
                 existence is a defect"
            );
        }
    }

    #[test]
    fn both_parts_absent_keeps_true_invalid_behaviour() {
        let fixture = "fixtures/extended-conformance/EXTENDED-BOTH-PARTS-ABSENT.odt";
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
    fn protocol_production_families_go_from_plan_to_commit_and_write_only_to_output() {
        let definitions = [
            (
                "OPERATIONS-ODT-MIN.odt",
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
                "OPERATIONS-ODS-MIN.ods",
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
                "OPERATIONS-ODP-MIN.odp",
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
    fn apply_missing_part_stays_fail_closed_with_a_specific_error_code() {
        // Translation from the underlying error into a public code happens at the
        // protocol/operation boundary, so this test lives at that layer; only the
        // honest rejection code and diagnostic changed since, the fail-closed assertion
        // itself is unchanged.
        let root = std::env::temp_dir().join(format!(
            "odf-rs-apply-missing-part-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("output")).unwrap();
        let source = fs::read(
            repository_root().join("fixtures/package-crosschecks/REQUIRED-CONTENT-MISSING.odt"),
        )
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
            "source": "PRESERVATION-ODT.odt",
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
    fn protocol_apply_plan_is_stable_across_ten_calls_and_only_commit_publishes() {
        let root = apply_workspace();
        let source = fs::read(root.join("PRESERVATION-ODT.odt")).unwrap();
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
        assert_eq!(fs::read(root.join("PRESERVATION-ODT.odt")).unwrap(), source);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "protocol-test-operation")]
    #[test]
    fn protocol_apply_second_operation_failure_publishes_neither() {
        let root = apply_workspace();
        let source = fs::read(root.join("PRESERVATION-ODT.odt")).unwrap();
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
        assert_eq!(fs::read(root.join("PRESERVATION-ODT.odt")).unwrap(), source);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "protocol-test-operation")]
    #[test]
    fn protocol_error_controlled_fault_emits_only_the_fixed_public_envelope() {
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
            assert_eq!(value["requestId"], "stdio");
            assert_eq!(value["action"], "inspect");
            assert_eq!(value["error"]["code"], expected_code);
            assert!(!String::from_utf8_lossy(&stdout).contains("/home/"));
        }
    }

    // ---- projection pagination ----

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
            effective_indents: None,
        }
    }

    fn all_nodes(count: usize, properties: usize) -> Vec<odf_core::ProjectionNode> {
        (0..count)
            .map(|index| projection_node(&index.to_string(), properties))
            .collect()
    }

    /// Concatenating every window must equal the full, unpaginated projection.
    #[test]
    fn concatenated_windows_equal_the_full_projection() {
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
                assert!(windows < 200, "budget={budget} did not converge");
            }
            let full = serde_json::to_value(&nodes).unwrap();
            assert_eq!(
                serde_json::Value::Array(collected),
                full,
                "budget={budget}: concatenated result does not equal the full projection"
            );
        }
    }

    /// The same input and offset are deterministic.
    #[test]
    fn the_same_offset_produces_the_same_window() {
        let nodes = all_nodes(30, 4);
        for offset in [0usize, 5, 17] {
            let first = projection_window(&nodes, offset, 2000).unwrap();
            let second = projection_window(&nodes, offset, 2000).unwrap();
            assert_eq!(first, second, "offset={offset}");
        }
    }

    #[test]
    fn a_single_node_over_budget_fails_closed() {
        let nodes = all_nodes(3, 200);
        let error = projection_window(&nodes, 0, 128).unwrap_err();
        assert_eq!(error.code, "PROJECTION_NODE_EXCEEDS_WINDOW_BUDGET");
    }

    #[test]
    fn no_pagination_when_the_window_fits_everything() {
        let nodes = all_nodes(10, 2);
        let (window, _, next) = projection_window(&nodes, 0, 1024 * 1024).unwrap();
        assert_eq!(window.len(), 10);
        assert_eq!(next, None);
    }

    #[test]
    fn an_offset_past_the_total_returns_an_empty_window() {
        let nodes = all_nodes(5, 2);
        let (window, _, next) = projection_window(&nodes, 99, 1024 * 1024).unwrap();
        assert!(window.is_empty());
        assert_eq!(next, None);
    }

    fn filter_options(
        addresses: Option<&[&str]>,
        property_keys: Option<&[&str]>,
    ) -> super::super::ProjectOptions {
        let owned = |values: &[&str]| -> Vec<String> {
            values.iter().map(|value| (*value).to_owned()).collect()
        };
        super::super::ProjectOptions {
            offset: 0,
            addresses: addresses.map(owned),
            property_keys: property_keys.map(owned),
            effective_indents: super::super::EffectiveIndentsMode::Include,
            property_encoding: PropertyEncoding::Inline,
        }
    }

    #[test]
    fn omitting_effective_indents_drops_them_and_changes_nothing_else() {
        use odf_core::projection::{EffectiveIndent, EffectiveIndents};
        let indent = |centipoints| EffectiveIndent {
            centipoints: Some(centipoints),
            source: None,
            unresolved: None,
        };
        let mut nodes = all_nodes(4, 2);
        for node in nodes.iter_mut().step_by(2) {
            node.effective_indents = Some(EffectiveIndents {
                margin_left: indent(0),
                margin_right: indent(0),
                text_indent: indent(35_400),
            });
        }
        assert!(
            filter_projection(nodes.clone(), &filter_options(None, None))
                .unwrap()
                .iter()
                .any(|node| node.effective_indents.is_some())
        );

        let omit = super::super::ProjectOptions {
            effective_indents: super::super::EffectiveIndentsMode::Omit,
            ..filter_options(Some(&["2", "0", "1"]), None)
        };
        let filtered = filter_projection(nodes.clone(), &omit).unwrap();
        let expected: Vec<odf_core::ProjectionNode> = nodes[..3]
            .iter()
            .cloned()
            .map(|mut node| {
                node.effective_indents = None;
                node
            })
            .collect();
        assert_eq!(filtered, expected);
        for node in &filtered {
            let json = serde_json::to_value(node).unwrap();
            assert!(json.get("effectiveIndents").is_none(), "{json}");
        }
    }

    #[test]
    fn address_and_property_key_filters_keep_document_order() {
        let nodes = all_nodes(6, 3);
        let filtered = filter_projection(
            nodes.clone(),
            &filter_options(
                Some(&["4", "1"]),
                Some(&[
                    "style:paragraph-properties/fo:margin-2",
                    "style:text-properties/fo:color",
                ]),
            ),
        )
        .unwrap();
        let addresses: Vec<&str> = filtered.iter().map(|node| node.address.as_str()).collect();
        assert_eq!(addresses, ["1", "4"]);
        for node in &filtered {
            let keys: Vec<&str> = node
                .computed_properties
                .iter()
                .map(|property| property.property_key.as_str())
                .collect();
            assert_eq!(keys, ["style:paragraph-properties/fo:margin-2"]);
        }
        assert_eq!(
            filter_projection(nodes.clone(), &filter_options(None, None)).unwrap(),
            nodes
        );
    }

    fn decode_property_table(mut nodes: Vec<Value>, table: &[Value]) -> Vec<Value> {
        for node in &mut nodes {
            let fields = node.as_object_mut().expect("encoded node object");
            let ids = fields
                .remove("propertyIds")
                .expect("property ids")
                .as_array()
                .expect("property id array")
                .clone();
            let properties = ids
                .into_iter()
                .map(|id| table[id.as_u64().expect("integer id") as usize].clone())
                .collect();
            fields.insert("computedProperties".to_owned(), Value::Array(properties));
        }
        nodes
    }

    #[test]
    fn table_encoding_round_trips_property_order_and_repeats() {
        let mut nodes = all_nodes(3, 2);
        let repeated = nodes[0].computed_properties[0].clone();
        nodes[0].computed_properties.push(repeated);
        let (inline, bytes, next) = projection_window(&nodes, 0, usize::MAX).unwrap();
        let (encoded, table) = encode_property_table(inline.clone()).unwrap();

        assert_eq!(decode_property_table(encoded.clone(), &table), inline);
        assert_eq!(next, None);
        assert_eq!(
            bytes,
            serde_json::to_vec(&Value::Array(inline.clone()))
                .unwrap()
                .len()
        );
        assert!(encoded.iter().all(|node| {
            node.get("propertyIds").is_some() && node.get("computedProperties").is_none()
        }));
        assert_eq!(encoded[0]["propertyIds"], json!([0, 1, 0]));
        assert_eq!(table.len(), 2, "identical objects share a table entry");
    }

    #[test]
    fn table_ids_are_local_to_the_filtered_window() {
        let nodes = all_nodes(4, 3);
        let filtered = filter_projection(
            nodes,
            &filter_options(
                Some(&["3", "1"]),
                Some(&["style:paragraph-properties/fo:margin-2"]),
            ),
        )
        .unwrap();
        let (inline, _, _) = projection_window(&filtered, 1, usize::MAX).unwrap();
        let (encoded, table) = encode_property_table(inline.clone()).unwrap();
        assert_eq!(encoded.len(), 1);
        assert_eq!(encoded[0]["address"], "3");
        assert_eq!(encoded[0]["propertyIds"], json!([0]));
        assert_eq!(table.len(), 1);
        assert_eq!(decode_property_table(encoded, &table), inline);
    }

    #[test]
    fn an_address_that_names_no_projected_node_fails_closed() {
        let error = filter_projection(all_nodes(3, 1), &filter_options(Some(&["1", "7"]), None))
            .unwrap_err();
        assert_eq!(error.code, "PROJECTION_ADDRESS_NOT_FOUND");
    }

    /// `repair_failure()`'s resource/control arms.
    ///
    /// **The `CANCELLED` case cannot be reached end to end through the protocol**:
    /// `cancellation_handle()` is only ever called by tests in this repo, and the
    /// engine's `ResourceLimits::default()` is hard-coded with no injection point. So
    /// this case is fed directly — it proves "dispatch is correct if this state occurs",
    /// **not that the state occurs**. Whether to wire up a real cancellation source, or
    /// document this as library-only, is an open question.
    ///
    /// The other half of this test pins down a behaviour change: resource failures
    /// during the **operation phase** (`CANCELLED`/`DEADLINE_EXCEEDED`) used to go
    /// through the `_` arm and get a true resource diagnostic added; that diagnostic
    /// count is now zero, matching `validate`/`apply`/`project`.
    #[test]
    fn repair_resource_and_control_arms_return_true_codes_matching_other_actions() {
        let cancelled = repair_failure(&PackageError::code("CANCELLED"));
        assert_eq!(cancelled.code, ProtocolCode::ResourceCancelled.as_str());
        assert_eq!(cancelled.category, ErrorCategory::Resource);
        assert!(
            cancelled.retryable,
            "this is the only code registered as retryable: true — retrying is the \
             only action that makes sense for it"
        );
        assert!(
            cancelled.diagnostics.is_empty(),
            "matches the other three actions: no diagnostic is attached"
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
                "the true code for {code}"
            );
            assert_eq!(
                failure.diagnostics.len(),
                1,
                "the concrete boundary is carried via cause, so the limit group must \
                 attach a diagnostic"
            );
            assert_eq!(failure.diagnostics[0].cause.as_deref(), Some(code));
        }
    }

    /// A regression case for a real incident: a prefix-conditioned catch-all arm
    /// absorbs any new code sharing that prefix.
    ///
    /// This test exists because that happened for real: a new public code was
    /// registered without adding a matching arm here, and the catch-all arm's condition
    /// `code.starts_with("REPAIR_")` **silently swallowed it**. Registering a public code
    /// without adding an arm for it here is the same as not registering it.
    #[test]
    fn a_named_code_is_not_absorbed_by_the_prefix_catch_all_arm() {
        let failure = repair_failure(&PackageError::new(
            odf_core::Diagnostic::error("REPAIR_XML_PART_UNREADABLE").detail("UTF-16LE (BOM)"),
        ));
        assert_eq!(
            failure.code,
            ProtocolCode::RepairXmlPartUnreadable.as_str(),
            "the new code was absorbed by the `REPAIR_` catch-all arm — registering a \
             code without adding an arm is the same as not registering it"
        );
        // Control case in the other direction: every other `REPAIR_*` code still goes
        // through the catch-all arm.
        let other = repair_failure(&PackageError::code("REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"));
        assert_eq!(
            other.code,
            ProtocolCode::RepairPreconditionUnsupported.as_str()
        );
    }

    /// **Ordering guard** within one `match`: the `REPAIR_` catch-all arm comes before
    /// the resource arm, while the XML **format** group must still fall through to the
    /// `_` arm's `SOURCE_DOCUMENT_INVALID`.
    ///
    /// If the resource arm were accidentally placed before the catch-all arm, or the
    /// catch-all's predicate accidentally caught the format group, this test fails.
    #[test]
    fn repair_catch_all_arm_and_format_group_are_unaffected_by_the_resource_arm() {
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
            "the `_` arm's diagnostic-attaching behaviour must be untouched"
        );
    }

    /// `validate`'s `resourceLimit` arm dispatches per cause rather than always
    /// reporting deadline.
    ///
    /// The `DEADLINE_EXCEEDED` case is a **regression guard**: that cell is already
    /// correct today and must not be broken. The `CANCELLED` case has no producer on the
    /// protocol side, so it is fed directly. The limit group also has an end-to-end
    /// guard against a natural fixture; see
    /// `tests/host/test_resource_control_passthrough.py`.
    #[test]
    fn validate_resource_arm_dispatches_per_cause_rather_than_always_deadline() {
        assert_eq!(
            validation_resource_code(Some("DEADLINE_EXCEEDED")).0,
            ProtocolCode::ResourceDeadlineExceeded,
            "regression guard: this cell was already correct"
        );
        assert_eq!(
            validation_resource_code(Some("CANCELLED")).0,
            ProtocolCode::ResourceCancelled
        );
        for cause in [
            "LIMIT_ENTRY_COUNT_EXCEEDED",
            "LIMIT_COMPRESSION_RATIO_EXCEEDED",
            "XML_LIMIT_DEPTH",
            // Grammar: core code, a single `:`, then a locator.
            "XML_LIMIT_DEPTH:styles.xml",
        ] {
            assert_eq!(
                validation_resource_code(Some(cause)).0,
                ProtocolCode::ResourceValidationLimit,
                "{cause} is not a deadline"
            );
        }
        // Fallback: a missing or unclassifiable cause always gets the generic code.
        for cause in [None, Some("SOMETHING_NEW"), Some("")] {
            assert_eq!(
                validation_resource_code(cause).0,
                ProtocolCode::ResourceValidationLimit
            );
        }
    }

    /// `verified_renamed_projection`'s predicate — length, order, and all three fields
    /// item by item — together with "verified means returned unchanged". A regression
    /// case for the response side lives in
    /// `tests/host/test_repair_rename_pairs.py::IsolatingRenamePairsTests`; this test
    /// pins down the predicate itself once it has moved onto the final response value,
    /// so it cannot be weakened into comparing only lengths or only sets.
    #[test]
    fn verified_renamed_projection_checks_every_field_and_returns_the_original_value() {
        let renamed = vec![
            RenamedStyle {
                site:
                    "styles.xml|{urn:oasis:names:tc:opendocument:xmlns:style:1.0}style|paragraph|10"
                        .to_owned(),
                old_name: "WW_ISOLATING".to_owned(),
                new_name: "ConvertedStyle1".to_owned(),
            },
            RenamedStyle {
                site:
                    "styles.xml|{urn:oasis:names:tc:opendocument:xmlns:style:1.0}style|paragraph|11"
                        .to_owned(),
                old_name: "WW_A2".to_owned(),
                new_name: "Readable_20_WW_20_2".to_owned(),
            },
        ];
        let pair = |style: &RenamedStyle| json!({"site": style.site, "oldName": style.old_name, "newName": style.new_name});
        let faithful = json!({
            "kind": "repair",
            "mode": "commit",
            "operations": [{"status": "applied", "renamed": [pair(&renamed[0]), pair(&renamed[1])]}]
        });
        assert_eq!(
            verified_renamed_projection(faithful.clone(), &renamed).unwrap(),
            faithful,
            "the verified value must be returned unchanged — the return value is the \
             response"
        );

        // Each of these must be rejected with TOOL_INTERNAL_FAILURE: dropping one pair,
        // reordering, changing any single field, and the field being absent entirely.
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

    /// The live `inspect` capabilities advertise exactly `OdfVersion::ALL`.
    #[test]
    fn inspect_advertises_odf_versions_equal_to_all() {
        let (root, source) = fixture_workspace("fixtures/corpus/CORPUS-ODT-MIN.odt");
        let request = simple_action_request("inspect", &sha256_hex(&source));
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&request).unwrap(),
        );
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        let advertised: Vec<&str> = response["result"]["capabilities"]["odfVersions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let all: Vec<&str> = odf_core::ValidationOdfVersion::ALL
            .iter()
            .map(|v| v.as_str())
            .collect();
        assert_eq!(advertised, all);
        fs::remove_dir_all(root).unwrap();
    }

    /// The fourth hand-written acceptance point (`parse_odf_version`) accepts exactly
    /// `OdfVersion::ALL`; a member it does not map hits its `unreachable!` and aborts.
    #[test]
    fn engine_parse_odf_version_accepts_exactly_all() {
        for v in odf_core::ValidationOdfVersion::ALL {
            assert_eq!(
                parse_odf_version(Some(v.as_str())),
                Some(*v),
                "{}",
                v.as_str()
            );
        }
        assert_eq!(parse_odf_version(None), None);
    }

    // ---- tables ----

    fn table_control() -> ExecutionControl {
        ExecutionControl::new(std::time::Duration::from_secs(30))
    }

    fn text_tables(body: &str) -> Result<TextTables, PackageError> {
        let namespaces = concat!(
            r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
            r#" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0""#,
            r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
        );
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content{namespaces}><office:body><office:text>{body}</office:text></office:body></office:document-content>"#
        );
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles{namespaces}/>"#
        );
        odf_core::read_text_tables(content.as_bytes(), styles.as_bytes(), &table_control())
    }

    fn one_cell_table(text: &str) -> String {
        format!(
            "<table:table><table:table-row><table:table-cell><text:p>{text}</text:p></table:table-cell></table:table-row></table:table>"
        )
    }

    fn tables_options(addresses: Option<&[&str]>) -> super::super::TablesOptions {
        super::super::TablesOptions {
            offset: 0,
            addresses: addresses
                .map(|values| values.iter().map(|value| (*value).to_owned()).collect()),
        }
    }

    #[test]
    fn table_windows_page_over_whole_tables_and_concatenate_to_all() {
        let body: String = (0..5).map(|_| one_cell_table(&"x".repeat(40))).collect();
        let tables = text_tables(&body).unwrap();
        let all: Vec<usize> = (0..tables.len()).collect();
        let (full, next) = tables_window(&tables, &all, 0, usize::MAX, &table_control()).unwrap();
        assert_eq!((full.len(), next), (5, None));
        let one = serde_json::to_vec(&full[0]).unwrap().len();
        let budget = 2 * (one + 1);
        let mut offset = 0;
        let mut pages = Vec::new();
        let mut collected = Vec::new();
        loop {
            let (window, next) =
                tables_window(&tables, &all, offset, budget, &table_control()).unwrap();
            pages.push(window.len());
            collected.extend(window);
            match next {
                Some(next) => offset = next,
                None => break,
            }
        }
        assert_eq!(pages, [2, 2, 1], "a window holds whole tables only");
        assert_eq!(collected, full);
        let (past_end, next) = tables_window(&tables, &all, 9, budget, &table_control()).unwrap();
        assert!(past_end.is_empty());
        assert_eq!(next, None);
    }

    #[test]
    fn a_table_larger_than_the_window_budget_fails_closed_with_its_address() {
        // The first case is caught while its text is collected, the second only once the
        // grid is serialized; both report the same failure.
        for text_bytes in [400, 150] {
            let body = format!(
                "{}{}",
                one_cell_table("a"),
                one_cell_table(&"x".repeat(text_bytes))
            );
            let tables = text_tables(&body).unwrap();
            let error = tables_window(&tables, &[0, 1], 0, 200, &table_control()).unwrap_err();
            assert_eq!(error.code, "TABLE_GRID_EXCEEDS_LIMIT", "{text_bytes}");
            assert_eq!(error.category, ErrorCategory::Resource);
            assert_eq!(error.exit, 4);
            assert!(!error.retryable);
            assert_eq!(
                error.message,
                "Table 1 alone exceeds the window byte budget"
            );
        }
    }

    #[test]
    fn table_addresses_keep_document_order_and_unknown_ones_fail_closed() {
        let body = format!(
            "<text:p/>{}{}{}",
            one_cell_table("a"),
            one_cell_table("b"),
            one_cell_table("c")
        );
        let tables = text_tables(&body).unwrap();
        assert_eq!(tables.addresses().collect::<Vec<_>>(), ["1", "2", "3"]);
        assert_eq!(
            select_tables(&tables, &tables_options(Some(&["3", "1"]))).unwrap(),
            [0, 2]
        );
        assert_eq!(
            select_tables(&tables, &tables_options(None)).unwrap(),
            [0, 1, 2]
        );
        for missing in ["0", "4"] {
            let error = select_tables(&tables, &tables_options(Some(&["1", missing]))).unwrap_err();
            assert_eq!(error.code, "PROJECTION_ADDRESS_NOT_FOUND", "{missing}");
            assert_eq!(error.exit, 3);
        }
    }

    #[test]
    fn table_grid_failures_name_the_table_the_kind_and_the_position() {
        let body = concat!(
            "<table:table><table:table-row><table:table-cell/>",
            r#"<table:table-cell table:number-rows-spanned="2"/></table:table-row>"#,
            r#"<table:table-row><table:table-cell table:number-columns-spanned="2"/></table:table-row>"#,
            "</table:table>",
        );
        let failure = tables_failure(&text_tables(body).err().expect("a conflict"));
        assert_eq!(failure.code, "TABLE_GRID_CONFLICT");
        assert_eq!(failure.category, ErrorCategory::Document);
        assert_eq!(failure.exit, 3);
        assert!(!failure.retryable);
        assert!(failure.diagnostics.is_empty());
        assert_eq!(
            failure.message,
            "Table 0 has a grid conflict (span-overlap) at row 2, column 1"
        );

        for (detail, message) in [
            (
                "grid-positions:0",
                "Table 0 has more than 100000 grid positions",
            ),
            (
                "declared-columns:4/0/1/0",
                "Table 4/0/1/0 declares more than 100000 columns",
            ),
            (
                "window-budget:2",
                "Table 2 alone exceeds the window byte budget",
            ),
        ] {
            let error = PackageError::new(
                odf_core::Diagnostic::error("TABLE_GRID_EXCEEDS_LIMIT").detail(detail),
            );
            let failure = tables_failure(&error);
            assert_eq!(failure.code, "TABLE_GRID_EXCEEDS_LIMIT", "{detail}");
            assert_eq!(failure.category, ErrorCategory::Resource);
            assert_eq!(failure.exit, 4);
            assert_eq!(failure.message, message);
        }

        let family = tables_failure(&PackageError::code(
            "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED",
        ));
        assert_eq!(family.code, "PROJECTION_SOURCE_UNSUPPORTED");
        assert_eq!(
            family.message,
            "The projection does not support the source document family"
        );
    }

    #[test]
    fn tables_returns_every_table_of_a_document_that_project_refuses() {
        let (root, source) = fixture_workspace("fixtures/projection/PROJECTION-COLUMN-DEFAULT.odt");
        let source_sha256 = sha256_hex(&source);
        let (_, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&simple_action_request("project", &source_sha256)).unwrap(),
        );
        let refused: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(refused["error"]["code"], "PROJECTION_SOURCE_UNSUPPORTED");

        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&simple_action_request("tables", &source_sha256)).unwrap(),
        );
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["action"], "tables");
        let result = &response["result"];
        assert_eq!(result["kind"], "tables");
        assert_eq!(result["readContractVersion"], READ_CONTRACT_TABLES);
        assert_eq!(result["stats"]["tableCount"], 2);
        assert_eq!(
            result["window"],
            json!({"offset": 0, "returnedTableCount": 2}),
            "nextOffset is omitted when no table remains"
        );
        assert_eq!(result["tables"][0]["name"], "樣式表");
        assert_eq!(result["tables"][0]["cells"][0]["text"], "樣式名");
        assert_eq!(result["tables"][1]["name"], "T-DEFAULT");
        assert!(!root.join("output/result.odt").exists());
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn inspect_advertises_the_tables_action_and_its_read_contract() {
        let (root, source) = fixture_workspace("fixtures/projection/PROJECTION-COLUMN-DEFAULT.odt");
        let (exit, stdout) = run_protocol(
            &root,
            &repository_root(),
            &serde_json::to_vec(&simple_action_request("inspect", &sha256_hex(&source))).unwrap(),
        );
        assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
        let response: Value = serde_json::from_slice(&stdout).unwrap();
        let capabilities = &response["result"]["capabilities"];
        assert!(
            capabilities["actions"]
                .as_array()
                .unwrap()
                .contains(&json!("tables"))
        );
        assert_eq!(
            capabilities["readContracts"]["tables"],
            READ_CONTRACT_TABLES
        );
        fs::remove_dir_all(root).unwrap();
    }
}
