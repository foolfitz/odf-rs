use odf_core::{ValidationDiagnostic, ValidationProfile, canonical_finite_number};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fs;
use std::path::Path;

mod canonical;
mod engine;
pub use canonical::{canonical_json, canonical_sha256};
pub use engine::run_protocol;
#[cfg(feature = "protocol-test-operation")]
pub use engine::run_protocol_test_fault;

pub const PROTOCOL_VERSION: u64 = 1;

/// The read contract version for each read-only kind; each starts at 1.
///
/// These are three named channels. Each value is carried as a `const` inside the
/// response schema, so bumping one is necessarily a schema byte change, which rotates
/// the protocol bundle hash and forces the pinned stamps in
/// `tests/protocol/contract.json` to be refreshed. Bump the version whenever there
/// exists any (source document, request) pair for which the kind's observable boundary
/// mapping differs before and after a change; bump on any doubt.
///
/// Version routing was changed to follow odfvalidator, which turns a class of inputs
/// that used to resolve to `SOURCE_DOCUMENT_INVALID` for all three read-only kinds into
/// a success outcome, and also changes `validate`'s diagnostic behaviour and the
/// `resolvedOdfVersion` value space. Since that change does not admit a clean
/// difference-set description, all three read contract versions were bumped out of
/// caution (1 → 2).
///
/// Removing a validation profile together with the assertion field only it populated
/// changed `validate`'s result shape, so the `validate` read contract was bumped again
/// (2 → 3).
///
/// Adding `effectiveIndents` to paragraph and heading nodes changed `project`'s result
/// shape, so the `project` read contract was bumped (3 → 4).
///
/// Reading `draw:text-style-name` as the paragraph-style inheritance layer for text
/// inside drawing shapes changes computed properties and expands the accepted reference
/// domain, so the `project` read contract was bumped again (4 → 5).
/// Presentation projection and the optional table property encoding expand the
/// observable projection contract, so the project channel advances once more.
/// The opt-in `effectiveIndents: "omit"` option removes a field the result shape
/// otherwise always carries on paragraph and heading nodes, so the `project` read
/// contract was bumped again (6 → 7).
pub const READ_CONTRACT_INSPECT: u64 = 2;
pub const READ_CONTRACT_PROJECT: u64 = 7;
pub const READ_CONTRACT_VALIDATE: u64 = 3;
/// The `tables` action's result shape (every table as a logical grid).
pub const READ_CONTRACT_TABLES: u64 = 1;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_STDOUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_STDERR_BYTES: usize = 16 * 1024 * 1024;

const REQUEST_SCHEMA_PATH: &str = "schemas/protocol/v1/request.schema.json";
const RESPONSE_SCHEMA_PATH: &str = "schemas/protocol/v1/response.schema.json";
const REGISTRY_PATH: &str = "schemas/operations/registry.json";
const SCHEMA_LOCK_PATH: &str = "schemas/schema-lock.json";
const REPAIR_OPERATION_SCHEMAS: [(&str, &str, &str, u64); 6] = [
    (
        "delete_unused_automatic_styles",
        // Bumping this schema version touches roughly ten places: the registry, the
        // per-operation schema file, the `const` in the request schema, `build.rs`,
        // `RepairOperation::version()`, the odf-core version constant, the two tables in
        // this file plus `valid_*_operation_request()`, the capabilities/parse
        // arm/`registered_operation()` in `engine.rs`, `PRODUCTION_OPERATION_ASSETS` in
        // `odf_rs_host/protocol.py`, and the README.
        "schemas/operations/delete_unused_automatic_styles-v16.schema.json",
        env!("ODF_RS_DELETE_UNUSED_AUTOMATIC_STYLES_SCHEMA_SHA256"),
        16,
    ),
    (
        "converge_duplicate_automatic_styles",
        "schemas/operations/converge_duplicate_automatic_styles-v21.schema.json",
        env!("ODF_RS_CONVERGE_DUPLICATE_AUTOMATIC_STYLES_SCHEMA_SHA256"),
        21,
    ),
    (
        "delete_duplicate_automatic_style_definitions",
        "schemas/operations/delete_duplicate_automatic_style_definitions-v2.schema.json",
        env!("ODF_RS_DELETE_DUPLICATE_AUTOMATIC_STYLE_DEFINITIONS_SCHEMA_SHA256"),
        2,
    ),
    (
        "bind_document_settings",
        "schemas/operations/bind_document_settings-v1.schema.json",
        env!("ODF_RS_BIND_DOCUMENT_SETTINGS_SCHEMA_SHA256"),
        1,
    ),
    (
        "complete_layout_grid",
        "schemas/operations/complete_layout_grid-v1.schema.json",
        env!("ODF_RS_COMPLETE_LAYOUT_GRID_SCHEMA_SHA256"),
        1,
    ),
    (
        "disable_external_leading_under_word_grid_metrics",
        "schemas/operations/disable_external_leading_under_word_grid_metrics-v1.schema.json",
        env!("ODF_RS_DISABLE_EXTERNAL_LEADING_SCHEMA_SHA256"),
        1,
    ),
];

/// The seven `apply`-side production operations, each at its current version. Earlier
/// versions are not kept in the registry and the protocol always rejects them; why each
/// one was replaced is recorded in `CHANGELOG.md`.
const OPERATION_SCHEMAS: [(&str, &str, &str, u64); 7] = [
    (
        "set_style_properties",
        "schemas/operations/set_style_properties-v8.schema.json",
        env!("ODF_RS_SET_STYLE_PROPERTIES_SCHEMA_SHA256"),
        8,
    ),
    (
        "create_paragraph_style",
        "schemas/operations/create_paragraph_style-v3.schema.json",
        env!("ODF_RS_CREATE_PARAGRAPH_STYLE_SCHEMA_SHA256"),
        3,
    ),
    (
        "reanchor_paragraph_style",
        "schemas/operations/reanchor_paragraph_style-v3.schema.json",
        env!("ODF_RS_REANCHOR_PARAGRAPH_STYLE_SCHEMA_SHA256"),
        3,
    ),
    (
        "set_page_layout_properties",
        "schemas/operations/set_page_layout_properties-v1.schema.json",
        env!("ODF_RS_SET_PAGE_LAYOUT_PROPERTIES_SCHEMA_SHA256"),
        1,
    ),
    (
        "replace_text_block",
        "schemas/operations/replace_text_block-v3.schema.json",
        env!("ODF_RS_REPLACE_TEXT_BLOCK_SCHEMA_SHA256"),
        3,
    ),
    (
        "set_cell_range_values",
        "schemas/operations/set_cell_range_values-v3.schema.json",
        env!("ODF_RS_SET_CELL_RANGE_VALUES_SCHEMA_SHA256"),
        3,
    ),
    (
        "replace_text_frame_text",
        "schemas/operations/replace_text_frame_text-v4.schema.json",
        env!("ODF_RS_REPLACE_TEXT_FRAME_TEXT_SCHEMA_SHA256"),
        4,
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum ProtocolRequest {
    Inspect(InspectRequest),
    /// Read-only computed-style projection.
    Project(ProjectRequest),
    Validate(ValidateRequest),
    Apply(ApplyRequest),
    /// Read-only logical grids of a text document's tables.
    Tables(TablesRequest),
    /// Repair. Preconditions do not include schema compliance; gated on preservation and
    /// metric-improvement checks instead.
    Repair(RepairRequest),
}

impl ProtocolRequest {
    #[must_use]
    pub fn request_id(&self) -> &str {
        match self {
            Self::Inspect(request) => &request.request_id,
            Self::Project(request) => &request.request_id,
            Self::Validate(request) => &request.request_id,
            Self::Apply(request) => &request.request_id,
            Self::Tables(request) => &request.request_id,
            Self::Repair(request) => &request.request_id,
        }
    }

    #[must_use]
    pub const fn action(&self) -> &'static str {
        match self {
            Self::Inspect(_) => "inspect",
            Self::Project(_) => "project",
            Self::Validate(_) => "validate",
            Self::Apply(_) => "apply",
            Self::Tables(_) => "tables",
            Self::Repair(_) => "repair",
        }
    }

    #[must_use]
    pub fn source(&self) -> &str {
        match self {
            Self::Inspect(request) => &request.source,
            Self::Project(request) => &request.source,
            Self::Validate(request) => &request.source,
            Self::Apply(request) => &request.source,
            Self::Tables(request) => &request.source,
            Self::Repair(request) => &request.source,
        }
    }

    #[must_use]
    pub fn expected_source_sha256(&self) -> &str {
        match self {
            Self::Inspect(request) => &request.expected_source_sha256,
            Self::Project(request) => &request.expected_source_sha256,
            Self::Validate(request) => &request.expected_source_sha256,
            Self::Apply(request) => &request.expected_source_sha256,
            Self::Tables(request) => &request.expected_source_sha256,
            Self::Repair(request) => &request.expected_source_sha256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectRequest {
    pub protocol_version: u64,
    pub request_id: String,
    pub source: String,
    pub expected_source_sha256: String,
    pub options: InspectOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectOptions {}

/// A `project` request. Read-only; its options page and filter the projection.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectRequest {
    pub protocol_version: u64,
    pub request_id: String,
    pub source: String,
    pub expected_source_sha256: String,
    pub options: ProjectOptions,
}

/// How projected computed properties are represented in the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PropertyEncoding {
    #[default]
    Inline,
    Table,
}

/// Whether paragraph and heading nodes carry `effectiveIndents` in the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EffectiveIndentsMode {
    #[default]
    Include,
    Omit,
}

/// `offset` is the starting point of the returned window; the window size is chosen by
/// the tool according to its byte budget. `addresses` keeps only the nodes at those
/// addresses, `property_keys` only those computed properties, and `effective_indents`
/// set to `Omit` drops every node's indents; the window pages through what remains.
/// `property_encoding` changes only how that finished window is represented.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectOptions {
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub addresses: Option<Vec<String>>,
    #[serde(default)]
    pub property_keys: Option<Vec<String>>,
    #[serde(default)]
    pub effective_indents: EffectiveIndentsMode,
    #[serde(default)]
    pub property_encoding: PropertyEncoding,
}

/// A `tables` request. Read-only; its options page and filter the tables.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TablesRequest {
    pub protocol_version: u64,
    pub request_id: String,
    pub source: String,
    pub expected_source_sha256: String,
    pub options: TablesOptions,
}

/// `offset` is the index of the first table in the returned window; the window size is
/// chosen by the tool according to its byte budget and never splits a table.
/// `addresses` keeps only the tables at those addresses, and the window pages through
/// what remains.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TablesOptions {
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub addresses: Option<Vec<String>>,
}

/// A `repair` request. Its shape mirrors `apply`, but at most one operation is allowed,
/// and `validationProfile` is required.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepairRequest {
    pub protocol_version: u64,
    pub request_id: String,
    pub source: String,
    pub expected_source_sha256: String,
    pub output: String,
    pub operations: Vec<Value>,
    pub options: RepairOptions,
    pub expected_plan_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepairOptions {
    pub validation_profile: ValidationProfile,
    pub odf_version: Option<String>,
    pub mode: ApplyMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidateRequest {
    pub protocol_version: u64,
    pub request_id: String,
    pub source: String,
    pub expected_source_sha256: String,
    pub options: ValidationOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidationOptions {
    pub validation_profile: ValidationProfile,
    pub odf_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyRequest {
    pub protocol_version: u64,
    pub request_id: String,
    pub source: String,
    pub expected_source_sha256: String,
    pub output: String,
    pub operations: Vec<OperationRequest>,
    pub options: ApplyOptions,
    pub expected_plan_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyOptions {
    pub validation_profile: ValidationProfile,
    pub odf_version: Option<String>,
    pub mode: ApplyMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApplyMode {
    Plan,
    Commit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperationRequest {
    pub name: String,
    pub operation_version: u64,
    pub target: Value,
    pub arguments: Value,
    pub preconditions: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ExperimentalOperationArguments {
    pub replacement_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ExperimentalOperationPreconditions {
    pub current_text_sha256: String,
    pub expected_matches: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProductionOperationPreconditions {
    pub expected_matches: u64,
    pub expected_value_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StyleOperationTarget {
    pub document_family: String,
    pub anchor_type: String,
    pub anchor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StyleAssignmentArguments {
    pub property_key: String,
    pub property_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SetStylePropertiesArguments {
    pub style_properties: Vec<StyleAssignmentArguments>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateStyleArguments {
    #[serde(default)]
    pub parent_style_name: Option<String>,
    pub style_properties: Vec<StyleAssignmentArguments>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReanchorArguments {
    pub style_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StyleNamePreconditions {
    pub expected_style_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SetPageLayoutPropertiesArguments {
    pub page_layout_properties: Vec<StyleAssignmentArguments>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PageLayoutPreconditions {
    pub expected_page_layout_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateStylePreconditions {
    pub expected_absent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TextBlockTarget {
    pub document_family: String,
    pub anchor_type: String,
    pub anchor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TextOperationArguments {
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CellRangeTarget {
    pub document_family: String,
    pub sheet_name: String,
    pub range: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CellRangeArguments {
    pub values: Vec<Vec<ScalarOperationValue>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum ScalarOperationValue {
    String { value: String },
    Number { value: serde_json::Number },
    Boolean { value: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PresentationTextTarget {
    pub document_family: String,
    pub slide_name: String,
    pub frame_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ErrorCategory {
    Protocol,
    Policy,
    Document,
    Resource,
    Operation,
    Tool,
}

impl ErrorCategory {
    /// A closed mapping shared with the Host protocol verifier's own copy.
    #[must_use]
    pub const fn exit(&self) -> u8 {
        match self {
            Self::Protocol | Self::Policy => 2,
            Self::Document => 3,
            Self::Resource => 4,
            Self::Operation => 5,
            Self::Tool => 6,
        }
    }
}

macro_rules! protocol_codes {
    ($( $variant:ident => ($code:literal, $category:ident, $retryable:literal) ),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ProtocolCode {
            $( $variant, )+
        }

        impl ProtocolCode {
            /// Every public protocol code that can be emitted; generated from the same
            /// macro input as the enum itself.
            pub const ALL: &'static [Self] = &[
                $( Self::$variant, )+
            ];

            #[must_use]
            pub const fn as_str(&self) -> &'static str {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            #[must_use]
            pub const fn category(&self) -> ErrorCategory {
                match self {
                    $( Self::$variant => ErrorCategory::$category, )+
                }
            }

            /// `error.retryable`: derived from the code, not decided ad hoc by each call
            /// site.
            ///
            /// This must stay part of the macro input rather than being written as
            /// `matches!(self, Self::ResourceCancelled)` — the latter would let a newly
            /// added variant silently default to `false`, which is exactly the kind of
            /// drift this table exists to prevent.
            #[must_use]
            pub const fn retryable(&self) -> bool {
                match self {
                    $( Self::$variant => $retryable, )+
                }
            }
        }
    };
}

protocol_codes! {
    OperationArgumentInvalid => ("OPERATION_ARGUMENT_INVALID", Operation, false),
    OperationDocumentFamilyMismatch => ("OPERATION_DOCUMENT_FAMILY_MISMATCH", Operation, false),
    OperationNoChange => ("OPERATION_NO_CHANGE", Operation, false),
    OperationPostconditionFailed => ("OPERATION_POSTCONDITION_FAILED", Operation, false),
    OperationPreconditionFailed => ("OPERATION_PRECONDITION_FAILED", Operation, false),
    OperationStyleAlreadyExists => ("OPERATION_STYLE_ALREADY_EXISTS", Operation, false),
    OperationStyleCowExhausted => ("OPERATION_STYLE_COW_EXHAUSTED", Operation, false),
    OperationStyleKeyUnsupported => ("OPERATION_STYLE_KEY_UNSUPPORTED", Operation, false),
    OperationStyleNotFound => ("OPERATION_STYLE_NOT_FOUND", Operation, false),
    OperationStylePreconditionMismatch => ("OPERATION_STYLE_PRECONDITION_MISMATCH", Operation, false),
    OperationStyleTargetInvalid => ("OPERATION_STYLE_TARGET_INVALID", Operation, false),
    OperationTargetAmbiguous => ("OPERATION_TARGET_AMBIGUOUS", Operation, false),
    OperationTargetMissing => ("OPERATION_TARGET_MISSING", Operation, false),
    OperationTargetOverlap => ("OPERATION_TARGET_OVERLAP", Operation, false),
    OperationTargetUnsupported => ("OPERATION_TARGET_UNSUPPORTED", Operation, false),
    OperationUnsupported => ("OPERATION_UNSUPPORTED", Operation, false),
    PlanHashMismatch => ("PLAN_HASH_MISMATCH", Document, false),
    PlanPreconditionMismatch => ("PLAN_PRECONDITION_MISMATCH", Document, false),
    PolicyPathRejected => ("POLICY_PATH_REJECTED", Policy, false),
    ProjectionAddressNotFound => ("PROJECTION_ADDRESS_NOT_FOUND", Document, false),
    ProjectionNodeExceedsWindowBudget => ("PROJECTION_NODE_EXCEEDS_WINDOW_BUDGET", Resource, false),
    ProjectionSourceUnsupported => ("PROJECTION_SOURCE_UNSUPPORTED", Document, false),
    ProtocolActionUnsupported => ("PROTOCOL_ACTION_UNSUPPORTED", Protocol, false),
    ProtocolInvalidRequest => ("PROTOCOL_INVALID_REQUEST", Protocol, false),
    ProtocolVersionUnsupported => ("PROTOCOL_VERSION_UNSUPPORTED", Protocol, false),
    RepairMetricNotImproved => ("REPAIR_METRIC_NOT_IMPROVED", Operation, false),
    RepairPreconditionUnsupported => ("REPAIR_PRECONDITION_UNSUPPORTED", Operation, false),
    // A part that the manifest declares to be XML but that this tool cannot read.
    // Kept deliberately distinct from the previous code, so a caller can tell "some part
    // of this document does not parse" apart from "the operation itself failed".
    //
    // The contract: the underlying reason is carried verbatim per instance — `detail`
    // names the part and the underlying cause identifier. Resource and control
    // conditions never land on this code; they pass straight through to their own,
    // existing resource codes.
    RepairXmlPartUnreadable => ("REPAIR_XML_PART_UNREADABLE", Operation, false),
    RepairPreservationViolation => ("REPAIR_PRESERVATION_VIOLATION", Operation, false),
    ResourceCancelled => ("RESOURCE_CANCELLED", Resource, true),
    ResourceDeadlineExceeded => ("RESOURCE_DEADLINE_EXCEEDED", Resource, false),
    ResourceRequestLimit => ("RESOURCE_REQUEST_LIMIT", Resource, false),
    ResourceResponseLimit => ("RESOURCE_RESPONSE_LIMIT", Resource, false),
    ResourceValidationLimit => ("RESOURCE_VALIDATION_LIMIT", Resource, false),
    SourceDocumentInvalid => ("SOURCE_DOCUMENT_INVALID", Document, false),
    SourceHashMismatch => ("SOURCE_HASH_MISMATCH", Document, false),
    SourcePartAbsent => ("SOURCE_PART_ABSENT", Document, false),
    // A table's cells cannot be laid out as one grid (a cell under another cell's span,
    // overlapping spans, a span past the last row, or a covered cell outside every
    // span). The message names the table, the kind of conflict and the position.
    TableGridConflict => ("TABLE_GRID_CONFLICT", Document, false),
    // A table has more grid positions or declared columns than the fixed limit, or its
    // serialized grid alone exceeds the window byte budget; the message says which.
    TableGridExceedsLimit => ("TABLE_GRID_EXCEEDS_LIMIT", Resource, false),
    ToolInternalFailure => ("TOOL_INTERNAL_FAILURE", Tool, false),
    ToolIoFailure => ("TOOL_IO_FAILURE", Tool, false),
    ToolSchemaAssetFailure => ("TOOL_SCHEMA_ASSET_FAILURE", Tool, false),
    ToolSerializeFailure => ("TOOL_SERIALIZE_FAILURE", Tool, false),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolFailure {
    pub exit: u8,
    pub code: &'static str,
    pub category: ErrorCategory,
    pub message: Cow<'static, str>,
    pub retryable: bool,
    pub request_id: String,
    pub action: Option<String>,
    pub diagnostics: Vec<ValidationDiagnostic>,
    pub result: Option<Value>,
}

impl ProtocolFailure {
    #[must_use]
    pub fn invalid_request() -> Self {
        Self::new(
            ProtocolCode::ProtocolInvalidRequest,
            "Request does not match protocol schema",
        )
    }

    #[must_use]
    pub fn new(code: ProtocolCode, message: &'static str) -> Self {
        let category = code.category();
        Self {
            exit: category.exit(),
            code: code.as_str(),
            category,
            message: Cow::Borrowed(message),
            retryable: code.retryable(),
            request_id: "unknown".to_owned(),
            action: None,
            diagnostics: Vec::new(),
            result: None,
        }
    }

    /// Replaces the fixed message with one that names the instance, for codes whose
    /// message carries a location (for example `TABLE_GRID_CONFLICT`). The message must
    /// not contain document content.
    #[must_use]
    pub fn with_message(mut self, message: String) -> Self {
        self.message = Cow::Owned(message);
        self
    }

    #[must_use]
    pub fn context(mut self, request_id: &str, action: Option<&str>) -> Self {
        if valid_request_id(request_id) {
            self.request_id = request_id.to_owned();
        }
        self.action = action.map(str::to_owned);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub source_revision: &'static str,
    pub build_target: &'static str,
}

impl Default for ToolInfo {
    fn default() -> Self {
        Self {
            name: "odf-tool",
            version: concat!(env!("CARGO_PKG_VERSION"), "-experimental"),
            source_revision: env!("ODF_RS_SOURCE_REVISION"),
            build_target: env!("ODF_RS_BUILD_TARGET"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub protocol_schema_sha256: String,
    pub operation_registry_sha256: String,
    pub schema_lock_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetInventory {
    pub provenance: Provenance,
    pub request_schema_sha256: String,
    pub response_schema_sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorBody<'a> {
    pub code: &'a str,
    pub category: ErrorCategory,
    pub message: &'a str,
    pub retryable: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorResponse<'a> {
    pub protocol_version: u64,
    pub request_id: &'a str,
    pub status: &'static str,
    pub action: Option<&'a str>,
    pub error: ErrorBody<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<&'a Value>,
    pub diagnostics: &'a [ValidationDiagnostic],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<&'a Provenance>,
}

pub fn error_response<'a>(
    failure: &'a ProtocolFailure,
    provenance: Option<&'a Provenance>,
) -> ErrorResponse<'a> {
    ErrorResponse {
        protocol_version: PROTOCOL_VERSION,
        request_id: &failure.request_id,
        status: "error",
        action: failure.action.as_deref(),
        error: ErrorBody {
            code: failure.code,
            category: failure.category,
            message: &failure.message,
            retryable: failure.retryable,
        },
        result: failure.result.as_ref(),
        diagnostics: &failure.diagnostics,
        provenance,
    }
}

fn finish_serialized_error(serialized: serde_json::Result<Vec<u8>>) -> Vec<u8> {
    let mut bytes = serialized.unwrap_or_else(|_| {
        br#"{"protocolVersion":1,"requestId":"unknown","status":"error","action":null,"error":{"code":"TOOL_INTERNAL_FAILURE","category":"tool","message":"The tool could not produce a trustworthy response","retryable":false},"diagnostics":[]}"#.to_vec()
    });
    bytes.push(b'\n');
    bytes
}

pub fn serialize_error(failure: &ProtocolFailure, provenance: Option<&Provenance>) -> Vec<u8> {
    finish_serialized_error(serde_json::to_vec(&error_response(failure, provenance)))
}

pub fn parse_request(bytes: &[u8]) -> Result<ProtocolRequest, ProtocolFailure> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(ProtocolFailure::new(
            ProtocolCode::ResourceRequestLimit,
            "Request exceeded the fixed byte limit",
        ));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| ProtocolFailure::invalid_request())?;
    let request_id = value
        .get("requestId")
        .and_then(Value::as_str)
        .filter(|value| valid_request_id(value))
        .unwrap_or("unknown")
        .to_owned();
    let action = value
        .get("action")
        .and_then(Value::as_str)
        .map(str::to_owned);

    if value.get("protocolVersion").and_then(Value::as_u64) != Some(PROTOCOL_VERSION) {
        return Err(ProtocolFailure::new(
            ProtocolCode::ProtocolVersionUnsupported,
            "Protocol version is not supported",
        )
        .context(&request_id, trusted_action(action.as_deref())));
    }
    if !matches!(
        action.as_deref(),
        Some("inspect" | "project" | "validate" | "apply" | "repair" | "tables")
    ) {
        return Err(ProtocolFailure::new(
            ProtocolCode::ProtocolActionUnsupported,
            "Protocol action is not supported",
        )
        .context(&request_id, None));
    }

    // Keep an explicit schema-shaped check in front of typed deserialization.
    // This makes the accepted string alphabet independently visible at both
    // boundaries instead of relying on one enum implementation for both.
    if action.as_deref() == Some("project") && !valid_project_options_value(value.get("options")) {
        return Err(ProtocolFailure::invalid_request().context(&request_id, Some("project")));
    }

    let request: ProtocolRequest = serde_json::from_value(value).map_err(|_| {
        ProtocolFailure::invalid_request().context(&request_id, trusted_action(action.as_deref()))
    })?;
    validate_request(&request)?;
    Ok(request)
}

fn validate_request(request: &ProtocolRequest) -> Result<(), ProtocolFailure> {
    let context =
        |failure: ProtocolFailure| failure.context(request.request_id(), Some(request.action()));
    if !valid_request_id(request.request_id()) || !valid_sha256(request.expected_source_sha256()) {
        return Err(context(ProtocolFailure::invalid_request()));
    }
    match request {
        ProtocolRequest::Inspect(request) if request.protocol_version == PROTOCOL_VERSION => Ok(()),
        ProtocolRequest::Project(request) if request.protocol_version == PROTOCOL_VERSION => {
            if valid_project_options(&request.options) {
                Ok(())
            } else {
                Err(context(ProtocolFailure::invalid_request()))
            }
        }
        ProtocolRequest::Tables(request) if request.protocol_version == PROTOCOL_VERSION => {
            if valid_tables_options(&request.options) {
                Ok(())
            } else {
                Err(context(ProtocolFailure::invalid_request()))
            }
        }
        ProtocolRequest::Repair(request) if request.protocol_version == PROTOCOL_VERSION => {
            validate_odf_version(request.options.odf_version.as_deref()).map_err(&context)?;
            if request.source == request.output
                || request.operations.len() != 1
                || !valid_repair_operation_request(&request.operations[0])
                || matches!(request.options.mode, ApplyMode::Commit)
                    != request.expected_plan_sha256.is_some()
                || request
                    .expected_plan_sha256
                    .as_deref()
                    .is_some_and(|value| !valid_sha256(value))
            {
                return Err(context(ProtocolFailure::invalid_request()));
            }
            Ok(())
        }
        ProtocolRequest::Validate(request) if request.protocol_version == PROTOCOL_VERSION => {
            validate_odf_version(request.options.odf_version.as_deref()).map_err(context)
        }
        ProtocolRequest::Apply(request) if request.protocol_version == PROTOCOL_VERSION => {
            validate_odf_version(request.options.odf_version.as_deref()).map_err(&context)?;
            if request.source == request.output
                || request.operations.is_empty()
                || request.operations.len() > 100
                || request
                    .operations
                    .iter()
                    .any(|operation| !valid_operation_request(operation))
            {
                return Err(context(ProtocolFailure::invalid_request()));
            }
            match (
                request.options.mode,
                request.expected_plan_sha256.as_deref(),
            ) {
                (ApplyMode::Plan, None) => Ok(()),
                (ApplyMode::Commit, Some(hash)) if valid_sha256(hash) => Ok(()),
                _ => Err(context(ProtocolFailure::invalid_request())),
            }
        }
        _ => Err(context(ProtocolFailure::invalid_request())),
    }
}

fn valid_project_options_value(options: Option<&Value>) -> bool {
    let Some(Value::Object(options)) = options else {
        return false;
    };
    options
        .get("propertyEncoding")
        .is_none_or(|encoding| matches!(encoding.as_str(), Some("inline" | "table")))
        && options
            .get("effectiveIndents")
            .is_none_or(|mode| matches!(mode.as_str(), Some("include" | "omit")))
}

/// Mirrors the bounded filter portion of `projectOptions`: `offset` is at most 1000000,
/// and each filter list, when present, holds 1 to its maximum distinct, well-formed
/// entries. The encoding alphabet is checked on the raw value before deserialization
/// and again by [`PropertyEncoding`].
fn valid_project_options(options: &ProjectOptions) -> bool {
    fn valid_list(values: Option<&Vec<String>>, max: usize, valid: fn(&str) -> bool) -> bool {
        values.is_none_or(|values| {
            (1..=max).contains(&values.len())
                && values.iter().all(|value| valid(value))
                && values
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == values.len()
        })
    }
    options.offset <= 1_000_000
        && valid_list(options.addresses.as_ref(), 256, valid_paragraph_path)
        && valid_list(options.property_keys.as_ref(), 64, valid_style_property_key)
}

/// Mirrors `tablesOptions`: `offset` is at most 1000000, and `addresses`, when present,
/// holds 1 to 256 distinct, well-formed element paths.
fn valid_tables_options(options: &TablesOptions) -> bool {
    options.offset <= 1_000_000
        && options.addresses.as_ref().is_none_or(|addresses| {
            (1..=256).contains(&addresses.len())
                && addresses
                    .iter()
                    .all(|address| valid_paragraph_path(address))
                && addresses
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == addresses.len()
        })
}

/// `repair` only accepts vocabulary from `repairOperations`.
///
/// This is enforced at the name level: names from `productionOperations` or
/// `testOperations` are always rejected here, so which code path runs is decided by the
/// operation itself rather than chosen by the caller.
fn valid_repair_operation_request(operation: &Value) -> bool {
    let Some(object) = operation.as_object() else {
        return false;
    };
    let name = object.get("name").and_then(Value::as_str);
    let version = object.get("operationVersion").and_then(Value::as_u64);
    let document_family = repair_request_document_family(operation);
    match (name, version) {
        // Only the current version of each repair operation is accepted; every earlier
        // version falls through to the rejecting arm below.
        (Some("delete_unused_automatic_styles"), Some(16))
        | (Some("converge_duplicate_automatic_styles"), Some(21)) => {
            matches!(document_family, Some("text" | "presentation"))
        }
        (Some("delete_duplicate_automatic_style_definitions"), Some(2))
        | (Some("bind_document_settings"), Some(1))
        | (Some("complete_layout_grid"), Some(1))
        | (Some("disable_external_leading_under_word_grid_metrics"), Some(1))
        | (Some("delete_unused_converted_named_styles"), Some(4))
        | (Some("rename_converted_named_styles"), Some(4)) => document_family == Some("text"),
        (Some("experimental_drop_unused_paragraph_styles"), Some(0)) => {
            cfg!(feature = "protocol-test-operation") && document_family == Some("text")
        }
        _ => false,
    }
}

pub(super) fn repair_request_document_family(operation: &Value) -> Option<&str> {
    operation.get("target")?.get("documentFamily")?.as_str()
}

fn valid_operation_request(operation: &OperationRequest) -> bool {
    if operation.name.is_empty()
        || operation.name.len() > 64
        || !operation
            .name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return false;
    }
    match (operation.name.as_str(), operation.operation_version) {
        ("replace_text_block", 3) => {
            let Ok(target) = serde_json::from_value::<TextBlockTarget>(operation.target.clone())
            else {
                return false;
            };
            let Ok(arguments) =
                serde_json::from_value::<TextOperationArguments>(operation.arguments.clone())
            else {
                return false;
            };
            target.document_family == "text"
                && target.anchor_type == "bookmark"
                && valid_semantic_name(&target.anchor)
                && arguments.text.chars().count() <= 100_000
                && valid_production_preconditions(operation.preconditions.as_ref())
        }
        ("set_cell_range_values", 3) => {
            let Ok(target) = serde_json::from_value::<CellRangeTarget>(operation.target.clone())
            else {
                return false;
            };
            let Ok(arguments) =
                serde_json::from_value::<CellRangeArguments>(operation.arguments.clone())
            else {
                return false;
            };
            target.document_family == "spreadsheet"
                && valid_semantic_name(&target.sheet_name)
                && valid_a1_lexical(&target.range)
                && valid_scalar_matrix(&arguments.values)
                && valid_production_preconditions(operation.preconditions.as_ref())
        }
        // The character limit is aligned with EditEngine's paragraph limit; only v4 is
        // accepted.
        ("replace_text_frame_text", 4) => {
            let Ok(target) =
                serde_json::from_value::<PresentationTextTarget>(operation.target.clone())
            else {
                return false;
            };
            let Ok(arguments) =
                serde_json::from_value::<TextOperationArguments>(operation.arguments.clone())
            else {
                return false;
            };
            target.document_family == "presentation"
                && valid_semantic_name(&target.slide_name)
                && valid_semantic_name(&target.frame_name)
                && arguments.text.chars().count() <= 16_000
                && valid_production_preconditions(operation.preconditions.as_ref())
        }
        // Style operation.
        ("set_style_properties", 8) => {
            let Ok(target) =
                serde_json::from_value::<StyleOperationTarget>(operation.target.clone())
            else {
                return false;
            };
            let Ok(arguments) =
                serde_json::from_value::<SetStylePropertiesArguments>(operation.arguments.clone())
            else {
                return false;
            };
            let Some(preconditions) = operation.preconditions.clone() else {
                return false;
            };
            let Ok(preconditions) = serde_json::from_value::<StyleNamePreconditions>(preconditions)
            else {
                return false;
            };
            let anchor_ok = match target.anchor_type.as_str() {
                "paragraph-path" => valid_paragraph_path(&target.anchor),
                "style-name" => {
                    valid_semantic_name(&target.anchor)
                        && preconditions.expected_style_name == target.anchor
                }
                _ => return false,
            };
            target.document_family == "text"
                && anchor_ok
                && valid_style_properties(&arguments.style_properties)
                && valid_semantic_name(&preconditions.expected_style_name)
        }
        ("create_paragraph_style", 3) => {
            let Ok(target) =
                serde_json::from_value::<StyleOperationTarget>(operation.target.clone())
            else {
                return false;
            };
            let Ok(arguments) =
                serde_json::from_value::<CreateStyleArguments>(operation.arguments.clone())
            else {
                return false;
            };
            let Some(preconditions) = operation.preconditions.clone() else {
                return false;
            };
            let Ok(preconditions) =
                serde_json::from_value::<CreateStylePreconditions>(preconditions)
            else {
                return false;
            };
            target.document_family == "text"
                && target.anchor_type == "style-catalog"
                && valid_semantic_name(&target.anchor)
                && (1..=32).contains(&arguments.style_properties.len())
                && arguments
                    .style_properties
                    .iter()
                    .all(valid_style_assignment)
                && arguments
                    .parent_style_name
                    .as_deref()
                    .is_none_or(valid_semantic_name)
                && preconditions.expected_absent
        }
        ("reanchor_paragraph_style", 3) => {
            let Ok(target) =
                serde_json::from_value::<StyleOperationTarget>(operation.target.clone())
            else {
                return false;
            };
            let Ok(arguments) =
                serde_json::from_value::<ReanchorArguments>(operation.arguments.clone())
            else {
                return false;
            };
            let Some(preconditions) = operation.preconditions.clone() else {
                return false;
            };
            let Ok(preconditions) = serde_json::from_value::<StyleNamePreconditions>(preconditions)
            else {
                return false;
            };
            target.document_family == "text"
                && target.anchor_type == "paragraph-path"
                && valid_paragraph_path(&target.anchor)
                && valid_semantic_name(&arguments.style_name)
                && valid_semantic_name(&preconditions.expected_style_name)
        }
        ("set_page_layout_properties", 1) => {
            let Ok(target) =
                serde_json::from_value::<StyleOperationTarget>(operation.target.clone())
            else {
                return false;
            };
            let Ok(arguments) = serde_json::from_value::<SetPageLayoutPropertiesArguments>(
                operation.arguments.clone(),
            ) else {
                return false;
            };
            let Some(preconditions) = operation.preconditions.clone() else {
                return false;
            };
            let Ok(preconditions) =
                serde_json::from_value::<PageLayoutPreconditions>(preconditions)
            else {
                return false;
            };
            target.document_family == "text"
                && target.anchor_type == "master-page-name"
                && valid_semantic_name(&target.anchor)
                && valid_page_layout_properties(&arguments.page_layout_properties)
                && valid_semantic_name(&preconditions.expected_page_layout_name)
        }
        ("experimental_replace_text", 0) if cfg!(feature = "protocol-test-operation") => {
            let Some(target) = operation.target.as_str() else {
                return false;
            };
            let Ok(arguments) = serde_json::from_value::<ExperimentalOperationArguments>(
                operation.arguments.clone(),
            ) else {
                return false;
            };
            let Some(preconditions) = operation.preconditions.clone() else {
                return false;
            };
            let Ok(preconditions) =
                serde_json::from_value::<ExperimentalOperationPreconditions>(preconditions)
            else {
                return false;
            };
            (1..=1024).contains(&target.len())
                && arguments.replacement_text.len() <= 4096
                && valid_sha256(&preconditions.current_text_sha256)
                && (1..=1000).contains(&preconditions.expected_matches)
        }
        _ => false,
    }
}

fn valid_production_preconditions(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let Ok(value) = serde_json::from_value::<ProductionOperationPreconditions>(value.clone())
    else {
        return false;
    };
    value.expected_matches == 1 && valid_sha256(&value.expected_value_sha256)
}

/// A `paragraph-path` anchor (an element-index path).
fn valid_paragraph_path(value: &str) -> bool {
    let parts: Vec<&str> = value.split('/').collect();
    !parts.is_empty()
        && parts.len() <= 16
        && parts.iter().all(|part| {
            (1..=4).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// A property key of the form `style:<props>-properties/<prefix>:<local>`.
fn valid_style_property_key(value: &str) -> bool {
    if value.len() > 128 {
        return false;
    }
    let Some((element, attribute)) = value.split_once('/') else {
        return false;
    };
    let Some(local) = element.strip_prefix("style:") else {
        return false;
    };
    if !local.ends_with("-properties")
        || !local
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
    {
        return false;
    }
    let Some((prefix, name)) = attribute.split_once(':') else {
        return false;
    };
    prefix
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase())
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// `set_style_properties`' `styleProperties`: 1 to 32 well-formed assignments with
/// distinct keys.
fn valid_style_properties(assignments: &[StyleAssignmentArguments]) -> bool {
    (1..=32).contains(&assignments.len())
        && assignments.iter().all(valid_style_assignment)
        && assignments
            .iter()
            .map(|assignment| assignment.property_key.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == assignments.len()
}

fn valid_style_assignment(assignment: &StyleAssignmentArguments) -> bool {
    valid_style_property_key(&assignment.property_key)
        && (1..=1024).contains(&assignment.property_value.chars().count())
}

/// `set_page_layout_properties`' `pageLayoutProperties`: 1 to 32 assignments with
/// distinct keys, each one inside `style:page-layout-properties`.
fn valid_page_layout_properties(assignments: &[StyleAssignmentArguments]) -> bool {
    (1..=32).contains(&assignments.len())
        && assignments.iter().all(|assignment| {
            valid_page_layout_property_key(&assignment.property_key)
                && (1..=1024).contains(&assignment.property_value.chars().count())
        })
        && assignments
            .iter()
            .map(|assignment| assignment.property_key.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == assignments.len()
}

/// Mirrors the operation schema's `pageLayoutPropertyKey` pattern,
/// `^style:page-layout-properties/(fo|style):[a-zA-Z][a-zA-Z0-9-]*$`. It is
/// deliberately **narrower** than `valid_style_property_key()`, which accepts any
/// `style:*-properties` element segment and any lowercase prefix: a page layout has
/// no `style:family`, so the fence cannot be delegated to a per-family table.
fn valid_page_layout_property_key(value: &str) -> bool {
    if value.len() > 128 {
        return false;
    }
    let Some(attribute) = value.strip_prefix("style:page-layout-properties/") else {
        return false;
    };
    let Some((prefix, local)) = attribute.split_once(':') else {
        return false;
    };
    matches!(prefix, "fo" | "style")
        && local
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && local
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn valid_semantic_name(value: &str) -> bool {
    let count = value.chars().count();
    (1..=128).contains(&count)
        && !value.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '/' | '\\' | ':' | '@' | '*' | '[' | ']' | '<' | '>' | '\"' | '\''
                )
        })
}

fn valid_a1_lexical(value: &str) -> bool {
    if value.len() > 32 {
        return false;
    }
    let mut parts = value.split(':');
    let Some(first) = parts.next() else {
        return false;
    };
    let second = parts.next();
    parts.next().is_none()
        && valid_a1_cell(first)
        && second.is_none_or(valid_a1_cell)
        && second != Some(first)
}

fn valid_a1_cell(value: &str) -> bool {
    let Some(split) = value.find(|character: char| character.is_ascii_digit()) else {
        return false;
    };
    let (column, row) = value.split_at(split);
    !column.is_empty()
        && column.bytes().all(|byte| byte.is_ascii_uppercase())
        && !row.is_empty()
        && !row.starts_with('0')
        && row.bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_scalar_matrix(values: &[Vec<ScalarOperationValue>]) -> bool {
    let Some(width) = values.first().map(Vec::len) else {
        return false;
    };
    width != 0
        && values
            .len()
            .checked_mul(width)
            .is_some_and(|area| area <= 10_000)
        && values.iter().all(|row| {
            row.len() == width
                && row.iter().all(|value| match value {
                    ScalarOperationValue::String { value } => value.chars().count() <= 100_000,
                    ScalarOperationValue::Number { value } => {
                        canonical_finite_number(&value.to_string()).is_ok()
                    }
                    ScalarOperationValue::Boolean { .. } => true,
                })
        })
}

/// The accepted set is derived from `OdfVersion::ALL` (the single source of truth); a
/// test binds it to the schema's enum.
fn validate_odf_version(value: Option<&str>) -> Result<(), ProtocolFailure> {
    if value.is_none_or(|value| {
        odf_core::ValidationOdfVersion::ALL
            .iter()
            .any(|version| version.as_str() == value)
    }) {
        Ok(())
    } else {
        Err(ProtocolFailure::invalid_request())
    }
}

fn trusted_action(action: Option<&str>) -> Option<&str> {
    action.filter(|value| {
        matches!(
            *value,
            "inspect" | "project" | "validate" | "apply" | "repair" | "tables"
        )
    })
}

#[must_use]
pub fn valid_request_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[must_use]
pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn verify_assets(root: &Path) -> Result<AssetInventory, ProtocolFailure> {
    let request = read_asset(root, REQUEST_SCHEMA_PATH)?;
    let response = read_asset(root, RESPONSE_SCHEMA_PATH)?;
    let registry = read_asset(root, REGISTRY_PATH)?;
    let schema_lock = read_asset(root, SCHEMA_LOCK_PATH)?;

    let request_hash = sha256_hex(&request);
    let response_hash = sha256_hex(&response);
    let registry_hash = sha256_hex(&registry);
    let schema_lock_hash = sha256_hex(&schema_lock);
    let mut bundle = Vec::with_capacity(request.len() + response.len() + 1);
    bundle.extend_from_slice(&request);
    bundle.push(0);
    bundle.extend_from_slice(&response);
    let protocol_hash = sha256_hex(&bundle);

    let expected = [
        (request_hash.as_str(), env!("ODF_RS_REQUEST_SCHEMA_SHA256")),
        (
            response_hash.as_str(),
            env!("ODF_RS_RESPONSE_SCHEMA_SHA256"),
        ),
        (
            protocol_hash.as_str(),
            env!("ODF_RS_PROTOCOL_SCHEMA_SHA256"),
        ),
        (
            registry_hash.as_str(),
            env!("ODF_RS_OPERATION_REGISTRY_SHA256"),
        ),
        (schema_lock_hash.as_str(), env!("ODF_RS_SCHEMA_LOCK_SHA256")),
    ];
    if expected.iter().any(|(actual, expected)| actual != expected) {
        return Err(ProtocolFailure::new(
            ProtocolCode::ToolSchemaAssetFailure,
            "A fixed protocol or schema asset failed integrity verification",
        ));
    }
    verify_operation_schemas(root, &registry)?;
    verify_repair_operation_schemas(root, &registry)?;
    Ok(AssetInventory {
        provenance: Provenance {
            protocol_schema_sha256: protocol_hash,
            operation_registry_sha256: registry_hash,
            schema_lock_sha256: schema_lock_hash,
        },
        request_schema_sha256: request_hash,
        response_schema_sha256: response_hash,
    })
}

fn verify_operation_schemas(root: &Path, registry: &[u8]) -> Result<(), ProtocolFailure> {
    let value: Value = serde_json::from_slice(registry).map_err(|_| schema_asset_failure())?;
    let entries = value
        .get("productionOperations")
        .and_then(Value::as_array)
        .ok_or_else(schema_asset_failure)?;
    if entries.len() != OPERATION_SCHEMAS.len() {
        return Err(schema_asset_failure());
    }
    for (name, path, expected_hash, version) in OPERATION_SCHEMAS {
        let schema = read_asset(root, path)?;
        let actual_hash = sha256_hex(&schema);
        if actual_hash != expected_hash || serde_json::from_slice::<Value>(&schema).is_err() {
            return Err(schema_asset_failure());
        }
        let matches = entries
            .iter()
            .filter(|entry| {
                entry.get("name").and_then(Value::as_str) == Some(name)
                    && entry.get("operationVersion").and_then(Value::as_u64) == Some(version)
                    && entry.get("schemaPath").and_then(Value::as_str) == Some(path)
                    && entry.get("schemaSha256").and_then(Value::as_str)
                        == Some(actual_hash.as_str())
                    && entry.get("production").and_then(Value::as_bool) == Some(true)
            })
            .count();
        if matches != 1 {
            return Err(schema_asset_failure());
        }
    }
    Ok(())
}

/// Integrity of production repair operation assets; also the enforcement point for the
/// section-partitioning rule below.
fn verify_repair_operation_schemas(root: &Path, registry: &[u8]) -> Result<(), ProtocolFailure> {
    let value: Value = serde_json::from_slice(registry).map_err(|_| schema_asset_failure())?;
    let section = |name: &str| -> Result<Vec<String>, ProtocolFailure> {
        Ok(value
            .get(name)
            .and_then(Value::as_array)
            .ok_or_else(schema_asset_failure)?
            .iter()
            .filter_map(|entry| entry.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect())
    };
    let repair = section("repairOperations")?;
    // `repairOperations`'s names must not intersect the other two sections.
    for other in ["productionOperations", "testOperations"] {
        let names = section(other)?;
        if repair.iter().any(|name| names.contains(name)) {
            return Err(schema_asset_failure());
        }
    }

    let entries = value
        .get("repairOperations")
        .and_then(Value::as_array)
        .ok_or_else(schema_asset_failure)?;
    for (name, path, expected_hash, version) in REPAIR_OPERATION_SCHEMAS {
        let schema = read_asset(root, path)?;
        let actual_hash = sha256_hex(&schema);
        if actual_hash != expected_hash || serde_json::from_slice::<Value>(&schema).is_err() {
            return Err(schema_asset_failure());
        }
        let matches = entries
            .iter()
            .filter(|entry| {
                entry.get("name").and_then(Value::as_str) == Some(name)
                    && entry.get("operationVersion").and_then(Value::as_u64) == Some(version)
                    && entry.get("schemaPath").and_then(Value::as_str) == Some(path)
                    && entry.get("schemaSha256").and_then(Value::as_str)
                        == Some(actual_hash.as_str())
                    && entry.get("production").and_then(Value::as_bool) == Some(true)
            })
            .count();
        if matches != 1 {
            return Err(schema_asset_failure());
        }
    }

    // The loop above only covers the production records listed in
    // `REPAIR_OPERATION_SCHEMAS`, whose hashes are pinned into the binary at build time
    // by `build.rs`. `repairOperations` also holds `testBuildOnly` experimental
    // operations, whose `schemaSha256` would otherwise be recomputed by nothing — a field
    // that looks like a guarantee but is not one is worse than not having the field at
    // all.
    //
    // So: every record that declares both `schemaPath` and `schemaSha256` is verified
    // against the file's actual content. This is a weaker guarantee than for the
    // production records — it checks that the registry and the file agree, not a hash
    // pinned into the binary, so it catches a one-sided tamper but not a coordinated
    // change to both sides. Test-build-only records can never be dispatched in a
    // production build, so no build-time constant is added for them either.
    for entry in entries {
        let (Some(path), Some(declared)) = (
            entry.get("schemaPath").and_then(Value::as_str),
            entry.get("schemaSha256").and_then(Value::as_str),
        ) else {
            continue;
        };
        let schema = read_asset(root, path)?;
        if sha256_hex(&schema) != declared || serde_json::from_slice::<Value>(&schema).is_err() {
            return Err(schema_asset_failure());
        }
    }
    Ok(())
}

fn schema_asset_failure() -> ProtocolFailure {
    ProtocolFailure::new(
        ProtocolCode::ToolSchemaAssetFailure,
        "A fixed protocol or schema asset failed integrity verification",
    )
}

fn read_asset(root: &Path, relative: &str) -> Result<Vec<u8>, ProtocolFailure> {
    fs::read(root.join(relative)).map_err(|_| {
        ProtocolFailure::new(
            ProtocolCode::ToolSchemaAssetFailure,
            "A fixed protocol or schema asset failed integrity verification",
        )
    })
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn collect_rust_sources(directory: &Path, output: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(directory).expect("read Rust source directory") {
            let path = entry.expect("read Rust source entry").path();
            if path.is_dir() {
                collect_rust_sources(&path, output);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                output.push(path);
            }
        }
    }

    #[test]
    fn project_filters_are_validated_like_the_request_schema() {
        let request = |options: ProjectOptions| {
            ProtocolRequest::Project(ProjectRequest {
                protocol_version: PROTOCOL_VERSION,
                request_id: "project-filter".to_owned(),
                source: "source.odt".to_owned(),
                expected_source_sha256: "0".repeat(64),
                options,
            })
        };
        let owned = |values: &[&str]| -> Vec<String> {
            values.iter().map(|value| (*value).to_owned()).collect()
        };
        let options = |addresses: Option<&[&str]>, keys: Option<&[&str]>| ProjectOptions {
            offset: 0,
            addresses: addresses.map(owned),
            property_keys: keys.map(owned),
            effective_indents: EffectiveIndentsMode::Include,
            property_encoding: PropertyEncoding::Inline,
        };
        let key = "style:paragraph-properties/fo:margin-left";
        assert!(validate_request(&request(options(Some(&["1", "2/0/3"]), Some(&[key])))).is_ok());
        assert!(validate_request(&request(options(None, None))).is_ok());
        let at_offset = |offset| ProjectOptions {
            offset,
            ..options(None, None)
        };
        assert!(validate_request(&request(at_offset(1_000_000))).is_ok());

        let many: Vec<String> = (0..257).map(|index| index.to_string()).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        for rejected in [
            at_offset(1_000_001),
            options(Some(&[]), None),
            options(Some(&["1", "1"]), None),
            options(Some(&["1/"]), None),
            options(Some(&many), None),
            options(None, Some(&[])),
            options(None, Some(&[key, key])),
            options(None, Some(&["fo:margin-left"])),
        ] {
            let error = validate_request(&request(rejected.clone())).unwrap_err();
            assert_eq!(error.code, "PROTOCOL_INVALID_REQUEST", "{rejected:?}");
        }
    }

    #[test]
    fn tables_requests_are_validated_like_the_request_schema() {
        let tables = |options: Value| {
            let mut request = json!({
                "protocolVersion": 1,
                "requestId": "tables-options",
                "action": "tables",
                "source": "input/sample.odt",
                "expectedSourceSha256": "0".repeat(64),
            });
            request["options"] = options;
            parse_request(&serde_json::to_vec(&request).unwrap())
        };
        let accepted = tables(json!({})).unwrap();
        assert_eq!(accepted.action(), "tables");
        assert!(matches!(accepted, ProtocolRequest::Tables(_)));
        let many: Vec<String> = (0..256).map(|index| index.to_string()).collect();
        for options in [
            json!({"offset": 1_000_000}),
            json!({"addresses": ["0", "1/2/3", "9999"]}),
            json!({"addresses": many}),
        ] {
            assert!(tables(options.clone()).is_ok(), "{options}");
        }
        let too_many: Vec<String> = (0..257).map(|index| index.to_string()).collect();
        for options in [
            json!({"offset": 1_000_001}),
            json!({"addresses": []}),
            json!({"addresses": ["0", "0"]}),
            json!({"addresses": ["a"]}),
            json!({"addresses": ["10000"]}),
            json!({"addresses": too_many}),
            json!({"propertyEncoding": "table"}),
            json!({"unknown": true}),
        ] {
            let error = tables(options.clone()).unwrap_err();
            assert_eq!(error.code, "PROTOCOL_INVALID_REQUEST", "{options}");
            assert_eq!(error.action.as_deref(), Some("tables"), "{options}");
        }
    }

    #[test]
    fn project_property_encoding_is_checked_by_schema_mirror_and_typed_enum() {
        let absent = serde_json::json!({});
        let inline = serde_json::json!({"propertyEncoding": "inline"});
        let table = serde_json::json!({"propertyEncoding": "table"});
        for value in [&absent, &inline, &table] {
            assert!(valid_project_options_value(Some(value)));
            assert!(serde_json::from_value::<ProjectOptions>(value.clone()).is_ok());
        }
        assert_eq!(
            serde_json::from_value::<ProjectOptions>(absent)
                .unwrap()
                .property_encoding,
            PropertyEncoding::Inline
        );

        let invalid = serde_json::json!({"propertyEncoding": "dictionary"});
        assert!(!valid_project_options_value(Some(&invalid)));
        assert!(serde_json::from_value::<ProjectOptions>(invalid).is_err());
    }

    #[test]
    fn project_effective_indents_is_checked_by_schema_mirror_and_typed_enum() {
        let absent = serde_json::json!({});
        let include = serde_json::json!({"effectiveIndents": "include"});
        let omit = serde_json::json!({"effectiveIndents": "omit"});
        for value in [&absent, &include, &omit] {
            assert!(valid_project_options_value(Some(value)));
            assert!(serde_json::from_value::<ProjectOptions>(value.clone()).is_ok());
        }
        assert_eq!(
            serde_json::from_value::<ProjectOptions>(absent)
                .unwrap()
                .effective_indents,
            EffectiveIndentsMode::Include
        );
        assert_eq!(
            serde_json::from_value::<ProjectOptions>(omit)
                .unwrap()
                .effective_indents,
            EffectiveIndentsMode::Omit
        );

        for invalid in [
            serde_json::json!({"effectiveIndents": "exclude"}),
            serde_json::json!({"effectiveIndents": false}),
        ] {
            assert!(!valid_project_options_value(Some(&invalid)), "{invalid}");
            assert!(serde_json::from_value::<ProjectOptions>(invalid).is_err());
        }
    }

    #[test]
    fn set_style_properties_takes_one_to_thirty_two_distinct_keys() {
        let request = |properties: Value| -> OperationRequest {
            serde_json::from_value(serde_json::json!({
                "name": "set_style_properties",
                "operationVersion": 8,
                "target": {"documentFamily": "text", "anchorType": "paragraph-path", "anchor": "1"},
                "arguments": {"styleProperties": properties},
                "preconditions": {"expectedStyleName": "P1"}
            }))
            .unwrap()
        };
        let assignment =
            |key: &str| serde_json::json!({"propertyKey": key, "propertyValue": "1cm"});
        let left = "style:paragraph-properties/fo:margin-left";
        let right = "style:paragraph-properties/fo:margin-right";
        assert!(valid_operation_request(&request(serde_json::json!([
            assignment(left),
            assignment(right)
        ]))));
        assert!(!valid_operation_request(&request(serde_json::json!([]))));
        assert!(!valid_operation_request(&request(serde_json::json!([
            assignment(left),
            assignment(left)
        ]))));
        let too_many = (0..33)
            .map(|index| assignment(&format!("style:text-properties/fo:x{index}")))
            .collect();
        assert!(!valid_operation_request(&request(Value::Array(too_many))));
        // The single assignment v7 took is no longer accepted.
        let mut single = request(serde_json::json!([assignment(left)]));
        single.arguments = serde_json::json!({"propertyKey": left, "propertyValue": "1cm"});
        assert!(!valid_operation_request(&single));
    }

    /// `set_page_layout_properties`' own key fence, mirrored from its schema's
    /// `pageLayoutPropertyKey` pattern: the element segment must be exactly
    /// `style:page-layout-properties` and the prefix `fo` or `style`. The generic
    /// `stylePropertyKey` pattern accepts all three rejected keys below, so this is
    /// a narrowing the operation must make for itself.
    #[test]
    fn set_page_layout_properties_takes_one_to_thirty_two_distinct_page_layout_keys() {
        let request = |properties: Value| -> OperationRequest {
            serde_json::from_value(serde_json::json!({
                "name": "set_page_layout_properties",
                "operationVersion": 1,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "master-page-name",
                    "anchor": "Standard"
                },
                "arguments": {"pageLayoutProperties": properties},
                "preconditions": {"expectedPageLayoutName": "Mpm1"}
            }))
            .unwrap()
        };
        let assignment =
            |key: &str| serde_json::json!({"propertyKey": key, "propertyValue": "0.6cm"});
        let grid = "style:page-layout-properties/style:layout-grid-base-height";
        let margin = "style:page-layout-properties/fo:margin-top";
        assert!(valid_operation_request(&request(serde_json::json!([
            assignment(grid),
            assignment(margin)
        ]))));
        assert!(!valid_operation_request(&request(serde_json::json!([]))));
        assert!(!valid_operation_request(&request(serde_json::json!([
            assignment(grid),
            assignment(grid)
        ]))));
        let too_many = (0..33)
            .map(|index| assignment(&format!("style:page-layout-properties/fo:x{index}")))
            .collect();
        assert!(!valid_operation_request(&request(Value::Array(too_many))));
        for rejected in [
            "style:header-footer-properties/fo:min-height",
            "style:paragraph-properties/fo:margin-top",
            "style:page-layout-properties/draw:fill",
        ] {
            assert!(
                valid_style_property_key(rejected),
                "{rejected} must be accepted by the generic key rule, or this test is \
                 not exercising the narrowing it claims to"
            );
            assert!(
                !valid_operation_request(&request(serde_json::json!([assignment(rejected)]))),
                "{rejected}"
            );
        }
        // The anchor type is fixed: the addresses the other style operations take
        // are not this operation's.
        for anchor_type in ["paragraph-path", "style-name", "style-catalog"] {
            let mut moved = request(serde_json::json!([assignment(grid)]));
            moved.target = serde_json::json!({
                "documentFamily": "text",
                "anchorType": anchor_type,
                "anchor": "Standard"
            });
            assert!(!valid_operation_request(&moved), "{anchor_type}");
        }
        // The previous-version rejection `registered_operation()` promises has a
        // counterpart here: no other version is accepted.
        let mut wrong_version = request(serde_json::json!([assignment(grid)]));
        wrong_version.operation_version = 2;
        assert!(!valid_operation_request(&wrong_version));
    }

    #[test]
    fn protocol_code_all_is_complete_and_has_unique_literal_codes() {
        assert_eq!(ProtocolCode::ALL.len(), 43);
        let codes: BTreeSet<&str> = ProtocolCode::ALL.iter().map(ProtocolCode::as_str).collect();
        assert_eq!(codes.len(), ProtocolCode::ALL.len());
    }

    #[test]
    fn protocol_category_derives_fixed_exit_per_cell() {
        // Reconciles against the Host's hard-coded mapping in odf_rs_host/protocol.py.
        let expected = [
            (ErrorCategory::Protocol, 2),
            (ErrorCategory::Policy, 2),
            (ErrorCategory::Document, 3),
            (ErrorCategory::Resource, 4),
            (ErrorCategory::Operation, 5),
            (ErrorCategory::Tool, 6),
        ];
        for (category, exit) in expected {
            assert_eq!(category.exit(), exit);
        }

        let derived: BTreeSet<u8> = ProtocolCode::ALL
            .iter()
            .map(|code| code.category().exit())
            .collect();
        let allowed = BTreeSet::from([2, 3, 4, 5, 6]);
        assert!(derived.is_subset(&allowed));
    }

    /// `serialize_error`'s raw-JSON fallback is the only public error shape that does not
    /// go through `ProtocolCode`, so its code and category are pinned here.
    ///
    /// **Exit is deliberately not asserted.** The fallback envelope has no `exit` field;
    /// the process exit code comes from `run_protocol()` reading the *original* failure.
    /// If the original failure had exit 2-5, the body would say `tool` (which the Host
    /// expects to pair with exit 6 by category) while the process actually exits 2-5,
    /// which the Host would flag as `HOST_EXIT_STATUS_MISMATCH`.
    ///
    /// **That inconsistency is currently unobservable**: every field of `ErrorResponse`
    /// is an integer, string, bool, `serde_json::Value`, or a derive-`Serialize` struct —
    /// zero custom `Serialize` impls, zero floats — and `Value` cannot hold NaN or a
    /// non-string map key by construction, so `serde_json::to_vec` cannot fail. This path
    /// can only be reached by this test directly feeding it an `Err`.
    ///
    /// **If `ErrorResponse` ever gains a field whose serialization can fail** (a float, a
    /// map with non-string keys, a custom `Serialize` impl), the inconsistency above
    /// becomes an observable defect — and the fix then is to the exit code, not to this
    /// test.
    #[test]
    fn serialize_error_fallback_always_uses_tool_internal_failure() {
        let serialization_error = serde_json::from_slice::<Value>(b"{").unwrap_err();
        let bytes = finish_serialized_error(Err(serialization_error));
        let value: Value = serde_json::from_slice(&bytes).expect("fallback must be valid JSON");
        assert_eq!(
            value["error"]["code"],
            ProtocolCode::ToolInternalFailure.as_str()
        );
        assert_eq!(value["error"]["category"], "tool");
    }

    /// Every field of `ProtocolFailure` is `pub`, so the type system alone cannot rule
    /// out a struct literal from elsewhere in the same crate (`#[non_exhaustive]` and
    /// `pub(crate)` both do nothing within the same crate) — and that is exactly how the
    /// single choke point through `ProtocolCode` could be bypassed. This scan closes that
    /// hole.
    ///
    /// **This check depends on `cargo fmt --check` and does not stand on its own.** It
    /// matches the type name followed by exactly one space and then an opening brace;
    /// writing it without that space would slip past this check, but is itself caught by
    /// the fmt gate (rustfmt normalizes to a single space — verified: the no-space form
    /// fails `cargo fmt --check` while passing this check). If the fmt gate is ever
    /// relaxed, this gap opens silently, and this check would need to tolerate arbitrary
    /// whitespace instead.
    ///
    /// **This check scans text, not syntax**: it does not distinguish code from comments,
    /// so even this explanatory text cannot spell out the exact pattern it looks for
    /// (hit that in practice while writing this comment). That also means it can flag a
    /// string literal or a comment that happens to contain the same text — accepted on
    /// purpose: a false positive is loud, a false negative is silent.
    #[test]
    fn protocol_failure_has_no_struct_literal_construction() {
        let mut sources = Vec::new();
        collect_rust_sources(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );
        let needle = ["ProtocolFailure", "{"].join(" ");
        for path in sources {
            let source = fs::read_to_string(&path).expect("read Rust source");
            for (line_number, line) in source.lines().enumerate() {
                for (column, _) in line.match_indices(&needle) {
                    let prefix = line[..column].trim_end();
                    let is_declaration = prefix.ends_with("pub struct")
                        || prefix.ends_with("impl")
                        || prefix.ends_with("->");
                    assert!(
                        is_declaration,
                        "{}:{} contains a struct literal that bypasses the constructor",
                        path.display(),
                        line_number + 1
                    );
                }
            }
        }
    }

    /// The response schema's `projectionNode.kind` enum must equal, value for value, the
    /// set of kinds in `odf_core::projection::NODE_SPECS`.
    ///
    /// This is one of several places that would otherwise have to be kept in sync by
    /// hand: adding a kind requires updating the schema enum too, and a mismatch was
    /// previously discovered only at implementation time by hitting `oneOf matched 0
    /// branches` — a failure that only surfaces at runtime. Changing either side alone
    /// now fails this test immediately.
    #[test]
    fn schema_kind_enum_matches_node_specs() {
        let schema: Value = serde_json::from_slice(
            &fs::read(repository_root().join(RESPONSE_SCHEMA_PATH)).expect("read response schema"),
        )
        .expect("response schema must be valid JSON");

        let mut schema_kinds: Vec<String> = schema["$defs"]["projectionNode"]["properties"]["kind"]
            ["enum"]
            .as_array()
            .expect("projectionNode.kind must be an enum")
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .expect("enum value must be a string")
                    .to_owned()
            })
            .collect();
        let mut spec_kinds: Vec<String> = odf_core::projection::NODE_SPECS
            .iter()
            .map(|spec| spec.kind.to_owned())
            .collect();

        assert_eq!(
            schema_kinds.len(),
            spec_kinds.len(),
            "schema enum has {} values, NODE_SPECS has {} entries",
            schema_kinds.len(),
            spec_kinds.len()
        );
        schema_kinds.sort();
        spec_kinds.sort();
        assert_eq!(
            schema_kinds, spec_kinds,
            "response schema's projectionNode.kind enum disagrees with NODE_SPECS: \
             both sides must be updated together when a kind is added"
        );
    }

    fn base_request(action: &str) -> Value {
        json!({
            "protocolVersion": 1,
            "requestId": "p4-schema",
            "action": action,
            "source": "input/sample.odt",
            "expectedSourceSha256": "0".repeat(64),
            "options": {}
        })
    }

    fn production_apply_request() -> Value {
        json!({
            "protocolVersion": 1,
            "requestId": "p5-schema",
            "action": "apply",
            "source": "input/sample.odt",
            "expectedSourceSha256": "0".repeat(64),
            "output": "output/result.odt",
            "operations": [{
                "name": "replace_text_block",
                "operationVersion": 3,
                "target": {"documentFamily": "text", "anchorType": "bookmark", "anchor": "section-summary"},
                "arguments": {"text": "更新後摘要"},
                "preconditions": {"expectedMatches": 1, "expectedValueSha256": "1".repeat(64)}
            }],
            "options": {"validationProfile": "strict-odf", "odfVersion": "1.4", "mode": "plan"}
        })
    }

    #[test]
    fn protocol_schema_fixed_asset_hashes_reverified_by_binary() {
        let inventory = verify_assets(&repository_root()).unwrap();
        assert_eq!(
            inventory.request_schema_sha256,
            env!("ODF_RS_REQUEST_SCHEMA_SHA256")
        );
        assert_eq!(
            inventory.response_schema_sha256,
            env!("ODF_RS_RESPONSE_SCHEMA_SHA256")
        );
        assert_eq!(
            inventory.provenance.protocol_schema_sha256,
            env!("ODF_RS_PROTOCOL_SCHEMA_SHA256")
        );
        for (_, path, expected, _) in OPERATION_SCHEMAS {
            assert_eq!(
                sha256_hex(&fs::read(repository_root().join(path)).unwrap()),
                expected
            );
        }
    }

    /// **The frozen asset hashes pinned in `tests/protocol/contract.json` match the
    /// actual assets.**
    ///
    /// This runs inside `cargo test --workspace` so that a hash left stale by an asset
    /// change fails the next test run instead of going unnoticed.
    ///
    /// The commit variant's shape is guarded by two structural equalities, with
    /// `response.schema.json` itself as the single, closed, item-by-item-checkable
    /// source of truth:
    ///
    /// 1. **commit variant = plan variant + `renamed`**: after removing `renamed` from
    ///    the commit variant's `properties` and from its `required` list, the two
    ///    `$def`s must be **entirely equal**. Hand-transcribing a handful of field names
    ///    does not catch drift — a mutation that survived an earlier version of this
    ///    check changed only the commit side's `name.maxLength` from 64 to 63, left the
    ///    plan side untouched, and passed every check once the pinned hash was
    ///    re-synced. Full equality turns red on **any** one-sided change, without needing
    ///    to enumerate which fields matter.
    /// 2. **The entire `renamed` subtree equals a literal expected value.** An earlier
    ///    draft asserted only the node's **keyword set**, leaving every leaf constraint
    ///    value below that set outside the check: a systematic mutation survey drew the
    ///    line — shape changes were caught (an extra property, `minProperties`, dropping
    ///    `additionalProperties: false`), but **constraint-value changes on an
    ///    already-classified leaf were not** (`site.maxLength` 4096→128,
    ///    `oldName.maxLength` 4096→16, adding `null` to `newName.type`, adding a
    ///    `pattern` to `site` — all four passed every check). `oldName.maxLength` → 16
    ///    has a **demonstrated, reachable break**: one of this operation's own seven
    ///    fingerprint names, `List_20_Paragraph`, is 17 characters long, so that class of
    ///    document's response would then be rejected by a reference host as
    ///    `HOST_RESPONSE_SCHEMA_INVALID` while every other check stayed green. The
    ///    expected value here is a **hand-written literal**; the checked value is parsed
    ///    from the schema file — the two sides share no construction, so this assertion
    ///    does not use the thing under test to check itself.
    ///
    /// **Why the classification-table walker alone is not enough**: the walker guards
    /// the sync between the classification table and the schema, not policy — adding
    /// `maxItems` and updating the classification table through the normal process
    /// passes the walker cleanly.
    ///
    /// **What this check does not cover**: a cardinality bound added on an **ancestor**
    /// node, or on a combining keyword elsewhere, is invisible to it (this check only
    /// reads the `renamed` subtree and the two commit/plan `$def`s); the plan side's own
    /// `repairOperationStatus` constraint values are likewise outside this check's
    /// surface — a coordinated change to both sides still leaves check 1 green.
    #[test]
    fn renamed_shape_policy_is_enforced_by_direct_structural_assertions() {
        let root = repository_root();
        let schema: Value = serde_json::from_slice(
            &fs::read(root.join("schemas/protocol/v1/response.schema.json")).unwrap(),
        )
        .unwrap();
        let defs = &schema["$defs"];
        let renamed = &defs["repairCommitOperationStatus"]["properties"]["renamed"];
        assert!(
            renamed.is_object(),
            "the commit variant must have renamed — this check's domain must not be empty"
        );

        assert_eq!(
            *renamed,
            serde_json::json!({
                "type": "array",
                "uniqueItems": true,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["site", "oldName", "newName"],
                    "properties": {
                        "site": { "type": "string", "minLength": 1, "maxLength": 4096 },
                        "oldName": { "type": "string", "minLength": 1, "maxLength": 4096 },
                        "newName": { "type": "string", "minLength": 1, "maxLength": 4096 }
                    }
                }
            }),
            "the entire `renamed` subtree must equal this literal, value for value. \
             Adding any keyword (`maxItems`/`$ref`/`allOf`) must turn this red; so must \
             any constraint-value change on an already-classified leaf (`maxLength`, \
             `type`, adding `pattern`) — an earlier version of this check compared only \
             the keyword set, and all four such mutations passed every check, with \
             `oldName.maxLength` -> 16 causing the response for the 17-character \
             `List_20_Paragraph` to be rejected by a reference host. The expected value \
             is a hand-written literal; the checked value is parsed from the schema; the \
             two sides share no construction"
        );

        let mut trimmed = defs["repairCommitOperationStatus"].clone();
        assert!(
            trimmed["properties"]
                .as_object_mut()
                .expect("the commit variant's properties must be an object")
                .remove("renamed")
                .is_some(),
            "the commit variant's properties must have renamed"
        );
        let required = trimmed["required"]
            .as_array()
            .expect("the commit variant's required must be an array")
            .iter()
            .filter(|value| *value != "renamed")
            .cloned()
            .collect::<Vec<_>>();
        assert_ne!(
            required.len(),
            trimmed["required"].as_array().unwrap().len(),
            "`renamed` must be in the commit variant's required list"
        );
        trimmed["required"] = Value::Array(required);
        assert_eq!(
            trimmed, defs["repairOperationStatus"],
            "the commit variant is the plan variant plus one `renamed` field. Once \
             `renamed` is removed the two must be entirely equal — a one-sided change to \
             any existing field (type, length bound, required, additionalProperties) \
             must turn this red. This assertion also enforces that `renamed` is \
             commit-only: the plan side must not carry it"
        );
    }

    /// A frozen asset's hash left unguarded by a verifier rots silently: this comparison
    /// was once red for **287 straight commits** with nobody noticing.
    ///
    /// **This check only carries the hash half**: closedness of
    /// `additionalProperties: false` is checked by `audit_closed_objects()` in
    /// `odf_rs_host/schema.py`, exercised by `tests/host/test_protocol_schema.py`.
    ///
    /// **The enumeration must not be hard-coded**: asset names are read from
    /// `contract.json` itself and compared **both ways** against this test's expected
    /// set. Checking only four hard-coded names one by one would let a fifth asset added
    /// to `contract.json` go silently unchecked — a check narrower than what it claims to
    /// verify.
    #[test]
    fn contract_json_frozen_asset_hashes_match_actual_assets() {
        let root = repository_root();
        let contract: Value =
            serde_json::from_slice(&fs::read(root.join("tests/protocol/contract.json")).unwrap())
                .unwrap();
        const EXPECTED_ASSETS: [&str; 4] = [
            "operationRegistry",
            "requestSchema",
            "responseSchema",
            "schemaLock",
        ];
        // `B7`: an earlier version collected only records carrying BOTH `path` and
        // `sha256`, so a fifth asset with a missing or misspelled hash key slipped past
        // the set equality AND past every hash comparison. Every object-valued
        // top-level key except the known non-asset ones must now be an asset.
        const NON_ASSET_OBJECTS: [&str; 1] = ["formalDenominators"];
        let present: BTreeSet<&str> = contract
            .as_object()
            .unwrap()
            .iter()
            .filter(|(key, value)| value.is_object() && !NON_ASSET_OBJECTS.contains(&key.as_str()))
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(
            present,
            BTreeSet::from(EXPECTED_ASSETS),
            "contract.json's asset set does not match this test's expected set — update \
             this test whenever an asset is added or removed, otherwise the new asset \
             goes unchecked"
        );
        assert_eq!(
            contract["protocolVersion"],
            serde_json::json!(PROTOCOL_VERSION),
            "contract.json's protocolVersion does not match the protocol constant"
        );
        for name in EXPECTED_ASSETS {
            let record = &contract[name];
            let path = record["path"]
                .as_str()
                .unwrap_or_else(|| panic!("contract.json's {name} is missing path"));
            assert!(
                record.get("sha256").and_then(Value::as_str).is_some(),
                "contract.json's {name} is missing sha256 (a misspelled hash key would \
                 leave this asset completely unchecked)"
            );
            assert!(
                !path.starts_with('/') && !path.contains(".."),
                "contract.json's asset path is unsafe: {path}"
            );
            assert_eq!(
                sha256_hex(&fs::read(root.join(path)).unwrap()),
                record["sha256"].as_str().unwrap(),
                "contract.json's recorded hash for {name} is stale ({path})"
            );
        }
        let request =
            fs::read(root.join(contract["requestSchema"]["path"].as_str().unwrap())).unwrap();
        let response =
            fs::read(root.join(contract["responseSchema"]["path"].as_str().unwrap())).unwrap();
        let mut bundle = Vec::with_capacity(request.len() + response.len() + 1);
        bundle.extend_from_slice(&request);
        bundle.push(0);
        bundle.extend_from_slice(&response);
        assert_eq!(
            sha256_hex(&bundle),
            contract["protocolSchemaSha256"].as_str().unwrap(),
            "contract.json's recorded protocol bundle hash is stale"
        );
        assert_eq!(
            contract["protocolSchemaSha256"].as_str().unwrap(),
            env!("ODF_RS_PROTOCOL_SCHEMA_SHA256"),
            "contract.json does not match the build constant"
        );
    }

    /// **Each cell of `readContracts` equals the corresponding result's
    /// `readContractVersion`, and both equal the build constant.**
    ///
    /// The rule this test enforces is that equality here must be asserted mechanically by
    /// a test that reads the schema JSON inside `crates/odf-tool`; without that test the
    /// work is incomplete. If the two declaration sites diverge, a caller ends up with a
    /// channel that **advertises 1 but responds with 2** — which defeats the entire
    /// purpose of having a version stamp.
    ///
    /// **Three-way equality, not two**: the schema's `readContracts` cell, the schema's
    /// `readContractVersion` const, and the build constant.
    ///
    /// **This test's doc comment used to claim it also observed the engine, but it did
    /// not**: it only compares constants against the schema and never looks at a value
    /// the engine actually emits. An independent check changed both of the engine's
    /// `validateResult` emission sites to the literal `99`, and the entire 431-test
    /// workspace still passed — a channel that advertises 1 but responds with 99 was
    /// invisible to this test. The real gap was a third emission site
    /// (`validate_source_for_apply()`, on the apply-rejection branch) that did not send
    /// this field at all.
    ///
    /// Coverage of the engine side is now the job of the test right below this one, which
    /// scans for the **class** of emission sites rather than checking one named instance.
    #[test]
    fn read_only_kind_read_contract_version_matches_across_three_sources() {
        let root = repository_root();
        let schema: Value = serde_json::from_slice(
            &fs::read(root.join("schemas/protocol/v1/response.schema.json")).unwrap(),
        )
        .unwrap();
        let defs = &schema["$defs"];
        let advertised = &defs["capabilities"]["properties"]["readContracts"]["properties"];
        for (kind, result_def, constant) in [
            ("inspect", "inspectResult", READ_CONTRACT_INSPECT),
            ("project", "projectResult", READ_CONTRACT_PROJECT),
            ("validate", "validateResult", READ_CONTRACT_VALIDATE),
            ("tables", "tablesResult", READ_CONTRACT_TABLES),
        ] {
            let from_capabilities = advertised[kind]["const"].as_u64().unwrap_or_else(|| {
                panic!("capabilities.readContracts.{kind} is not a const integer")
            });
            let from_result = defs[result_def]["properties"]["readContractVersion"]["const"]
                .as_u64()
                .unwrap_or_else(|| {
                    panic!("{result_def}.readContractVersion is not a const integer")
                });
            assert_eq!(
                from_capabilities, from_result,
                "{kind}: capabilities advertises {from_capabilities}, {result_def} declares {from_result}"
            );
            assert_eq!(
                from_result, constant,
                "{kind}: schema declares {from_result}, build constant is {constant}"
            );
            assert!(
                defs[result_def]
                    .get("required")
                    .and_then(Value::as_array)
                    .is_some_and(|list| list.iter().any(|v| v == "readContractVersion")),
                "{result_def}'s readContractVersion is not required — an optional \
                 version stamp is as good as no stamp"
            );
        }
    }

    /// **Every read-only result's emission site carries the read contract version
    /// stamp** (the engine-side half of the check above).
    ///
    /// This was added after `"kind": "validate"` was found to have **three** emission
    /// sites while a fix only touched the two inside `validate_success()`, leaving the
    /// `validateResult` sent on the apply-rejection path missing a required field. A
    /// reference host would reject the tool's own response with
    /// `HOST_RESPONSE_SCHEMA_INVALID`, yet the full cargo test suite and the full host
    /// test suite both passed: nothing tested an `action: apply` request
    /// against a noncompliant source.
    ///
    /// **This test characterizes the class of "emission sites", not one named
    /// instance.** Adding a fourth emission site and forgetting the stamp turns this red.
    /// It scans source text rather than exercising the code, so — stated plainly as a
    /// limit rather than a gap — it proves every literal emission site has the line, not
    /// that the engine sends the correct value on every code path. The latter is the job
    /// of `tests/host`'s end-to-end coverage and the host's own schema validation.
    #[test]
    fn every_read_only_result_site_carries_read_contract_version() {
        let root = repository_root();
        let source = fs::read_to_string(root.join("crates/odf-tool/src/protocol/engine.rs"))
            .expect("read engine.rs");
        let mut missing = Vec::new();
        let mut found = 0usize;
        for (kind, constant) in [
            ("inspect", "READ_CONTRACT_INSPECT"),
            ("project", "READ_CONTRACT_PROJECT"),
            ("validate", "READ_CONTRACT_VALIDATE"),
            ("tables", "READ_CONTRACT_TABLES"),
        ] {
            let needle = format!("\"kind\": \"{kind}\"");
            let stamp = format!("\"readContractVersion\": {constant}");
            let mut from = 0usize;
            while let Some(offset) = source[from..].find(&needle) {
                let at = from + offset;
                // A mention of an emission site inside a comment does not count as one —
                // otherwise this test's own red-case message would be counted as a
                // second instance, throwing off both the count and the message.
                let line_start = source[..at].rfind('\n').map_or(0, |i| i + 1);
                if source[line_start..at].trim_start().starts_with("//") {
                    from = at + needle.len();
                    continue;
                }
                found += 1;
                // An emission site is a `json!({ ... })` object literal; the stamp must
                // be inside that same object. Take the window from here up to the next
                // `}));` so it does not spill over into a different literal.
                let rest = &source[at..];
                let window_end = rest.find("}));").map_or(rest.len(), |e| e + 4);
                if !rest[..window_end].contains(&stamp) {
                    let line = source[..at].lines().count();
                    missing.push(format!(
                        "engine.rs:{line}'s \"kind\": \"{kind}\" emission site is missing {stamp}"
                    ));
                }
                from = at + needle.len();
            }
        }
        assert!(
            found >= 6,
            "only found {found} read-only result emission sites — expected at least six \
             (inspect 1, project 1, validate 3, tables 1). Not finding them is not a pass, \
             it means the scan itself is broken"
        );
        assert!(
            missing.is_empty(),
            "the following read-only result emission sites are missing the read contract \
             version stamp: {missing:#?}"
        );
    }

    /// **`RepairOperation::version()` matches the registry's production version.**
    ///
    /// If these two diverge, a request for v2 could be accepted while the response
    /// reports `operationVersion: 1` — a contract inconsistency that can ship silently.
    /// That has happened before, when the registry, schema, and protocol validator
    /// were all updated but `version()` was not. A test that only checks
    /// code/exit/status/metric cannot catch it.
    #[test]
    fn repair_operation_version_matches_registry() {
        let root = repository_root();
        let registry: Value =
            serde_json::from_slice(&fs::read(root.join(REGISTRY_PATH)).unwrap()).unwrap();
        let mut declared: Vec<(String, u64)> = registry["repairOperations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["production"] == Value::Bool(true))
            .map(|entry| {
                (
                    entry["name"].as_str().unwrap().to_owned(),
                    entry["operationVersion"].as_u64().unwrap(),
                )
            })
            .collect();
        declared.sort();

        let mut implemented: Vec<(String, u64)> = vec![
            odf_core::RepairOperation::DeleteUnusedAutomaticStyles {
                style_family: odf_core::StyleFamily::Paragraph,
            },
            odf_core::RepairOperation::ConvergeDuplicateAutomaticStyles {
                style_family: odf_core::StyleFamily::Paragraph,
            },
            odf_core::RepairOperation::DeleteUnusedConvertedNamedStyles,
            odf_core::RepairOperation::RenameConvertedNamedStyles,
            odf_core::RepairOperation::DeleteDuplicateAutomaticStyleDefinitions {
                style_family: odf_core::StyleFamily::TableCell,
            },
            odf_core::RepairOperation::BindDocumentSettings,
            odf_core::RepairOperation::CompleteLayoutGrid,
            odf_core::RepairOperation::DisableExternalLeadingUnderWordGridMetrics,
        ]
        .into_iter()
        .map(|operation| (operation.name().to_owned(), operation.version()))
        .collect();
        implemented.sort();

        assert_eq!(
            declared, implemented,
            "registry's production versions and RepairOperation::version() must match \
             item for item"
        );

        // The same version must also be the only one the protocol accepts.
        for (name, version) in &declared {
            assert!(
                valid_repair_operation_request(&json!({
                    "name": name,
                    "operationVersion": version,
                    "target": {"documentFamily": "text"}
                })),
                "the protocol must accept the production version declared by the \
                 registry: {name} v{version}"
            );
            assert!(
                !valid_repair_operation_request(&json!({
                    "name": name,
                    "operationVersion": version - 1,
                    "target": {"documentFamily": "text"}
                })),
                "the protocol must reject the previous version: {name} v{}",
                version - 1
            );
        }
    }

    #[test]
    fn repair_request_family_matches_each_operations_declared_fence() {
        for (name, version) in [
            ("delete_unused_automatic_styles", 16),
            ("converge_duplicate_automatic_styles", 21),
        ] {
            for document_family in ["text", "presentation"] {
                assert!(valid_repair_operation_request(&json!({
                    "name": name,
                    "operationVersion": version,
                    "target": {"documentFamily": document_family}
                })));
            }
        }
        for name in [
            "delete_unused_converted_named_styles",
            "rename_converted_named_styles",
            "delete_duplicate_automatic_style_definitions",
            "bind_document_settings",
            "complete_layout_grid",
            "disable_external_leading_under_word_grid_metrics",
        ] {
            let version = match name {
                "delete_unused_converted_named_styles" | "rename_converted_named_styles" => 4,
                "delete_duplicate_automatic_style_definitions" => 2,
                _ => 1,
            };
            // The text request at the same version is accepted, so the presentation
            // refusal below is about the document family, not an unknown version.
            assert!(valid_repair_operation_request(&json!({
                "name": name,
                "operationVersion": version,
                "target": {"documentFamily": "text"}
            })));
            assert!(!valid_repair_operation_request(&json!({
                "name": name,
                "operationVersion": version,
                "target": {"documentFamily": "presentation"}
            })));
        }
    }

    /// **Registry invariants over all three sections.**
    ///
    /// The registry has no schema of its own, and every consumer selects rows with
    /// `production == Value::Bool(true)` (or `as_bool()`). Three named errors pass that
    /// filter without any test going red:
    ///
    /// - A `"production": "true"` string row (or a missing key) is simply *not
    ///   production* to every filter, so the operation silently leaves the test
    ///   populations while the protocol still accepts it.
    /// - Two `production: true` rows for one `apply` name (a bump that adds a row and
    ///   forgets to remove the old one) pass a check that only keys by name.
    /// - A `production: true` row placed in `testOperations` is read by nothing.
    ///
    /// Rules, checked over `productionOperations`, `repairOperations` and
    /// `testOperations`:
    ///
    /// 1. every entry has `production` and it is a JSON boolean;
    /// 2. for each `name`, at most one entry across all sections has `production: true`;
    /// 3. every entry in `testOperations` has `production: false`;
    /// 4. `(name, operationVersion)` is unique across all sections.
    ///
    /// Pure over the parsed registry. **All** violations are collected and joined with
    /// `\n` rather than returned at the first one: a real-file failure then lists
    /// everything wrong, and the per-rule red cases below can assert that a mutation
    /// trips exactly one rule. A non-boolean or missing `production` counts as *not*
    /// production for rules 2 and 3 (mirroring what the `as_bool()` filters do) — rule 1
    /// has already reported it. Missing `name`/`operationVersion` or a missing section
    /// is reported as `structure:` so that a renamed section cannot make the invariants
    /// vacuously true.
    fn check_registry_invariants(registry: &Value) -> Result<(), String> {
        const SECTIONS: [&str; 3] = ["productionOperations", "repairOperations", "testOperations"];
        const NEVER_PRODUCTION: [&str; 1] = ["testOperations"];

        let mut violations: Vec<String> = Vec::new();
        // rule 2：name → every `production: true` row as (section, version).
        let mut live: BTreeMap<String, Vec<(String, u64)>> = BTreeMap::new();
        // rule 4：(name, version) → where it was first declared.
        let mut seen: BTreeMap<(String, u64), String> = BTreeMap::new();

        for section in SECTIONS {
            let Some(entries) = registry.get(section).and_then(Value::as_array) else {
                violations.push(format!(
                    "structure: section `{section}` is missing or not an array"
                ));
                continue;
            };
            for (index, entry) in entries.iter().enumerate() {
                let at = format!("{section}[{index}]");
                let (Some(name), Some(version)) = (
                    entry.get("name").and_then(Value::as_str),
                    entry.get("operationVersion").and_then(Value::as_u64),
                ) else {
                    violations.push(format!(
                        "structure: {at} lacks a string `name` or an unsigned integer \
                         `operationVersion`"
                    ));
                    continue;
                };
                let label = format!("{at} ({name} v{version})");

                // rule 1
                let production = match entry.get("production") {
                    Some(Value::Bool(flag)) => *flag,
                    Some(other) => {
                        violations.push(format!(
                            "rule 1: {label} has `production` = {other}, which is not a JSON \
                             boolean"
                        ));
                        false
                    }
                    None => {
                        violations.push(format!("rule 1: {label} has no `production` key"));
                        false
                    }
                };

                // rule 3
                if production && NEVER_PRODUCTION.contains(&section) {
                    violations.push(format!(
                        "rule 3: {label} is `production: true` inside `{section}`, where every \
                         entry must be `production: false`"
                    ));
                }

                // rule 4
                if let Some(first) = seen.insert((name.to_owned(), version), at.clone()) {
                    violations.push(format!(
                        "rule 4: {label} repeats the (name, operationVersion) pair first \
                         declared at {first}"
                    ));
                }

                if production {
                    live.entry(name.to_owned())
                        .or_default()
                        .push((section.to_owned(), version));
                }
            }
        }

        // rule 2
        for (name, rows) in &live {
            if rows.len() > 1 {
                let listed: Vec<String> = rows
                    .iter()
                    .map(|(section, version)| format!("{section} v{version}"))
                    .collect();
                violations.push(format!(
                    "rule 2: `{name}` has {} `production: true` entries across sections: {}",
                    rows.len(),
                    listed.join(", ")
                ));
            }
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations.join("\n"))
        }
    }

    fn real_registry() -> Value {
        serde_json::from_slice(&fs::read(repository_root().join(REGISTRY_PATH)).unwrap()).unwrap()
    }

    /// Index of the first entry in `section` whose `production` equals `flag`.
    fn first_index_with_production(registry: &Value, section: &str, flag: bool) -> usize {
        registry[section]
            .as_array()
            .unwrap()
            .iter()
            .position(|entry| entry["production"] == Value::Bool(flag))
            .unwrap_or_else(|| panic!("{section} must hold at least one `production: {flag}` row"))
    }

    /// The mutation must be rejected, the error must name `rule`, and it must name
    /// **no other** rule — otherwise the mutation was not the single-rule violation the
    /// red case claims to be.
    fn assert_exactly_rule(mutated: &Value, rule: &str, what: &str) {
        let error = check_registry_invariants(mutated)
            .expect_err(&format!("{what}: must be rejected by {rule}"));
        assert!(
            error.contains(rule),
            "{what}: the error must name {rule}; actual:\n{error}"
        );
        for other in ["rule 1", "rule 2", "rule 3", "rule 4", "structure"] {
            if other != rule {
                assert!(
                    !error.contains(other),
                    "{what}: only {rule} should be violated, but {other} was also reported:\n\
                     {error}"
                );
            }
        }
    }

    /// (a) The real `schemas/operations/registry.json` satisfies all four rules.
    ///
    /// The non-empty check guards against a vacuous pass: a section that is present but
    /// empty would satisfy every rule without anything being examined.
    #[test]
    fn registry_invariants_real_registry_passes_all_sections() {
        let registry = real_registry();
        if let Err(error) = check_registry_invariants(&registry) {
            panic!("{REGISTRY_PATH} violates the registry invariants:\n{error}");
        }
        for section in ["productionOperations", "repairOperations", "testOperations"] {
            assert!(
                !registry[section].as_array().unwrap().is_empty(),
                "{section} is empty — the invariants are vacuously true over an empty section"
            );
        }
    }

    /// A missing section must not read as "nothing to check".
    #[test]
    fn registry_invariants_missing_section_is_rejected() {
        let mut mutated = real_registry();
        mutated.as_object_mut().unwrap().remove("testOperations");
        let error = check_registry_invariants(&mutated).expect_err("a missing section is an error");
        assert!(
            error.contains("structure: section `testOperations`"),
            "must name the missing section; actual:\n{error}"
        );
    }

    /// (b) rule 1 — `"production": "true"` (string) or no `production` key.
    #[test]
    fn registry_invariants_rule1_production_not_boolean_or_missing() {
        // This case's shape: a string "true" — every `as_bool()` filter treats it as not
        // production, so the row silently leaves every population.
        let mut mutated = real_registry();
        mutated["productionOperations"][0]["production"] = json!("true");
        assert_exactly_rule(&mutated, "rule 1", "`production` is the string \"true\"");

        // Same case, second shape: the key is absent on a live repair row.
        let mut mutated = real_registry();
        let index = first_index_with_production(&mutated, "repairOperations", true);
        mutated["repairOperations"][index]
            .as_object_mut()
            .unwrap()
            .remove("production");
        assert_exactly_rule(&mutated, "rule 1", "`production` key missing");
    }

    /// (b) rule 2 — one name, two `production: true` rows.
    #[test]
    fn registry_invariants_rule2_duplicate_production_true_for_one_name() {
        // This case's shape on the `apply` side: a version bump adds the new row and
        // forgets to remove the old one. Both rows are `true`, both in
        // productionOperations, with distinct versions — only rule 2 is violated.
        let mut mutated = real_registry();
        let mut bumped = mutated["productionOperations"][0].clone();
        let version = bumped["operationVersion"].as_u64().unwrap();
        bumped["operationVersion"] = json!(version + 1);
        mutated["productionOperations"]
            .as_array_mut()
            .unwrap()
            .push(bumped);
        assert_exactly_rule(
            &mutated,
            "rule 2",
            "productionOperations holds two `production: true` rows for one name",
        );

        // Same shape on the repair side: a bump adds the new row while the previous
        // version's row is left in `repairOperations` as `production: true`. Still
        // inside `repairOperations`, so rule 3 is not involved; distinct versions, so
        // rule 4 is not involved.
        let mut mutated = real_registry();
        let index = first_index_with_production(&mutated, "repairOperations", true);
        let mut previous = mutated["repairOperations"][index].clone();
        let version = previous["operationVersion"].as_u64().unwrap();
        assert!(
            version > 0,
            "the live repair row must have a previous version"
        );
        previous["operationVersion"] = json!(version - 1);
        mutated["repairOperations"]
            .as_array_mut()
            .unwrap()
            .push(previous);
        assert_exactly_rule(
            &mutated,
            "rule 2",
            "repairOperations holds two `production: true` rows for one name",
        );
    }

    /// (b) rule 3 — `production: true` inside `testOperations`.
    #[test]
    fn registry_invariants_rule3_test_section_rejects_production_true() {
        // An existing testOperations row: its only row has a name that appears nowhere
        // else, so flipping it violates rule 3 alone.
        let mut mutated = real_registry();
        mutated["testOperations"][0]["production"] = json!(true);
        assert_exactly_rule(
            &mutated,
            "rule 3",
            "testOperations row is `production: true`",
        );

        // A newly added testOperations row with a fresh name, so that exactly rule 3 is
        // violated.
        let mut mutated = real_registry();
        mutated["testOperations"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name": "orphaned_operation",
                "operationVersion": 1,
                "production": true
            }));
        assert_exactly_rule(
            &mutated,
            "rule 3",
            "added testOperations row is `production: true`",
        );
    }

    /// A `production: true` row in `testOperations` whose name also has a live
    /// production row is a true row in the wrong section *and* two true rows for one
    /// name. The checker collects both rather than stopping at whichever it meets
    /// first, so a real-file failure lists everything wrong. Because it depends on two
    /// rules, this test goes red under a mutation of either rule 2 or rule 3; the four
    /// per-rule tests above each depend on exactly one.
    #[test]
    fn registry_invariants_live_name_marked_production_in_test_section_reports_rule2_and_rule3() {
        let mut mutated = real_registry();
        let mut stray = mutated["productionOperations"][0].clone();
        let version = stray["operationVersion"].as_u64().unwrap();
        // A distinct version, so rule 4 is not involved.
        stray["operationVersion"] = json!(version + 1);
        mutated["testOperations"]
            .as_array_mut()
            .unwrap()
            .push(stray);
        let error = check_registry_invariants(&mutated).expect_err("must be rejected");
        assert!(
            error.contains("rule 3") && error.contains("rule 2"),
            "both rule 3 and rule 2 must be reported; actual:\n{error}"
        );
    }

    /// (b) rule 4 — `(name, operationVersion)` duplicated, across and within sections.
    #[test]
    fn registry_invariants_rule4_name_version_pair_unique_across_sections() {
        // Across sections: copy a live row into testOperations as `production: false` —
        // rule 3 holds (false), rule 2 holds (still one true row), only the pair
        // repeats.
        let mut mutated = real_registry();
        let mut duplicate = mutated["productionOperations"][0].clone();
        duplicate["production"] = json!(false);
        mutated["testOperations"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert_exactly_rule(
            &mutated,
            "rule 4",
            "one (name, operationVersion) pair declared in two sections",
        );

        // Within a section: duplicate a live repair row as `production: false` — rule 2
        // holds (still one true row), rule 3 does not apply to `repairOperations`, only
        // the pair repeats.
        let mut mutated = real_registry();
        let index = first_index_with_production(&mutated, "repairOperations", true);
        let mut duplicate = mutated["repairOperations"][index].clone();
        duplicate["production"] = json!(false);
        mutated["repairOperations"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert_exactly_rule(
            &mutated,
            "rule 4",
            "one (name, operationVersion) pair declared twice in one section",
        );
    }

    /// **Every** record in `repairOperations` that declares a `schemaSha256` is
    /// reverified.
    ///
    /// Previously only the production records listed in `REPAIR_OPERATION_SCHEMAS` were
    /// verified; non-production records such as `testBuildOnly` experimental operations
    /// had their hash checked by **nothing** — the registry held a value nobody
    /// inspected, which looks like a guarantee without being one.
    ///
    /// This test proves the check fires by **mutation**: tampering with any declared
    /// hash must make `verify_repair_operation_schemas()` fail.
    #[test]
    fn repair_section_every_declared_schema_hash_is_reverified() {
        let root = repository_root();
        let registry = fs::read(root.join(REGISTRY_PATH)).unwrap();
        verify_repair_operation_schemas(&root, &registry).expect("must pass as things stand");

        let value: Value = serde_json::from_slice(&registry).unwrap();
        let entries = value["repairOperations"].as_array().unwrap();
        let declaring: Vec<&Value> = entries
            .iter()
            .filter(|entry| entry.get("schemaSha256").is_some())
            .collect();
        assert_eq!(
            declaring.len(),
            22,
            "twenty-two records must declare a hash: current and superseded automatic-style \
             operations, current and superseded definition deduplication, the two \
             converted-style operations, the three document-scoped additions, and the \
             test-build-only experimental operation"
        );
        assert!(
            declaring
                .iter()
                .any(|entry| entry["production"] == Value::Bool(false)),
            "at least one record must be non-production — that is exactly the class that \
             used to go unverified"
        );

        // Mutate one at a time: tampering with any single record must make verification
        // fail.
        for index in 0..declaring.len() {
            let mut mutated = value.clone();
            mutated["repairOperations"][index]["schemaSha256"] = Value::String("0".repeat(64));
            let bytes = serde_json::to_vec(&mutated).unwrap();
            assert!(
                verify_repair_operation_schemas(&root, &bytes).is_err(),
                "record {index}'s tampered schemaSha256 went undetected"
            );
        }
    }

    #[test]
    fn protocol_schema_rejects_unknown_field_version_and_action() {
        let valid = base_request("inspect");
        assert!(parse_request(&serde_json::to_vec(&valid).unwrap()).is_ok());

        let mut cases = Vec::new();
        let mut unknown = valid.clone();
        unknown["unknown"] = json!(true);
        cases.push((unknown, "PROTOCOL_INVALID_REQUEST"));
        let mut version = valid.clone();
        version["protocolVersion"] = json!(2);
        cases.push((version, "PROTOCOL_VERSION_UNSUPPORTED"));
        let mut action = valid.clone();
        action["action"] = json!("execute");
        cases.push((action, "PROTOCOL_ACTION_UNSUPPORTED"));
        for (case, code) in cases {
            assert_eq!(
                parse_request(&serde_json::to_vec(&case).unwrap())
                    .unwrap_err()
                    .code,
                code
            );
        }
    }

    #[test]
    fn protocol_schema_production_operation_rejects_unknown_field_version_and_negative_zero() {
        let valid = production_apply_request();
        assert!(parse_request(&serde_json::to_vec(&valid).unwrap()).is_ok());

        let mut unknown = valid.clone();
        unknown["operations"][0]["target"]["xpath"] = json!("//text:p");
        let mut version = valid.clone();
        // v3 is the current version; the rejected version below is v4 (never registered).
        version["operations"][0]["operationVersion"] = json!(4);
        let mut too_long = valid.clone();
        too_long["operations"][0]["arguments"]["text"] = json!("x".repeat(100_001));
        for value in [unknown, version, too_long] {
            assert_eq!(
                parse_request(&serde_json::to_vec(&value).unwrap())
                    .unwrap_err()
                    .code,
                "PROTOCOL_INVALID_REQUEST"
            );
        }

        let negative_zero = format!(
            r#"{{"protocolVersion":1,"requestId":"p5-negative-zero","action":"apply","source":"input/sample.ods","expectedSourceSha256":"{}","output":"output/result.ods","operations":[{{"name":"set_cell_range_values","operationVersion":3,"target":{{"documentFamily":"spreadsheet","sheetName":"資料","range":"A1"}},"arguments":{{"values":[[{{"type":"number","value":-0.0}}]]}},"preconditions":{{"expectedMatches":1,"expectedValueSha256":"{}"}}}}],"options":{{"validationProfile":"strict-odf","odfVersion":"1.4","mode":"plan"}}}}"#,
            "0".repeat(64),
            "1".repeat(64)
        );
        assert_eq!(
            parse_request(negative_zero.as_bytes()).unwrap_err().code,
            "PROTOCOL_INVALID_REQUEST"
        );
    }

    #[test]
    fn protocol_schema_request_id_and_hash_use_exact_ascii_rules() {
        for value in ["", "has space", "含中文", &"a".repeat(65)] {
            assert!(!valid_request_id(value));
        }
        assert!(valid_request_id("A-z_0.9-x"));
        assert!(valid_sha256(&"0".repeat(64)));
        assert!(!valid_sha256(&"A".repeat(64)));
    }

    #[test]
    fn protocol_security_fixed_seed_mutation_fuzzing_and_request_boundary() {
        const SEED: u64 = 0x7034_5f73_6368_656d;
        let started = Instant::now();
        let valid = serde_json::to_vec(&base_request("inspect")).unwrap();

        let mut state = SEED;
        let mut rejected = 0usize;
        for index in 0..10_000usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = match state % 5 {
                0 => serde_json::to_vec(&json!([])).unwrap(),
                1 => {
                    let mut value = base_request("inspect");
                    value[format!("unknown_{index}")] = json!(state);
                    serde_json::to_vec(&value).unwrap()
                }
                2 => {
                    let mut value = base_request("inspect");
                    value["action"] = json!(format!("unknown_{:x}", state));
                    serde_json::to_vec(&value).unwrap()
                }
                3 => {
                    let mut value = base_request("inspect");
                    value["requestId"] = json!("x".repeat(65 + (state as usize % 64)));
                    serde_json::to_vec(&value).unwrap()
                }
                _ => {
                    let mut value = valid.clone();
                    let offset = state as usize % value.len();
                    value[offset] = 0xff;
                    value
                }
            };
            if parse_request(&bytes).is_err() {
                rejected += 1;
            }
        }
        assert_eq!(rejected, 10_000);

        let mut at_limit = valid;
        at_limit.resize(MAX_REQUEST_BYTES, b' ');
        assert_eq!(at_limit.len(), MAX_REQUEST_BYTES);
        assert!(parse_request(&at_limit).is_ok());
        at_limit.push(b' ');
        let failure = parse_request(&at_limit).unwrap_err();
        assert_eq!(failure.code, "RESOURCE_REQUEST_LIMIT");
        let elapsed = started.elapsed();
        assert!(elapsed.as_secs_f64() < 10.0, "elapsed={elapsed:?}");
        println!(
            "PROTOCOL_MUTATION_JSON={}",
            json!({
                "seed": format!("0x{SEED:016x}"),
                "cases": 10_000,
                "rejected": rejected,
                "panicCount": 0,
                "requestLimitBytes": MAX_REQUEST_BYTES,
                "atLimitAccepted": true,
                "overLimitRejected": true,
                "elapsedMilliseconds": elapsed.as_millis(),
            })
        );
    }
}

#[cfg(test)]
mod odf_version_schema_and_request_parity {
    use super::*;
    use odf_core::ValidationOdfVersion as OdfVersion;
    use serde_json::Value;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }
    fn all() -> BTreeSet<String> {
        OdfVersion::ALL
            .iter()
            .map(|v| v.as_str().to_owned())
            .collect()
    }
    fn enum_set(node: &Value, at: &str) -> BTreeSet<String> {
        node["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("{at}: not an enum node"))
            .iter()
            .map(|v| {
                v.as_str()
                    .unwrap_or_else(|| panic!("{at}: non-string enum member"))
                    .to_owned()
            })
            .collect()
    }
    /// Total walk: every property named `odfVersion` must be an enum equal to ALL; every property
    /// named `odfVersions` must be an array whose items enum equals ALL with minItems==maxItems==|ALL|.
    /// Any node under those names of another shape panics (unclassifiable). Counts are non-zero.
    fn walk(node: &Value, path: &str, found: &mut (usize, usize)) {
        match node {
            Value::Object(map) => {
                for (k, v) in map {
                    let at = format!("{path}/{k}");
                    if k == "odfVersion" {
                        assert_eq!(enum_set(v, &at), all(), "{at}");
                        found.0 += 1;
                    } else if k == "odfVersions" {
                        assert_eq!(v["type"], "array", "{at}: not an array");
                        assert_eq!(enum_set(&v["items"], &at), all(), "{at}/items");
                        let n = all().len() as u64;
                        assert_eq!(v["minItems"].as_u64(), Some(n), "{at}/minItems");
                        assert_eq!(v["maxItems"].as_u64(), Some(n), "{at}/maxItems");
                        found.1 += 1;
                    }
                    walk(v, &at, found);
                }
            }
            Value::Array(items) => {
                for (i, v) in items.iter().enumerate() {
                    walk(v, &format!("{path}/{i}"), found);
                }
            }
            _ => {}
        }
    }
    #[test]
    fn both_protocol_schemas_every_version_field_equals_all() {
        let mut found = (0, 0);
        for rel in [
            "schemas/protocol/v1/request.schema.json",
            "schemas/protocol/v1/response.schema.json",
        ] {
            let v: Value = serde_json::from_slice(&fs::read(root().join(rel)).unwrap()).unwrap();
            walk(&v, rel, &mut found);
        }
        assert!(found.0 >= 1 && found.1 >= 1, "vacuous walk: {found:?}");
        eprintln!(
            "odfVersion enums: {}, odfVersions arrays: {}",
            found.0, found.1
        );
    }
    #[test]
    fn schema_lock_has_the_expected_roles_for_each_version() {
        let lock: Value =
            serde_json::from_slice(&fs::read(root().join("schemas/schema-lock.json")).unwrap())
                .unwrap();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        for a in lock["assets"].as_array().unwrap() {
            if a["role"] == "mathml" {
                assert!(a["odfVersion"].is_null());
                continue;
            }
            seen.insert((
                a["odfVersion"].as_str().unwrap().to_owned(),
                a["role"].as_str().unwrap().to_owned(),
            ));
        }
        // ODF 1.0 is locked for the native conformance report only.
        let expected: BTreeSet<(String, String)> = all()
            .into_iter()
            .chain(["1.0".to_owned()])
            .flat_map(|v| ["document", "manifest"].map(|r| (v.clone(), r.to_owned())))
            .chain(["1.2", "1.3", "1.4"].map(|v| (v.to_owned(), "dsig".to_owned())))
            .collect();
        assert_eq!(seen, expected);
    }
    #[test]
    fn request_validation_accepted_set_equals_all() {
        for v in OdfVersion::ALL {
            assert!(
                validate_odf_version(Some(v.as_str())).is_ok(),
                "{}",
                v.as_str()
            );
        }
        for bad in ["1.0", "1.5", "", "1.4 ", "1"] {
            assert!(
                validate_odf_version(Some(bad)).is_err(),
                "{bad:?} must be rejected"
            );
        }
        assert!(validate_odf_version(None).is_ok());
    }
}

#[cfg(test)]
mod odf_1_1_asset_identity {
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::{Path, PathBuf};

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The two ODF 1.1 assets are bound by asset id, role, OASIS source URL, landing path and
    /// bytes.
    #[test]
    fn odf_1_1_assets_match_locked_source_url_path_and_bytes() {
        const EXPECTED: [(&str, &str, &str, &str, &str); 2] = [
            (
                "odf-1.1-document-rng",
                "document",
                "https://docs.oasis-open.org/office/v1.1/OS/OpenDocument-schema-v1.1.rng",
                "schemas/odf/1.1/OpenDocument-v1.1-schema.rng",
                "430edbfbae1b61d4e68d6c7e637547d048b1a0f6cadb4b071188122a6200ed40",
            ),
            (
                "odf-1.1-manifest-rng",
                "manifest",
                "https://docs.oasis-open.org/office/v1.1/OS/OpenDocument-manifest-schema-v1.1.rng",
                "schemas/odf/1.1/OpenDocument-v1.1-manifest-schema.rng",
                "3c815c222e3969aaf5a23f2e412818710382459ce3e4ea31235a66871a921e08",
            ),
        ];
        let lock: Value =
            serde_json::from_slice(&fs::read(root().join("schemas/schema-lock.json")).unwrap())
                .unwrap();
        let assets: Vec<&Value> = lock["assets"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["odfVersion"] == "1.1")
            .collect();
        assert_eq!(
            assets.len(),
            EXPECTED.len(),
            "exactly two ODF 1.1 assets in the lock"
        );
        for (id, role, url, path, sha) in EXPECTED {
            let a = assets
                .iter()
                .find(|a| a["assetId"] == id)
                .unwrap_or_else(|| panic!("asset {id} absent"));
            assert_eq!(a["role"], role, "{id} role");
            assert_eq!(a["sourceUrl"], url, "{id} sourceUrl");
            assert_eq!(a["localPath"], path, "{id} localPath");
            assert_eq!(a["sha256"], sha, "{id} sha256 field");
            let bytes = fs::read(root().join(path))
                .unwrap_or_else(|e| panic!("{id}: {path} unreadable: {e}"));
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(digest, sha, "{id} bytes at {path}");
        }
    }
}
