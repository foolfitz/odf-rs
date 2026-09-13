use odf_core::{ValidationDiagnostic, ValidationProfile, canonical_finite_number};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

mod canonical;
mod engine;
pub use canonical::{canonical_json, canonical_sha256};
pub use engine::run_protocol;
#[cfg(feature = "protocol-test-operation")]
pub use engine::run_protocol_test_fault;

pub const PROTOCOL_VERSION: u64 = 1;

/// ADR-0069 `K-6`：三個唯讀 kind 各自的**讀取契約版本**，起值皆 1。
///
/// 這是 ADR-0067 §2.4 意義下的三條**具名管道**（該節明文「這不是完整枚舉」）。
/// 三個值在 response schema 內以 `const` 承載，故升版必然是 schema bytes 變更
/// ⇒ protocol bundle 雜湊轉動 ⇒ `tests/protocol/contract.json` 與
/// `schemas/protocol/v1/surface-classification.json` 的戳記強制刷新。
/// 升版規則見 `K-7`：存在**任一** (來源文件, request) 使該 kind 的邊界可觀測
/// 映射前後不同即升版；存疑即升版。
///
/// ADR-0090 §2.5：版本路由改依 odfvalidator（§2.1 R-1／R-2）使一類輸入對三個唯讀 kind
/// 由 `SOURCE_DOCUMENT_INVALID` 翻為成功結局，且 `validate` 的診斷行為（§2.3）與
/// `resolvedOdfVersion` 值域改變；該 ADR 不主張差集刻畫 ⇒ 依 `K-7` 存疑即升版
/// ⇒ 三條讀取契約各加一（1 → 2）。
pub const READ_CONTRACT_INSPECT: u64 = 2;
pub const READ_CONTRACT_PROJECT: u64 = 3;
pub const READ_CONTRACT_VALIDATE: u64 = 2;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_STDOUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_STDERR_BYTES: usize = 16 * 1024 * 1024;

const REQUEST_SCHEMA_PATH: &str = "schemas/protocol/v1/request.schema.json";
const RESPONSE_SCHEMA_PATH: &str = "schemas/protocol/v1/response.schema.json";
const REGISTRY_PATH: &str = "schemas/operations/registry.json";
const SCHEMA_LOCK_PATH: &str = "schemas/schema-lock.json";
const REPAIR_OPERATION_SCHEMAS: [(&str, &str, &str, u64); 2] = [
    (
        "delete_unused_automatic_styles",
        // ADR-0075：family 判準收縮 ⇒ v3 → v4。**這張表是升版的十處之一**
        // （ADR-0089 落地實得十處，非先前註記的七處）：registry、逐操作 schema 檔、
        // request schema 的 `const`、`build.rs`、`RepairOperation::version()`／
        // odf-core 版本常數、本檔兩張表與 `valid_*_operation_request()`、
        // `engine.rs` 的 capabilities／parse arm／`registered_operation()`、
        // `odf_rs_lab/protocol.py` 的 `PRODUCTION_OPERATION_ASSETS`、README。
        // ADR-0090 落地另量得：讀取契約或 response schema 的 `const` 一動，
        // `schemas/protocol/v1/surface-classification.json` 的逐列約束指紋隨之移動
        // （`adr0067_每列的約束指紋與walker重算相符` 會印出重算值，據以轉錄）。
        // ADR-0089 §2.3：header 分類放寬 ⇒ v6 → v7。
        // ADR-0090 §2.5：版本路由改依 odfvalidator（R-1／R-2）⇒ 接受面擴張 ⇒ v7 → v8。
        "schemas/operations/delete_unused_automatic_styles-v9.schema.json",
        env!("ODF_RS_DELETE_UNUSED_AUTOMATIC_STYLES_SCHEMA_SHA256"),
        9,
    ),
    (
        "converge_duplicate_automatic_styles",
        "schemas/operations/converge_duplicate_automatic_styles-v12.schema.json",
        env!("ODF_RS_CONVERGE_DUPLICATE_AUTOMATIC_STYLES_SCHEMA_SHA256"),
        12,
    ),
];

/// ADR-0089 §2.3：六個 `apply` 側 production 操作因 header 分類放寬
/// （`DEFLATE_LEVEL_HINT_NORMALIZATION`）各加一；舊版移入 registry 的
/// `supersededOperations`，protocol 一律拒絕。
///
/// ADR-0090 §2.5：版本路由改依 odfvalidator（§2.1 R-1／R-2）使一類先前被
/// `SOURCE_DOCUMENT_INVALID` 拒絕的來源轉為受理 ⇒ 接受面擴張 ⇒ 六個再各加一；
/// 舊版同樣移入 `supersededOperations`。
const OPERATION_SCHEMAS: [(&str, &str, &str, u64); 6] = [
    (
        "set_style_properties",
        "schemas/operations/set_style_properties-v7.schema.json",
        env!("ODF_RS_SET_STYLE_PROPERTIES_SCHEMA_SHA256"),
        7,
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
    /// ADR-0023：唯讀 computed-style 投影。
    Project(ProjectRequest),
    Validate(ValidateRequest),
    Apply(ApplyRequest),
    /// ADR-0029：修復。前置不含 schema 合規；gate 為 G-1＋G-2。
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

/// ADR-0023：`project` 請求。唯讀，無選項。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectRequest {
    pub protocol_version: u64,
    pub request_id: String,
    pub source: String,
    pub expected_source_sha256: String,
    pub options: ProjectOptions,
}

/// ADR-0025：`offset` 為窗格起點；窗格大小由工具依 byte 預算決定。
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectOptions {
    #[serde(default)]
    pub offset: usize,
}

/// ADR-0029：`repair` 請求。形態鏡像 `apply`，但 operations 上限為 1
/// （§2.7.2 集合形導引），且 `validationProfile` 必填（`R-5`）。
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
    /// 規格 07 §6 與 Host protocol verifier 共用的封閉映射。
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
            /// 所有可發射的 protocol 公開碼；由 enum 的同一份 macro 輸入產生。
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

            /// `error.retryable`：由碼導出，不由呼叫端逐處決定。
            ///
            /// 登錄面是 `spec/07` §5.1 的 Retryable 欄。**它必須留在 macro 輸入裡
            /// 而不是寫成 `matches!(self, Self::ResourceCancelled)`**——後者會讓
            /// 新增的 variant 靜默取得 `false`，正是這張表要防的那種漂移。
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
    ProjectionNodeExceedsWindowBudget => ("PROJECTION_NODE_EXCEEDS_WINDOW_BUDGET", Resource, false),
    ProjectionSourceUnsupported => ("PROJECTION_SOURCE_UNSUPPORTED", Document, false),
    ProtocolActionUnsupported => ("PROTOCOL_ACTION_UNSUPPORTED", Protocol, false),
    ProtocolInvalidRequest => ("PROTOCOL_INVALID_REQUEST", Protocol, false),
    ProtocolVersionUnsupported => ("PROTOCOL_VERSION_UNSUPPORTED", Protocol, false),
    RepairMetricNotImproved => ("REPAIR_METRIC_NOT_IMPROVED", Operation, false),
    RepairPreconditionUnsupported => ("REPAIR_PRECONDITION_UNSUPPORTED", Operation, false),
    // ADR-0076：來源**依 manifest 宣告為 XML** 的 part 本工具讀不了。
    // **與上一碼刻意分開**——呼叫端據此分得出「這份文件的某個 part 讀不通」與
    // 「這個操作壞了」。
    //
    // **本註解於 2026-08-27 更正**（確認輪覆核者 b 的 `B1`）。原文寫「XML **編碼簽章**」
    // 與「受支援集合明文為 `{UTF-8}`」——那是裁決 `D-1` 廢除的簽章表時代的措辭。
    // `D-6` 已因「DTD 不是編碼問題」改名，`F-1` 已撤回封閉的原因清單。
    // 以量測講：母體實測 270 個被拒 entry **全部**是 `XML_DTD_FORBIDDEN`，
    // 一個編碼問題都沒有——舊註解對母體內的每一個實例都為假。
    //
    // 現行契約：**逐實例 verbatim 承載**——`detail` 帶 part 名與底層原因識別子；
    // **資源與控制條件不落本碼**（裁決 `F-2`），它們直通其既有資源碼。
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
    pub message: &'static str,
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
            message,
            retryable: code.retryable(),
            request_id: "unknown".to_owned(),
            action: None,
            diagnostics: Vec::new(),
            result: None,
        }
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
            message: failure.message,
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
        Some("inspect" | "project" | "validate" | "apply" | "repair")
    ) {
        return Err(ProtocolFailure::new(
            ProtocolCode::ProtocolActionUnsupported,
            "Protocol action is not supported",
        )
        .context(&request_id, None));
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
        ProtocolRequest::Project(request) if request.protocol_version == PROTOCOL_VERSION => Ok(()),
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

/// ADR-0029 §2.6：`repair` 只接受 `repairOperations` 的詞彙。
///
/// 名稱層即擋——`productionOperations`／`testOperations` 的名稱在此一律 false，
/// 使「走哪條路」由操作決定而非呼叫端選擇。
fn valid_repair_operation_request(operation: &Value) -> bool {
    let Some(object) = operation.as_object() else {
        return false;
    };
    let name = object.get("name").and_then(Value::as_str);
    let version = object.get("operationVersion").and_then(Value::as_u64);
    match (name, version) {
        // ADR-0033／ADR-0064／ADR-0066／ADR-0068／ADR-0070：舊版一律 superseded，
        // protocol 必須拒絕（比照 replace_text_frame_text v1）。
        // ADR-0075：v3 superseded（family 判準收縮）。
        // ADR-0082 §2.3：分類表補成 part 對稱使投影閘門放行 ⇒ 接受面擴張
        // ⇒ delete v4 → v5、converge v6 → v7；舊版一律 superseded。
        // ADR-0083 §2.4：分類表補至 172 列使投影閘門再放行 328 份 ⇒ 接受面擴張
        // ⇒ delete v5 → v6、converge v7 → v8；舊版一律 superseded。
        // ADR-0089 §2.3：header 分類放寬（`DEFLATE_LEVEL_HINT_NORMALIZATION`）使一批
        // 先前於 commit 被拒的來源轉為受理 ⇒ 接受面擴張 ⇒ 四個 repair 操作各加一：
        // delete v6 → v7、converge v8 → v9、converted v2 → v3、rename v2 → v3；舊版一律 superseded。
        // ADR-0090 §2.5：版本路由改依 odfvalidator（§2.1 R-1／R-2）使一類先前被
        // `SOURCE_DOCUMENT_INVALID` 拒絕的來源轉為受理 ⇒ 接受面擴張 ⇒ 四個 repair 操作再各加一：
        // delete v7 → v8、converge v9 → v10、converted v3 → v4、rename v3 → v4；舊版一律 superseded。
        (Some("delete_unused_automatic_styles"), Some(9)) => true,
        (Some("converge_duplicate_automatic_styles"), Some(12)) => true,
        // ADR-0074 v1：2026-08-26 覆核判不通過，**撤下 production**（registry 的
        // `production: false`）。protocol 隨之拒絕——留著接受會讓一個已知會誤刪的
        // 操作繼續可被呼叫。修復後恢復時須連同 registry 一起改。
        // ADR-0074 §2.5 的版本裁定（2026-08-27，依 ADR-0067 §2.2）：v1 → v2。
        // 構造見證見 `probes/2026-08-27-adr-0074-version-witness/`——同一輸入下
        // v1 刪掉一個**確實被引用**的樣式、v2 不刪。舊版一律 superseded。
        (Some("delete_unused_converted_named_styles"), Some(4)) => true,
        (Some("delete_unused_converted_named_styles"), Some(1 | 2 | 3)) => false,
        (Some("experimental_drop_unused_paragraph_styles"), Some(0)) => {
            cfg!(feature = "protocol-test-operation")
        }
        // ADR-0079：第四個 production 修復操作。由 `experimental_rename_…` v0
        // 的 `testBuildOnly` 原型就地轉為 production（`AI-12`(a) 的落地）。
        // ADR-0083 §2.4：改寫域自 80 增為 126 個三元組 ⇒ 發布的 artifact 相異 ⇒ v1 → v2。
        (Some("rename_converted_named_styles"), Some(4)) => true,
        _ => false,
    }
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
        // ADR-0013：ODP v2 的上限與 EditEngine 段落限制對齊，且只接受 v2。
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
        // ADR-0020：樣式操作 graduation（EXP-P7-004）。
        ("set_style_properties", 7) => {
            let Ok(target) =
                serde_json::from_value::<StyleOperationTarget>(operation.target.clone())
            else {
                return false;
            };
            let Ok(arguments) =
                serde_json::from_value::<StyleAssignmentArguments>(operation.arguments.clone())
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
                && valid_style_assignment(&arguments)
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

/// ADR-0020：`paragraph-path` anchor（element-index path）。
fn valid_paragraph_path(value: &str) -> bool {
    let parts: Vec<&str> = value.split('/').collect();
    !parts.is_empty()
        && parts.len() <= 16
        && parts.iter().all(|part| {
            (1..=4).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// ADR-0020：`style:<props>-properties/<prefix>:<local>` 形式的屬性鍵。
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

fn valid_style_assignment(assignment: &StyleAssignmentArguments) -> bool {
    valid_style_property_key(&assignment.property_key)
        && (1..=1024).contains(&assignment.property_value.chars().count())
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

/// ADR-0090 §2.2：受理集合自 `OdfVersion::ALL` 導出（單一真值源），與 schema 之 enum 以測試綁定。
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
            "inspect" | "project" | "validate" | "apply" | "repair"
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

/// ADR-0030：production repair operation 的資產完整性；
/// 兼 ADR-0029 §2.6（`R-6` 修正版）分區規則的強制點。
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
    // `repairOperations` 的名稱與其餘三區段不得相交（同名不同版本在
    // production／superseded 之間是既有設計，故不在此規則內）。
    for other in [
        "productionOperations",
        "supersededOperations",
        "testOperations",
    ] {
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

    // 上面的迴圈只涵蓋 `REPAIR_OPERATION_SCHEMAS` 列出的 production 紀錄
    // （其 hash 由 `build.rs` 於建置期釘進 binary）。`repairOperations` 另有
    // 兩類紀錄：被 superseded 的舊版本（ADR-0033 §2.1.1 修訂 2：依 ADR-0029
    // §2.6 `R-6` 的區段不相交，它們**留在本區段**而非移入
    // `supersededOperations`）與 `testBuildOnly` 的實驗操作。兩者的
    // `schemaSha256` 原本**不被任何東西重算**——一個看起來像保證、實際不是的
    // 欄位比沒有那個欄位更糟。
    //
    // 故：凡宣稱 `schemaPath` ＋ `schemaSha256` 者，一律以檔案內容複驗。
    // **保證強度低於 production 紀錄**：這裡驗的是 registry 與檔案一致，
    // 不是 binary 釘住的 hash，故偵測得到單方面竄改、偵測不到兩側協同變更。
    // 這些紀錄在 production build 皆不可被 dispatch，故不另加建置期常數。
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
        for entry in fs::read_dir(directory).expect("讀取 Rust source directory") {
            let path = entry.expect("讀取 Rust source entry").path();
            if path.is_dir() {
                collect_rust_sources(&path, output);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                output.push(path);
            }
        }
    }

    #[test]
    fn protocol_code_all完整且字面碼不重複() {
        assert_eq!(ProtocolCode::ALL.len(), 40);
        let codes: BTreeSet<&str> = ProtocolCode::ALL.iter().map(ProtocolCode::as_str).collect();
        assert_eq!(codes.len(), ProtocolCode::ALL.len());
    }

    #[test]
    fn protocol_category逐格導出固定exit() {
        // 對帳規格 07 §6 與 odf_rs_lab/protocol.py 的 Host 硬編碼映射。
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

    /// `serialize_error` 的 raw-JSON fallback 是唯一不經 `ProtocolCode`
    /// 的公開錯誤形狀，故此處釘住它的 code 與 category。
    ///
    /// **不斷言 exit——那不是疏漏。** fallback 的 envelope **沒有 `exit` 欄位**；
    /// process exit 由 `run_protocol()` 取自**原** failure。
    /// 若原 failure 是 exit 2–5，body 會說 `tool`（Host 依 category 期待 6）
    /// 而 process 回 2–5 ⇒ Host 判 `HOST_EXIT_STATUS_MISMATCH`。
    ///
    /// **該矛盾目前不可觀測**：`ErrorResponse` 的欄位全是
    /// 整數／字串／bool／`serde_json::Value`／derive-`Serialize` 結構，
    /// **零自訂 `Serialize`、零浮點**，而 `Value` 在型別上不可能持有 NaN
    /// 或非字串 map key ⇒ `serde_json::to_vec` 失敗不了，
    /// 這條路徑只能由本測試直接餵一個 `Err` 抵達。
    ///
    /// **若哪天為 `ErrorResponse` 新增了序列化得了失敗的欄位**
    /// （浮點、非字串 key 的 map、自訂 `Serialize`），
    /// 上述矛盾就變成可觀測的缺陷——**屆時要處理的是 exit，不是本測試**。
    #[test]
    fn serialize_error_fallback固定使用tool_internal_failure() {
        let serialization_error = serde_json::from_slice::<Value>(b"{").unwrap_err();
        let bytes = finish_serialized_error(Err(serialization_error));
        let value: Value = serde_json::from_slice(&bytes).expect("fallback 必須是合法 JSON");
        assert_eq!(
            value["error"]["code"],
            ProtocolCode::ToolInternalFailure.as_str()
        );
        assert_eq!(value["error"]["category"], "tool");
    }

    /// `ProtocolFailure` 的欄位全為 `pub`，同 crate 的 struct literal
    /// 在型別系統上禁絕不了（`#[non_exhaustive]` 與 `pub(crate)` 都不管同 crate），
    /// 而那是繞過 `ProtocolCode` 唯一咽喉點的方式。本條掃描把它關掉。
    ///
    /// **本條與 `cargo fmt --check` 相依，單獨不成立。** 它比對的是
    /// 型別名後接**恰一個空格**再接左大括號；把那個空格拿掉的寫法
    /// **會逃過本條**，由 fmt gate 攔下（rustfmt 會正規化為單空格，
    /// 已實測：無空格形式 `cargo fmt --check` 失敗、本條通過）。
    /// **若哪天放寬 fmt gate，這個洞會靜默打開**——屆時本條須改為容忍任意空白。
    ///
    /// **本條掃的是文字，不是語法**：它不區分程式碼與註解，
    /// 所以**連自己的說明文字都不能寫出那個 pattern**（撰寫本註解時當場踩到）。
    /// 這也意味著它會誤報字串常數或註解裡的同形文字——
    /// 那是刻意接受的：誤報是 loud，漏報是 silent。
    #[test]
    fn protocol_failure沒有struct_literal建構() {
        let mut sources = Vec::new();
        collect_rust_sources(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );
        let needle = ["ProtocolFailure", "{"].join(" ");
        for path in sources {
            let source = fs::read_to_string(&path).expect("讀取 Rust source");
            for (line_number, line) in source.lines().enumerate() {
                for (column, _) in line.match_indices(&needle) {
                    let prefix = line[..column].trim_end();
                    let is_declaration = prefix.ends_with("pub struct")
                        || prefix.ends_with("impl")
                        || prefix.ends_with("->");
                    assert!(
                        is_declaration,
                        "{}:{} 出現繞過 constructor 的 struct literal",
                        path.display(),
                        line_number + 1
                    );
                }
            }
        }
    }

    /// ADR-0035 §2.4 gate 4：response schema 的 `projectionNode.kind` enum
    /// **逐值等於** `odf_core::projection::NODE_SPECS` 的 kind 集合。
    ///
    /// 這是第四個原本必須手工同步的地方。ADR-0034 §2.9 記錄：新增 kind 時
    /// schema enum 必須跟著改，而那是**實作時被 `oneOf matched 0 branches`
    /// 撞到才發現**的——一個執行期才浮現的失敗。任一側先改，本測試立刻失敗。
    #[test]
    fn adr0035_schema的kind_enum逐值等於規格表() {
        let schema: Value = serde_json::from_slice(
            &fs::read(repository_root().join(RESPONSE_SCHEMA_PATH)).expect("讀 response schema"),
        )
        .expect("response schema 為合法 JSON");

        let mut schema_kinds: Vec<String> = schema["$defs"]["projectionNode"]["properties"]["kind"]
            ["enum"]
            .as_array()
            .expect("projectionNode.kind 必須是 enum")
            .iter()
            .map(|value| value.as_str().expect("enum 值必須是字串").to_owned())
            .collect();
        let mut spec_kinds: Vec<String> = odf_core::projection::NODE_SPECS
            .iter()
            .map(|spec| spec.kind.to_owned())
            .collect();

        assert_eq!(
            schema_kinds.len(),
            spec_kinds.len(),
            "schema enum 有 {} 個值、NODE_SPECS 有 {} 列",
            schema_kinds.len(),
            spec_kinds.len()
        );
        schema_kinds.sort();
        spec_kinds.sort();
        assert_eq!(
            schema_kinds, spec_kinds,
            "response schema 的 projectionNode.kind enum 與 NODE_SPECS 不一致：\
             新增 kind 時兩側必須同時改"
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
    fn protocol_schema_固定資產hash由binary重驗() {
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

    /// **`tests/protocol/contract.json` 所釘的凍結資產雜湊與實際資產一致。**
    ///
    /// 這正是 `spec/01` §11.1 第 6 項那道 gate
    /// （`python3 -m odf_rs_lab verify-protocol --fixtures tests/protocol`）
    /// 所做的比對。搬進 `cargo test --workspace` 的理由是**實測的腐化史**：
    /// §11.1 的觸發條件是「每個 phase 驗收前必跑」，而本專案最後一次 phase 驗收
    /// （`698a2b1`，2026-08-06 09:31）就在轉紅之前的同一天早上：該項於 `4406e73`
    /// （同日 01:57）寫入清單，於那次驗收被執行過**恰好一次**，同日 19:50 轉紅
    /// （`623e17b`），此後 `reports/` 再無 commit ⇒ 再未被執行。
    /// ADR-0084 §4 判準 3：commit 變體的形狀由**兩個結構恆等**守著，真值源是
    /// `response.schema.json` 自身（單一、封閉、逐項可查）。
    ///
    /// 1. **commit 變體＝plan 變體＋`renamed`**：把 commit 的 `properties.renamed`
    ///    與 `required` 內的 `renamed` 拿掉之後，兩個 `$def` 必須**整份相等**。
    ///    逐欄位手抄六個名字擋不住漂移——覆核者 `b` 的存活變異只把 commit 側
    ///    `name.maxLength` 由 64 改成 63，plan 側不動，同步雜湊後全套全綠。
    ///    整份相等使**任何**一側單邊變更轉紅，且不必列舉是哪些欄位。
    /// 2. **`renamed` 整個子樹逐值等於字面期望值**。第三稿只斷言該節點的
    ///    **關鍵字集合**，於是集合以下的葉約束值全部落在判準之外：覆核者 `a`
    ///    的十二變異普查以正常流程同步指紋後畫出一條界線——形狀改動抓得到
    ///    （多一個 property、`minProperties`、拿掉 `additionalProperties: false`），
    ///    **已分類葉節點上的約束值改動抓不到**（`site.maxLength` 4096→128、
    ///    `oldName.maxLength` 4096→16、`newName.type` 加 `null`、`site` 加
    ///    `pattern`，四者全綠通過整套 gate）。其中 `oldName.maxLength` → 16 有
    ///    **已示範的可達破壞**：本操作自己的七條指紋之一 `List_20_Paragraph`
    ///    長 17 字元，該類文件的回應因此被參考 host 以
    ///    `HOST_RESPONSE_SCHEMA_INVALID` 拒絕，而全部判準維持綠。
    ///    期望值是**手寫字面量**、受檢值自 JSON 檔解析——兩側不共用構造，
    ///    故本斷言不是拿被測者去驗自己。
    ///
    /// **為什麼判準 4 的 walker 不夠**：walker 守的是歸類表與 schema 的**同步**，
    /// 不守政策——加上 `maxItems` 並依正常流程同步歸類表即全綠（覆核者 `b` 的
    /// `A-3`，裁決 `AQ-8` 裁定此為 operative 的讀法）。
    ///
    /// **本條不涵蓋**（§4 殘餘登錄）：基數上限若加在**祖先**節點或別處的組合
    /// 關鍵字上，本條看不見（本條只讀 `renamed` 子樹與 commit／plan 兩個 `$def`）；
    /// plan 側 `repairOperationStatus` 自身的約束值亦不在本 ADR 的表面內
    /// ——兩側同步改動時合取項 1 維持綠，如實登錄。
    #[test]
    fn adr0084_renamed的形狀政策由直接結構斷言守著() {
        let root = repository_root();
        let schema: Value = serde_json::from_slice(
            &fs::read(root.join("schemas/protocol/v1/response.schema.json")).unwrap(),
        )
        .unwrap();
        let defs = &schema["$defs"];
        let renamed = &defs["repairCommitOperationStatus"]["properties"]["renamed"];
        assert!(
            renamed.is_object(),
            "commit 變體必須有 renamed——本判準的量化域不得為空"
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
            "ADR-0084 §2.1：`renamed` 的**整個子樹**逐值等於此字面量。\
             新增任何關鍵字（`maxItems`／`$ref`／`allOf`）轉紅；\
             已分類葉節點上的任何約束值改動（`maxLength`、`type`、新增 `pattern`）\
             同樣轉紅——第三稿只比對關鍵字集合，四個這樣的變異全綠通過整套 gate，\
             其中 `oldName.maxLength` → 16 使 17 字元的 `List_20_Paragraph` 之回應\
             被參考 host 拒絕。期望值為手寫字面量、受檢值自 schema 解析，兩側不共用構造"
        );

        let mut trimmed = defs["repairCommitOperationStatus"].clone();
        assert!(
            trimmed["properties"]
                .as_object_mut()
                .expect("commit 變體的 properties 必須是物件")
                .remove("renamed")
                .is_some(),
            "commit 變體的 properties 必須有 renamed"
        );
        let required = trimmed["required"]
            .as_array()
            .expect("commit 變體的 required 必須是陣列")
            .iter()
            .filter(|value| *value != "renamed")
            .cloned()
            .collect::<Vec<_>>();
        assert_ne!(
            required.len(),
            trimmed["required"].as_array().unwrap().len(),
            "§2.2：`renamed` 必須在 commit 變體的 required 清單內"
        );
        trimmed["required"] = Value::Array(required);
        assert_eq!(
            trimmed, defs["repairOperationStatus"],
            "ADR-0084 §2.1：commit 變體是 plan 變體再加一個 `renamed`。\
             拿掉 `renamed` 之後兩者必須整份相等——單邊改動任一既有欄位\
             （型別、長度上限、required、additionalProperties）皆於此轉紅。\
             本斷言同時承擔 §2.3 commit-only：plan 側因此不得帶 `renamed`"
        );
    }

    /// 逐 commit 重放（`probes/2026-08-23-contract-gate-history/`）顯示它自
    /// `623e17b` 起**連續 287 個 commit 為紅**（量測基準 `cbc30b1`），無人察覺——
    /// 而 §11.1 當初為它寫的登錄理由原句就是
    /// 「凍結資產的 hash 若無驗證器把關，就會靜默腐化」。
    ///
    /// **本條不取代那道 gate**：Python 側另驗 `additionalProperties: false`
    /// 的封閉性與 formal denominator，本條只承擔雜湊那一半。
    ///
    /// **枚舉不得寫死**：資產名取自 `contract.json` 自身，並與本測試的
    /// 預期集合**雙向**比對。只逐一檢查寫死的四項，會使「contract.json
    /// 新增第五項資產」靜默不受檢——那就是一個比宣稱窄的檢查。
    #[test]
    fn contract_json_的凍結資產雜湊與實際資產一致() {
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
            "contract.json 的資產集合與本測試的預期集合不符——多一項或少一項都要在此更新，\
             否則新資產不受檢"
        );
        assert_eq!(
            contract["protocolVersion"],
            serde_json::json!(PROTOCOL_VERSION),
            "contract.json 的 protocolVersion 與協定常數不符"
        );
        for name in EXPECTED_ASSETS {
            let record = &contract[name];
            let path = record["path"]
                .as_str()
                .unwrap_or_else(|| panic!("contract.json 的 {name} 缺 path"));
            assert!(
                record.get("sha256").and_then(Value::as_str).is_some(),
                "contract.json 的 {name} 缺 sha256（拼錯的雜湊鍵會使該資產完全不受檢）"
            );
            assert!(
                !path.starts_with('/') && !path.contains(".."),
                "contract.json 的資產路徑不安全：{path}"
            );
            assert_eq!(
                sha256_hex(&fs::read(root.join(path)).unwrap()),
                record["sha256"].as_str().unwrap(),
                "contract.json 記的 {name} 雜湊已過時（{path}）"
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
            "contract.json 記的 protocol bundle 雜湊已過時"
        );
        assert_eq!(
            contract["protocolSchemaSha256"].as_str().unwrap(),
            env!("ODF_RS_PROTOCOL_SCHEMA_SHA256"),
            "contract.json 與 build 常數不符"
        );
    }

    /// **ADR-0069 `K-6`：`readContracts` 的每一格與對應 result 的
    /// `readContractVersion` 相等，且皆等於 build 常數。**
    ///
    /// `K-6` 明文「相等由 `crates/odf-tool` 內讀 schema JSON 的測試機械斷言，
    /// 缺該測試即落地不完整」。兩處宣告面若分歧，呼叫端會拿到一個**廣告說 1、
    /// 回應說 2** 的管道——那正是版本戳存在的理由被抵銷。
    ///
    /// **三方相等，不是兩方**：schema 的 `readContracts` 格、schema 的
    /// `readContractVersion` const、以及 build 常數。
    ///
    /// **第三腿此前不觀測引擎，本測試的 doc comment 卻說它觀測**
    /// （`adr-0069-rev1-review.md` 的 `A1`）：它比的是常數與 schema，
    /// 引擎送出的值一個都沒看。查核方把引擎兩處 `validateResult` 的送出值改成
    /// 字面 `99` 而**整個 workspace 431 根全綠**——一個廣告說 1、回應說 99 的
    /// 管道，測試看不見。真正的缺陷是第三個送出點
    /// （`validate_source_for_apply()`，apply 拒絕附掛臂）根本沒送這個欄位。
    ///
    /// 引擎側的覆蓋改由 `adr0069_每個唯讀result送出點都帶讀取契約版本戳` 承擔，
    /// 它掃的是**送出點**這個類，不是被點名的那一個。
    #[test]
    fn adr0069_唯讀kind的讀取契約版本三方相等() {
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
        ] {
            let from_capabilities = advertised[kind]["const"]
                .as_u64()
                .unwrap_or_else(|| panic!("capabilities.readContracts.{kind} 不是 const 整數"));
            let from_result = defs[result_def]["properties"]["readContractVersion"]["const"]
                .as_u64()
                .unwrap_or_else(|| panic!("{result_def}.readContractVersion 不是 const 整數"));
            assert_eq!(
                from_capabilities, from_result,
                "{kind}：capabilities 廣告 {from_capabilities}，{result_def} 宣告 {from_result}"
            );
            assert_eq!(
                from_result, constant,
                "{kind}：schema 宣告 {from_result}，build 常數為 {constant}"
            );
            assert!(
                defs[result_def]
                    .get("required")
                    .and_then(Value::as_array)
                    .is_some_and(|list| list.iter().any(|v| v == "readContractVersion")),
                "{result_def} 的 readContractVersion 不是 required——可選的版本戳等於沒有"
            );
        }
    }

    /// **每一個唯讀 result 的送出點都帶讀取契約版本戳**（`K-6` 的引擎側）。
    ///
    /// `adr-0069-rev1-review.md` 的 `A1`：ADR-0069 落地時 `"kind": "validate"` 有
    /// **三個**送出點，只改了 `validate_success()` 內的兩個，於是 apply 拒絕路徑
    /// 送出的 `validateResult` 缺 required 欄位——本 repo 的參考 host 以
    /// `HOST_RESPONSE_SCHEMA_INVALID` 拒收工具自己的回應，而 431 根 cargo 測試、
    /// 177 根 host 測試、`verify-protocol` 全綠：沒有任何測試以 `action: apply`
    /// 打不合規來源。
    ///
    /// **本測試刻畫的是「送出點」這個類，不是那一個具名實例。** 新增第四個送出點
    /// 而忘了戳記，這裡就紅。掃描的是源碼而非執行——如實登錄其上限：它證的是
    /// 每個字面送出點都寫了那一行，不證引擎在每條路徑上都送出正確的值。
    /// 後者由 `tests/host` 的端到端與 host 的 schema 驗證承擔。
    #[test]
    fn adr0069_每個唯讀result送出點都帶讀取契約版本戳() {
        let root = repository_root();
        let source = fs::read_to_string(root.join("crates/odf-tool/src/protocol/engine.rs"))
            .expect("讀 engine.rs");
        let mut missing = Vec::new();
        let mut found = 0usize;
        for (kind, constant) in [
            ("inspect", "READ_CONTRACT_INSPECT"),
            ("project", "READ_CONTRACT_PROJECT"),
            ("validate", "READ_CONTRACT_VALIDATE"),
        ] {
            let needle = format!("\"kind\": \"{kind}\"");
            let stamp = format!("\"readContractVersion\": {constant}");
            let mut from = 0usize;
            while let Some(offset) = source[from..].find(&needle) {
                let at = from + offset;
                // 註解裡提到送出點不算一個送出點——否則本測試的紅燈訊息本身
                // 會被算成第二個實例，計數與訊息都失真。
                let line_start = source[..at].rfind('\n').map_or(0, |i| i + 1);
                if source[line_start..at].trim_start().starts_with("//") {
                    from = at + needle.len();
                    continue;
                }
                found += 1;
                // 送出點是一個 `json!({ ... })` 物件字面；戳記必須在同一個物件內。
                // 取該處之後、下一個 `}));` 之前的視窗，避免跨到別的字面。
                let rest = &source[at..];
                let window_end = rest.find("}));").map_or(rest.len(), |e| e + 4);
                if !rest[..window_end].contains(&stamp) {
                    let line = source[..at].lines().count();
                    missing.push(format!(
                        "engine.rs:{line} 的 \"kind\": \"{kind}\" 送出點缺 {stamp}"
                    ));
                }
                from = at + needle.len();
            }
        }
        assert!(
            found >= 5,
            "只找到 {found} 個唯讀 result 送出點——預期至少五個（inspect 1、project 1、\
             validate 3）。找不到就不是通過，是掃描失效"
        );
        assert!(
            missing.is_empty(),
            "以下唯讀 result 送出點沒有帶讀取契約版本戳：{missing:#?}"
        );
    }

    /// **`RepairOperation::version()` 與 registry 的 production 版本一致。**
    ///
    /// 這兩處分岔會讓「請求 v2 被接受、回應卻回 `operationVersion: 1`」
    /// 這種契約不一致悄悄出貨——ADR-0064 落地時**實際發生過**
    /// （registry／schema／protocol 驗證器全改了，`version()` 沒改），
    /// 由獨立覆核查出。矩陣探針抓不到它，因為那裡只記 code／exit／status／metric。
    #[test]
    fn repair操作版本與registry一致() {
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
            // ADR-0074 §2.5（2026-08-27）：恢復 production，v1 → v2。
            odf_core::RepairOperation::DeleteUnusedConvertedNamedStyles,
            // ADR-0079（2026-08-30）：`testBuildOnly` 原型轉 production，v1。
            odf_core::RepairOperation::RenameConvertedNamedStyles,
        ]
        .into_iter()
        .map(|operation| (operation.name().to_owned(), operation.version()))
        .collect();
        implemented.sort();

        assert_eq!(
            declared, implemented,
            "registry 的 production 版本與 RepairOperation::version() 必須逐項相同"
        );

        // 同一個版本也必須是 protocol 唯一接受的那一個。
        for (name, version) in &declared {
            assert!(
                valid_repair_operation_request(&json!({
                    "name": name, "operationVersion": version
                })),
                "protocol 必須接受 registry 宣告的 production 版本：{name} v{version}"
            );
            assert!(
                !valid_repair_operation_request(&json!({
                    "name": name, "operationVersion": version - 1
                })),
                "protocol 必須拒絕前一版：{name} v{}",
                version - 1
            );
        }
    }

    /// **Registry invariants over all four sections** — maintenance under `AU-4` for pool
    /// tickets `T-0087-4`, `T-0089-2`, `T-0089-3`; buys nothing for any acceptance.
    ///
    /// The registry has no schema of its own, and every consumer selects rows with
    /// `production == Value::Bool(true)` (or `as_bool()`). Three named errors pass that
    /// filter without any test going red:
    ///
    /// - `T-0087-4`: a `"production": "true"` string row (or a missing key) is simply
    ///   *not production* to every filter, so the operation silently leaves the test
    ///   populations while the protocol still accepts it.
    /// - `T-0089-2`: two `production: true` rows for one `apply` name (a bump that adds a
    ///   row and forgets to flip the old one) pass ADR-0089 criterion 4, whose instrument
    ///   keys by name.
    /// - `T-0089-3`: a `production: true` row placed in `supersededOperations` or
    ///   `testOperations` is read by nothing.
    ///
    /// Rules, checked over `productionOperations`, `repairOperations`,
    /// `supersededOperations` and `testOperations`:
    ///
    /// 1. every entry has `production` and it is a JSON boolean;
    /// 2. for each `name`, at most one entry across all sections has `production: true`;
    /// 3. every entry in `supersededOperations` and in `testOperations` has
    ///    `production: false`;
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
        const SECTIONS: [&str; 4] = [
            "productionOperations",
            "repairOperations",
            "supersededOperations",
            "testOperations",
        ];
        const NEVER_PRODUCTION: [&str; 2] = ["supersededOperations", "testOperations"];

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
        serde_json::from_slice(&fs::read(repository_root().join(REGISTRY_PATH)).unwrap())
            .unwrap()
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
    fn registry_invariants_真實registry四區段皆通過() {
        let registry = real_registry();
        if let Err(error) = check_registry_invariants(&registry) {
            panic!("{REGISTRY_PATH} violates the registry invariants:\n{error}");
        }
        for section in [
            "productionOperations",
            "repairOperations",
            "supersededOperations",
            "testOperations",
        ] {
            assert!(
                !registry[section].as_array().unwrap().is_empty(),
                "{section} is empty — the invariants are vacuously true over an empty section"
            );
        }
    }

    /// A missing section must not read as "nothing to check".
    #[test]
    fn registry_invariants_缺區段即拒() {
        let mut mutated = real_registry();
        mutated.as_object_mut().unwrap().remove("testOperations");
        let error = check_registry_invariants(&mutated).expect_err("a missing section is an error");
        assert!(
            error.contains("structure: section `testOperations`"),
            "must name the missing section; actual:\n{error}"
        );
    }

    /// (b) rule 1 — `T-0087-4`: `"production": "true"` (string) or no `production` key.
    #[test]
    fn registry_invariants_rule1_production非布林或缺鍵() {
        // The ticket's shape: a string "true" — every `as_bool()` filter treats it as not
        // production, so the row silently leaves every population.
        let mut mutated = real_registry();
        mutated["productionOperations"][0]["production"] = json!("true");
        assert_exactly_rule(&mutated, "rule 1", "`production` is the string \"true\"");

        // Same ticket, second shape: the key is absent on a live repair row.
        let mut mutated = real_registry();
        let index = first_index_with_production(&mutated, "repairOperations", true);
        mutated["repairOperations"][index]
            .as_object_mut()
            .unwrap()
            .remove("production");
        assert_exactly_rule(&mutated, "rule 1", "`production` key missing");
    }

    /// (b) rule 2 — `T-0089-2`: one name, two `production: true` rows.
    #[test]
    fn registry_invariants_rule2_同名兩筆production_true() {
        // The ticket's shape on the `apply` side: a version bump adds the new row and
        // forgets to flip the old one. Both rows are `true`, both in productionOperations,
        // with distinct versions — only rule 2 is violated.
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

        // Same shape on the repair side: a superseded version that stayed inside
        // `repairOperations` (ADR-0033 §2.1.1 revision 2) is flipped back to `true`
        // while the current version is still `true`. Still inside `repairOperations`,
        // so rule 3 is not involved; distinct versions, so rule 4 is not involved.
        let mut mutated = real_registry();
        let live_names: BTreeSet<String> = mutated["repairOperations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["production"] == Value::Bool(true))
            .map(|entry| entry["name"].as_str().unwrap().to_owned())
            .collect();
        let index = mutated["repairOperations"]
            .as_array()
            .unwrap()
            .iter()
            .position(|entry| {
                entry["production"] == Value::Bool(false)
                    && live_names.contains(entry["name"].as_str().unwrap())
            })
            .expect("a superseded row whose name also has a live row");
        mutated["repairOperations"][index]["production"] = json!(true);
        assert_exactly_rule(
            &mutated,
            "rule 2",
            "repairOperations holds two `production: true` rows for one name",
        );
    }

    /// (b) rule 3 — `T-0089-3`: `production: true` inside `supersededOperations` or
    /// `testOperations`.
    #[test]
    fn registry_invariants_rule3_superseded與test區段不得有production_true() {
        // testOperations: its only row has a name that appears nowhere else, so flipping
        // it violates rule 3 alone.
        let mut mutated = real_registry();
        mutated["testOperations"][0]["production"] = json!(true);
        assert_exactly_rule(&mutated, "rule 3", "testOperations row is `production: true`");

        // supersededOperations: every existing row's name also has a live row, so
        // flipping one would trip rule 2 as well; add a row with a fresh name instead so
        // that exactly rule 3 is violated.
        let mut mutated = real_registry();
        mutated["supersededOperations"]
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
            "supersededOperations row is `production: true`",
        );
    }

    /// `T-0089-3`'s literal shape: a superseded old version keeps `production: true`.
    /// That is a true row in the wrong section *and* two true rows for one name. The
    /// checker collects both rather than stopping at whichever it meets first, so a
    /// real-file failure lists everything wrong. Because it depends on two rules, this
    /// test goes red under a mutation of either rule 2 or rule 3 (see redcase.log); the
    /// four per-rule tests above each depend on exactly one.
    #[test]
    fn registry_invariants_superseded舊版保留production_true時rule2與rule3並報() {
        let mut mutated = real_registry();
        mutated["supersededOperations"][0]["production"] = json!(true);
        let error = check_registry_invariants(&mutated).expect_err("must be rejected");
        assert!(
            error.contains("rule 3") && error.contains("rule 2"),
            "both rule 3 and rule 2 must be reported; actual:\n{error}"
        );
    }

    /// (b) rule 4 — `(name, operationVersion)` duplicated, across and within sections.
    #[test]
    fn registry_invariants_rule4_name與版本對跨區段唯一() {
        // Across sections: copy a live row into supersededOperations as `production:
        // false` — rule 3 holds (false), rule 2 holds (still one true row), only the
        // pair repeats.
        let mut mutated = real_registry();
        let mut duplicate = mutated["productionOperations"][0].clone();
        duplicate["production"] = json!(false);
        mutated["supersededOperations"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert_exactly_rule(
            &mutated,
            "rule 4",
            "one (name, operationVersion) pair declared in two sections",
        );

        // Within a section: duplicate a `production: false` repair row verbatim.
        let mut mutated = real_registry();
        let index = first_index_with_production(&mutated, "repairOperations", false);
        let duplicate = mutated["repairOperations"][index].clone();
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

    /// `repairOperations` 的**每一筆**宣稱的 `schemaSha256` 都被重算。
    ///
    /// 先前只有 `REPAIR_OPERATION_SCHEMAS` 列出的兩筆 production 紀錄被驗；
    /// 被 superseded 的 v1（ADR-0033 §2.1.1 修訂 2 使其留在本區段）與
    /// `testBuildOnly` 的實驗操作，其 hash **不被任何東西重算**——registry
    /// 記著一個沒人檢查的值，看起來像保證，實際不是。
    ///
    /// 本測試以**變異**證明該驗證會觸發：把任一筆宣稱的 hash 改掉，
    /// `verify_repair_operation_schemas()` 必須失敗。
    #[test]
    fn repair區段每筆宣稱的schema_hash都被重算() {
        let root = repository_root();
        let registry = fs::read(root.join(REGISTRY_PATH)).unwrap();
        verify_repair_operation_schemas(&root, &registry).expect("現況必須通過");

        let value: Value = serde_json::from_slice(&registry).unwrap();
        let entries = value["repairOperations"].as_array().unwrap();
        let declaring: Vec<&Value> = entries
            .iter()
            .filter(|entry| entry.get("schemaSha256").is_some())
            .collect();
        assert_eq!(
            declaring.len(),
            30,
            "三十筆皆宣稱 hash：delete v9（ADR-0098）／被 superseded 的 delete v8（ADR-0098）／\
             converge v12（ADR-0097）／\
             被 superseded 的 converge v11（ADR-0097）／\
             delete_unused_converted_named_styles v4（ADR-0090）／\
             rename_converted_named_styles v4（ADR-0090）／\
             被 superseded 的 converge v10（ADR-0091）／\
             被 superseded 的 delete v7（ADR-0089）／被 superseded 的 converge v9（ADR-0089）／\
             被 superseded 的 delete_unused_converted_named_styles v3（ADR-0089）／\
             被 superseded 的 rename_converted_named_styles v3（ADR-0089）／\
             被 superseded 的 delete v6（ADR-0083）／被 superseded 的 delete v5（ADR-0082）／\
             被 superseded 的 converge v8（ADR-0083）／被 superseded 的 converge v7（ADR-0082）／\
             被 superseded 的 delete v4（ADR-0075）／被 superseded 的 converge v6（ADR-0075）／\
             被 superseded 的 delete v3（ADR-0070）／\
             被 superseded 的 delete v2（ADR-0033）／\
             被 superseded 的 delete v1／被 superseded 的 converge v5（ADR-0070）／\
             被 superseded 的 delete_unused_converted_named_styles v2（ADR-0074 §2.5）／\
             被 superseded 的 delete_unused_converted_named_styles v1（ADR-0074）／\
             被 superseded 的 converge v4（ADR-0068）／被 superseded 的 converge v3（ADR-0066）／\
             被 superseded 的 converge v2（ADR-0064）／\
             被 superseded 的 converge v1（ADR-0032）／experimental v0／\
             被 superseded 的 rename_converted_named_styles v2（ADR-0083）／\
             被 superseded 的 rename_converted_named_styles v1（ADR-0079）"
        );
        assert!(
            declaring
                .iter()
                .any(|entry| entry["production"] == Value::Bool(false)),
            "至少一筆非 production——那正是先前沒被驗的那類"
        );

        // 逐筆變異：每一筆被改掉都必須使驗證失敗。
        for index in 0..declaring.len() {
            let mut mutated = value.clone();
            mutated["repairOperations"][index]["schemaSha256"] = Value::String("0".repeat(64));
            let bytes = serde_json::to_vec(&mutated).unwrap();
            assert!(
                verify_repair_operation_schemas(&root, &bytes).is_err(),
                "第 {index} 筆的 schemaSha256 被竄改卻未被偵測"
            );
        }
    }

    #[test]
    fn protocol_schema_未知欄位版本action與矛盾mode拒絕() {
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
    fn protocol_schema_正式operation未知欄位版本與negative_zero皆拒絕() {
        let valid = production_apply_request();
        assert!(parse_request(&serde_json::to_vec(&valid).unwrap()).is_ok());

        let mut unknown = valid.clone();
        unknown["operations"][0]["target"]["xpath"] = json!("//text:p");
        let mut version = valid.clone();
        // ADR-0090 落地後 v3 是 current；被拒的版本改取 v4（從未註冊）。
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
    fn protocol_schema_request_id與hash使用精確_ascii規則() {
        for value in ["", "has space", "含中文", &"a".repeat(65)] {
            assert!(!valid_request_id(value));
        }
        assert!(valid_request_id("A-z_0.9-x"));
        assert!(valid_sha256(&"0".repeat(64)));
        assert!(!valid_sha256(&"A".repeat(64)));
    }

    #[test]
    fn protocol_security_固定seed一萬筆mutation與request邊界() {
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
            "P4_PROTOCOL_MUTATION_JSON={}",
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
mod adr0090_prototype {
    // 判準 4 之測試名由 ADR-0090 §4.4 以 grep 錨點指認，含大寫 ASCII，故不改名。
    #![allow(non_snake_case)]
    use super::*;
    use odf_core::ValidationOdfVersion as OdfVersion;
    use serde_json::Value;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn root() -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("../..") }
    fn all() -> BTreeSet<String> { OdfVersion::ALL.iter().map(|v| v.as_str().to_owned()).collect() }
    fn enum_set(node: &Value, at: &str) -> BTreeSet<String> {
        node["enum"].as_array().unwrap_or_else(|| panic!("{at}: not an enum node"))
            .iter().map(|v| v.as_str().unwrap_or_else(|| panic!("{at}: non-string enum member")).to_owned()).collect()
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
            Value::Array(items) => for (i, v) in items.iter().enumerate() { walk(v, &format!("{path}/{i}"), found); },
            _ => {}
        }
    }
    #[test]
    fn adr0090_兩份protocol_schema的每個版本面等於ALL() {
        let mut found = (0, 0);
        for rel in ["schemas/protocol/v1/request.schema.json", "schemas/protocol/v1/response.schema.json"] {
            let v: Value = serde_json::from_slice(&fs::read(root().join(rel)).unwrap()).unwrap();
            walk(&v, rel, &mut found);
        }
        assert!(found.0 >= 1 && found.1 >= 1, "vacuous walk: {found:?}");
        eprintln!("odfVersion enums: {}, odfVersions arrays: {}", found.0, found.1);
    }
    #[test]
    fn adr0090_schema_lock版本集合等於ALL且每版兩角色() {
        let lock: Value = serde_json::from_slice(&fs::read(root().join("schemas/schema-lock.json")).unwrap()).unwrap();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        for a in lock["assets"].as_array().unwrap() {
            seen.insert((a["odfVersion"].as_str().unwrap().to_owned(), a["role"].as_str().unwrap().to_owned()));
        }
        let expected: BTreeSet<(String, String)> = all().into_iter()
            .flat_map(|v| ["document", "manifest"].map(|r| (v.clone(), r.to_owned()))).collect();
        assert_eq!(seen, expected);
    }
    #[test]
    fn adr0090_request驗證的版本受理集合等於ALL() {
        for v in OdfVersion::ALL { assert!(validate_odf_version(Some(v.as_str())).is_ok(), "{}", v.as_str()); }
        for bad in ["1.0", "1.5", "", "1.4 ", "1"] {
            assert!(validate_odf_version(Some(bad)).is_err(), "{bad:?} must be rejected");
        }
        assert!(validate_odf_version(None).is_ok());
    }
}

#[cfg(test)]
mod adr0090_prototype_r3 {
    // 判準 4 之測試名由 ADR-0090 §4.4 以 grep 錨點指認，含大寫 ASCII，故不改名。
    #![allow(non_snake_case)]
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::{Path, PathBuf};

    fn root() -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("../..") }

    /// T-0090-7: the two ODF 1.1 assets are bound by asset id, role, OASIS source URL, landing
    /// path and bytes (ADR-0090 §0.2 E6/E7). Red at the pinned revision by construction: no 1.1
    /// asset exists there.
    #[test]
    fn adr0090_1_1資產之身分來源與位置逐字() {
        const EXPECTED: [(&str, &str, &str, &str, &str); 2] = [
            ("odf-1.1-document-rng", "document",
             "https://docs.oasis-open.org/office/v1.1/OS/OpenDocument-schema-v1.1.rng",
             "schemas/odf/1.1/OpenDocument-v1.1-schema.rng",
             "430edbfbae1b61d4e68d6c7e637547d048b1a0f6cadb4b071188122a6200ed40"),
            ("odf-1.1-manifest-rng", "manifest",
             "https://docs.oasis-open.org/office/v1.1/OS/OpenDocument-manifest-schema-v1.1.rng",
             "schemas/odf/1.1/OpenDocument-v1.1-manifest-schema.rng",
             "3c815c222e3969aaf5a23f2e412818710382459ce3e4ea31235a66871a921e08"),
        ];
        let lock: Value = serde_json::from_slice(&fs::read(root().join("schemas/schema-lock.json")).unwrap()).unwrap();
        let assets: Vec<&Value> = lock["assets"].as_array().unwrap().iter().filter(|a| a["odfVersion"] == "1.1").collect();
        assert_eq!(assets.len(), EXPECTED.len(), "exactly two ODF 1.1 assets in the lock");
        for (id, role, url, path, sha) in EXPECTED {
            let a = assets.iter().find(|a| a["assetId"] == id).unwrap_or_else(|| panic!("asset {id} absent"));
            assert_eq!(a["role"], role, "{id} role");
            assert_eq!(a["sourceUrl"], url, "{id} sourceUrl");
            assert_eq!(a["localPath"], path, "{id} localPath");
            assert_eq!(a["sha256"], sha, "{id} sha256 field");
            let bytes = fs::read(root().join(path)).unwrap_or_else(|e| panic!("{id}: {path} unreadable: {e}"));
            let digest: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(digest, sha, "{id} bytes at {path}");
        }
    }
}
