use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// 對外穩定的診斷代碼；不得直接暴露底層 engine error enum。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiagnosticCode {
    /// XML 不是 well-formed 或 namespace 不合法。
    OdfXmlMalformed,
    /// 文件不符合選定的 RELAX NG schema。
    OdfSchemaInvalid,
    /// lock 中缺少必要 schema。
    OdfSchemaAssetMissing,
    /// schema lock 或 asset bytes 與 executable 固定值不符。
    OdfSchemaHashMismatch,
    /// schema lock 格式、路徑、routing 或 include policy 不成立。
    OdfValidatorFailure,
}

impl DiagnosticCode {
    /// 回傳 protocol 使用的固定大寫代碼。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OdfXmlMalformed => "ODF_XML_MALFORMED",
            Self::OdfSchemaInvalid => "ODF_SCHEMA_INVALID",
            Self::OdfSchemaAssetMissing => "ODF_SCHEMA_ASSET_MISSING",
            Self::OdfSchemaHashMismatch => "ODF_SCHEMA_HASH_MISMATCH",
            Self::OdfValidatorFailure => "ODF_VALIDATOR_FAILURE",
        }
    }
}

/// 診斷類別；排序順序也是公開穩定順序。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiagnosticCategory {
    /// XML parsing／namespace 層。
    Xml,
    /// RELAX NG schema verdict 層。
    Schema,
    /// Lock、asset 或 validator 執行失敗。
    ToolFailure,
}

/// 診斷嚴重度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// 文件或工具的硬錯誤。
    Error,
    /// 不改變 verdict 的警告。
    Warning,
}

/// 由固定 source bytes 重算的 1-based 位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourcePosition {
    /// 1-based 行號。
    pub line: u32,
    /// 1-based Unicode scalar 欄號。
    pub column: u32,
}

impl SourcePosition {
    /// 只有非零行列才能成為公開位置。
    #[must_use]
    pub const fn new(line: u32, column: u32) -> Option<Self> {
        if line == 0 || column == 0 {
            None
        } else {
            Some(Self { line, column })
        }
    }
}

/// Adapter 對上層公開的穩定 diagnostic；第三方 raw message 不在此契約內。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidationDiagnostic {
    /// 穩定診斷代碼。
    pub code: DiagnosticCode,
    /// 嚴重度。
    pub severity: Severity,
    /// 分類層次。
    pub category: DiagnosticCategory,
    /// Repository-independent ODF part name。
    pub part: String,
    /// 可可靠取得時的 1-based 行號。
    pub line: Option<u32>,
    /// 可可靠取得時的 1-based Unicode scalar 欄號。
    pub column: Option<u32>,
    /// Lock 中的 schema asset ID。
    pub schema_asset_id: Option<String>,
    /// 固定 validator identity。
    pub validator: String,
    /// 固定、資料最小化的短訊息。
    pub message: String,
    /// 訊息中可結構化取得的元素或屬性 expanded name。
    pub subject: Option<String>,
}

impl ValidationDiagnostic {
    pub(crate) fn schema_invalid(
        part: &str,
        schema_asset_id: &str,
        position: Option<SourcePosition>,
        subject: Option<String>,
    ) -> Self {
        Self {
            code: DiagnosticCode::OdfSchemaInvalid,
            severity: Severity::Error,
            category: DiagnosticCategory::Schema,
            part: part.to_owned(),
            line: position.map(|value| value.line),
            column: position.map(|value| value.column),
            schema_asset_id: Some(schema_asset_id.to_owned()),
            validator: "rust".to_owned(),
            message: "Element or value is not allowed by the selected ODF schema".to_owned(),
            subject,
        }
    }

    pub(crate) fn tool_failure(code: DiagnosticCode, schema_asset_id: Option<&str>) -> Self {
        Self {
            code,
            severity: Severity::Error,
            category: DiagnosticCategory::ToolFailure,
            part: String::new(),
            line: None,
            column: None,
            schema_asset_id: schema_asset_id.map(str::to_owned),
            validator: "rust".to_owned(),
            message: "The fixed ODF schema asset is unavailable or invalid".to_owned(),
            subject: None,
        }
    }

    pub(crate) fn xml_malformed(part: &str, position: Option<SourcePosition>) -> Self {
        Self {
            code: DiagnosticCode::OdfXmlMalformed,
            severity: Severity::Error,
            category: DiagnosticCategory::Xml,
            part: part.to_owned(),
            line: position.map(|value| value.line),
            column: position.map(|value| value.column),
            schema_asset_id: None,
            validator: "rust".to_owned(),
            message: "The ODF XML part is not well-formed".to_owned(),
            subject: None,
        }
    }
}

/// Adapter fail-closed 錯誤；只顯示穩定代碼，不顯示 host path 或底層訊息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterError {
    diagnostic: ValidationDiagnostic,
}

impl AdapterError {
    pub(crate) fn tool_failure(code: DiagnosticCode, schema_asset_id: Option<&str>) -> Self {
        Self {
            diagnostic: ValidationDiagnostic::tool_failure(code, schema_asset_id),
        }
    }

    /// 借用對外安全的 diagnostic。
    #[must_use]
    pub const fn diagnostic(&self) -> &ValidationDiagnostic {
        &self.diagnostic
    }

    /// 取出對外安全的 diagnostic。
    #[must_use]
    pub fn into_diagnostic(self) -> ValidationDiagnostic {
        self.diagnostic
    }
}

impl Display for AdapterError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.diagnostic.code.as_str())
    }
}

impl std::error::Error for AdapterError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 零值位置永不成為公開位置() {
        assert_eq!(SourcePosition::new(0, 1), None);
        assert_eq!(SourcePosition::new(1, 0), None);
        assert_eq!(
            SourcePosition::new(2, 3),
            Some(SourcePosition { line: 2, column: 3 })
        );
    }

    #[test]
    fn schema_diagnostic不含底層訊息() {
        let diagnostic = ValidationDiagnostic::schema_invalid(
            "content.xml",
            "odf-1.3-document-rng",
            Some(SourcePosition { line: 4, column: 7 }),
            Some("{urn:test}p".to_owned()),
        );
        let value = serde_json::to_value(diagnostic).unwrap();
        assert_eq!(value["code"], "ODF_SCHEMA_INVALID");
        assert_eq!(value["line"], 4);
        assert_eq!(value["column"], 7);
        assert_eq!(value["subject"], "{urn:test}p");
        assert!(value.get("cause").is_none());
    }

    #[test]
    fn adapter_error只顯示固定代碼() {
        let error = AdapterError::tool_failure(DiagnosticCode::OdfValidatorFailure, None);
        assert_eq!(error.to_string(), "ODF_VALIDATOR_FAILURE");
    }
}
