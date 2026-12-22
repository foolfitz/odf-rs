use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// A stable, externally visible diagnostic code; the underlying engine's
/// error enum must never be exposed directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiagnosticCode {
    /// The XML is not well-formed, or a namespace is invalid.
    OdfXmlMalformed,
    /// The document does not conform to the selected RELAX NG schema.
    OdfSchemaInvalid,
    /// A required schema is missing from the lock.
    OdfSchemaAssetMissing,
    /// The schema lock or asset bytes do not match the values pinned in the executable.
    OdfSchemaHashMismatch,
    /// The schema lock's format, paths, routing, or include policy are invalid.
    OdfValidatorFailure,
}

impl DiagnosticCode {
    /// Returns the fixed, uppercase code used by the protocol.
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

/// A diagnostic category; the ordering is also the stable, public ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiagnosticCategory {
    /// The XML parsing / namespace layer.
    Xml,
    /// The RELAX NG schema verdict layer.
    Schema,
    /// A lock, asset, or validator execution failure.
    ToolFailure,
}

/// A diagnostic's severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// A hard error in the document or tool.
    Error,
    /// A warning that does not change the verdict.
    Warning,
}

/// A 1-based position recomputed from the fixed source bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourcePosition {
    /// 1-based line number.
    pub line: u32,
    /// 1-based Unicode scalar column number.
    pub column: u32,
}

impl SourcePosition {
    /// Only a non-zero line and column may become a public position.
    #[must_use]
    pub const fn new(line: u32, column: u32) -> Option<Self> {
        if line == 0 || column == 0 {
            None
        } else {
            Some(Self { line, column })
        }
    }
}

/// The stable diagnostic the adapter exposes to higher layers; third-party
/// raw messages are not part of this contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidationDiagnostic {
    /// The stable diagnostic code.
    pub code: DiagnosticCode,
    /// The severity.
    pub severity: Severity,
    /// The category.
    pub category: DiagnosticCategory,
    /// Repository-independent ODF part name.
    pub part: String,
    /// The 1-based line number, when it can be reliably determined.
    pub line: Option<u32>,
    /// The 1-based Unicode scalar column number, when it can be reliably determined.
    pub column: Option<u32>,
    /// The schema asset ID in the lock.
    pub schema_asset_id: Option<String>,
    /// The fixed validator identity.
    pub validator: String,
    /// A fixed, data-minimized short message.
    pub message: String,
    /// The element or attribute expanded name available in structured form from the message.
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

/// The cause of an [`AdapterError`] when the engine stopped at its limit on
/// the patterns it derives while validating (1,048,576).
pub const ENGINE_LIMIT_PATTERNS: &str = "ENGINE_LIMIT_PATTERNS";
/// The cause when the engine stopped at its limit on the attributes of one
/// element, namespace declarations included.
pub const ENGINE_LIMIT_ATTRIBUTES: &str = "ENGINE_LIMIT_ATTRIBUTES";
/// The cause when the engine stopped at its limit on the length of one
/// attribute value (8 MiB).
pub const ENGINE_LIMIT_ATTRIBUTE_VALUE: &str = "ENGINE_LIMIT_ATTRIBUTE_VALUE";
/// The cause when the engine stopped at its limit on the length of typed text
/// between two tags (8 MiB).
pub const ENGINE_LIMIT_TEXT: &str = "ENGINE_LIMIT_TEXT";
/// The cause when the engine stopped at its limit on element nesting
/// (1,024).
pub const ENGINE_LIMIT_DEPTH: &str = "ENGINE_LIMIT_DEPTH";

/// The adapter's fail-closed error; it exposes only the stable code and, for
/// an engine limit, which limit, never the host path or the underlying
/// message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterError {
    diagnostic: ValidationDiagnostic,
    cause: Option<&'static str>,
}

impl AdapterError {
    pub(crate) fn tool_failure(code: DiagnosticCode, schema_asset_id: Option<&str>) -> Self {
        Self {
            diagnostic: ValidationDiagnostic::tool_failure(code, schema_asset_id),
            cause: None,
        }
    }

    /// `ODF_VALIDATOR_FAILURE` because the engine stopped at one of its own
    /// limits before it found any error in the part.
    pub(crate) fn engine_limit(cause: &'static str, schema_asset_id: &str) -> Self {
        Self {
            diagnostic: ValidationDiagnostic::tool_failure(
                DiagnosticCode::OdfValidatorFailure,
                Some(schema_asset_id),
            ),
            cause: Some(cause),
        }
    }

    /// Which engine limit stopped validation, when one did: one of the
    /// `ENGINE_LIMIT_*` constants. `None` for any other failure.
    #[must_use]
    pub const fn cause(&self) -> Option<&'static str> {
        self.cause
    }

    /// Borrows the diagnostic that is safe to expose externally.
    #[must_use]
    pub const fn diagnostic(&self) -> &ValidationDiagnostic {
        &self.diagnostic
    }

    /// Takes out the diagnostic that is safe to expose externally.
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
    fn zero_line_or_column_never_becomes_a_public_position() {
        assert_eq!(SourcePosition::new(0, 1), None);
        assert_eq!(SourcePosition::new(1, 0), None);
        assert_eq!(
            SourcePosition::new(2, 3),
            Some(SourcePosition { line: 2, column: 3 })
        );
    }

    #[test]
    fn schema_diagnostic_omits_the_underlying_message() {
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
        assert_eq!(
            value["message"],
            "Element or value is not allowed by the selected ODF schema"
        );
    }

    #[test]
    fn adapter_error_displays_only_the_fixed_code() {
        let error = AdapterError::tool_failure(DiagnosticCode::OdfValidatorFailure, None);
        assert_eq!(error.to_string(), "ODF_VALIDATOR_FAILURE");
    }
}
