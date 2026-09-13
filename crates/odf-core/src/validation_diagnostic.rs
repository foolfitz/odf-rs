use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::str::FromStr;

pub const VALIDATION_PROTOCOL_VERSION: &str = "phase3-validation-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationProfile {
    StrictOdf,
    PreservationLab,
    /// The **second conformance class** ODF has defined since 1.2.
    ///
    /// Determined by asking: "with elements and attributes in foreign
    /// namespaces removed, does the rest validate against the same
    /// locked schema?" It is **opt-in** — `validationProfile` is already
    /// a required field, so callers must explicitly say which
    /// conformance class they want checked.
    ///
    /// **This is the first profile that can change `valid`**
    /// (`preservation-lab` only adds to `preservation_assertions_passed`),
    /// so it should not be treated as just another flag field.
    ExtendedOdf,
}

impl ValidationProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictOdf => "strict-odf",
            Self::PreservationLab => "preservation-lab",
            Self::ExtendedOdf => "extended-odf",
        }
    }

    /// Whether this profile enables foreign-content filtering (only
    /// `extended-odf` does).
    #[must_use]
    pub const fn filters_foreign_content(self) -> bool {
        matches!(self, Self::ExtendedOdf)
    }
}

impl FromStr for ValidationProfile {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "strict-odf" => Ok(Self::StrictOdf),
            "preservation-lab" => Ok(Self::PreservationLab),
            "extended-odf" => Ok(Self::ExtendedOdf),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ValidationCategory {
    Differential,
    Package,
    Reference,
    ResourceLimit,
    Schema,
    ToolFailure,
    Version,
    Xml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidationSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ValidationCode {
    OdfDifferentialMismatch,
    OdfExternalReference,
    OdfPackageInvalid,
    OdfReferenceMissing,
    OdfSchemaAssetMissing,
    OdfSchemaHashMismatch,
    OdfSchemaInvalid,
    OdfSourcePartAbsent,
    OdfValidationResourceLimit,
    OdfValidatorFailure,
    OdfVersionConflict,
    OdfVersionUnsupported,
    OdfXmlMalformed,
}

impl ValidationCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OdfDifferentialMismatch => "ODF_DIFFERENTIAL_MISMATCH",
            Self::OdfExternalReference => "ODF_EXTERNAL_REFERENCE",
            Self::OdfPackageInvalid => "ODF_PACKAGE_INVALID",
            Self::OdfReferenceMissing => "ODF_REFERENCE_MISSING",
            Self::OdfSchemaAssetMissing => "ODF_SCHEMA_ASSET_MISSING",
            Self::OdfSchemaHashMismatch => "ODF_SCHEMA_HASH_MISMATCH",
            Self::OdfSchemaInvalid => "ODF_SCHEMA_INVALID",
            Self::OdfSourcePartAbsent => "ODF_SOURCE_PART_ABSENT",
            Self::OdfValidationResourceLimit => "ODF_VALIDATION_RESOURCE_LIMIT",
            Self::OdfValidatorFailure => "ODF_VALIDATOR_FAILURE",
            Self::OdfVersionConflict => "ODF_VERSION_CONFLICT",
            Self::OdfVersionUnsupported => "ODF_VERSION_UNSUPPORTED",
            Self::OdfXmlMalformed => "ODF_XML_MALFORMED",
        }
    }

    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::OdfDifferentialMismatch => "The fixed validation oracle verdicts disagree",
            Self::OdfExternalReference => {
                "The document contains an external reference that was not accessed"
            }
            Self::OdfPackageInvalid => "The ODF package structure is invalid",
            Self::OdfReferenceMissing => "A package-relative reference target is missing",
            Self::OdfSchemaAssetMissing => "A required fixed ODF schema asset is missing",
            Self::OdfSchemaHashMismatch => "A fixed ODF schema asset failed its integrity check",
            Self::OdfSchemaInvalid => "The XML part is not allowed by the selected ODF schema",
            Self::OdfSourcePartAbsent => {
                "The source document does not contain a part this action requires"
            }
            Self::OdfValidationResourceLimit => "Validation stopped at a fixed resource boundary",
            Self::OdfValidatorFailure => "The validator could not produce a trustworthy verdict",
            Self::OdfVersionConflict => "ODF version declarations disagree",
            Self::OdfVersionUnsupported => "The declared ODF version is unsupported or missing",
            Self::OdfXmlMalformed => "The ODF XML part is not well-formed or is unsafe to parse",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidationDiagnostic {
    pub code: ValidationCode,
    pub severity: ValidationSeverity,
    pub category: ValidationCategory,
    pub part: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
    pub message: String,
    pub schema_asset_id: Option<String>,
    pub validator: String,
    pub cause: Option<String>,
    pub subject: Option<String>,
}

impl ValidationDiagnostic {
    #[must_use]
    pub fn new(
        code: ValidationCode,
        category: ValidationCategory,
        part: Option<impl Into<String>>,
    ) -> Self {
        Self {
            code,
            severity: ValidationSeverity::Error,
            category,
            part: part.map(Into::into),
            line: None,
            column: None,
            message: code.message().to_owned(),
            schema_asset_id: None,
            validator: "rust".to_owned(),
            cause: None,
            subject: None,
        }
    }

    #[must_use]
    pub fn warning(mut self) -> Self {
        self.severity = ValidationSeverity::Warning;
        self
    }

    #[must_use]
    pub fn position(mut self, line: Option<u32>, column: Option<u32>) -> Self {
        self.line = line.filter(|value| *value != 0);
        self.column = column.filter(|value| *value != 0);
        if self.line.is_none() || self.column.is_none() {
            self.line = None;
            self.column = None;
        }
        self
    }

    #[must_use]
    pub fn schema_asset(mut self, value: Option<impl Into<String>>) -> Self {
        self.schema_asset_id = value.map(Into::into);
        self
    }

    #[must_use]
    pub fn cause(mut self, value: Option<impl Into<String>>) -> Self {
        self.cause = value.map(Into::into);
        self
    }

    #[must_use]
    pub fn subject(mut self, value: Option<impl Into<String>>) -> Self {
        self.subject = value.map(Into::into);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidatedPart {
    pub part: String,
    pub schema_asset_id: String,
    pub schema_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageValidationReport {
    pub profile: ValidationProfile,
    pub valid: bool,
    pub schema_valid: bool,
    pub preservation_assertions_passed: Option<bool>,
    pub odf_version: String,
    pub package_media_type: String,
    pub source_sha256: String,
    pub schema_lock_revision: String,
    pub validated_parts: Vec<ValidatedPart>,
    /// The amount of foreign content filtered out during validation.
    ///
    /// **Always present** (a zero value under non-extended profiles),
    /// never omitted: omitting it would force every consumer to branch
    /// on "field absent", and "absent" versus "filtered zero" would be
    /// indistinguishable to a consumer that doesn't already know the
    /// profile. Failing to report it would let `extended-odf`'s `valid`
    /// hide how much it skipped.
    pub filtered_foreign: FilteredForeign,
    pub diagnostics: Vec<ValidationDiagnostic>,
}

/// The amount of foreign content filtered out. `namespaces` is sorted
/// and deduplicated.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FilteredForeign {
    pub elements: u64,
    pub attributes: u64,
    pub namespaces: Vec<String>,
}

impl FilteredForeign {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.elements == 0 && self.attributes == 0 && self.namespaces.is_empty()
    }

    pub fn merge(&mut self, other: Self) {
        self.elements += other.elements;
        self.attributes += other.attributes;
        self.namespaces.extend(other.namespaces);
        self.namespaces.sort();
        self.namespaces.dedup();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidationResponse {
    pub protocol_version: String,
    pub ok: bool,
    pub tool_failure: bool,
    pub report: Option<PackageValidationReport>,
    pub diagnostics: Vec<ValidationDiagnostic>,
}

impl ValidationResponse {
    #[must_use]
    pub fn completed(mut report: PackageValidationReport) -> Self {
        sort_diagnostics(&mut report.diagnostics);
        Self {
            protocol_version: VALIDATION_PROTOCOL_VERSION.to_owned(),
            ok: true,
            tool_failure: false,
            report: Some(report),
            diagnostics: Vec::new(),
        }
    }

    #[must_use]
    pub fn tool_failure(mut diagnostics: Vec<ValidationDiagnostic>) -> Self {
        sort_diagnostics(&mut diagnostics);
        Self {
            protocol_version: VALIDATION_PROTOCOL_VERSION.to_owned(),
            ok: false,
            tool_failure: true,
            report: None,
            diagnostics,
        }
    }
}

pub fn sort_diagnostics(diagnostics: &mut [ValidationDiagnostic]) {
    diagnostics.sort_by(compare_diagnostic);
}

fn compare_diagnostic(left: &ValidationDiagnostic, right: &ValidationDiagnostic) -> Ordering {
    (
        left.category,
        left.part.as_deref(),
        left.line,
        left.column,
        left.code,
        left.severity,
        left.message.as_str(),
        left.schema_asset_id.as_deref(),
        left.validator.as_str(),
        left.cause.as_deref(),
    )
        .cmp(&(
            right.category,
            right.part.as_deref(),
            right.line,
            right.column,
            right.code,
            right.severity,
            right.message.as_str(),
            right.schema_asset_id.as_deref(),
            right.validator.as_str(),
            right.cause.as_deref(),
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_zero_values_normalize_to_null() {
        let diagnostic = ValidationDiagnostic::new(
            ValidationCode::OdfSchemaInvalid,
            ValidationCategory::Schema,
            Some("content.xml"),
        )
        .position(Some(0), Some(4));
        assert_eq!((diagnostic.line, diagnostic.column), (None, None));
    }

    #[test]
    fn fixed_sort_order_includes_tie_break() {
        let mut diagnostics = vec![
            ValidationDiagnostic::new(
                ValidationCode::OdfXmlMalformed,
                ValidationCategory::Xml,
                Some("content.xml"),
            ),
            ValidationDiagnostic::new(
                ValidationCode::OdfSchemaInvalid,
                ValidationCategory::Schema,
                Some("styles.xml"),
            ),
            ValidationDiagnostic::new(
                ValidationCode::OdfPackageInvalid,
                ValidationCategory::Package,
                None::<String>,
            ),
        ];
        sort_diagnostics(&mut diagnostics);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfPackageInvalid);
        assert_eq!(diagnostics[1].code, ValidationCode::OdfSchemaInvalid);
        assert_eq!(diagnostics[2].code, ValidationCode::OdfXmlMalformed);
    }

    #[test]
    fn response_explicitly_includes_null_fields() {
        let response = ValidationResponse::tool_failure(vec![ValidationDiagnostic::new(
            ValidationCode::OdfValidatorFailure,
            ValidationCategory::ToolFailure,
            None::<String>,
        )]);
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["protocolVersion"], VALIDATION_PROTOCOL_VERSION);
        assert_eq!(value["report"], serde_json::Value::Null);
        assert_eq!(value["diagnostics"][0]["part"], serde_json::Value::Null);
        assert_eq!(value["diagnostics"][0]["line"], serde_json::Value::Null);
    }

    #[test]
    fn validation_profile_only_accepts_fixed_names() {
        assert_eq!("strict-odf".parse(), Ok(ValidationProfile::StrictOdf));
        assert!("relaxed".parse::<ValidationProfile>().is_err());
    }

    fn completed_response(
        valid: bool,
        schema_valid: bool,
        diagnostics: Vec<ValidationDiagnostic>,
    ) -> ValidationResponse {
        ValidationResponse::completed(PackageValidationReport {
            profile: ValidationProfile::StrictOdf,
            valid,
            schema_valid,
            preservation_assertions_passed: None,
            odf_version: "1.4".to_owned(),
            package_media_type: "application/vnd.oasis.opendocument.text".to_owned(),
            source_sha256: "00".repeat(32),
            schema_lock_revision: "2026-08-03.1".to_owned(),
            filtered_foreign: FilteredForeign::default(),
            validated_parts: Vec::new(),
            diagnostics,
        })
    }

    #[test]
    fn thirteen_fixed_responses_cover_required_codes() {
        let document_cases = [
            (
                "PACKAGE",
                ValidationCode::OdfPackageInvalid,
                ValidationCategory::Package,
            ),
            (
                "XML",
                ValidationCode::OdfXmlMalformed,
                ValidationCategory::Xml,
            ),
            (
                "VERSION-UNSUPPORTED",
                ValidationCode::OdfVersionUnsupported,
                ValidationCategory::Version,
            ),
            (
                "VERSION-CONFLICT",
                ValidationCode::OdfVersionConflict,
                ValidationCategory::Version,
            ),
            (
                "SCHEMA",
                ValidationCode::OdfSchemaInvalid,
                ValidationCategory::Schema,
            ),
            (
                "REFERENCE",
                ValidationCode::OdfReferenceMissing,
                ValidationCategory::Reference,
            ),
        ];
        let tool_cases = [
            (
                "SCHEMA-MISSING",
                ValidationCode::OdfSchemaAssetMissing,
                ValidationCategory::ToolFailure,
            ),
            (
                "SCHEMA-HASH",
                ValidationCode::OdfSchemaHashMismatch,
                ValidationCategory::ToolFailure,
            ),
            (
                "RESOURCE",
                ValidationCode::OdfValidationResourceLimit,
                ValidationCategory::ResourceLimit,
            ),
            (
                "VALIDATOR",
                ValidationCode::OdfValidatorFailure,
                ValidationCategory::ToolFailure,
            ),
            (
                "DIFFERENTIAL",
                ValidationCode::OdfDifferentialMismatch,
                ValidationCategory::Differential,
            ),
        ];
        let mut rows = Vec::new();
        rows.push(("VALID", completed_response(true, true, Vec::new())));
        for (id, code, category) in document_cases {
            rows.push((
                id,
                completed_response(
                    false,
                    matches!(
                        code,
                        ValidationCode::OdfPackageInvalid | ValidationCode::OdfReferenceMissing
                    ),
                    vec![ValidationDiagnostic::new(
                        code,
                        category,
                        Some("content.xml"),
                    )],
                ),
            ));
        }
        for (id, code, category) in tool_cases {
            rows.push((
                id,
                ValidationResponse::tool_failure(vec![ValidationDiagnostic::new(
                    code,
                    category,
                    None::<String>,
                )]),
            ));
        }
        rows.push((
            "MULTI",
            completed_response(
                false,
                false,
                vec![
                    ValidationDiagnostic::new(
                        ValidationCode::OdfSchemaInvalid,
                        ValidationCategory::Schema,
                        Some("styles.xml"),
                    ),
                    ValidationDiagnostic::new(
                        ValidationCode::OdfReferenceMissing,
                        ValidationCategory::Reference,
                        Some("content.xml"),
                    ),
                ],
            ),
        ));
        assert_eq!(rows.len(), 13);
        let output = serde_json::json!({
            "schemaVersion": 1,
            "responses": rows.into_iter().map(|(id, response)| {
                serde_json::json!({"id": id, "response": response})
            }).collect::<Vec<_>>(),
        });
        println!("P3_DIAGNOSTIC_CONTRACT_JSON={output}");
    }
}
