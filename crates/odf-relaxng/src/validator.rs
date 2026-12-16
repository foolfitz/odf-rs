use crate::content_chunk::{ContentPlan, plan as plan_content};
use crate::locator::{LocatorKind, SourceIndex, subject_of};
use crate::manifest_chunk::{ManifestPlan, plan as plan_manifest};
use crate::{
    AdapterError, DiagnosticCode, OdfVersion, SchemaAssetIdentity, SchemaCatalog, SchemaRole,
    SourcePosition, ValidationDiagnostic, XmlPart,
};
use oxixml_relaxng::{NoResolver, RelaxNg, RelaxNgBuilder, RelaxNgError, ValidationErrorKind};
use serde::{Deserialize, Serialize};

/// A compiled validator with a pinned schema identity; the underlying
/// engine type stays private.
#[derive(Debug)]
pub struct OdfSchema {
    identity: SchemaAssetIdentity,
    engine: RelaxNg,
}

/// The most bytes of engine text an [`EngineTextFinding`] carries.
pub const ENGINE_TEXT_MAX_BYTES: usize = 512;

/// A diagnostic and, if the engine reported it, the engine's own text for
/// it: single-line (each control character, and each line or paragraph
/// separator, U+2028 or U+2029, is a space) and at most
/// [`ENGINE_TEXT_MAX_BYTES`] bytes, ending in `...` if it was cut. The text
/// may quote the document: element and attribute names, attribute values
/// and text. Deliberately not serializable: copying it into any output is
/// a separate decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineTextFinding {
    /// The same diagnostic [`OdfSchema::validate`] gives.
    pub diagnostic: ValidationDiagnostic,
    /// `None` when the engine did not report it: malformed XML, or a
    /// manifest the adapter refuses before the engine runs.
    pub engine_text: Option<String>,
}

/// [`ValidationReport`] with the engine's text kept for each diagnostic.
/// Not serializable, like [`EngineTextFinding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineTextReport {
    /// The ODF part that was validated.
    pub part: String,
    /// The schema asset ID.
    pub schema_asset_id: String,
    /// Whether the document passed the selected schema; also false when the XML is malformed.
    pub schema_valid: bool,
    /// The findings, in the order [`ValidationReport::diagnostics`] has.
    pub findings: Vec<EngineTextFinding>,
}

/// The stable validation result for a single XML part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidationReport {
    /// The ODF part that was validated.
    pub part: String,
    /// The schema asset ID.
    pub schema_asset_id: String,
    /// Whether the document passed the selected schema; also false when the XML is malformed.
    pub schema_valid: bool,
    /// Diagnostics, sorted by category, part, line, column, and code.
    pub diagnostics: Vec<ValidationDiagnostic>,
}

impl SchemaCatalog {
    /// Reads, re-verifies, and compiles the schema for a fixed `(version, role)` routing.
    ///
    /// # Errors
    ///
    /// Returns a safe tool failure when routing, the asset, its hash, the
    /// reference policy, or schema compilation fails.
    pub fn compile(
        &self,
        version: OdfVersion,
        role: SchemaRole,
    ) -> Result<OdfSchema, AdapterError> {
        let (identity, text) = self.read_verified_asset(version, role)?;
        compile_schema(identity, &text)
    }
}

impl OdfSchema {
    /// Returns the pinned asset identity, which carries no underlying engine type.
    #[must_use]
    pub const fn identity(&self) -> &SchemaAssetIdentity {
        &self.identity
    }

    /// Validates a single XML part against its fixed role.
    ///
    /// # Errors
    ///
    /// Fails closed when the part's role does not match the compiled
    /// schema's role; an invalid document instead returns a normal report
    /// with `schema_valid = false`.
    pub fn validate(&self, part: XmlPart, xml: &str) -> Result<ValidationReport, AdapterError> {
        let report = self.validate_part(part, xml, false)?;
        Ok(ValidationReport {
            part: report.part,
            schema_asset_id: report.schema_asset_id,
            schema_valid: report.schema_valid,
            diagnostics: report
                .findings
                .into_iter()
                .map(|finding| finding.diagnostic)
                .collect(),
        })
    }

    /// [`Self::validate`], keeping the engine's text for each diagnostic.
    /// The diagnostics, their order and the verdict are those of
    /// [`Self::validate`].
    ///
    /// # Errors
    ///
    /// As [`Self::validate`].
    pub fn validate_with_engine_text(
        &self,
        part: XmlPart,
        xml: &str,
    ) -> Result<EngineTextReport, AdapterError> {
        self.validate_part(part, xml, true)
    }

    /// The one path both methods take. Without `keep_text`, no engine text
    /// is copied.
    fn validate_part(
        &self,
        part: XmlPart,
        xml: &str,
        keep_text: bool,
    ) -> Result<EngineTextReport, AdapterError> {
        if part.schema_role() != self.identity.role {
            return Err(AdapterError::tool_failure(
                DiagnosticCode::OdfValidatorFailure,
                Some(&self.identity.asset_id),
            ));
        }
        let part_name = part.as_str();
        let source_index = match SourceIndex::parse(xml) {
            Ok(index) => index,
            Err(error) => {
                return Ok(EngineTextReport {
                    part: part_name.to_owned(),
                    schema_asset_id: self.identity.asset_id.clone(),
                    schema_valid: false,
                    findings: vec![EngineTextFinding {
                        diagnostic: ValidationDiagnostic::xml_malformed(part_name, error.position),
                        engine_text: None,
                    }],
                });
            }
        };
        if part == XmlPart::Content {
            match plan_content(&self.identity, part_name, xml) {
                ContentPlan::FullEngine(_) => {}
                ContentPlan::ToolFailure => {
                    return Err(AdapterError::tool_failure(
                        DiagnosticCode::OdfValidatorFailure,
                        Some(&self.identity.asset_id),
                    ));
                }
                ContentPlan::Chunked(plan) => {
                    if plan.source_sequence_sha256 != plan.chunk_sequence_sha256 {
                        return Err(AdapterError::tool_failure(
                            DiagnosticCode::OdfValidatorFailure,
                            Some(&self.identity.asset_id),
                        ));
                    }
                    for chunk in plan.chunks {
                        if let Err(errors) = self.engine.validate(&chunk) {
                            let mut findings = normalize_errors(
                                &errors,
                                &source_index,
                                part_name,
                                &self.identity.asset_id,
                                keep_text,
                            );
                            sort_findings(&mut findings);
                            return Ok(EngineTextReport {
                                part: part_name.to_owned(),
                                schema_asset_id: self.identity.asset_id.clone(),
                                schema_valid: false,
                                findings,
                            });
                        }
                    }
                    return Ok(EngineTextReport {
                        part: part_name.to_owned(),
                        schema_asset_id: self.identity.asset_id.clone(),
                        schema_valid: true,
                        findings: Vec::new(),
                    });
                }
            }
        }
        if part == XmlPart::Manifest {
            match plan_manifest(&self.identity, xml) {
                ManifestPlan::FullEngine(_) => {}
                ManifestPlan::InvalidDirect(position) => {
                    return Ok(EngineTextReport {
                        part: part_name.to_owned(),
                        schema_asset_id: self.identity.asset_id.clone(),
                        schema_valid: false,
                        findings: vec![EngineTextFinding {
                            diagnostic: ValidationDiagnostic::schema_invalid(
                                part_name,
                                &self.identity.asset_id,
                                position,
                                None,
                            ),
                            engine_text: None,
                        }],
                    });
                }
                ManifestPlan::ToolFailure => {
                    return Err(AdapterError::tool_failure(
                        DiagnosticCode::OdfValidatorFailure,
                        Some(&self.identity.asset_id),
                    ));
                }
                ManifestPlan::Chunked(plan) => {
                    for chunk in plan.chunks {
                        if let Err(errors) = self.engine.validate(&chunk) {
                            let mut findings = normalize_errors(
                                &errors,
                                &source_index,
                                part_name,
                                &self.identity.asset_id,
                                keep_text,
                            );
                            sort_findings(&mut findings);
                            return Ok(EngineTextReport {
                                part: part_name.to_owned(),
                                schema_asset_id: self.identity.asset_id.clone(),
                                schema_valid: false,
                                findings,
                            });
                        }
                    }
                    return Ok(EngineTextReport {
                        part: part_name.to_owned(),
                        schema_asset_id: self.identity.asset_id.clone(),
                        schema_valid: true,
                        findings: Vec::new(),
                    });
                }
            }
        }
        let errors = match self.engine.validate(xml) {
            Ok(()) => {
                return Ok(EngineTextReport {
                    part: part_name.to_owned(),
                    schema_asset_id: self.identity.asset_id.clone(),
                    schema_valid: true,
                    findings: Vec::new(),
                });
            }
            Err(errors) => errors,
        };
        let mut findings = normalize_errors(
            &errors,
            &source_index,
            part_name,
            &self.identity.asset_id,
            keep_text,
        );
        sort_findings(&mut findings);
        Ok(EngineTextReport {
            part: part_name.to_owned(),
            schema_asset_id: self.identity.asset_id.clone(),
            schema_valid: false,
            findings,
        })
    }
}

/// A stable sort on the diagnostic alone; the engine text is never part of
/// the key.
fn sort_findings(findings: &mut [EngineTextFinding]) {
    findings.sort_by(|left, right| {
        let (left, right) = (&left.diagnostic, &right.diagnostic);
        (
            left.category,
            left.part.as_str(),
            left.line.unwrap_or(u32::MAX),
            left.column.unwrap_or(u32::MAX),
            left.code,
        )
            .cmp(&(
                right.category,
                right.part.as_str(),
                right.line.unwrap_or(u32::MAX),
                right.column.unwrap_or(u32::MAX),
                right.code,
            ))
    });
}

fn normalize_errors(
    errors: &[RelaxNgError],
    source_index: &SourceIndex<'_>,
    part_name: &str,
    asset_id: &str,
    keep_text: bool,
) -> Vec<EngineTextFinding> {
    errors
        .iter()
        .map(|error| {
            let kind = locator_kind(error.kind());
            let subject = kind.and_then(|kind| subject_of(kind, error.message()));
            let engine_position = error.position();
            let position = SourcePosition::new(engine_position.line, engine_position.column)
                .or_else(|| kind.and_then(|kind| source_index.locate(kind, error.message())));
            EngineTextFinding {
                diagnostic: ValidationDiagnostic::schema_invalid(
                    part_name, asset_id, position, subject,
                ),
                engine_text: keep_text.then(|| engine_text(error.message())),
            }
        })
        .collect()
}

/// The engine's message on one line and within [`ENGINE_TEXT_MAX_BYTES`]:
/// each control character and each line or paragraph separator (U+2028,
/// U+2029, which are not control characters) becomes a space, then a
/// longer text is cut at a character boundary and ends in `...`, counted in
/// the limit.
fn engine_text(message: &str) -> String {
    const MARK: &str = "...";
    let text = message
        .chars()
        .map(|character| {
            if breaks_a_line(character) {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();
    if text.len() <= ENGINE_TEXT_MAX_BYTES {
        return text;
    }
    let mut end = ENGINE_TEXT_MAX_BYTES - MARK.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{MARK}", &text[..end])
}

/// A control character, or the line or paragraph separator.
fn breaks_a_line(character: char) -> bool {
    character.is_control() || matches!(character, '\u{2028}' | '\u{2029}')
}

fn compile_schema(identity: SchemaAssetIdentity, text: &str) -> Result<OdfSchema, AdapterError> {
    let engine = RelaxNgBuilder::new()
        .resolver(Box::new(NoResolver))
        .compile_xml(text)
        .map_err(|_| {
            AdapterError::tool_failure(
                DiagnosticCode::OdfValidatorFailure,
                Some(&identity.asset_id),
            )
        })?;
    Ok(OdfSchema { identity, engine })
}

fn locator_kind(kind: ValidationErrorKind) -> Option<LocatorKind> {
    match kind {
        ValidationErrorKind::NotWellFormed => Some(LocatorKind::NotWellFormed),
        ValidationErrorKind::UnexpectedElement => Some(LocatorKind::UnexpectedElement),
        ValidationErrorKind::UnexpectedAttribute => Some(LocatorKind::UnexpectedAttribute),
        ValidationErrorKind::UnexpectedText | ValidationErrorKind::InvalidValue => {
            Some(LocatorKind::UnexpectedText)
        }
        ValidationErrorKind::IncompleteContent => Some(LocatorKind::IncompleteContent),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use zip::ZipArchive;

    const FIXTURE_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/relaxng-readiness"
    );
    const VALIDATOR_FIXES_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/relaxng-validator-fixes"
    );
    const QNAME_FIXTURE_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/relaxng-qname-context"
    );
    const QNAME_ADVERSARIAL_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/relaxng-qname-adversarial"
    );
    const VALIDATION_CORPUS_ROOT: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/validation");
    const DIFFERENTIAL_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/relaxng-mathml-differential"
    );

    fn repository_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn fixture(path: impl AsRef<Path>) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    fn test_schema(root: &str, schema: &str) -> OdfSchema {
        let text = fixture(Path::new(root).join(schema));
        compile_schema(
            SchemaAssetIdentity {
                asset_id: format!("test:{schema}"),
                odf_version: OdfVersion::V1_4,
                role: SchemaRole::Document,
                local_path: PathBuf::from(schema),
                bytes: text.len() as u64,
                sha256: "test-only".to_owned(),
            },
            &text,
        )
        .unwrap()
    }

    fn verdict(schema: &OdfSchema, root: &str, instance: &str) -> bool {
        schema
            .validate(XmlPart::Content, &fixture(Path::new(root).join(instance)))
            .unwrap()
            .schema_valid
    }

    #[test]
    fn all_six_canonical_schemas_compile() {
        let catalog = SchemaCatalog::load_from_repository_root(repository_root()).unwrap();
        for version in OdfVersion::ALL.iter().copied() {
            for role in [SchemaRole::Document, SchemaRole::Manifest] {
                let schema = catalog.compile(version, role).unwrap();
                assert_eq!(schema.identity().odf_version, version);
                assert_eq!(schema.identity().role, role);
            }
        }
    }

    #[test]
    fn engine_fix_regressions_preserve_positive_and_negative_verdicts() {
        for stem in [
            "xml-syntax-name-element-prefix",
            "inherited-xsd-token-pattern",
            "xsd-qname-data",
        ] {
            let schema = test_schema(VALIDATOR_FIXES_ROOT, &format!("{stem}.rng"));
            assert!(verdict(
                &schema,
                VALIDATOR_FIXES_ROOT,
                &format!("{stem}.valid.xml")
            ));
            assert!(!verdict(
                &schema,
                VALIDATOR_FIXES_ROOT,
                &format!("{stem}.invalid.xml")
            ));
        }
    }

    #[test]
    fn qname_context_undeclared_prefix_does_not_yield_a_false_valid() {
        let schema = test_schema(QNAME_FIXTURE_ROOT, "qname-context.rng");
        assert!(verdict(&schema, QNAME_FIXTURE_ROOT, "declared-prefix.xml"));
        assert!(verdict(&schema, QNAME_FIXTURE_ROOT, "unprefixed.xml"));
        assert!(!verdict(
            &schema,
            QNAME_FIXTURE_ROOT,
            "undeclared-prefix.xml"
        ));
        assert!(!verdict(
            &schema,
            QNAME_FIXTURE_ROOT,
            "malformed-three-parts.xml"
        ));
    }

    #[test]
    fn qname_value_bound_to_the_wrong_uri_does_not_yield_a_false_valid() {
        let schema = test_schema(FIXTURE_ROOT, "qname-value-uri.rng");
        assert!(verdict(&schema, FIXTURE_ROOT, "qname-value-uri.valid.xml"));
        assert!(!verdict(&schema, FIXTURE_ROOT, "qname-value-uri.wrong.xml"));
    }

    #[test]
    fn position_matrix_is_exact_when_unique_and_null_when_ambiguous() {
        let cases = [
            (
                "element-root-allowed.rng",
                "unexpected-element-unique.xml",
                SourcePosition::new(3, 3),
            ),
            (
                "attribute-root.rng",
                "unexpected-attribute-unique.xml",
                SourcePosition::new(2, 3),
            ),
            (
                "empty-root.rng",
                "unexpected-text-unique.xml",
                SourcePosition::new(2, 3),
            ),
            (
                "required-child.rng",
                "incomplete-content-unique.xml",
                SourcePosition::new(2, 1),
            ),
            ("empty-root.rng", "unexpected-element-ambiguous.xml", None),
        ];
        for (schema_file, instance_file, expected) in cases {
            let schema = test_schema(FIXTURE_ROOT, schema_file);
            let report = schema
                .validate(
                    XmlPart::Content,
                    &fixture(Path::new(FIXTURE_ROOT).join(instance_file)),
                )
                .unwrap();
            assert!(!report.schema_valid, "{instance_file}");
            assert!(!report.diagnostics.is_empty(), "{instance_file}");
            for diagnostic in report.diagnostics {
                assert_eq!(
                    diagnostic.line.zip(diagnostic.column),
                    expected.map(|value| (value.line, value.column)),
                    "{instance_file}"
                );
                assert_ne!(diagnostic.line, Some(0));
                assert_ne!(diagnostic.column, Some(0));
            }
        }
    }

    const FIXED_SENTENCE: &str = "Element or value is not allowed by the selected ODF schema";

    fn document_schema() -> OdfSchema {
        SchemaCatalog::load_from_repository_root(repository_root())
            .unwrap()
            .compile(OdfVersion::V1_3, SchemaRole::Document)
            .unwrap()
    }

    /// An ODF 1.3 `content.xml` whose text holds `body`.
    fn text_content(body: &str) -> String {
        format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" "#,
                r#"xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.3">"#,
                r#"<office:body><office:text>{}</office:text></office:body></office:document-content>"#
            ),
            body
        )
    }

    fn engine_texts(report: &EngineTextReport) -> Vec<&str> {
        report
            .findings
            .iter()
            .filter_map(|finding| finding.engine_text.as_deref())
            .collect()
    }

    /// T1: the engine's text, which quotes the document, comes out of the
    /// new method only.
    #[test]
    fn engine_text_reaches_the_new_method_and_never_validate() {
        const SENTINEL: &str = "SENTINEL-7f3a9c";
        let schema = document_schema();
        let xml = text_content(&format!(
            r#"<text:h text:outline-level="{SENTINEL}">x</text:h>"#
        ));
        let with_text = schema
            .validate_with_engine_text(XmlPart::Content, &xml)
            .unwrap();
        assert!(!with_text.schema_valid);
        assert!(
            engine_texts(&with_text)
                .iter()
                .any(|text| text.contains(SENTINEL)),
            "{with_text:?}"
        );
        let report = schema.validate(XmlPart::Content, &xml).unwrap();
        assert!(!report.diagnostics.is_empty());
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(SENTINEL), "{json}");
        for diagnostic in &report.diagnostics {
            assert_eq!(diagnostic.message, FIXED_SENTENCE);
        }
    }

    /// T2: at most 512 bytes, cut at a character boundary, ending in `...`.
    #[test]
    fn engine_text_is_at_most_512_bytes() {
        let schema = document_schema();
        let value = "中".repeat(1_667);
        assert!(value.len() >= 5_000);
        let xml = text_content(&format!(
            r#"<text:h text:outline-level="{value}">x</text:h><text:no-such-element/>"#
        ));
        let report = schema
            .validate_with_engine_text(XmlPart::Content, &xml)
            .unwrap();
        let texts = engine_texts(&report);
        assert!(texts.len() >= 2, "{report:?}");
        for text in &texts {
            assert!(text.len() <= ENGINE_TEXT_MAX_BYTES, "{} {text}", text.len());
            assert!(std::str::from_utf8(text.as_bytes()).is_ok());
        }
        let attribute = texts.iter().find(|text| text.contains('中')).unwrap();
        assert!(attribute.ends_with("..."), "{attribute}");
        let element = texts
            .iter()
            .find(|text| text.contains("no-such-element"))
            .unwrap();
        assert!(element.ends_with("..."), "{element}");
    }

    /// T3: no control characters and no line or paragraph separators, even
    /// those a character reference puts into an attribute value: LF, tab,
    /// NEL (U+0085, a control character), and U+2028 and U+2029 (which are
    /// not).
    #[test]
    fn engine_text_has_no_control_characters() {
        let schema = document_schema();
        let xml = text_content(
            r#"<text:h text:outline-level="a&#x2028;b&#x2029;c&#x85;d&#10;e&#9;f">x</text:h>"#,
        );
        let report = schema
            .validate_with_engine_text(XmlPart::Content, &xml)
            .unwrap();
        let texts = engine_texts(&report);
        for text in &texts {
            assert!(
                !text
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
                "{text:?}"
            );
        }
        // The control: the value is in the text.
        assert!(
            texts.iter().any(|text| text.contains("a b c d e f")),
            "{texts:?}"
        );
    }

    /// T4: `validate` is the new method's result without the engine text,
    /// in the same order.
    #[test]
    fn validate_is_the_engine_text_report_without_the_text() {
        let same = |schema: &OdfSchema, part: XmlPart, xml: &str, label: &str| {
            let report = schema.validate(part, xml).unwrap();
            let with_text = schema.validate_with_engine_text(part, xml).unwrap();
            let projected = ValidationReport {
                part: with_text.part,
                schema_asset_id: with_text.schema_asset_id,
                schema_valid: with_text.schema_valid,
                diagnostics: with_text
                    .findings
                    .into_iter()
                    .map(|finding| finding.diagnostic)
                    .collect(),
            };
            assert_eq!(report, projected, "{label}");
        };
        // Errors the locator cannot place (each name occurs twice), whose
        // texts are not in sorted order.
        let schema = document_schema();
        let ambiguous = text_content(concat!(
            r#"<text:h text:outline-level="z1">x</text:h>"#,
            r#"<text:h text:outline-level="a1">x</text:h>"#
        ));
        same(&schema, XmlPart::Content, &ambiguous, "ambiguous");
        // The control: that case has ties whose texts an order by text
        // would change.
        let with_text = schema
            .validate_with_engine_text(XmlPart::Content, &ambiguous)
            .unwrap();
        let texts = engine_texts(&with_text);
        let mut sorted = texts.clone();
        sorted.sort_unstable();
        assert_ne!(sorted, texts);
        assert!(
            with_text
                .findings
                .iter()
                .all(|finding| finding.diagnostic.line.is_none())
        );
        same(
            &schema,
            XmlPart::Content,
            &text_content(r#"<text:h text:outline-level="x">x</text:h><text:no-such-element/>"#),
            "two kinds",
        );
        same(&schema, XmlPart::Content, "<unclosed>", "malformed");
        // The position matrix.
        for (schema_file, instance_file) in [
            ("element-root-allowed.rng", "unexpected-element-unique.xml"),
            ("attribute-root.rng", "unexpected-attribute-unique.xml"),
            ("empty-root.rng", "unexpected-text-unique.xml"),
            ("required-child.rng", "incomplete-content-unique.xml"),
            ("empty-root.rng", "unexpected-element-ambiguous.xml"),
        ] {
            let schema = test_schema(FIXTURE_ROOT, schema_file);
            let xml = fixture(Path::new(FIXTURE_ROOT).join(instance_file));
            same(&schema, XmlPart::Content, &xml, instance_file);
        }
        // The schema matrix: every case's parts and every mutation.
        let root = Path::new(VALIDATION_CORPUS_ROOT);
        let lock: serde_json::Value =
            serde_json::from_str(&fixture(root.join("corpus-lock.json"))).unwrap();
        let catalog = SchemaCatalog::load_from_repository_root(repository_root()).unwrap();
        let mut checked = 0;
        for (cases, parts) in [("cases", None), ("mutations", Some("changedPart"))] {
            for case in lock[cases].as_array().unwrap() {
                let version = corpus_version(case["odfVersion"].as_str().unwrap());
                let path = root.join(
                    case["path"]
                        .as_str()
                        .unwrap()
                        .strip_prefix("fixtures/validation/")
                        .unwrap(),
                );
                let names = match parts {
                    Some(field) => vec![case[field].as_str().unwrap().to_owned()],
                    None => lock["expected"]["standardParts"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|name| name.as_str().unwrap().to_owned())
                        .collect(),
                };
                for name in names {
                    let part = corpus_part(&name);
                    let schema = catalog.compile(version, part.schema_role()).unwrap();
                    same(&schema, part, &package_part(&path, part.as_str()), &name);
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 72);
    }

    #[test]
    fn engine_text_is_cut_at_a_character_boundary() {
        let short = "a\u{1}b";
        assert_eq!(engine_text(short), "a b");
        let long = "é".repeat(300);
        let text = engine_text(&long);
        assert_eq!(text.len(), 511);
        assert!(text.ends_with("..."));
        let exact = "x".repeat(ENGINE_TEXT_MAX_BYTES);
        assert_eq!(engine_text(&exact), exact);
    }

    #[test]
    fn malformed_xml_and_role_mismatch_are_not_reported_as_schema_invalid() {
        let schema = test_schema(FIXTURE_ROOT, "empty-root.rng");
        let malformed = schema.validate(XmlPart::Content, "<root>").unwrap();
        assert!(!malformed.schema_valid);
        assert_eq!(
            malformed.diagnostics[0].code,
            DiagnosticCode::OdfXmlMalformed
        );

        let error = schema.validate(XmlPart::Manifest, "<root/>").unwrap_err();
        assert_eq!(error.diagnostic().code, DiagnosticCode::OdfValidatorFailure);
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct QNameSpec {
        schema_version: u64,
        fixture_revision: String,
        license: String,
        schemas: Vec<QNameSchema>,
        cases: Vec<QNameCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct QNameSchema {
        id: String,
        path: String,
        sha256: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct QNameCase {
        id: String,
        schema_id: String,
        path: String,
        sha256: String,
        expected: String,
    }

    fn file_sha256(path: &Path) -> String {
        let digest = Sha256::digest(std::fs::read(path).unwrap());
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn qname_adversarial_matrix_matches_the_pre_registered_sixteen_cases() {
        let root = Path::new(QNAME_ADVERSARIAL_ROOT);
        let spec: QNameSpec =
            serde_json::from_str(&fixture(root.join("fixture-spec.json"))).unwrap();
        assert_eq!(spec.schema_version, 1);
        assert_eq!(spec.fixture_revision, "2026-08-04.1");
        assert_eq!(spec.license, "MIT OR Apache-2.0");
        assert_eq!(spec.cases.len(), 16);

        let mut schemas = BTreeMap::new();
        for source in spec.schemas {
            let path = root.join(&source.path);
            assert_eq!(file_sha256(&path), source.sha256, "{}", source.id);
            schemas.insert(source.id, test_schema(QNAME_ADVERSARIAL_ROOT, &source.path));
        }

        let mut rows = Vec::new();
        for case in spec.cases {
            let path = root.join(&case.path);
            assert_eq!(file_sha256(&path), case.sha256, "{}", case.id);
            let expected = match case.expected.as_str() {
                "VALID" => true,
                "INVALID" => false,
                _ => panic!("unknown expected verdict"),
            };
            let actual = verdict(
                schemas.get(&case.schema_id).expect("fixed schema ID"),
                QNAME_ADVERSARIAL_ROOT,
                &case.path,
            );
            rows.push(serde_json::json!({
                "id": case.id,
                "schemaId": case.schema_id,
                "expected": case.expected,
                "adapter": if actual { "VALID" } else { "INVALID" },
                "matchesExpected": actual == expected,
            }));
        }
        let output = serde_json::json!({
            "schemaVersion": 1,
            "fixtureRevision": spec.fixture_revision,
            "cases": rows,
        });
        println!("QNAME_MATRIX_JSON={output}");
        assert!(
            output["cases"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["matchesExpected"] == true)
        );
    }

    fn corpus_version(value: &str) -> OdfVersion {
        match value {
            "1.2" => OdfVersion::V1_2,
            "1.3" => OdfVersion::V1_3,
            "1.4" => OdfVersion::V1_4,
            _ => panic!("unsupported fixed corpus version"),
        }
    }

    fn corpus_part(value: &str) -> XmlPart {
        match value {
            "content.xml" => XmlPart::Content,
            "styles.xml" => XmlPart::Styles,
            "meta.xml" => XmlPart::Meta,
            "settings.xml" => XmlPart::Settings,
            "META-INF/manifest.xml" => XmlPart::Manifest,
            _ => panic!("unsupported fixed corpus part"),
        }
    }

    fn package_part(path: &Path, part: &str) -> String {
        let file = std::fs::File::open(path).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        let mut entry = archive.by_name(part).unwrap();
        let mut output = String::new();
        entry.read_to_string(&mut output).unwrap();
        output
    }

    #[test]
    fn schema_matrix_nine_positive_cases_and_twenty_seven_mutations_match_fixed_verdicts() {
        let root = Path::new(VALIDATION_CORPUS_ROOT);
        let lock: serde_json::Value =
            serde_json::from_str(&fixture(root.join("corpus-lock.json"))).unwrap();
        assert_eq!(lock["corpusRevision"], "2026-08-04.1");
        assert_eq!(lock["cases"].as_array().unwrap().len(), 9);
        assert_eq!(lock["mutations"].as_array().unwrap().len(), 27);
        let catalog = SchemaCatalog::load_from_repository_root(repository_root()).unwrap();
        let mut schemas = BTreeMap::new();
        for version in OdfVersion::ALL.iter().copied() {
            schemas.insert(
                (version, SchemaRole::Document),
                catalog.compile(version, SchemaRole::Document).unwrap(),
            );
            schemas.insert(
                (version, SchemaRole::Manifest),
                catalog.compile(version, SchemaRole::Manifest).unwrap(),
            );
        }

        let mut rows = Vec::new();
        for case in lock["cases"].as_array().unwrap() {
            let id = case["id"].as_str().unwrap();
            let version = corpus_version(case["odfVersion"].as_str().unwrap());
            let relative = case["path"]
                .as_str()
                .unwrap()
                .strip_prefix("fixtures/validation/")
                .unwrap();
            let path = root.join(relative);
            assert_eq!(file_sha256(&path), case["sha256"]);
            for part_name in lock["expected"]["standardParts"].as_array().unwrap() {
                let part = corpus_part(part_name.as_str().unwrap());
                let schema = schemas.get(&(version, part.schema_role())).unwrap();
                let report = schema
                    .validate(part, &package_part(&path, part.as_str()))
                    .unwrap();
                rows.push(serde_json::json!({
                    "caseId": id,
                    "part": part.as_str(),
                    "expected": "VALID",
                    "adapter": if report.schema_valid { "VALID" } else { "INVALID" },
                    "schemaAssetId": report.schema_asset_id,
                    "matchesExpected": report.schema_valid,
                }));
            }
        }
        for case in lock["mutations"].as_array().unwrap() {
            let id = case["id"].as_str().unwrap();
            let version = corpus_version(case["odfVersion"].as_str().unwrap());
            let relative = case["path"]
                .as_str()
                .unwrap()
                .strip_prefix("fixtures/validation/")
                .unwrap();
            let path = root.join(relative);
            assert_eq!(file_sha256(&path), case["sha256"]);
            let part = corpus_part(case["changedPart"].as_str().unwrap());
            let schema = schemas.get(&(version, part.schema_role())).unwrap();
            let report = schema
                .validate(part, &package_part(&path, part.as_str()))
                .unwrap();
            rows.push(serde_json::json!({
                "caseId": id,
                "part": part.as_str(),
                "expected": "INVALID",
                "adapter": if report.schema_valid { "VALID" } else { "INVALID" },
                "schemaAssetId": report.schema_asset_id,
                "matchesExpected": !report.schema_valid,
            }));
        }
        let output = serde_json::json!({
            "schemaVersion": 1,
            "corpusRevision": lock["corpusRevision"],
            "cases": rows,
        });
        println!("SCHEMA_MATRIX_JSON={output}");
        assert_eq!(output["cases"].as_array().unwrap().len(), 72);
        assert!(
            output["cases"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["matchesExpected"] == true)
        );
    }

    #[test]
    fn mathml_regression_uses_the_odf_main_schema_and_rejects_the_namespace_counterexample() {
        let root = Path::new(DIFFERENTIAL_ROOT);
        let spec: serde_json::Value =
            serde_json::from_str(&fixture(root.join("fixtures/mathml-spec.json"))).unwrap();
        assert_eq!(spec["fixtureRevision"], "2026-08-04.1");
        assert_eq!(spec["mathmlSchemaDeferred"], true);
        let catalog = SchemaCatalog::load_from_repository_root(repository_root()).unwrap();
        let schema = catalog
            .compile(OdfVersion::V1_4, SchemaRole::Document)
            .unwrap();
        let mut rows = Vec::new();
        for case in spec["cases"].as_array().unwrap() {
            let path = root.join(case["path"].as_str().unwrap());
            assert_eq!(file_sha256(&path), case["sha256"]);
            let expected = case["expected"] == "VALID";
            let report = schema.validate(XmlPart::Content, &fixture(path)).unwrap();
            assert_eq!(report.schema_valid, expected, "{}", case["id"]);
            rows.push(serde_json::json!({
                "id": case["id"],
                "expected": case["expected"],
                "adapter": if report.schema_valid { "VALID" } else { "INVALID" },
                "matchesExpected": report.schema_valid == expected,
            }));
        }
        println!(
            "MATHML_MATRIX_JSON={}",
            serde_json::json!({"schemaVersion": 1, "cases": rows})
        );
    }

    #[test]
    fn formal_readiness_fixture_matrix() {
        use serde_json::json;

        let conformance = [
            (
                "P0-FIX-NAME-PREFIX",
                VALIDATOR_FIXES_ROOT,
                "xml-syntax-name-element-prefix.rng",
                vec![
                    ("xml-syntax-name-element-prefix.valid.xml", true),
                    ("xml-syntax-name-element-prefix.invalid.xml", false),
                ],
            ),
            (
                "P0-FIX-DATATYPE-INHERITANCE",
                VALIDATOR_FIXES_ROOT,
                "inherited-xsd-token-pattern.rng",
                vec![
                    ("inherited-xsd-token-pattern.valid.xml", true),
                    ("inherited-xsd-token-pattern.invalid.xml", false),
                ],
            ),
            (
                "P0-FIX-QNAME-DATA",
                VALIDATOR_FIXES_ROOT,
                "xsd-qname-data.rng",
                vec![
                    ("xsd-qname-data.valid.xml", true),
                    ("xsd-qname-data.invalid.xml", false),
                ],
            ),
            (
                "P0-QNAME-CONTEXT",
                QNAME_FIXTURE_ROOT,
                "qname-context.rng",
                vec![
                    ("declared-prefix.xml", true),
                    ("unprefixed.xml", true),
                    ("undeclared-prefix.xml", false),
                    ("malformed-three-parts.xml", false),
                ],
            ),
            (
                "VALIDATION-QNAME-URI-CONTROL",
                FIXTURE_ROOT,
                "qname-value-uri.rng",
                vec![
                    ("qname-value-uri.valid.xml", true),
                    ("qname-value-uri.wrong.xml", false),
                ],
            ),
        ];
        let mut conformance_rows = Vec::new();
        for (requirement, root, schema_file, instances) in conformance {
            let schema = test_schema(root, schema_file);
            for (instance_file, expected) in instances {
                let actual = verdict(&schema, root, instance_file);
                assert_eq!(actual, expected, "{requirement}::{instance_file}");
                conformance_rows.push(json!({
                    "requirement": requirement,
                    "schema": schema_file,
                    "instance": instance_file,
                    "expected": if expected { "VALID" } else { "INVALID" },
                    "adapter": if actual { "VALID" } else { "INVALID" },
                    "matchesExpected": actual == expected,
                }));
            }
        }

        let position_cases = [
            (
                "UNEXPECTED-ELEMENT-UNIQUE",
                "element-root-allowed.rng",
                "unexpected-element-unique.xml",
                SourcePosition::new(3, 3),
            ),
            (
                "UNEXPECTED-ATTRIBUTE-UNIQUE",
                "attribute-root.rng",
                "unexpected-attribute-unique.xml",
                SourcePosition::new(2, 3),
            ),
            (
                "UNEXPECTED-TEXT-UNIQUE",
                "empty-root.rng",
                "unexpected-text-unique.xml",
                SourcePosition::new(2, 3),
            ),
            (
                "INCOMPLETE-CONTENT-UNIQUE",
                "required-child.rng",
                "incomplete-content-unique.xml",
                SourcePosition::new(2, 1),
            ),
            (
                "UNEXPECTED-ELEMENT-AMBIGUOUS",
                "empty-root.rng",
                "unexpected-element-ambiguous.xml",
                None,
            ),
        ];
        let mut position_rows = Vec::new();
        for (id, schema_file, instance_file, expected) in position_cases {
            let schema = test_schema(FIXTURE_ROOT, schema_file);
            let report = schema
                .validate(
                    XmlPart::Content,
                    &fixture(Path::new(FIXTURE_ROOT).join(instance_file)),
                )
                .unwrap();
            assert!(!report.schema_valid, "{id}");
            assert!(!report.diagnostics.is_empty(), "{id}");
            let observed = report
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.line.zip(diagnostic.column))
                .collect::<Vec<_>>();
            assert!(
                observed
                    .iter()
                    .all(|value| *value == expected.map(|p| (p.line, p.column))),
                "{id}"
            );
            assert!(
                report.diagnostics.iter().all(|diagnostic| {
                    diagnostic.line != Some(0) && diagnostic.column != Some(0)
                }),
                "{id}"
            );
            position_rows.push(json!({
                "id": id,
                "schema": schema_file,
                "instance": instance_file,
                "expected": expected.map(|p| json!({"line": p.line, "column": p.column})),
                "observed": observed.into_iter().map(|position| {
                    position.map(|(line, column)| json!({"line": line, "column": column}))
                }).collect::<Vec<_>>(),
                "diagnosticCount": report.diagnostics.len(),
                "matchesExpected": true,
            }));
        }

        let matrix = json!({
            "schemaVersion": 1,
            "conformance": conformance_rows,
            "positions": position_rows,
            "allPassed": true,
        });
        println!(
            "ODF_RELAXNG_READINESS_MATRIX={}",
            serde_json::to_string(&matrix).unwrap()
        );
    }
}
