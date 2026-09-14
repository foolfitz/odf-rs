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
                return Ok(ValidationReport {
                    part: part_name.to_owned(),
                    schema_asset_id: self.identity.asset_id.clone(),
                    schema_valid: false,
                    diagnostics: vec![ValidationDiagnostic::xml_malformed(
                        part_name,
                        error.position,
                    )],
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
                            let mut diagnostics = normalize_errors(
                                &errors,
                                &source_index,
                                part_name,
                                &self.identity.asset_id,
                            );
                            sort_diagnostics(&mut diagnostics);
                            return Ok(ValidationReport {
                                part: part_name.to_owned(),
                                schema_asset_id: self.identity.asset_id.clone(),
                                schema_valid: false,
                                diagnostics,
                            });
                        }
                    }
                    return Ok(ValidationReport {
                        part: part_name.to_owned(),
                        schema_asset_id: self.identity.asset_id.clone(),
                        schema_valid: true,
                        diagnostics: Vec::new(),
                    });
                }
            }
        }
        if part == XmlPart::Manifest {
            match plan_manifest(&self.identity, xml) {
                ManifestPlan::FullEngine(_) => {}
                ManifestPlan::InvalidDirect(position) => {
                    return Ok(ValidationReport {
                        part: part_name.to_owned(),
                        schema_asset_id: self.identity.asset_id.clone(),
                        schema_valid: false,
                        diagnostics: vec![ValidationDiagnostic::schema_invalid(
                            part_name,
                            &self.identity.asset_id,
                            position,
                            None,
                        )],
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
                            let mut diagnostics = normalize_errors(
                                &errors,
                                &source_index,
                                part_name,
                                &self.identity.asset_id,
                            );
                            sort_diagnostics(&mut diagnostics);
                            return Ok(ValidationReport {
                                part: part_name.to_owned(),
                                schema_asset_id: self.identity.asset_id.clone(),
                                schema_valid: false,
                                diagnostics,
                            });
                        }
                    }
                    return Ok(ValidationReport {
                        part: part_name.to_owned(),
                        schema_asset_id: self.identity.asset_id.clone(),
                        schema_valid: true,
                        diagnostics: Vec::new(),
                    });
                }
            }
        }
        let errors = match self.engine.validate(xml) {
            Ok(()) => {
                return Ok(ValidationReport {
                    part: part_name.to_owned(),
                    schema_asset_id: self.identity.asset_id.clone(),
                    schema_valid: true,
                    diagnostics: Vec::new(),
                });
            }
            Err(errors) => errors,
        };
        let mut diagnostics =
            normalize_errors(&errors, &source_index, part_name, &self.identity.asset_id);
        sort_diagnostics(&mut diagnostics);
        Ok(ValidationReport {
            part: part_name.to_owned(),
            schema_asset_id: self.identity.asset_id.clone(),
            schema_valid: false,
            diagnostics,
        })
    }
}

fn sort_diagnostics(diagnostics: &mut [ValidationDiagnostic]) {
    diagnostics.sort_by(|left, right| {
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
) -> Vec<ValidationDiagnostic> {
    errors
        .iter()
        .map(|error| {
            let kind = locator_kind(error.kind());
            let subject = kind.and_then(|kind| subject_of(kind, error.message()));
            let engine_position = error.position();
            let position = SourcePosition::new(engine_position.line, engine_position.column)
                .or_else(|| kind.and_then(|kind| source_index.locate(kind, error.message())));
            ValidationDiagnostic::schema_invalid(part_name, asset_id, position, subject)
        })
        .collect()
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
