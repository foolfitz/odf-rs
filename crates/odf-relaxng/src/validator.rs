use crate::content_chunk::{ContentPlan, plan as plan_content};
use crate::locator::SourceIndex;
use crate::manifest_chunk::{ManifestPlan, plan as plan_manifest};
use crate::{
    AdapterError, DiagnosticCode, ENGINE_LIMIT_ATTRIBUTE_VALUE, ENGINE_LIMIT_ATTRIBUTES,
    ENGINE_LIMIT_DEPTH, ENGINE_LIMIT_PATTERNS, ENGINE_LIMIT_TEXT, OdfVersion, SchemaAssetIdentity,
    SchemaCatalog, SchemaRole, ValidationDiagnostic, XmlPart,
};
use relaxng::model::{Compiler, DefineRule, Files, RelaxError, Syntax};
use relaxng::validator::{Explainer, Validator, ValidatorError, validate_slice};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

type EngineModel = Rc<RefCell<Option<DefineRule>>>;

/// A compiled validator with a pinned schema identity; the underlying
/// engine type stays private.
///
/// The engine links a grammar's definitions to each other with
/// reference-counted pointers, so a recursive grammar is a reference cycle
/// the engine never frees. This value owns every definition and empties
/// each one when it is dropped, which frees the cycle; that covers a schema
/// with one `grammar` element, as every pinned asset is (a test checks it).
/// Deliberately not `Clone`: the model is only lent to validators local to
/// one call, and dropping any owner would empty the whole grammar.
pub struct OdfSchema {
    identity: SchemaAssetIdentity,
    model: EngineModel,
    /// Every definition of the compiled grammar.
    definitions: Vec<EngineModel>,
}

impl Drop for OdfSchema {
    fn drop(&mut self) {
        // `definitions` holds a strong reference to each definition, so none
        // is freed while another is borrowed here. One that is borrowed
        // anyway is skipped and leaks: a panic here, possibly while the
        // worker unwinds, would abort the host process.
        for definition in &self.definitions {
            if let Ok(mut slot) = definition.try_borrow_mut() {
                let rule = slot.take();
                drop(slot);
                drop(rule);
            }
        }
    }
}

impl std::fmt::Debug for OdfSchema {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OdfSchema")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// The most bytes of engine text an [`EngineTextFinding`] carries.
pub const ENGINE_TEXT_MAX_BYTES: usize = 512;

/// A diagnostic and, if the engine reported it, the engine's own text for
/// it, followed by `: ` and the name of the element or attribute it is
/// about as written in the part (`attribute not expected here:
/// fo:padding-top`); for text, the enclosing element. Single-line (each
/// control character, and each line or paragraph separator, U+2028 or
/// U+2029, is a space) and at most [`ENGINE_TEXT_MAX_BYTES`] bytes, ending
/// in `...` if it was cut.
/// Deliberately not serializable: copying it into any output is a separate
/// decision.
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
        let identity = self.asset(version, role).ok_or_else(|| {
            AdapterError::tool_failure(DiagnosticCode::OdfSchemaAssetMissing, None)
        })?;
        compile_schema(identity.clone(), self.schema_files(&identity.local_path)?)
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
    /// schema's role, or when the engine stops at one of its own limits
    /// before it has found any error in the part ([`AdapterError::cause`]
    /// names the limit); an invalid document instead returns a normal
    /// report with `schema_valid = false`.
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
    /// is rendered.
    fn validate_part(
        &self,
        part: XmlPart,
        xml: &str,
        keep_text: bool,
    ) -> Result<EngineTextReport, AdapterError> {
        if part.schema_role() != self.identity.role {
            return Err(self.tool_failure());
        }
        let part_name = part.as_str();
        // A UTF-8 byte order mark is an encoding signature, not a character
        // of the document (XML 1.0 §4.3.3, Appendix F). The part is located
        // and validated without it, so positions are those of the part
        // without the mark. Only one is removed.
        let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
        let source_index = match SourceIndex::parse(xml) {
            Ok(index) => index,
            Err(error) => {
                return Ok(self.report(
                    part_name,
                    false,
                    vec![EngineTextFinding {
                        diagnostic: ValidationDiagnostic::xml_malformed(part_name, error.position),
                        engine_text: None,
                    }],
                ));
            }
        };
        // The planners were written for the previous engine's cost on long
        // runs of siblings. This engine is linear in the part, so the part
        // is validated whole; the planners' fail-closed outcomes still apply.
        if part == XmlPart::Content
            && matches!(
                plan_content(&self.identity, part_name, xml),
                ContentPlan::ToolFailure
            )
        {
            return Err(self.tool_failure());
        }
        if part == XmlPart::Manifest {
            match plan_manifest(&self.identity, xml) {
                ManifestPlan::InvalidDirect(position) => {
                    return Ok(self.report(
                        part_name,
                        false,
                        vec![EngineTextFinding {
                            diagnostic: ValidationDiagnostic::schema_invalid(
                                part_name,
                                &self.identity.asset_id,
                                position,
                                None,
                            ),
                            engine_text: None,
                        }],
                    ));
                }
                ManifestPlan::ToolFailure => return Err(self.tool_failure()),
                ManifestPlan::FullEngine(_) | ManifestPlan::Chunked(_) => {}
            }
        }
        let errors = self.run_engine(xml)?;
        if errors.is_empty() {
            return Ok(self.report(part_name, true, Vec::new()));
        }
        let mut findings = normalize_errors(
            &errors,
            &source_index,
            part_name,
            &self.identity.asset_id,
            keep_text,
        );
        sort_findings(&mut findings);
        Ok(self.report(part_name, false, findings))
    }

    /// Runs the engine on the whole part with a validator of its own.
    /// Reusing one across parts lets the patterns it derives accumulate
    /// until a later part overflows the engine's pattern table part-way
    /// through; a new validator costs a couple of milliseconds against the
    /// compiled model.
    ///
    /// An engine limit only ends the run and proves nothing about the part:
    /// hit before any error, it is a tool failure whose cause names the
    /// limit; hit after one, the errors found so far stand and the part is
    /// invalid.
    fn run_engine(&self, xml: &str) -> Result<Vec<ValidatorError>, AdapterError> {
        let errors = RefCell::new(Vec::new());
        let sink = |_: &Explainer<'_>, error: ValidatorError| errors.borrow_mut().push(error);
        let mut validator = Validator::new(self.model.clone(), sink).map_err(|error| {
            engine_limit(&error).map_or_else(
                || self.tool_failure(),
                |cause| AdapterError::engine_limit(cause, &self.identity.asset_id),
            )
        })?;
        let finished = validate_slice(&mut validator, xml.as_bytes());
        drop(validator);
        let errors = errors.into_inner();
        if finished.is_err() && errors.is_empty() {
            return Err(self.tool_failure());
        }
        let limit = errors.iter().find_map(engine_limit);
        let found: Vec<ValidatorError> = errors
            .into_iter()
            .filter(|error| engine_limit(error).is_none())
            .collect();
        match limit {
            Some(cause) if found.is_empty() => {
                Err(AdapterError::engine_limit(cause, &self.identity.asset_id))
            }
            _ => Ok(found),
        }
    }

    fn report(
        &self,
        part: &str,
        schema_valid: bool,
        findings: Vec<EngineTextFinding>,
    ) -> EngineTextReport {
        EngineTextReport {
            part: part.to_owned(),
            schema_asset_id: self.identity.asset_id.clone(),
            schema_valid,
            findings,
        }
    }

    fn tool_failure(&self) -> AdapterError {
        AdapterError::tool_failure(
            DiagnosticCode::OdfValidatorFailure,
            Some(&self.identity.asset_id),
        )
    }
}

/// The cause for an engine error that is one of the engine's own limits,
/// not a finding about the part.
fn engine_limit(error: &ValidatorError) -> Option<&'static str> {
    match error {
        ValidatorError::TooManyDerivedPatterns | ValidatorError::Schema(_) => {
            Some(ENGINE_LIMIT_PATTERNS)
        }
        ValidatorError::TooManyAttributes { .. } => Some(ENGINE_LIMIT_ATTRIBUTES),
        ValidatorError::AttributeValueTooLong { .. } => Some(ENGINE_LIMIT_ATTRIBUTE_VALUE),
        ValidatorError::TextBufferOverflow => Some(ENGINE_LIMIT_TEXT),
        ValidatorError::ElementTooDeep { .. } => Some(ENGINE_LIMIT_DEPTH),
        _ => None,
    }
}

/// The byte offset an engine error points at, when it carries one.
fn error_offset(error: &ValidatorError) -> Option<usize> {
    use ValidatorError as E;
    let span = match error {
        E::NotAllowed { span, .. }
        | E::InvalidValue { span, .. }
        | E::UndefinedNamespacePrefix { span, .. }
        | E::UndefinedEntity { span, .. }
        | E::InvalidOrUnclosedEntity { span }
        | E::IllegalChar { span, .. }
        | E::IllegalCharRef { span, .. }
        | E::InvalidName { span, .. }
        | E::DuplicateAttribute { span }
        | E::MismatchedEndTag { span, .. }
        | E::UnclosedElement { span }
        | E::OutsideRootElement { span, .. }
        | E::UnsupportedXmlVersion { span, .. }
        | E::MisplacedXmlDeclaration { span }
        | E::DuplicateDoctype { span, .. }
        | E::MisplacedDoctype { span }
        | E::InvalidUtf8 { span, .. }
        | E::UnsupportedEncoding { span, .. } => span,
        _ => return None,
    };
    usize::try_from(span.start).ok()
}

/// Whether the engine judged the part against the schema, as opposed to
/// rejecting its XML syntax; only the former names a schema subject.
const fn is_schema_error(error: &ValidatorError) -> bool {
    matches!(
        error,
        ValidatorError::NotAllowed { .. } | ValidatorError::InvalidValue { .. }
    )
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
    errors: &[ValidatorError],
    source_index: &SourceIndex<'_>,
    part_name: &str,
    asset_id: &str,
    keep_text: bool,
) -> Vec<EngineTextFinding> {
    errors
        .iter()
        .map(|error| {
            let (subject, position) = match error_offset(error) {
                Some(offset) if is_schema_error(error) => source_index.locate_offset(offset),
                Some(offset) => (None, source_index.position_of(offset)),
                None => (None, None),
            };
            EngineTextFinding {
                engine_text: keep_text.then(|| {
                    engine_text(
                        &error.to_string(),
                        subject.as_ref().map(|subject| subject.written.as_str()),
                    )
                }),
                diagnostic: ValidationDiagnostic::schema_invalid(
                    part_name,
                    asset_id,
                    position,
                    subject.map(|subject| subject.expanded),
                ),
            }
        })
        .collect()
}

/// The engine's message, then `: ` and the name of the element or attribute
/// it is about as written in the part, when it is about one; on one line and
/// within [`ENGINE_TEXT_MAX_BYTES`]: each control character and each line or
/// paragraph separator (U+2028, U+2029, which are not control characters)
/// becomes a space, then a longer text is cut at a character boundary and
/// ends in `...`, counted in the limit.
fn engine_text(message: &str, name: Option<&str>) -> String {
    const MARK: &str = "...";
    let sentence = match name {
        Some(name) => format!("{message}: {name}"),
        None => message.to_owned(),
    };
    let text = sentence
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

/// Only verified texts from this grammar are available. There is no
/// filesystem or network fallback for an unknown include.
struct VerifiedText(BTreeMap<PathBuf, String>);

impl Files for VerifiedText {
    fn load(&self, name: &Path) -> Result<String, RelaxError> {
        self.0.get(name).cloned().ok_or_else(|| {
            RelaxError::Io(
                name.to_path_buf(),
                std::io::Error::new(std::io::ErrorKind::NotFound, "external schema reference"),
            )
        })
    }
}

fn compile_schema(
    identity: SchemaAssetIdentity,
    files: BTreeMap<PathBuf, String>,
) -> Result<OdfSchema, AdapterError> {
    let failure = || {
        AdapterError::tool_failure(
            DiagnosticCode::OdfValidatorFailure,
            Some(&identity.asset_id),
        )
    };
    let mut compiler = Compiler::new(VerifiedText(files), Syntax::Xml);
    let compiled = compiler
        .compile(&identity.local_path)
        .map_err(|_| failure())?;
    // The schema owns the grammar before anything else can fail, so a
    // failure below still frees it.
    let schema = OdfSchema {
        identity,
        model: compiled.start,
        definitions: compiled
            .definitions
            .into_iter()
            .map(|definition| definition.pat_ref)
            .collect(),
    };
    // Building a validator also builds the engine's pattern table; doing it
    // once here makes a schema the engine cannot use a compile-time failure.
    Validator::new(
        schema.model.clone(),
        |_: &Explainer<'_>, _: ValidatorError| {},
    )
    .map_err(|_| schema.tool_failure())?;
    Ok(schema)
}

/// Whether the engine accepts a whole document against a schema text, with
/// no planner or index in between; the reference the planner tests compare
/// the adapter with.
#[cfg(test)]
pub(crate) fn engine_accepts(schema_text: &str, xml: &str) -> bool {
    let name = PathBuf::from("schema.rng");
    let files = VerifiedText(BTreeMap::from([(name.clone(), schema_text.to_owned())]));
    let model = Compiler::new(files, Syntax::Xml)
        .compile(&name)
        .unwrap()
        .start;
    let errors = RefCell::new(0_usize);
    let sink = |_: &Explainer<'_>, _: ValidatorError| *errors.borrow_mut() += 1;
    let mut validator = Validator::new(model, sink).unwrap();
    let finished = validate_slice(&mut validator, xml.as_bytes());
    drop(validator);
    finished.is_ok() && errors.into_inner() == 0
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
            BTreeMap::from([(PathBuf::from(schema), text)]),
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
    fn all_canonical_schemas_compile() {
        let catalog = SchemaCatalog::load_from_repository_root(repository_root()).unwrap();
        for version in OdfVersion::ALL.iter().copied() {
            for role in [
                SchemaRole::Document,
                SchemaRole::Manifest,
                SchemaRole::MathMl,
            ] {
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
    fn position_matrix_is_exact_for_every_occurrence() {
        // The engine reports byte spans, so a position no longer depends on
        // the element name being unique in the part.
        type Case<'a> = (&'a str, &'a str, &'a [(u32, u32)]);
        let cases: [Case<'_>; 5] = [
            (
                "element-root-allowed.rng",
                "unexpected-element-unique.xml",
                &[(3, 3)],
            ),
            (
                "attribute-root.rng",
                "unexpected-attribute-unique.xml",
                &[(2, 3)],
            ),
            ("empty-root.rng", "unexpected-text-unique.xml", &[(2, 3)]),
            (
                "required-child.rng",
                "incomplete-content-unique.xml",
                &[(2, 1)],
            ),
            (
                "empty-root.rng",
                "unexpected-element-ambiguous.xml",
                &[(2, 3), (3, 3)],
            ),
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
            let observed = report
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.line.zip(diagnostic.column))
                .collect::<Vec<_>>();
            let expected = expected.iter().copied().map(Some).collect::<Vec<_>>();
            assert_eq!(observed, expected, "{instance_file}");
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

    /// The engine's text for a bad attribute value, for an element and for
    /// an attribute the schema does not allow there.
    const BAD_VALUE: &str = "attribute value is not valid";
    const BAD_ELEMENT: &str = "element-start not expected here";
    const BAD_ATTRIBUTE: &str = "attribute not expected here";

    /// T1: the engine's text comes out of the new method only. The sentinel
    /// is a namespace prefix: the name as written carries it, the
    /// diagnostic's `{namespace}local` subject does not.
    #[test]
    fn engine_text_reaches_the_new_method_and_never_validate() {
        let schema = document_schema();
        let xml = text_content(
            r#"<text:h xmlns:sentinel7f3a9c="urn:x-t1" sentinel7f3a9c:a="1">x</text:h>"#,
        );
        let with_text = schema
            .validate_with_engine_text(XmlPart::Content, &xml)
            .unwrap();
        assert!(!with_text.schema_valid);
        assert_eq!(
            engine_texts(&with_text),
            [format!("{BAD_ATTRIBUTE}: sentinel7f3a9c:a")],
            "{with_text:?}"
        );
        let report = schema.validate(XmlPart::Content, &xml).unwrap();
        assert!(!report.diagnostics.is_empty());
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("sentinel7f3a9c"), "{json}");
        assert!(!json.contains(BAD_ATTRIBUTE), "{json}");
        for diagnostic in &report.diagnostics {
            assert_eq!(diagnostic.message, FIXED_SENTENCE);
            assert_eq!(diagnostic.subject.as_deref(), Some("{urn:x-t1}a"));
        }
    }

    /// T2: at most 512 bytes, cut at a character boundary, for a long value
    /// and for an element with a long name: 905 bytes as written, within the
    /// reader's limit of 1,024 bytes for a name.
    #[test]
    fn engine_text_is_at_most_512_bytes() {
        let schema = document_schema();
        let value = "中".repeat(1_667);
        assert!(value.len() >= 5_000);
        let name = format!("text:{}", "中".repeat(300));
        assert_eq!(name.len(), 905);
        let xml = text_content(&format!(
            r#"<text:h text:outline-level="{value}">x</text:h><{name}/>"#
        ));
        let report = schema
            .validate_with_engine_text(XmlPart::Content, &xml)
            .unwrap();
        let texts = engine_texts(&report);
        assert_eq!(texts.len(), 2, "{report:?}");
        assert_eq!(texts[0], format!("{BAD_VALUE}: text:outline-level"));
        let cut = &texts[1];
        assert!(cut.starts_with(&format!("{BAD_ELEMENT}: text:中")), "{cut}");
        assert!(cut.ends_with("..."), "{cut}");
        assert!(cut.len() <= ENGINE_TEXT_MAX_BYTES, "{} {cut}", cut.len());
        assert!(cut.len() > ENGINE_TEXT_MAX_BYTES - 4, "{} {cut}", cut.len());
    }

    /// T3: no control characters and no line or paragraph separators, even
    /// when the value holds them through character references: LF, tab,
    /// NEL (U+0085, a control character), and U+2028 and U+2029 (which are
    /// not). The engine's text does not quote the value, and no XML name
    /// can hold those characters; the replacement on the whole sentence is
    /// pinned by `engine_text_is_cut_at_a_character_boundary`.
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
        assert_eq!(
            texts,
            [format!("{BAD_VALUE}: text:outline-level")],
            "{report:?}"
        );
        for text in &texts {
            assert!(
                !text
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
                "{text:?}"
            );
        }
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
        // An element error before a value error: in position order, the
        // texts are not in sorted order.
        let schema = document_schema();
        let unsorted = text_content(concat!(
            r#"<text:no-such-element/>"#,
            r#"<text:h text:outline-level="z1">x</text:h>"#
        ));
        same(&schema, XmlPart::Content, &unsorted, "unsorted");
        // The control: an order by text would change that case.
        let with_text = schema
            .validate_with_engine_text(XmlPart::Content, &unsorted)
            .unwrap();
        let texts = engine_texts(&with_text);
        let mut sorted = texts.clone();
        sorted.sort_unstable();
        assert_ne!(sorted, texts);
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
        assert_eq!(engine_text("a\u{1}b", None), "a b");
        // The replacement and the cut apply to the whole sentence.
        assert_eq!(
            engine_text("a\u{1}b", Some("c\u{2028}d\u{85}e")),
            "a b: c d e"
        );
        let long = "é".repeat(300);
        let text = engine_text(&long, None);
        assert_eq!(text.len(), 511);
        assert!(text.ends_with("..."));
        let text = engine_text("m", Some(&long));
        assert!(text.starts_with("m: é"), "{text}");
        assert_eq!(text.len(), 512);
        assert!(text.ends_with("..."));
        let exact = "x".repeat(ENGINE_TEXT_MAX_BYTES);
        assert_eq!(engine_text(&exact, None), exact);
        let message = "x".repeat(ENGINE_TEXT_MAX_BYTES - 3);
        assert_eq!(engine_text(&message, Some("y")), format!("{message}: y"));
    }

    /// An empty attribute value is the attribute's error: the engine points
    /// at its closing quote, which still belongs to the attribute.
    #[test]
    fn an_empty_attribute_value_is_the_attributes_error() {
        let root = repository_root();
        let content = package_part(
            &root.join("fixtures/corpus/CORPUS-ODT-MIN.odt"),
            "content.xml",
        );
        assert_eq!(content.matches("</office:text>").count(), 1);
        let content = content.replacen(
            "</office:text>",
            r#"<text:p><text:s text:c=""/></text:p></office:text>"#,
            1,
        );
        let schema = SchemaCatalog::load_from_repository_root(&root)
            .unwrap()
            .compile(OdfVersion::V1_4, SchemaRole::Document)
            .unwrap();
        let report = schema
            .validate_with_engine_text(XmlPart::Content, &content)
            .unwrap();
        let found: Vec<_> = report
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.diagnostic.subject.as_deref(),
                    finding.engine_text.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [(
                Some("{urn:oasis:names:tc:opendocument:xmlns:text:1.0}c"),
                Some("attribute value is not valid: text:c")
            )]
        );
    }

    /// The name a missing required attribute's error carries is the
    /// element's, as written.
    #[test]
    fn a_missing_required_attribute_names_the_element() {
        let root = repository_root();
        let content = package_part(
            &root.join("fixtures/corpus/CORPUS-ODT-MIN.odt"),
            "content.xml",
        )
        .replacen(
            "<office:automatic-styles/>",
            r#"<office:automatic-styles><style:style style:name="Named"/></office:automatic-styles>"#,
            1,
        );
        let schema = SchemaCatalog::load_from_repository_root(&root)
            .unwrap()
            .compile(OdfVersion::V1_4, SchemaRole::Document)
            .unwrap();
        let report = schema
            .validate_with_engine_text(XmlPart::Content, &content)
            .unwrap();
        let texts = engine_texts(&report);
        assert_eq!(texts.len(), 1, "{report:?}");
        assert!(texts[0].ends_with(": style:style"), "{}", texts[0]);
    }

    const WITNESS_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/engine-witnesses"
    );

    /// The engine witnesses, at the adapter: what each `content.xml` must
    /// give. `Ok(valid)` is a verdict; `Err(cause)` is an engine limit hit
    /// before any error. Every fixture in the lock is listed here.
    #[test]
    fn engine_witnesses_have_their_verdict_or_limit() {
        let root = Path::new(WITNESS_ROOT);
        let lock: serde_json::Value =
            serde_json::from_str(&fixture(root.join("fixtures-lock.json"))).unwrap();
        let expected: BTreeMap<&str, Result<bool, &str>> = BTreeMap::from([
            ("WITNESS-ANYURI-FRAGMENT-RAW.odt", Ok(true)),
            ("WITNESS-ANYURI-FRAGMENT-PCT.odt", Ok(true)),
            ("WITNESS-ANYURI-MAILTO-MIXED.odt", Ok(true)),
            ("WITNESS-ANYURI-QUERY.odt", Ok(true)),
            ("WITNESS-CELL-ADDRESS-DOLLAR.ods", Ok(true)),
            (
                "WITNESS-LIMIT-PATTERNS.odt",
                Err(crate::ENGINE_LIMIT_PATTERNS),
            ),
            (
                "WITNESS-LIMIT-ATTRIBUTES.odt",
                Err(crate::ENGINE_LIMIT_ATTRIBUTES),
            ),
            (
                "WITNESS-LIMIT-ATTRIBUTE-VALUE.odt",
                Err(crate::ENGINE_LIMIT_ATTRIBUTE_VALUE),
            ),
            ("WITNESS-LIMIT-TEXT.odt", Err(crate::ENGINE_LIMIT_TEXT)),
            ("WITNESS-ERROR-THEN-LIMIT.odt", Ok(false)),
        ]);
        let locked = lock["fixtures"].as_object().unwrap();
        assert_eq!(
            locked.keys().map(String::as_str).collect::<Vec<_>>(),
            expected.keys().copied().collect::<Vec<_>>()
        );
        let schema = SchemaCatalog::load_from_repository_root(repository_root())
            .unwrap()
            .compile(OdfVersion::V1_4, SchemaRole::Document)
            .unwrap();
        for (name, expected) in expected {
            let path = root.join(name);
            assert_eq!(file_sha256(&path), locked[name]["sha256"], "{name}");
            let xml = package_part(&path, "content.xml");
            match (schema.validate(XmlPart::Content, &xml), expected) {
                (Ok(report), Ok(valid)) => {
                    assert_eq!(report.schema_valid, valid, "{name}: {report:?}");
                    // An invalid part has its error, found before the limit.
                    assert_eq!(report.diagnostics.is_empty(), valid, "{name}: {report:?}");
                }
                (Err(error), Err(cause)) => {
                    assert_eq!(error.cause(), Some(cause), "{name}");
                    assert_eq!(
                        error.diagnostic().code,
                        DiagnosticCode::OdfValidatorFailure,
                        "{name}"
                    );
                }
                (outcome, expected) => panic!("{name}: {outcome:?}, expected {expected:?}"),
            }
        }
    }

    /// The fifth limit, nesting depth, is beyond the package reader's own
    /// (256), so its witness is here only: 1,024 levels are a verdict, one
    /// more is the limit.
    #[test]
    fn the_engine_depth_limit_fails_closed_with_its_cause() {
        let schema = document_schema();
        // office:document-content, office:body, office:text and text:p
        // are the first four levels.
        let nested = |depth: usize| {
            let spans = depth - 4;
            text_content(&format!(
                "<text:p>{}x{}</text:p>",
                "<text:span>".repeat(spans),
                "</text:span>".repeat(spans)
            ))
        };
        let at_limit = schema.validate(XmlPart::Content, &nested(1_024)).unwrap();
        assert!(at_limit.schema_valid, "{at_limit:?}");
        let error = schema
            .validate(XmlPart::Content, &nested(1_025))
            .unwrap_err();
        assert_eq!(error.cause(), Some(crate::ENGINE_LIMIT_DEPTH));
        assert_eq!(error.diagnostic().code, DiagnosticCode::OdfValidatorFailure);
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

    /// A schema whose second `grammar` element is nested in the first,
    /// written with a prefix, as the 1.3 and 1.4 schemas are.
    const NESTED_GRAMMAR: &str = r#"<rng:grammar xmlns:rng="http://relaxng.org/ns/structure/1.0">
  <rng:start><rng:ref name="a"/></rng:start>
  <rng:define name="a">
    <rng:element name="a">
      <rng:grammar><rng:start><rng:element name="b"><rng:empty/></rng:element></rng:start></rng:grammar>
    </rng:element>
  </rng:define>
</rng:grammar>"#;

    /// Every element named `grammar` in the RELAX NG namespace, whatever
    /// its prefix, nested ones included.
    fn relax_ng_grammar_count(text: &str) -> usize {
        use quick_xml::events::Event;
        use quick_xml::name::ResolveResult;
        let mut reader = quick_xml::reader::NsReader::from_str(text);
        let mut count = 0;
        loop {
            match reader.read_event().unwrap() {
                Event::Start(element) | Event::Empty(element) => {
                    let (namespace, local) = reader.resolver().resolve_element(element.name());
                    if matches!(namespace, ResolveResult::Bound(namespace)
                        if namespace.as_ref() == b"http://relaxng.org/ns/structure/1.0")
                        && local.as_ref() == b"grammar"
                    {
                        count += 1;
                    }
                }
                Event::Eof => return count,
                _ => {}
            }
        }
    }

    /// The premise of [`OdfSchema`]'s drop: the compiler lists only the
    /// definitions of the outermost grammar, so each pinned schema must
    /// have exactly one.
    #[test]
    fn every_pinned_schema_has_exactly_one_grammar() {
        assert_eq!(relax_ng_grammar_count(NESTED_GRAMMAR), 2);
        let catalog = SchemaCatalog::embedded().unwrap();
        for &version in OdfVersion::ALL {
            for role in [
                SchemaRole::Document,
                SchemaRole::Manifest,
                SchemaRole::MathMl,
            ] {
                let identity = catalog.asset(version, role).unwrap();
                for (path, text) in catalog.schema_files(&identity.local_path).unwrap() {
                    assert_eq!(relax_ng_grammar_count(&text), 1, "{}", path.display());
                }
            }
        }
    }

    /// How many definitions the compiler lists for a schema text. The
    /// compilation is emptied afterwards, so it frees its grammar too.
    fn compiled_definition_count(catalog: &SchemaCatalog, name: &Path) -> usize {
        let files = VerifiedText(catalog.schema_files(name).unwrap());
        let compiled = Compiler::new(files, Syntax::Xml).compile(name).unwrap();
        for definition in &compiled.definitions {
            let rule = definition.pat_ref.borrow_mut().take();
            drop(rule);
        }
        compiled.definitions.len()
    }

    /// The engine never frees a recursive grammar; dropping the schema
    /// does, for every pinned `(version, role)`.
    #[test]
    fn a_dropped_schema_frees_its_whole_grammar() {
        let catalog = SchemaCatalog::embedded().unwrap();
        let mut outliving = Vec::new();
        for &version in OdfVersion::ALL {
            for role in [
                SchemaRole::Document,
                SchemaRole::Manifest,
                SchemaRole::MathMl,
            ] {
                let schema = catalog.compile(version, role).unwrap();
                let asset_id = schema.identity().asset_id.clone();
                // The schema keeps every definition the compiler lists: count
                // them in a compilation of the same text of its own.
                assert_eq!(
                    schema.definitions.len(),
                    compiled_definition_count(&catalog, &schema.identity().local_path),
                    "{asset_id}"
                );
                // ... and each of them once: no two are the same allocation
                // (`Rc::ptr_eq`), so the count is one of distinct definitions.
                let distinct = schema
                    .definitions
                    .iter()
                    .map(Rc::as_ptr)
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(distinct.len(), schema.definitions.len(), "{asset_id}");
                let definitions: Vec<_> = schema.definitions.iter().map(Rc::downgrade).collect();
                // An empty list would make the check below hold trivially.
                assert!(!definitions.is_empty(), "{asset_id}");
                drop(schema);
                let alive = definitions
                    .iter()
                    .filter(|definition| definition.upgrade().is_some())
                    .count();
                if alive > 0 {
                    outliving.push(format!("{asset_id}: {alive} of {}", definitions.len()));
                }
            }
        }
        assert!(
            outliving.is_empty(),
            "definitions outlive the schema: {outliving:?}"
        );
    }

    /// A start tag that lacks a required attribute is the element's error.
    /// The engine reports it at the end of the tag, past the last
    /// attribute, which must not take the error.
    #[test]
    fn a_missing_required_attribute_is_the_elements_error() {
        let root = repository_root();
        let content = package_part(
            &root.join("fixtures/corpus/CORPUS-ODT-MIN.odt"),
            "content.xml",
        );
        let content = content.replacen(
            "<office:automatic-styles/>",
            r#"<office:automatic-styles><style:style style:name="Named"/></office:automatic-styles>"#,
            1,
        );
        assert!(content.contains(r#"<style:style style:name="Named"/>"#));
        let schema = SchemaCatalog::load_from_repository_root(&root)
            .unwrap()
            .compile(OdfVersion::V1_4, SchemaRole::Document)
            .unwrap();
        let report = schema.validate(XmlPart::Content, &content).unwrap();
        let found: Vec<_> = report
            .diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.subject.as_deref(),
                    diagnostic.line,
                    diagnostic.column,
                )
            })
            .collect();
        assert_eq!(
            found,
            [(
                Some("{urn:oasis:names:tc:opendocument:xmlns:style:1.0}style"),
                Some(2),
                Some(2507)
            )]
        );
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
                &[(3, 3)][..],
            ),
            (
                "UNEXPECTED-ATTRIBUTE-UNIQUE",
                "attribute-root.rng",
                "unexpected-attribute-unique.xml",
                &[(2, 3)][..],
            ),
            (
                "UNEXPECTED-TEXT-UNIQUE",
                "empty-root.rng",
                "unexpected-text-unique.xml",
                &[(2, 3)][..],
            ),
            (
                "INCOMPLETE-CONTENT-UNIQUE",
                "required-child.rng",
                "incomplete-content-unique.xml",
                &[(2, 1)][..],
            ),
            (
                "UNEXPECTED-ELEMENT-AMBIGUOUS",
                "empty-root.rng",
                "unexpected-element-ambiguous.xml",
                &[(2, 3), (3, 3)][..],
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
            assert_eq!(
                observed,
                expected.iter().copied().map(Some).collect::<Vec<_>>(),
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
                "expected": expected
                    .iter()
                    .map(|(line, column)| json!({"line": line, "column": column}))
                    .collect::<Vec<_>>(),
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
