use crate::diagnostic::PackageError;
use crate::inspect_package;
use crate::limits::{ExecutionControl, ResourceLimits};
use crate::validation_diagnostic::{
    FilteredForeign, PackageValidationReport, ValidatedPart, ValidationCategory, ValidationCode,
    ValidationDiagnostic, ValidationProfile, ValidationResponse, ValidationSeverity,
    sort_diagnostics,
};
use crate::xml::preflight_xml_with_limits;
use odf_relaxng::{
    DiagnosticCategory as AdapterCategory, DiagnosticCode as AdapterCode, OdfVersion,
    SCHEMA_LOCK_REVISION, SchemaCatalog, ValidationDiagnostic as AdapterDiagnostic, XmlPart,
};
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::NsReader;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use zip::ZipArchive;

const OFFICE_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const MANIFEST_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
const XLINK_NS: &[u8] = b"http://www.w3.org/1999/xlink";
const ANIM_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:animation:1.0";
const CHART_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:chart:1.0";
const DB_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:database:1.0";
const DRAW_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:drawing:1.0";
const FORM_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:form:1.0";
const META_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:meta:1.0";
const PRESENTATION_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:presentation:1.0";
const SCRIPT_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:script:1.0";
const STYLE_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:style:1.0";
const SVG_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0";
const TABLE_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:table:1.0";
const TEXT_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:text:1.0";
/// **`STANDARD_PARTS` backs five independent domains, and there's no reason
/// they should stay equal forever.**
///
/// This constant is the easiest thing in this file to change by mistake:
/// growing it relaxes **several** domains at once, and for three of them
/// that relaxation doesn't even make sense for non-standard entries. A naive
/// relaxation was measured to make `manifest.rdf` wrongly emit
/// `ODF_VERSION_UNSUPPORTED` (an error) on the version-declaration side —
/// a large share of the fixture corpus contains that file, and doing so
/// would flip many currently-`valid` documents to invalid and add a
/// spurious error diagnostic to documents that were already invalid.
///
/// The `PARTS_FOR_*` constants below are **named aliases for the same
/// list**. The point of splitting them out is to make "which domain gets
/// relaxed" a decision that can only be made one at a time, instead of one
/// constant edit silently moving all six.
///
/// | Domain | Alias | Current value |
/// | --- | --- | --- |
/// | part reading | [`PARTS_FOR_READING`] | the five standard parts |
/// | well-formedness diagnostics | [`PARTS_FOR_WELL_FORMEDNESS`] | same |
/// | `office:version` declaration | [`PARTS_FOR_VERSION_DECLARATION`] | same |
/// | schema validation | [`PARTS_FOR_SCHEMA_VALIDATION`] | same |
/// | verdict-budget accounting (consumed in `package_update.rs`) | [`PARTS_FOR_VERDICT_BUDGET`] | same |
///
/// **The `xlink` reference scan (domain 4) has already been relaxed and
/// removed from this table** — its source domain is now decided by
/// `reference_scan_entries()` instead of this constant. The five domains that
/// remain unrelaxed are pinned equal to each other by
/// `unrelaxed_scan_domains_match_standard_parts`.
pub(crate) const STANDARD_PARTS: [(XmlPart, &str); 5] = [
    (XmlPart::Content, "content.xml"),
    (XmlPart::Styles, "styles.xml"),
    (XmlPart::Manifest, "META-INF/manifest.xml"),
    (XmlPart::Meta, "meta.xml"),
    (XmlPart::Settings, "settings.xml"),
];

/// Whether a given part falls within a specified domain.
///
/// All five domains currently have the same value, so this returns `true` for
/// any of them today. It exists as a **type-level reminder**: every call
/// site must name which domain it's using, rather than sharing one constant.
fn in_domain(domain: [(XmlPart, &str); 5], part: XmlPart) -> bool {
    domain.iter().any(|(candidate, _)| *candidate == part)
}

/// Domain 1: which entries' bytes get read into `part_bytes`.
pub(crate) const PARTS_FOR_READING: [(XmlPart, &str); 5] = STANDARD_PARTS;

/// Domain 2: which parts get well-formedness diagnostics (`ODF_XML_MALFORMED`).
pub(crate) const PARTS_FOR_WELL_FORMEDNESS: [(XmlPart, &str); 5] = STANDARD_PARTS;

/// Domain 3: which parts get read for an `office:version` declaration. A
/// part that's absent produces no declaration and no diagnostic; an
/// unaccepted declared value still emits `ODF_VERSION_UNSUPPORTED`, and
/// multiple conflicting values still emit `ODF_VERSION_CONFLICT`.
///
/// **This domain is still not relaxed**: non-standard entries such as
/// `manifest.rdf`, `Thumbnails/*`, and `Configurations2/**` have no
/// `office:version`, so relaxing this would make every one of them emit
/// `ODF_VERSION_UNSUPPORTED`. A part being absent no longer emits a
/// diagnostic, but relaxing the domain itself is a separate decision.
pub(crate) const PARTS_FOR_VERSION_DECLARATION: [(XmlPart, &str); 5] = STANDARD_PARTS;

// Domain 4 (the `xlink:href` scan) **has already been relaxed**, so there is
// no constant alias for it here: its source domain is now "every ZIP entry
// in the package whose content is well-formed XML", decided by
// `reference_scan_entries()`.

/// Domain 5: which parts get RelaxNG schema validation.
pub(crate) const PARTS_FOR_SCHEMA_VALIDATION: [(XmlPart, &str); 5] = STANDARD_PARTS;

/// Domain 6 (outside this module): which entries' uncompressed bytes count
/// toward the verdict-budget measurement.
///
/// Relaxing any validation domain would inflate this measurement, and its
/// threshold was calibrated against the definition **as it stood at the
/// time** — the two must be re-evaluated together.
#[doc(hidden)]
pub const PARTS_FOR_VERDICT_BUDGET: [(XmlPart, &str); 5] = STANDARD_PARTS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum XlinkActuate {
    OnLoad,
    OnRequest,
    Undeclared,
}

/// A single element-level classification table, derived from the three
/// pinned document schemas.
///
/// The premise that all three versions agree row for row is re-derived by a
/// test and pinned by bidirectional set equality; at runtime, the schema
/// itself is never parsed.
const XLINK_ELEMENT_CLASSIFICATIONS: &[(&[u8], &[u8], XlinkActuate)] = &[
    (DRAW_NS, b"applet", XlinkActuate::OnLoad),
    (DRAW_NS, b"fill-image", XlinkActuate::OnLoad),
    (DRAW_NS, b"floating-frame", XlinkActuate::OnLoad),
    (DRAW_NS, b"image", XlinkActuate::OnLoad),
    (DRAW_NS, b"object", XlinkActuate::OnLoad),
    (DRAW_NS, b"object-ole", XlinkActuate::OnLoad),
    (DRAW_NS, b"plugin", XlinkActuate::OnLoad),
    (META_NS, b"auto-reload", XlinkActuate::OnLoad),
    (STYLE_NS, b"background-image", XlinkActuate::OnLoad),
    (TEXT_NS, b"list-level-style-image", XlinkActuate::OnLoad),
    (DB_NS, b"component", XlinkActuate::OnRequest),
    (DB_NS, b"connection-resource", XlinkActuate::OnRequest),
    (DRAW_NS, b"a", XlinkActuate::OnRequest),
    (FORM_NS, b"form", XlinkActuate::OnRequest),
    (META_NS, b"template", XlinkActuate::OnRequest),
    (PRESENTATION_NS, b"event-listener", XlinkActuate::OnRequest),
    (PRESENTATION_NS, b"sound", XlinkActuate::OnRequest),
    (SCRIPT_NS, b"event-listener", XlinkActuate::OnRequest),
    (SVG_NS, b"definition-src", XlinkActuate::OnRequest),
    (SVG_NS, b"font-face-uri", XlinkActuate::OnRequest),
    (TABLE_NS, b"cell-range-source", XlinkActuate::OnRequest),
    (TABLE_NS, b"table-source", XlinkActuate::OnRequest),
    (TEXT_NS, b"a", XlinkActuate::OnRequest),
    (ANIM_NS, b"audio", XlinkActuate::Undeclared),
    (CHART_NS, b"chart", XlinkActuate::Undeclared),
    (CHART_NS, b"symbol-image", XlinkActuate::Undeclared),
    (DB_NS, b"file-based-database", XlinkActuate::Undeclared),
    (DRAW_NS, b"area-circle", XlinkActuate::Undeclared),
    (DRAW_NS, b"area-polygon", XlinkActuate::Undeclared),
    (DRAW_NS, b"area-rectangle", XlinkActuate::Undeclared),
    (FORM_NS, b"button", XlinkActuate::Undeclared),
    (FORM_NS, b"connection-resource", XlinkActuate::Undeclared),
    (FORM_NS, b"image", XlinkActuate::Undeclared),
    (
        TEXT_NS,
        b"alphabetical-index-auto-mark-file",
        XlinkActuate::Undeclared,
    ),
    (TEXT_NS, b"script", XlinkActuate::Undeclared),
    (TEXT_NS, b"section-source", XlinkActuate::Undeclared),
];

/// `cause` vocabulary. A bare token.
const PATH_INVALID_CAUSE: &str = "ODF_REFERENCE_PATH_INVALID";
/// The package contains neither `content.xml` nor `styles.xml`.
const DOCUMENT_PARTS_ABSENT_CAUSE: &str = "ODF_DOCUMENT_PARTS_ABSENT";
/// An explicit reference points at an entry that doesn't exist in the package.
const PACKAGE_REFERENCE_MISSING_CAUSE: &str = "ODF_PACKAGE_REFERENCE_MISSING";
/// The target is determined by the document's own location — it **must break** if the document is moved on its own.
const RELATIVE_EXTERNAL_CAUSE: &str = "ODF_REFERENCE_RELATIVE_EXTERNAL";
/// The target has nothing to do with the document's location (including `file:///…`, so this doesn't mean "needs the network").
const ABSOLUTE_EXTERNAL_CAUSE: &str = "ODF_REFERENCE_ABSOLUTE_EXTERNAL";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageReferenceError {
    EscapesRoot,
    AbsolutePath,
    InvalidCharacter,
    ColonInComponent,
    /// An IRI segment's percent-encoding sequence is invalid, or decodes to
    /// a delimiter, NUL, or non-UTF-8 bytes.
    ///
    /// **This does not mint a new public code** — it falls under
    /// `ODF_REFERENCE_PATH_INVALID`, same as `InvalidCharacter`. A bare `%`
    /// doesn't match `pct-encoded = "%" HEXDIG HEXDIG`, so it isn't a valid
    /// IRI; RFC 3987 §3.1 explicitly says `%` **MUST NOT** be lenient
    /// pre-processed (contrast: whitespace **MAY** be).
    PercentEncodingInvalid,
}

/// The three "zero diagnostic" cases on the `Ok` side are **normatively
/// different**, and are named individually rather than merged.
///
/// Merging all three into a single `Ok(None)` would make "which rule made
/// this zero-diagnostic" impossible to audit; in particular, `SelfDirectory`
/// on a **non-root part** would then be indistinguishable from a genuinely
/// missing target and get misclassified as dangling.
///
/// **Classification is defined by the resolved result, not by the literal
/// input string**: `.` written on the root part resolves to an empty buffer,
/// i.e. the package root, so it's classified as `PackageRoot`, not `SelfDirectory`.
#[derive(Debug, PartialEq, Eq)]
enum PackageReferenceTarget {
    /// A path-empty relative reference is a same-document reference (RFC
    /// 3986 §4.4). The target is the document containing the reference
    /// itself, whose existence is guaranteed by construction.
    SameDocument,
    /// An empty buffer denotes the package root.
    PackageRoot,
    /// The resolved result equals the directory that contains the part with
    /// the reference. That directory necessarily exists (the part is inside
    /// it), so the archive isn't consulted.
    SelfDirectory,
    /// A file or directory name within the package.
    Target(String),
}

pub use odf_relaxng::OdfVersion as ValidationOdfVersion;

/// The routing part order: the first of `meta.xml`, `settings.xml`,
/// `content.xml` that exists. `styles.xml` is not in this order; its
/// presence or absence has no effect on routing.
const VERSION_ROUTING_PARTS: [(XmlPart, &str); 3] = [
    (XmlPart::Meta, "meta.xml"),
    (XmlPart::Settings, "settings.xml"),
    (XmlPart::Content, "content.xml"),
];

/// The routed value when none of the three parts exist, the chosen part has
/// no matching element, that element has no `office:version` attribute, or
/// parsing fails before the first matching element completes.
const VERSION_ROUTING_DEFAULT: OdfVersion = OdfVersion::V1_1;

/// The local names matched (case-insensitively) when looking for the
/// office-document root element.
const OFFICE_DOCUMENT_LOCAL_NAMES: [&[u8]; 4] = [
    b"document-meta",
    b"document-settings",
    b"document-content",
    b"document-styles",
];

/// The result of routing a package to a version.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RoutedVersion {
    Version(OdfVersion),
    /// The chosen part's declared value is not literally equal to any
    /// accepted version (this includes an empty string, one with leading or
    /// trailing whitespace, `1.0`, and `1.5`). This does **not** fall back
    /// to `1.1` for an unrecognized value.
    Unsupported {
        part: XmlPart,
    },
}

/// Apply the routing rules to a package view queryable by [`XmlPart`].
///
/// `part_bytes` returns `None` for a part that doesn't exist. The chosen
/// part's bytes are handed straight to [`first_office_document_version`],
/// which itself handles the edge case where parsing fails before the first
/// matching element completes (treated as no declaration, hence 1.1) versus
/// failing afterward (the declaration already found still counts).
fn route_version<'a>(part_bytes: impl Fn(XmlPart) -> Option<&'a [u8]>) -> RoutedVersion {
    let routed = VERSION_ROUTING_PARTS
        .iter()
        .find_map(|(part, _)| part_bytes(*part).map(|bytes| (*part, bytes)));
    let Some((part, bytes)) = routed else {
        return RoutedVersion::Version(VERSION_ROUTING_DEFAULT);
    };
    match first_office_document_version(bytes) {
        None => RoutedVersion::Version(VERSION_ROUTING_DEFAULT),
        Some(value) => match parse_version(&value) {
            Some(version) => RoutedVersion::Version(version),
            None => RoutedVersion::Unsupported { part },
        },
    }
}

/// Apply the version-detection rule to a part's bytes: find the **first**
/// start element, at any depth, in the office namespace whose local name
/// (compared ASCII case-insensitively) is one of `document-meta`,
/// `document-settings`, `document-content`, `document-styles`; take its
/// `office:version` attribute and stop.
///
/// Returns `None` if that element doesn't exist, has no such attribute, or
/// parsing fails before it completes (treated as no declaration, hence
/// 1.1). Returns `Some(value)` with the literal value (after XML attribute
/// value normalization, not trimmed) — this has not yet been checked against
/// the accepted set. Malformed content **after** the first matching element
/// does **not** change a declaration already found.
#[doc(hidden)]
pub fn first_office_document_version(bytes: &[u8]) -> Option<String> {
    let mut reader = NsReader::from_reader(bytes);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    loop {
        let (namespace, event) = reader.read_resolved_event_into(&mut buffer).ok()?;
        let outcome = match event {
            Event::Eof => return None,
            Event::Start(start) | Event::Empty(start) => {
                let in_office = matches!(namespace, ResolveResult::Bound(Namespace(value)) if value == OFFICE_NS);
                let local = start.local_name();
                let is_document = OFFICE_DOCUMENT_LOCAL_NAMES
                    .iter()
                    .any(|name| local.as_ref().eq_ignore_ascii_case(name));
                if in_office && is_document {
                    Some(version_attribute(&reader, &start, OFFICE_NS))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(found) = outcome {
            return found;
        }
        buffer.clear();
    }
}

/// `META-INF/manifest.xml`'s declaration: the root element's `manifest:version`.
fn manifest_root_version(bytes: &[u8]) -> Option<String> {
    let mut reader = NsReader::from_reader(bytes);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    loop {
        let (_, event) = reader.read_resolved_event_into(&mut buffer).ok()?;
        match event {
            Event::Start(start) | Event::Empty(start) => {
                return version_attribute(&reader, &start, MANIFEST_NS);
            }
            Event::Eof => return None,
            _ => buffer.clear(),
        }
    }
}

/// Find a `{namespace}version` attribute on a start element; a parsing failure on the attribute is treated as `None`.
fn version_attribute(
    reader: &NsReader<&[u8]>,
    start: &quick_xml::events::BytesStart<'_>,
    namespace: &[u8],
) -> Option<String> {
    for attribute in start.attributes() {
        let attribute = attribute.ok()?;
        let (resolved, local) = reader.resolver().resolve_attribute(attribute.key);
        if matches!(resolved, ResolveResult::Bound(Namespace(value)) if value == namespace)
            && local.as_ref() == b"version"
        {
            return attribute
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|value| value.into_owned());
        }
    }
    None
}

/// For domain 3: a part's version declaration (the manifest uses the root
/// element's `manifest:version`; everything else uses the office-document rule).
fn part_version_declaration(bytes: &[u8], part: XmlPart) -> Option<String> {
    if part == XmlPart::Manifest {
        manifest_root_version(bytes)
    } else {
        first_office_document_version(bytes)
    }
}

/// Which preflight failure codes are **well-formedness** failures — this
/// category is handed to [`first_office_document_version`]'s own boundary
/// decision; everything else (DTDs, non-UTF-8, external references,
/// depth/attribute limits, resource limits) is rejected as before.
fn is_well_formedness_code(code: &str) -> bool {
    matches!(code, "XML_MALFORMED" | "XML_ILLEGAL_QNAME")
}

/// Take the first of `meta.xml`, `settings.xml`, `content.xml` that exists,
/// and read its `office:version` using the office-document rule. Absence, no
/// matching element, or malformed content before the version is found all
/// default to `1.1`; an unaccepted value returns `ODF_VERSION_UNSUPPORTED`.
/// Used by `inspect`/`project`/`repair`.
///
/// Declarations outside the chosen part play no role in routing; a
/// cross-part version conflict can only be judged by [`validate_package`],
/// so this function must not be treated as a complete version gate. A
/// well-formedness failure in the chosen part is not reported here (that's
/// `validate`'s job); rejections for DTDs, non-UTF-8, and resource limits
/// still apply as before.
pub fn detect_content_odf_version<R: Read + Seek>(
    reader: &mut R,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<String, PackageError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let archive =
        ZipArchive::new(&mut *reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    let names = archive
        .file_names()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    drop(archive);

    let Some((part, name)) = VERSION_ROUTING_PARTS
        .iter()
        .find(|(_, name)| names.contains(*name))
    else {
        return Ok(VERSION_ROUTING_DEFAULT.as_str().to_owned());
    };
    let bytes = read_entry(reader, name, limits, control)?;
    match preflight_xml_with_limits(&bytes, control, limits) {
        Ok(_) => {}
        Err(error) if is_well_formedness_code(&error.diagnostic().code) => {}
        Err(error) => return Err(error),
    }
    match route_version(|candidate| (candidate == *part).then_some(bytes.as_slice())) {
        RoutedVersion::Version(version) => Ok(version.as_str().to_owned()),
        RoutedVersion::Unsupported { .. } => Err(PackageError::code("ODF_VERSION_UNSUPPORTED")),
    }
}

/// Run read-only validation on an ODF source already opened by a trusted workspace.
///
/// `repository_root` is a host setting, not a request field; the schema can still only be resolved from the fixed lock file.
pub fn validate_package<R: Read + Seek>(
    reader: &mut R,
    repository_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<OdfVersion>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> ValidationResponse {
    let inspection = match inspect_package(reader, limits, control) {
        Ok(report) => report,
        Err(error) => return inspection_failure(reader, error, profile, limits, control),
    };

    let archive_names = inspection
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect::<BTreeSet<_>>();
    let manifest_types = inspection
        .manifest
        .file_entries
        .iter()
        .map(|entry| (entry.full_path.clone(), entry.media_type.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut diagnostics = Vec::new();

    check_required_parts(&archive_names, &manifest_types, &mut diagnostics);
    if let Err(error) =
        check_image_media_types(reader, &manifest_types, limits, control, &mut diagnostics)
    {
        return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
    }

    // Domain 1 (`PARTS_FOR_READING`): only an entry that gets read here can enter any of the four domains that follow.
    let mut part_bytes = BTreeMap::new();
    for (part, name) in PARTS_FOR_READING {
        if !archive_names.contains(name) {
            continue;
        }
        match read_entry(reader, name, limits, control) {
            Ok(bytes) => {
                part_bytes.insert(part, bytes);
            }
            Err(error) => {
                return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
            }
        }
    }

    let mut well_formed = BTreeSet::new();
    let mut declared_versions = Vec::new();
    for (part, bytes) in &part_bytes {
        // Domain 2 (`PARTS_FOR_WELL_FORMEDNESS`). Domain 1 already filtered,
        // so this check is currently always true; it's written out so that
        // "relax the reading domain but **not** the diagnostics domain" is
        // an expressible, separate step.
        if !in_domain(PARTS_FOR_WELL_FORMEDNESS, *part) {
            continue;
        }
        match preflight_xml_with_limits(bytes, control, limits) {
            Ok(_) => {
                well_formed.insert(*part);
                match std::str::from_utf8(bytes) {
                    Ok(_) => {
                        // Domain 3 (`PARTS_FOR_VERSION_DECLARATION`): a part
                        // that's absent produces no declaration and no
                        // diagnostic; well-formedness was already decided by
                        // the preflight check above, so this only collects
                        // the declaration.
                        if !in_domain(PARTS_FOR_VERSION_DECLARATION, *part) {
                            continue;
                        }
                        if let Some(version) = part_version_declaration(bytes, *part) {
                            declared_versions.push((part.as_str().to_owned(), version));
                        }
                    }
                    Err(_) => diagnostics.push(ValidationDiagnostic::new(
                        ValidationCode::OdfXmlMalformed,
                        ValidationCategory::Xml,
                        Some(part.as_str()),
                    )),
                }
            }
            Err(error) => {
                let diagnostic = package_error_diagnostic(error);
                if is_tool_failure_code(diagnostic.code) {
                    return ValidationResponse::tool_failure(vec![diagnostic]);
                }
                diagnostics.push(diagnostic_with_part(diagnostic, part.as_str()));
            }
        }
    }

    // The schema version to use is the routed value, not the intersection
    // of the declared set. Domain 1 already read every existing standard
    // part into `part_bytes`, so "exists" and "queryable" are synonymous
    // here.
    let routed_version = route_version(|part| part_bytes.get(&part).map(Vec::as_slice));
    let selected_version = select_version(
        &declared_versions,
        routed_version,
        expected_version,
        &mut diagnostics,
    );
    // Domain 4: the source domain is "every ZIP entry in the package whose
    // content is well-formed XML" — **not** the five standard parts. A
    // dangling `onLoad` reference inside a sub-document (such as `Object
    // 1/content.xml`) would otherwise go unscanned and the whole document
    // would wrongly be judged `valid` — that's not a missing warning, that's
    // a flipped verdict.
    //
    // **Domains 1-3 and 5 are unaffected by this relaxation**: they still
    // only look at `part_bytes` (the five standard parts). This decoupling
    // is deliberate — letting `manifest.rdf` into domain 3 would make it
    // emit `ODF_VERSION_UNSUPPORTED`, which was measured to flip a large
    // share of currently-valid documents.
    match reference_scan_entries(reader, &inspection, &part_bytes, limits, control) {
        Ok(entries) => {
            for (name, bytes) in &entries {
                if let Ok(xml) = std::str::from_utf8(bytes) {
                    check_xlink_references(xml, name, &archive_names, &mut diagnostics);
                }
            }
        }
        Err(error) => {
            return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
        }
    }

    let mut validated_parts = Vec::new();
    let mut schema_valid = true;
    // Stays at its zero value outside the extended profile, but is always present.
    let mut filtered_foreign = FilteredForeign::default();
    let mut rewritten_parts = BTreeSet::<&str>::new();
    if let Some(version) = selected_version {
        let catalog =
            match adapter_action(|| SchemaCatalog::load_from_repository_root(repository_root)) {
                Ok(catalog) => catalog,
                Err(diagnostic) => return ValidationResponse::tool_failure(vec![diagnostic]),
            };
        let document_schema =
            match adapter_action(|| catalog.compile(version, odf_relaxng::SchemaRole::Document)) {
                Ok(schema) => schema,
                Err(diagnostic) => return ValidationResponse::tool_failure(vec![diagnostic]),
            };
        let manifest_schema =
            match adapter_action(|| catalog.compile(version, odf_relaxng::SchemaRole::Manifest)) {
                Ok(schema) => schema,
                Err(diagnostic) => return ValidationResponse::tool_failure(vec![diagnostic]),
            };
        // Domain 5 (`PARTS_FOR_SCHEMA_VALIDATION`).
        for (part, _) in PARTS_FOR_SCHEMA_VALIDATION {
            let Some(bytes) = part_bytes.get(&part) else {
                continue;
            };
            if !well_formed.contains(&part) {
                schema_valid = false;
                continue;
            }
            let Ok(xml) = std::str::from_utf8(bytes) else {
                schema_valid = false;
                continue;
            };
            let schema = if part == XmlPart::Manifest {
                &manifest_schema
            } else {
                &document_schema
            };
            if let Err(error) = control.check() {
                return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
            }
            // **Filter, then validate** — and only under the extended
            // profile. `META-INF/manifest.xml` is exempt: it's validated
            // against the manifest schema, whose vocabulary isn't the
            // document vocabulary.
            let filtered;
            let xml = if profile.filters_foreign_content() && part != XmlPart::Manifest {
                match crate::foreign_content::filter_foreign_content(xml, control) {
                    Ok(outcome) => {
                        filtered_foreign.merge(outcome.counts);
                        match outcome.xml {
                            // If nothing was filtered, keep using the
                            // original string so a serialize round-trip
                            // never becomes a source of verdict differences.
                            None => xml,
                            Some(text) => {
                                rewritten_parts.insert(part.as_str());
                                filtered = text;
                                filtered.as_str()
                            }
                        }
                    }
                    Err(error) => {
                        return ValidationResponse::tool_failure(vec![package_error_diagnostic(
                            error,
                        )]);
                    }
                }
            } else {
                xml
            };
            match adapter_action(|| schema.validate(part, xml)) {
                Ok(report) => {
                    if let Err(error) = control.check() {
                        return ValidationResponse::tool_failure(vec![package_error_diagnostic(
                            error,
                        )]);
                    }
                    schema_valid &= report.schema_valid;
                    diagnostics.extend(report.diagnostics.into_iter().map(adapter_diagnostic));
                    validated_parts.push(ValidatedPart {
                        part: report.part,
                        schema_asset_id: report.schema_asset_id,
                        schema_valid: report.schema_valid,
                    });
                }
                Err(diagnostic) => return ValidationResponse::tool_failure(vec![diagnostic]),
            }
        }
    } else {
        schema_valid = false;
    }

    validated_parts.sort_by(|left, right| left.part.cmp(&right.part));
    sort_diagnostics(&mut diagnostics);
    // A position in text the filter rewrote is not one in the part the
    // caller has, so a schema diagnostic there gets none. Cleared after
    // sorting, so the diagnostics keep the order of the text the engine read.
    for diagnostic in &mut diagnostics {
        if diagnostic.code == ValidationCode::OdfSchemaInvalid
            && diagnostic
                .part
                .as_deref()
                .is_some_and(|part| rewritten_parts.contains(part))
        {
            diagnostic.line = None;
            diagnostic.column = None;
        }
    }
    let has_error = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == ValidationSeverity::Error);
    ValidationResponse::completed(PackageValidationReport {
        profile,
        valid: schema_valid && !has_error,
        schema_valid,
        odf_version: selected_version
            .map(OdfVersion::as_str)
            .unwrap_or("")
            .to_owned(),
        package_media_type: inspection.package_media_type,
        source_sha256: inspection.source_sha256,
        schema_lock_revision: SCHEMA_LOCK_REVISION.to_owned(),
        validated_parts,
        filtered_foreign,
        diagnostics,
    })
}

fn inspection_failure<R: Read + Seek>(
    reader: &mut R,
    error: PackageError,
    profile: ValidationProfile,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> ValidationResponse {
    let diagnostic = package_error_diagnostic(error);
    if is_tool_failure_code(diagnostic.code) {
        return ValidationResponse::tool_failure(vec![diagnostic]);
    }
    let source_sha256 = match hash_source(reader, limits, control) {
        Ok(value) => value,
        Err(error) => {
            return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
        }
    };
    ValidationResponse::completed(PackageValidationReport {
        profile,
        valid: false,
        schema_valid: false,
        odf_version: String::new(),
        package_media_type: String::new(),
        source_sha256,
        schema_lock_revision: SCHEMA_LOCK_REVISION.to_owned(),
        validated_parts: Vec::new(),
        filtered_foreign: FilteredForeign::default(),
        diagnostics: vec![diagnostic],
    })
}

/// The declaration-side diagnostics stay as before (an unaccepted value
/// emits `ODF_VERSION_UNSUPPORTED`, multiple accepted values emit
/// `ODF_VERSION_CONFLICT`, and disagreeing with `expected` emits
/// `ODF_VERSION_CONFLICT`); emitting any of them means no schema is selected
/// (`None`). Otherwise the **routed value** is selected, not the sole value
/// of the declared set.
fn select_version(
    declarations: &[(String, String)],
    routed: RoutedVersion,
    expected: Option<OdfVersion>,
    diagnostics: &mut Vec<ValidationDiagnostic>,
) -> Option<OdfVersion> {
    let mut supported = BTreeSet::new();
    let mut unsupported = false;
    for (part, value) in declarations {
        match parse_version(value) {
            Some(version) => {
                supported.insert(version);
            }
            None => {
                unsupported = true;
                diagnostics.push(ValidationDiagnostic::new(
                    ValidationCode::OdfVersionUnsupported,
                    ValidationCategory::Version,
                    Some(part),
                ));
            }
        }
    }
    let selected = match routed {
        RoutedVersion::Version(version) => version,
        RoutedVersion::Unsupported { part } => {
            // The chosen part isn't well-formed (domain 2 already reported
            // that), but its declaration was still found at the first
            // matching element and isn't accepted: the declaration loop
            // above never saw it, so it's emitted here instead. When the
            // part is well-formed, the declaration loop already emitted it.
            if !declarations.iter().any(|(name, _)| name == part.as_str()) {
                diagnostics.push(ValidationDiagnostic::new(
                    ValidationCode::OdfVersionUnsupported,
                    ValidationCategory::Version,
                    Some(part.as_str()),
                ));
            }
            return None;
        }
    };
    if unsupported {
        return None;
    }
    if supported.len() > 1 {
        diagnostics.push(ValidationDiagnostic::new(
            ValidationCode::OdfVersionConflict,
            ValidationCategory::Version,
            None::<String>,
        ));
        return None;
    }
    if expected.is_some_and(|value| value != selected) {
        diagnostics.push(ValidationDiagnostic::new(
            ValidationCode::OdfVersionConflict,
            ValidationCategory::Version,
            None::<String>,
        ));
        None
    } else {
        Some(selected)
    }
}

/// The accepted set is [`OdfVersion::ALL`] (the single source of truth); comparison is literal and not trimmed.
fn parse_version(value: &str) -> Option<OdfVersion> {
    OdfVersion::ALL
        .iter()
        .copied()
        .find(|version| version.as_str() == value)
}

fn check_required_parts(
    archive_names: &BTreeSet<String>,
    manifest_types: &BTreeMap<String, String>,
    diagnostics: &mut Vec<ValidationDiagnostic>,
) {
    if !archive_names.contains("content.xml") && !archive_names.contains("styles.xml") {
        diagnostics.push(
            ValidationDiagnostic::new(
                ValidationCode::OdfPackageInvalid,
                ValidationCategory::Package,
                None::<String>,
            )
            .cause(Some(DOCUMENT_PARTS_ABSENT_CAUSE)),
        );
    }
    for part in ["content.xml", "styles.xml"] {
        if !archive_names.contains(part) {
            continue;
        }
        if manifest_types.get(part).map(String::as_str) != Some("text/xml") {
            diagnostics.push(
                ValidationDiagnostic::new(
                    ValidationCode::OdfPackageInvalid,
                    ValidationCategory::Package,
                    Some(part),
                )
                .cause(Some("ODF_XML_STREAM_MEDIA_TYPE_INVALID")),
            );
        }
    }
}

/// The source domain for domain 4 (the `xlink:href` scan).
///
/// **"Every ZIP entry in the package whose content is well-formed XML."**
///
/// **Based on content sniffing, not the file extension**: the extension
/// isn't an ODF-specified concept, and `manifest.rdf` — a "not `.xml`, but is
/// XML" entry — genuinely exists in real documents (observed in a large
/// share of the fixture corpus, and in freshly-saved LibreOffice documents).
///
/// **The real boundary of this domain is narrower than "well-formed XML";
/// five exclusions are explicitly named.** The actual criterion is "passes a
/// 64-byte head sniff **and** is accepted by
/// `preflight_xml_with_limits()`" — and the latter separately rejects (1)
/// non-UTF-8 bytes or declaration (`XML_ENCODING_UNSUPPORTED`), (2) a
/// DOCTYPE (`XML_DTD_FORBIDDEN`), (3) depth > 256, (4) more than 1024
/// attributes on one element, (5) a name longer than 1024 bytes. The sniff
/// also requires `<` to appear within the **first 64 bytes** (after any
/// UTF-8 BOM). Each of these five categories (plus overly long leading
/// whitespace) is a case that could, in principle, be well-formed XML that
/// this scan still misses — verified directly: seeding each category with a
/// dangling `onLoad` reference, this implementation reports `valid: true`
/// with zero diagnostics every time. These are **named fail-open
/// boundaries**, in the same sense as elsewhere in this file.
///
/// **A non-well-formed, non-standard entry: skipped, no diagnostic.** This
/// is a **named fail-open boundary**. Emitting `ODF_XML_MALFORMED` for it
/// would amount to relaxing domain 2 (the well-formedness diagnostics
/// domain) as a side effect, which is a separate domain requiring its own
/// deliberate decision. This path has zero witnesses across the corpora this
/// project has tested against, so the boundary can only be pinned with a
/// synthetic fixture.
///
/// A standard part reuses the already-read `part_bytes` directly (avoiding a
/// re-read); its well-formedness was already decided by domain 2. A
/// non-standard entry is read and sniffed on the spot.
fn reference_scan_entries<R: Read + Seek>(
    reader: &mut R,
    inspection: &crate::InspectReport,
    part_bytes: &BTreeMap<XmlPart, Vec<u8>>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<Vec<(String, Vec<u8>)>, PackageError> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for (part, bytes) in part_bytes {
        // A standard part: domain 2 already decided well-formedness, so
        // only take the ones already judged well-formed.
        if preflight_xml_with_limits(bytes, control, limits).is_ok() {
            entries.push((part.as_str().to_owned(), bytes.clone()));
        }
    }

    // **The archive is opened only once.**
    //
    // Calling `read_entry()` once per entry would **rebuild the
    // `ZipArchive`** every time, and construction parses the whole central
    // directory, making a package with N entries **O(N²)** overall. A
    // package with 10,000 entries was measured to blow through a 60-second
    // deadline under that approach, turning an otherwise-`valid` document
    // into a tool failure. This isn't a theoretical concern — it's a real
    // regression this code hit on its first implementation attempt.
    let candidates: Vec<&str> = inspection
        .entries
        .iter()
        .filter(|entry| !entry.name.ends_with('/'))
        .filter(|entry| !STANDARD_PARTS.iter().any(|(_, name)| *name == entry.name))
        .map(|entry| entry.name.as_str())
        .collect();
    if !candidates.is_empty() {
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
        let mut archive =
            ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
        for name in candidates {
            control.check()?;
            let Ok(mut file) = archive.by_name(name) else {
                continue;
            };
            if file.size() > limits.max_entry_uncompressed_bytes {
                return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
            }
            // **Sniff first, decide whether to read the rest afterward**:
            // a non-XML entry (PNG, font, binary) only pays for the head.
            // Most extra entries in an ODF package are this kind.
            let mut head = [0_u8; XML_SNIFF_HEAD_BYTES];
            let mut filled = 0usize;
            while filled < head.len() {
                let count = file
                    .read(&mut head[filled..])
                    .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
                if count == 0 {
                    break;
                }
                filled += count;
            }
            if !looks_like_xml(&head[..filled]) {
                continue;
            }
            let capacity = usize::try_from(file.size())
                .map_err(|_| PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"))?;
            let mut bytes = Vec::with_capacity(capacity);
            bytes.extend_from_slice(&head[..filled]);
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                control.check()?;
                let count = file
                    .read(&mut buffer)
                    .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
                if count == 0 {
                    break;
                }
                if bytes.len() + count > capacity.max(filled) {
                    return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
                }
                bytes.extend_from_slice(&buffer[..count]);
            }
            // A fail-open boundary: not well-formed means skip, **no diagnostic**.
            if preflight_xml_with_limits(&bytes, control, limits).is_err() {
                continue;
            }
            entries.push((name.to_owned(), bytes));
        }
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

/// The head length used for sniffing. Long enough for a BOM, leading
/// whitespace, and `<`; an entry shorter than this can still be judged fine.
const XML_SNIFF_HEAD_BYTES: usize = 64;

/// Content sniffing: after skipping a **UTF-8** BOM and leading whitespace, does it start with `<`?
///
/// **Only a UTF-8 BOM is stripped** — UTF-16 XML (starting `0xFF 0xFE` or
/// `0xFE 0xFF`) is judged not-XML and skipped. This matches
/// `preflight_xml_with_limits()`, which only accepts UTF-8, and is itself a
/// named fail-open boundary.
///
/// The file extension is not consulted. This is deliberately lenient — the
/// real gate is `preflight_xml_with_limits()` afterward; this function's
/// only job is to **avoid running an XML parser on every PNG**.
fn looks_like_xml(bytes: &[u8]) -> bool {
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    body.iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'<')
}

fn check_xlink_references(
    xml: &str,
    part: &str,
    archive_names: &BTreeSet<String>,
    diagnostics: &mut Vec<ValidationDiagnostic>,
) {
    let mut reader = NsReader::from_str(xml);
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return,
        };
        let start = match event {
            Event::Start(start) | Event::Empty(start) => start,
            Event::Eof => return,
            _ => continue,
        };
        let (element_namespace, element_local) = reader.resolver().resolve_element(start.name());
        let element_namespace = match element_namespace {
            ResolveResult::Bound(Namespace(value)) => value.to_vec(),
            ResolveResult::Unbound | ResolveResult::Unknown(_) => Vec::new(),
        };
        let element_local = element_local.as_ref().to_vec();
        for attribute in start.attributes().flatten() {
            let (namespace, local) = reader.resolver().resolve_attribute(attribute.key);
            if !matches!(namespace, ResolveResult::Bound(Namespace(value)) if value == XLINK_NS)
                || local.as_ref() != b"href"
            {
                continue;
            }
            let Ok(value) = attribute.normalized_value(quick_xml::XmlVersion::Implicit1_0) else {
                continue;
            };
            let href = value.as_ref();
            if external_reference(href) {
                diagnostics.push(external_reference_diagnostic(
                    part,
                    &element_namespace,
                    &element_local,
                    ABSOLUTE_EXTERNAL_CAUSE,
                ));
                continue;
            }
            match resolve_package_reference(part, href) {
                // Three normatively distinct cases, all handled as zero
                // diagnostics. Listed individually instead of with `_`, so
                // that classifying a new case forces an explicit decision here.
                Ok(
                    PackageReferenceTarget::SameDocument
                    | PackageReferenceTarget::PackageRoot
                    | PackageReferenceTarget::SelfDirectory,
                ) => {}
                Ok(PackageReferenceTarget::Target(target))
                    if archive_names.contains(&target)
                        || directory_target_present(archive_names, &target) => {}
                Ok(PackageReferenceTarget::Target(_)) => diagnostics.push(
                    xlink_dangling_diagnostic(part, &element_namespace, &element_local),
                ),
                // A relative reference that escapes the package root is an
                // **external reference** per the packaging spec, not a
                // package error — the spec defines resolution against a
                // package base IRI for exactly this case. So this emits
                // `ODF_EXTERNAL_REFERENCE` and does **not** apply
                // `xlink:actuate` grading: whether an external target exists
                // is not observable, the same as `https://`, so it's always
                // a warning.
                Err(PackageReferenceError::EscapesRoot) => {
                    diagnostics.push(external_reference_diagnostic(
                        part,
                        &element_namespace,
                        &element_local,
                        RELATIVE_EXTERNAL_CAUSE,
                    ));
                }
                // Everything else stays an unconditional error
                // (`PercentEncodingInvalid` falls here too, without minting a
                // new public code).
                Err(
                    PackageReferenceError::AbsolutePath
                    | PackageReferenceError::InvalidCharacter
                    | PackageReferenceError::ColonInComponent
                    | PackageReferenceError::PercentEncodingInvalid,
                ) => diagnostics.push(package_reference_error_diagnostic(
                    part,
                    &element_namespace,
                    &element_local,
                )),
            }
        }
    }
}

fn classify_xlink_element(namespace: &[u8], local: &[u8]) -> Option<XlinkActuate> {
    XLINK_ELEMENT_CLASSIFICATIONS.iter().find_map(
        |(candidate_namespace, candidate_local, classification)| {
            (*candidate_namespace == namespace && *candidate_local == local)
                .then_some(*classification)
        },
    )
}

fn expanded_element_name(namespace: &[u8], local: &[u8]) -> String {
    format!(
        "{{{}}}{}",
        String::from_utf8_lossy(namespace),
        String::from_utf8_lossy(local)
    )
}

/// A dangling in-package reference: resolution succeeded, but the target isn't in the package.
///
/// **This is the only case graded by `xlink:actuate`** — grading is
/// justified by "an **observable** absence is graded by how urgently it
/// loads", and whether an in-package target exists is indeed observable.
fn xlink_dangling_diagnostic(
    part: &str,
    element_namespace: &[u8],
    element_local: &[u8],
) -> ValidationDiagnostic {
    let diagnostic = ValidationDiagnostic::new(
        ValidationCode::OdfReferenceMissing,
        ValidationCategory::Reference,
        Some(part),
    )
    .cause(Some(PACKAGE_REFERENCE_MISSING_CAUSE))
    .subject(Some(expanded_element_name(
        element_namespace,
        element_local,
    )));
    if classify_xlink_element(element_namespace, element_local) == Some(XlinkActuate::OnRequest) {
        diagnostic.warning()
    } else {
        diagnostic
    }
}

/// A reference pointing outside the package — either an absolute reference
/// with a scheme, or a relative reference that escapes the package root.
///
/// **Always a warning, never graded**: whether an external target exists is
/// **not observable**, since this library never dereferences `xlink:href`.
/// `cause` distinguishes the two kinds of externality, because they answer
/// differently to "would this break if the document were moved on its own?"
fn external_reference_diagnostic(
    part: &str,
    element_namespace: &[u8],
    element_local: &[u8],
    cause: &'static str,
) -> ValidationDiagnostic {
    ValidationDiagnostic::new(
        ValidationCode::OdfExternalReference,
        ValidationCategory::Reference,
        Some(part),
    )
    .cause(Some(cause))
    .subject(Some(expanded_element_name(
        element_namespace,
        element_local,
    )))
    .warning()
}

/// The path itself is not a valid in-package path: it starts with `/`, contains `\` or `\0`, or a component contains `:`.
///
/// **Always an error, unconditionally.** `EscapesRoot` no longer goes through this function.
fn package_reference_error_diagnostic(
    part: &str,
    element_namespace: &[u8],
    element_local: &[u8],
) -> ValidationDiagnostic {
    ValidationDiagnostic::new(
        ValidationCode::OdfPackageInvalid,
        ValidationCategory::Package,
        Some(part),
    )
    .cause(Some(PATH_INVALID_CAUSE))
    .subject(Some(expanded_element_name(
        element_namespace,
        element_local,
    )))
}

fn external_reference(value: &str) -> bool {
    if value.starts_with("//") {
        return true;
    }
    let prefix = value.split(['/', '#', '?']).next().unwrap_or("");
    prefix.contains(':')
}

/// Resolve a relative IRI within a package, following ODF Packages §3.7.
///
/// **The base is the directory containing the part that holds the IRI**,
/// applied part by part — not per "sub-document" (the spec defines no
/// algorithm for identifying a sub-document from its path alone, so hanging
/// this on that concept would invent an obligation the spec doesn't impose).
///
/// **Percent-decoding applies only to the IRI-origin segments, and only
/// after resolution.** The spec explicitly distinguishes segments by
/// provenance: "Path segments in the relative IRI buffer that originally
/// came from the relative IRI shall be interpreted according to IRI syntax
/// rules, while segments that originally came from the file entry path must
/// be interpreted according to Zip path name syntax rules." So a segment
/// from the part's directory prefix is kept **as-is** (Zip filename syntax —
/// a literal `%` is a literal `%`), while each segment from the href is
/// decoded once.
///
/// The order cannot be swapped: per RFC 3986 §2.4, "the components and
/// subcomponents … must be parsed and separated before the percent-encoded
/// octets within those components can be safely decoded, as otherwise the
/// data may be mistaken for component delimiters." Decoding `%2F` before
/// splitting the path would mistake a data octet for a delimiter; decoding
/// `%2E%2E` before resolving dot-segments would mistake a data name for
/// navigation.
fn resolve_package_reference(
    part: &str,
    value: &str,
) -> Result<PackageReferenceTarget, PackageReferenceError> {
    let value = value.split(['#', '?']).next().unwrap_or("");
    if value.is_empty() {
        // Path-empty means a same-document reference (RFC 3986 §4.4).
        return Ok(PackageReferenceTarget::SameDocument);
    }
    if value.starts_with('/') {
        return Err(PackageReferenceError::AbsolutePath);
    }
    if value.contains('\\') || value.contains('\0') {
        return Err(PackageReferenceError::InvalidCharacter);
    }
    let part_directory = part.rsplit_once('/').map_or("", |(parent, _)| parent);
    // (segment, whether it came from the relative IRI). Provenance has to be
    // carried through to the decoding step — calling the decoder once on
    // the fully-joined path would corrupt a literal `%` that came from the
    // part's directory prefix.
    let mut components: Vec<(&str, bool)> = if part_directory.is_empty() {
        Vec::new()
    } else {
        part_directory.split('/').map(|s| (s, false)).collect()
    };
    for component in value.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if components.pop().is_none() {
                    return Err(PackageReferenceError::EscapesRoot);
                }
            }
            value if value.contains(':') => return Err(PackageReferenceError::ColonInComponent),
            value => components.push((value, true)),
        }
    }
    if components.is_empty() {
        // An empty buffer is the package root.
        return Ok(PackageReferenceTarget::PackageRoot);
    }
    let mut resolved = String::new();
    for (segment, from_relative_iri) in components {
        if !resolved.is_empty() {
            resolved.push('/');
        }
        if from_relative_iri {
            resolved.push_str(&decode_iri_segment(segment)?);
        } else {
            resolved.push_str(segment);
        }
    }
    if !part_directory.is_empty() && resolved == part_directory {
        return Ok(PackageReferenceTarget::SelfDirectory);
    }
    Ok(PackageReferenceTarget::Target(resolved))
}

/// Percent-decode a single **IRI-origin** path segment.
///
/// This decoder belongs to the IRI side, not the manifest side —
/// `manifest:full-path` is a Zip-filename-syntax `string`, where a literal
/// `%` is a literal `%`.
///
/// **A deliberate limit**: decoding produces octets, but the byte encoding
/// of a ZIP filename is governed by the ZIP spec, which is silent on
/// charset rules entirely. So a decoded result that isn't valid UTF-8 is
/// rejected. **This isn't a claim that such an href is invalid — it's a
/// claim that this library doesn't judge it.**
fn decode_iri_segment(segment: &str) -> Result<String, PackageReferenceError> {
    if !segment.contains('%') {
        return Ok(segment.to_owned());
    }
    let bytes = segment.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut position = 0usize;
    while position < bytes.len() {
        if bytes[position] != b'%' {
            output.push(bytes[position]);
            position += 1;
            continue;
        }
        if position + 2 >= bytes.len() {
            return Err(PackageReferenceError::PercentEncodingInvalid);
        }
        let high = hex_nibble(bytes[position + 1])?;
        let low = hex_nibble(bytes[position + 2])?;
        let decoded = high << 4 | low;
        // Decoding to a delimiter or NUL would mean a data octet gets
        // interpreted as path structure — exactly the "data mistaken for
        // component delimiters" that RFC 3986 §2.4 warns about. This
        // segment has already been split, so the only option here is to
        // reject, not to re-split.
        if matches!(decoded, 0 | b'/' | b'\\') {
            return Err(PackageReferenceError::PercentEncodingInvalid);
        }
        output.push(decoded);
        position += 3;
    }
    String::from_utf8(output).map_err(|_| PackageReferenceError::PercentEncodingInvalid)
}

fn hex_nibble(value: u8) -> Result<u8, PackageReferenceError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(PackageReferenceError::PercentEncodingInvalid),
    }
}

/// Existence check when a reference target is a **directory** within the package.
///
/// ODF Packages says: "**Directories have no corresponding file entries
/// within the Zip file.**" but also that a reference may point to "a file or
/// **directory** name". Put together, checking for a literal entry can never
/// correctly determine that a directory exists.
///
/// **This must compare against `<target>/`, not `<target>`**: otherwise
/// `Object 1x/a.png` would make `Object 1` look like it exists. The
/// manifest side of this codebase has hit the same pitfall before.
fn directory_target_present(archive_names: &BTreeSet<String>, target: &str) -> bool {
    let prefix = format!("{target}/");
    archive_names.iter().any(|name| name.starts_with(&prefix))
}

fn check_image_media_types<R: Read + Seek>(
    reader: &mut R,
    manifest_types: &BTreeMap<String, String>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
    diagnostics: &mut Vec<ValidationDiagnostic>,
) -> Result<(), PackageError> {
    // **The archive is opened only once.**
    //
    // The old approach called a helper that rebuilt the `ZipArchive` for
    // every single image, which parses the whole central directory each
    // time, making this **O(N²)** in the number of declared images.
    // Measured (for N images declared `image/png`): 500 → 0.67s, 1,000 →
    // 2.21s, 2,000 → 8.75s — a clean quadratic curve. Extrapolating, around
    // 5,500 images would blow through a 60-second deadline, while the entry
    // count limit is 10,000 — **well within the accepted range, this alone
    // could turn a valid document into a tool failure**, the exact same
    // failure shape as the reference scan's original implementation.
    //
    // This bug predates the reference-scan fix and was corrected in the
    // same pass — the output for each image is unchanged, the archive is
    // simply no longer rebuilt.
    let images: Vec<(&String, &String)> = manifest_types
        .iter()
        .filter(|(_, media_type)| matches!(media_type.as_str(), "image/png" | "image/jpeg"))
        .collect();
    if images.is_empty() {
        return Ok(());
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    for (path, media_type) in images {
        control.check()?;
        let mut prefix = [0_u8; IMAGE_SNIFF_PREFIX_BYTES];
        let mut filled = 0usize;
        {
            let Ok(mut file) = archive.by_name(path) else {
                continue;
            };
            if file.size() > limits.max_entry_uncompressed_bytes {
                return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
            }
            while filled < prefix.len() {
                let count = file
                    .read(&mut prefix[filled..])
                    .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
                if count == 0 {
                    break;
                }
                filled += count;
            }
        }
        let observed = sniff_image(&prefix[..filled]);
        if observed.is_some_and(|value| value != media_type) {
            diagnostics.push(
                ValidationDiagnostic::new(
                    ValidationCode::OdfPackageInvalid,
                    ValidationCategory::Package,
                    Some(path),
                )
                .cause(Some("ODF_RESOURCE_MEDIA_TYPE_MISMATCH")),
            );
        }
    }
    Ok(())
}

/// The prefix length read for image sniffing.
const IMAGE_SNIFF_PREFIX_BYTES: usize = 16;

fn sniff_image(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else {
        None
    }
}

fn read_entry<R: Read + Seek>(
    reader: &mut R,
    name: &str,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<Vec<u8>, PackageError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    let mut file = archive
        .by_name(name)
        .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
    if file.size() > limits.max_entry_uncompressed_bytes {
        return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
    }
    let capacity = usize::try_from(file.size())
        .map_err(|_| PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"))?;
    let mut bytes = Vec::with_capacity(capacity);
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        control.check()?;
        let count = file
            .read(&mut buffer)
            .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() as u64 > limits.max_entry_uncompressed_bytes {
            return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
        }
    }
    Ok(bytes)
}

fn hash_source<R: Read + Seek>(
    reader: &mut R,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<String, PackageError> {
    use sha2::{Digest, Sha256};
    let bytes = reader
        .seek(SeekFrom::End(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    if bytes > limits.max_source_bytes {
        return Err(PackageError::code("LIMIT_SOURCE_SIZE_EXCEEDED"));
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        control.check()?;
        let count = reader
            .read(&mut buffer)
            .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("String write cannot fail");
    }
    Ok(output)
}

/// Classify a `PackageError` into a public diagnostic, keeping the original
/// core code in `cause`.
///
/// The protocol layer folds every `LIMIT_*`/`XML_LIMIT_*` code into a single
/// `RESOURCE_VALIDATION_LIMIT`, so the caller would otherwise have no way to
/// know which specific boundary was hit. This function lets a non-`validate`
/// code path attach the same diagnostic.
#[must_use]
pub fn diagnose_package_error(error: &PackageError) -> ValidationDiagnostic {
    package_error_diagnostic(error.clone())
}

/// The response schema's limit on `$defs/diagnostic.cause` (`maxLength: 128`).
const MAX_CAUSE_CHARS: usize = 128;

/// `cause` keeps the original core code.
/// When a locator is needed, it's appended after a single `:`.
///
/// A core code never contains `:` by convention, so **splitting on the
/// first `:` recovers both parts**. The locator itself can be nested as
/// `<code>:<locator>` (for example, when `repair` surfaces a swallowed
/// projection code together with its own locator) — splitting repeatedly
/// peels off one layer at a time.
///
/// **Limit handling**: if the combined string would exceed
/// `MAX_CAUSE_CHARS`, the **locator suffix** is truncated and marked with
/// `…`; the core code is always kept complete. An incomplete locator is
/// preferable to a response that violates its own schema — the latter would
/// turn a "the document has a problem" diagnostic into a tool failure.
fn compose_cause(code: String, detail: Option<String>) -> String {
    let Some(detail) = detail else {
        return code;
    };
    let composed = format!("{code}:{detail}");
    if composed.chars().count() <= MAX_CAUSE_CHARS {
        return composed;
    }
    if code.chars().count() >= MAX_CAUSE_CHARS {
        return code.chars().take(MAX_CAUSE_CHARS).collect();
    }
    let mut truncated: String = composed.chars().take(MAX_CAUSE_CHARS - 1).collect();
    truncated.push('…');
    truncated
}

fn package_error_diagnostic(error: PackageError) -> ValidationDiagnostic {
    let source = error.into_diagnostic();
    let code = source.code.as_str();
    let (public_code, category) = if resource_cause(code) {
        (
            ValidationCode::OdfValidationResourceLimit,
            ValidationCategory::ResourceLimit,
        )
    } else if xml_cause(code) {
        (ValidationCode::OdfXmlMalformed, ValidationCategory::Xml)
    } else if reference_cause(code) {
        (
            ValidationCode::OdfReferenceMissing,
            ValidationCategory::Reference,
        )
    } else if tool_cause(code) {
        (
            ValidationCode::OdfValidatorFailure,
            ValidationCategory::ToolFailure,
        )
    } else {
        (
            ValidationCode::OdfPackageInvalid,
            ValidationCategory::Package,
        )
    };
    ValidationDiagnostic::new(public_code, category, source.part)
        .cause(Some(compose_cause(source.code, source.detail)))
}

fn adapter_diagnostic(source: AdapterDiagnostic) -> ValidationDiagnostic {
    let code = match source.code {
        AdapterCode::OdfXmlMalformed => ValidationCode::OdfXmlMalformed,
        AdapterCode::OdfSchemaInvalid => ValidationCode::OdfSchemaInvalid,
        AdapterCode::OdfSchemaAssetMissing => ValidationCode::OdfSchemaAssetMissing,
        AdapterCode::OdfSchemaHashMismatch => ValidationCode::OdfSchemaHashMismatch,
        AdapterCode::OdfValidatorFailure => ValidationCode::OdfValidatorFailure,
    };
    let category = match source.category {
        AdapterCategory::Xml => ValidationCategory::Xml,
        AdapterCategory::Schema => ValidationCategory::Schema,
        AdapterCategory::ToolFailure => ValidationCategory::ToolFailure,
    };
    ValidationDiagnostic::new(code, category, Some(source.part))
        .position(source.line, source.column)
        .schema_asset(source.schema_asset_id)
        .subject(source.subject)
}

fn adapter_action<T>(
    action: impl FnOnce() -> Result<T, odf_relaxng::AdapterError>,
) -> Result<T, ValidationDiagnostic> {
    match catch_unwind(AssertUnwindSafe(action)) {
        Ok(Ok(value)) => Ok(value),
        // An engine limit keeps the public code and names the limit in `cause`.
        Ok(Err(error)) => {
            let cause = error.cause();
            Err(adapter_diagnostic(error.into_diagnostic()).cause(cause))
        }
        Err(_) => Err(ValidationDiagnostic::new(
            ValidationCode::OdfValidatorFailure,
            ValidationCategory::ToolFailure,
            None::<String>,
        )
        .cause(Some("VALIDATOR_PANIC"))),
    }
}

fn diagnostic_with_part(mut diagnostic: ValidationDiagnostic, part: &str) -> ValidationDiagnostic {
    diagnostic.part = Some(part.to_owned());
    diagnostic
}

fn is_tool_failure_code(code: ValidationCode) -> bool {
    matches!(
        code,
        ValidationCode::OdfValidationResourceLimit
            | ValidationCode::OdfValidatorFailure
            | ValidationCode::OdfSchemaAssetMissing
            | ValidationCode::OdfSchemaHashMismatch
    )
}

/// This delegates entirely to `limits::classify_resource_code()`, so there's a single place that makes this judgment.
fn resource_cause(code: &str) -> bool {
    crate::limits::classify_resource_code(code).is_some()
}

fn xml_cause(code: &str) -> bool {
    code.starts_with("XML_")
        || matches!(
            code,
            "ODF_MANIFEST_XML_INVALID"
                | "ODF_MANIFEST_DOCTYPE_FORBIDDEN"
                | "ODF_MANIFEST_ENTITY_REFERENCE_FORBIDDEN"
                | "ODF_MANIFEST_NAMESPACE_PREFIX_UNKNOWN"
        )
}

fn reference_cause(code: &str) -> bool {
    matches!(
        code,
        "ODF_MANIFEST_RESOURCE_MISSING" | "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED"
    )
}

fn tool_cause(code: &str) -> bool {
    matches!(
        code,
        "SOURCE_IO_ERROR"
            | "SOURCE_CHANGED_DURING_INSPECTION"
            | "ZIP_ENTRY_READ_FAILED"
            | "JSON_SERIALIZATION_FAILED"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use quick_xml::events::BytesStart;
    use quick_xml::name::PrefixDeclaration;
    use sha2::{Digest, Sha256};
    use std::io::Cursor;

    const REPOSITORY_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    const RESOURCE_FIXTURE_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/resource-failures"
    );
    const ALIEN_FIXTURE_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/alien-namespace"
    );
    const RNG_NS: &[u8] = b"http://relaxng.org/ns/structure/1.0";

    #[derive(Debug)]
    struct RngNode {
        namespace: Vec<u8>,
        local: Vec<u8>,
        attributes: BTreeMap<String, String>,
        text: String,
        children: Vec<RngNode>,
    }

    #[derive(Debug, Default)]
    struct RngScope {
        element_names: Vec<String>,
        href: bool,
        actuate: BTreeSet<String>,
        refs: BTreeSet<String>,
    }

    fn rng_node(reader: &NsReader<&[u8]>, start: &BytesStart<'_>) -> RngNode {
        let (namespace, local) = reader.resolver().resolve_element(start.name());
        let namespace = match namespace {
            ResolveResult::Bound(Namespace(value)) => value.to_vec(),
            ResolveResult::Unbound | ResolveResult::Unknown(_) => Vec::new(),
        };
        let attributes = start
            .attributes()
            .map(|attribute| {
                let attribute = attribute.unwrap();
                let key = String::from_utf8(attribute.key.as_ref().to_vec()).unwrap();
                let value = attribute
                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .unwrap()
                    .into_owned();
                (key, value)
            })
            .collect();
        RngNode {
            namespace,
            local: local.as_ref().to_vec(),
            attributes,
            text: String::new(),
            children: Vec::new(),
        }
    }

    fn append_rng_node(roots: &mut Vec<RngNode>, stack: &mut [RngNode], node: RngNode) {
        if let Some(parent) = stack.last_mut() {
            parent.children.push(node);
        } else {
            roots.push(node);
        }
    }

    fn parse_rng_tree(schema: &str) -> (RngNode, BTreeMap<String, String>) {
        let mut reader = NsReader::from_str(schema);
        let mut roots = Vec::new();
        let mut stack = Vec::new();
        let mut bindings = BTreeMap::new();
        loop {
            match reader.read_event().unwrap() {
                Event::Start(start) => {
                    for (prefix, namespace) in reader.resolver().bindings() {
                        let prefix = match prefix {
                            PrefixDeclaration::Default => String::new(),
                            PrefixDeclaration::Named(value) => {
                                String::from_utf8(value.to_vec()).unwrap()
                            }
                        };
                        bindings.insert(
                            prefix,
                            String::from_utf8(namespace.as_ref().to_vec()).unwrap(),
                        );
                    }
                    stack.push(rng_node(&reader, &start));
                }
                Event::Empty(start) => {
                    let node = rng_node(&reader, &start);
                    append_rng_node(&mut roots, &mut stack, node);
                }
                Event::End(_) => {
                    let node = stack.pop().unwrap();
                    append_rng_node(&mut roots, &mut stack, node);
                }
                Event::Text(text) => {
                    if let Some(node) = stack.last_mut() {
                        node.text.push_str(&text.xml10_content().unwrap());
                    }
                }
                Event::Eof => break,
                _ => {}
            }
        }
        assert!(stack.is_empty());
        assert_eq!(roots.len(), 1);
        (roots.pop().unwrap(), bindings)
    }

    fn rng_values(node: &RngNode, values: &mut BTreeSet<String>) {
        if node.namespace == RNG_NS && node.local == b"value" {
            values.insert(node.text.trim().to_owned());
        }
        for child in &node.children {
            rng_values(child, values);
        }
    }

    fn rng_element_names(node: &RngNode, names: &mut Vec<String>) {
        if node.namespace == RNG_NS && node.local == b"name" {
            names.push(node.text.trim().to_owned());
            return;
        }
        for child in &node.children {
            if !(child.namespace == RNG_NS
                && matches!(child.local.as_slice(), b"element" | b"define"))
            {
                rng_element_names(child, names);
            }
        }
    }

    fn collect_rng_scopes(
        node: &RngNode,
        current_scope: Option<usize>,
        scopes: &mut Vec<RngScope>,
        defines: &mut BTreeMap<String, Vec<usize>>,
        elements: &mut Vec<usize>,
    ) {
        let is_rng = node.namespace == RNG_NS;
        let mut current_scope = current_scope;
        if is_rng && matches!(node.local.as_slice(), b"element" | b"define") {
            let index = scopes.len();
            let mut scope = RngScope::default();
            if node.local == b"element" {
                if let Some(name) = node.attributes.get("name") {
                    scope.element_names.push(name.clone());
                } else {
                    rng_element_names(node, &mut scope.element_names);
                }
                if !scope.element_names.is_empty() {
                    elements.push(index);
                }
            } else {
                let name = node.attributes.get("name").cloned().unwrap();
                defines.entry(name).or_default().push(index);
            }
            scopes.push(scope);
            current_scope = Some(index);
        }
        if let Some(index) = current_scope {
            if is_rng && node.local == b"attribute" {
                match node.attributes.get("name").map(String::as_str) {
                    Some("xlink:href") => scopes[index].href = true,
                    Some("xlink:actuate") => rng_values(node, &mut scopes[index].actuate),
                    _ => {}
                }
            } else if is_rng && node.local == b"ref" {
                scopes[index]
                    .refs
                    .insert(node.attributes.get("name").cloned().unwrap());
            }
        }
        for child in &node.children {
            collect_rng_scopes(child, current_scope, scopes, defines, elements);
        }
    }

    fn expand_schema_qname(qname: &str, bindings: &BTreeMap<String, String>) -> (String, String) {
        let (prefix, local) = qname.split_once(':').unwrap();
        (bindings.get(prefix).unwrap().clone(), local.to_owned())
    }

    fn derive_xlink_classifications(schema: &str) -> BTreeMap<(String, String), XlinkActuate> {
        let (root, bindings) = parse_rng_tree(schema);
        let mut scopes = Vec::new();
        let mut defines = BTreeMap::new();
        let mut elements = Vec::new();
        collect_rng_scopes(&root, None, &mut scopes, &mut defines, &mut elements);

        let mut derived = BTreeMap::new();
        for element in elements {
            let mut pending = vec![element];
            let mut visited = BTreeSet::new();
            let mut actuate = BTreeSet::new();
            let mut undeclared = false;
            let mut href_reachable = false;
            while let Some(index) = pending.pop() {
                if !visited.insert(index) {
                    continue;
                }
                let scope = &scopes[index];
                if scope.href {
                    href_reachable = true;
                    if scope.actuate.is_empty() {
                        undeclared = true;
                    } else {
                        actuate.extend(scope.actuate.iter().cloned());
                    }
                }
                for reference in &scope.refs {
                    if let Some(targets) = defines.get(reference) {
                        pending.extend(targets.iter().copied());
                    }
                }
            }
            if !href_reachable {
                continue;
            }
            assert!(
                actuate.len() <= 1,
                "an element can reach multiple distinct xlink:actuate values: {:?}",
                actuate
            );
            assert!(
                !undeclared || actuate.is_empty(),
                "an element can reach both a declared and an undeclared actuate href scope"
            );
            let classification = match actuate.iter().next().map(String::as_str) {
                Some("onLoad") => XlinkActuate::OnLoad,
                Some("onRequest") => XlinkActuate::OnRequest,
                None if undeclared => XlinkActuate::Undeclared,
                value => panic!("unexpected xlink:actuate: {value:?}"),
            };
            for name in &scopes[element].element_names {
                assert!(
                    derived
                        .insert(expand_schema_qname(name, &bindings), classification)
                        .is_none(),
                    "duplicate element expanded name"
                );
            }
        }
        derived
    }

    fn runtime_xlink_classifications() -> BTreeMap<(String, String), XlinkActuate> {
        XLINK_ELEMENT_CLASSIFICATIONS
            .iter()
            .map(|(namespace, local, classification)| {
                (
                    (
                        String::from_utf8(namespace.to_vec()).unwrap(),
                        String::from_utf8(local.to_vec()).unwrap(),
                    ),
                    *classification,
                )
            })
            .collect()
    }

    fn xlink_diagnostics(
        namespace: &str,
        prefix: &str,
        local: &str,
        href: &str,
    ) -> Vec<ValidationDiagnostic> {
        let xml = format!(
            r#"<{prefix}:{local} xmlns:{prefix}="{namespace}" xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="{href}"/>"#
        );
        let mut diagnostics = Vec::new();
        check_xlink_references(&xml, "content.xml", &BTreeSet::new(), &mut diagnostics);
        diagnostics
    }

    #[test]
    fn version_parsing_only_accepts_the_allow_list() {
        assert_eq!(parse_version("1.1"), Some(OdfVersion::V1_1));
        assert_eq!(parse_version("1.2"), Some(OdfVersion::V1_2));
        assert_eq!(parse_version("1.4"), Some(OdfVersion::V1_4));
        assert_eq!(parse_version("1.5"), None);
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version(" 1.4 "), None, "not trimmed");
    }

    #[test]
    fn conflicting_version_declarations_select_no_schema() {
        let mut diagnostics = Vec::new();
        let declarations = vec![
            ("content.xml".to_owned(), "1.3".to_owned()),
            ("styles.xml".to_owned(), "1.4".to_owned()),
        ];
        assert_eq!(
            select_version(
                &declarations,
                RoutedVersion::Version(OdfVersion::V1_3),
                None,
                &mut diagnostics
            ),
            None
        );
        assert_eq!(diagnostics[0].code, ValidationCode::OdfVersionConflict);
    }

    #[test]
    fn runtime_xlink_table_matches_schema_lock_versions_with_no_cross_scope_conflict() {
        let catalog = SchemaCatalog::load_from_repository_root(REPOSITORY_ROOT).unwrap();
        let lock: serde_json::Value = serde_json::from_slice(
            &std::fs::read(Path::new(REPOSITORY_ROOT).join("schemas/schema-lock.json")).unwrap(),
        )
        .unwrap();
        let expected = runtime_xlink_classifications();
        assert_eq!(expected.len(), 36);
        let mut versions = BTreeSet::new();
        // Some older ODF document schemas derive fewer classified elements
        // than the runtime table (missing a database namespace that a newer
        // ODF version added), agreeing on every row they do share. So this
        // checks equality on the **union** rather than requiring every
        // version to derive the full set: each version's derived rows must
        // be a subset of the runtime table with matching values (no
        // cross-version conflict), and the union across all versions must
        // equal the runtime table exactly. Any version introducing an
        // element the runtime table doesn't have still fails; any element
        // vanishing from **every** version still fails too.
        let mut union: BTreeMap<(String, String), XlinkActuate> = BTreeMap::new();
        for asset in lock["assets"].as_array().unwrap() {
            if asset["role"] != "document" {
                continue;
            }
            let version_text = asset["odfVersion"].as_str().unwrap();
            // The table serves the editing gate, which refuses ODF 1.0.
            if version_text == OdfVersion::V1_0.as_str() {
                continue;
            }
            let version = parse_version(version_text).unwrap_or_else(|| {
                panic!("schema lock has an unsupported version: {version_text}")
            });
            assert!(
                versions.insert(version),
                "duplicate document schema version"
            );
            let identity = catalog
                .asset(version, odf_relaxng::SchemaRole::Document)
                .unwrap();
            assert_eq!(
                identity.local_path,
                Path::new(asset["localPath"].as_str().unwrap())
            );
            let (_, schema) = catalog
                .read_verified_asset(version, odf_relaxng::SchemaRole::Document)
                .unwrap();
            let derived = derive_xlink_classifications(&schema);
            for (key, classification) in &derived {
                assert_eq!(
                    expected.get(key),
                    Some(classification),
                    "element-level classification drift for ODF {version_text}: {key:?}"
                );
                if let Some(previous) = union.insert(key.clone(), *classification) {
                    assert_eq!(
                        previous, *classification,
                        "cross-version classification conflict: {key:?}"
                    );
                }
            }
        }
        assert!(
            !versions.is_empty(),
            "the schema lock must have at least one document schema"
        );
        assert_eq!(
            union, expected,
            "the runtime table must equal the union derived from every pinned document schema"
        );
    }

    #[test]
    fn onload_dangling_reference_stays_an_error() {
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(DRAW_NS).unwrap(),
            "draw",
            "image",
            "Pictures/missing.png",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfReferenceMissing);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Error);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_PACKAGE_REFERENCE_MISSING")
        );
        assert_eq!(
            diagnostics[0].subject.as_deref(),
            Some("{urn:oasis:names:tc:opendocument:xmlns:drawing:1.0}image")
        );
    }

    #[test]
    fn onrequest_dangling_reference_is_downgraded_to_warning() {
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(META_NS).unwrap(),
            "meta",
            "template",
            "Normal.dotm",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfReferenceMissing);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Warning);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_PACKAGE_REFERENCE_MISSING")
        );
        assert_eq!(
            diagnostics[0].subject.as_deref(),
            Some("{urn:oasis:names:tc:opendocument:xmlns:meta:1.0}template")
        );
    }

    #[test]
    fn undeclared_actuate_dangling_reference_stays_an_error() {
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(ANIM_NS).unwrap(),
            "anim",
            "audio",
            "Sounds/missing.wav",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Error);
    }

    #[test]
    fn foreign_element_not_in_table_dangling_reference_stays_an_error() {
        let diagnostics =
            xlink_diagnostics("urn:example:foreign", "foreign", "resource", "missing.bin");
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Error);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_PACKAGE_REFERENCE_MISSING")
        );
        assert_eq!(
            diagnostics[0].subject.as_deref(),
            Some("{urn:example:foreign}resource")
        );
    }

    #[test]
    fn required_parts_rule_is_satisfied_by_at_least_one() {
        let manifest_types = BTreeMap::from([
            ("content.xml".to_owned(), "text/xml".to_owned()),
            ("styles.xml".to_owned(), "text/xml".to_owned()),
        ]);

        for archive_names in [
            BTreeSet::from(["content.xml".to_owned(), "styles.xml".to_owned()]),
            BTreeSet::from(["content.xml".to_owned()]),
            BTreeSet::from(["styles.xml".to_owned()]),
        ] {
            let mut diagnostics = Vec::new();
            check_required_parts(&archive_names, &manifest_types, &mut diagnostics);
            assert!(diagnostics.is_empty(), "{archive_names:?}: {diagnostics:?}");
        }

        let mut diagnostics = Vec::new();
        check_required_parts(&BTreeSet::new(), &BTreeMap::new(), &mut diagnostics);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfPackageInvalid);
        assert_eq!(diagnostics[0].category, ValidationCategory::Package);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Error);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_DOCUMENT_PARTS_ABSENT")
        );
        assert_eq!(diagnostics[0].part, None);
    }

    #[test]
    fn missing_one_required_part_produces_no_diagnostic() {
        // The rule is "at least one", not the old behavior requiring both
        // `content.xml` and `styles.xml`.
        let archive_names = BTreeSet::from(["content.xml".to_owned()]);
        let manifest_types = BTreeMap::from([("content.xml".to_owned(), "text/xml".to_owned())]);
        let mut diagnostics = Vec::new();
        check_required_parts(&archive_names, &manifest_types, &mut diagnostics);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    fn assert_unconditional_path_error(value: &str, expected: PackageReferenceError) {
        let error = resolve_package_reference("content.xml", value).unwrap_err();
        assert_eq!(error, expected);
        // These three variants stay an unconditional error. `EscapesRoot` no
        // longer goes through this function, so this helper only serves them.
        assert_ne!(error, PackageReferenceError::EscapesRoot);
        let diagnostic = package_reference_error_diagnostic("content.xml", TEXT_NS, b"a");
        assert_eq!(diagnostic.code, ValidationCode::OdfPackageInvalid);
        assert_eq!(diagnostic.severity, ValidationSeverity::Error);
        assert_eq!(
            diagnostic.cause.as_deref(),
            Some("ODF_REFERENCE_PATH_INVALID")
        );
        assert_eq!(
            diagnostic.subject.as_deref(),
            Some("{urn:oasis:names:tc:opendocument:xmlns:text:1.0}a")
        );
        assert!(!diagnostic.subject.as_deref().unwrap().contains(value));
    }

    #[test]
    fn backslash_in_path_stays_an_error() {
        assert_unconditional_path_error(
            r"Pictures\missing.png",
            PackageReferenceError::InvalidCharacter,
        );
    }

    #[test]
    fn nul_byte_in_path_stays_an_error() {
        assert_unconditional_path_error(
            "Pictures/missing\0.png",
            PackageReferenceError::InvalidCharacter,
        );
    }

    #[test]
    fn leading_slash_path_stays_an_error() {
        assert_unconditional_path_error(
            "/Pictures/missing.png",
            PackageReferenceError::AbsolutePath,
        );
    }

    #[test]
    fn colon_in_path_component_stays_an_error() {
        assert_unconditional_path_error(
            "Pictures/drive:missing.png",
            PackageReferenceError::ColonInComponent,
        );
    }

    /// Escaping the package root is an external reference, **regardless of the carrier's actuate value**.
    ///
    /// Both carriers must be asserted as a pair. Testing only `text:a`
    /// (`onRequest`) wouldn't distinguish this from an older behavior that
    /// graded severity by actuate — the case that actually tells them apart
    /// is `draw:image` (`onLoad`).
    fn assert_root_escape_is_external(prefix: &str, local: &str, expected_subject: &str) {
        let namespace = if prefix == "text" { TEXT_NS } else { DRAW_NS };
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(namespace).unwrap(),
            prefix,
            local,
            "../outside.bin",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfExternalReference);
        assert_eq!(diagnostics[0].category, ValidationCategory::Reference);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Warning);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_REFERENCE_RELATIVE_EXTERNAL")
        );
        assert_eq!(diagnostics[0].subject.as_deref(), Some(expected_subject));
    }

    #[test]
    fn onrequest_escaping_package_root_is_an_external_reference_warning() {
        assert_root_escape_is_external(
            "text",
            "a",
            "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}a",
        );
    }

    #[test]
    fn onload_escaping_package_root_is_also_an_external_reference_warning() {
        // **This is the key anti-regression case**: `draw:image`'s actuate
        // is fixed as `onLoad` in the schema, and grading by actuate would
        // classify this as an error, making the whole document invalid.
        // If actuate grading were ever reintroduced for `EscapesRoot`, this
        // is the one case that would catch it.
        assert_root_escape_is_external(
            "draw",
            "image",
            "{urn:oasis:names:tc:opendocument:xmlns:drawing:1.0}image",
        );
        assert_eq!(
            classify_xlink_element(DRAW_NS, b"image"),
            Some(XlinkActuate::OnLoad),
            "precondition: draw:image must be in the onLoad class, or this test can't distinguish old from new behavior"
        );
    }

    #[test]
    fn scheme_external_reference_carries_absolute_cause_and_subject() {
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(TEXT_NS).unwrap(),
            "text",
            "a",
            "https://example.invalid/a.pdf",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfExternalReference);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Warning);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_REFERENCE_ABSOLUTE_EXTERNAL"),
            "must be distinguishable from a relative external reference: only the latter must break if the document is moved on its own"
        );
        assert_eq!(
            diagnostics[0].subject.as_deref(),
            Some("{urn:oasis:names:tc:opendocument:xmlns:text:1.0}a")
        );
        assert!(
            !diagnostics[0]
                .subject
                .as_deref()
                .unwrap()
                .contains("example.invalid"),
            "subject is the element's expanded name and must not leak the href value"
        );
    }

    /// Content sniffing (for domain 4) **doesn't look at the file extension**.
    ///
    /// `manifest.rdf` is a real "not `.xml`, but is XML" case — observed to
    /// exist in a large share of the fixture corpus and in freshly-saved
    /// LibreOffice documents.
    #[test]
    fn content_sniffing_ignores_file_extension() {
        assert!(looks_like_xml(b"<?xml version=\"1.0\"?><rdf:RDF/>"));
        assert!(looks_like_xml(b"  \n\t<office:document-content/>"));
        // Still counts after a UTF-8 BOM.
        assert!(looks_like_xml(b"\xef\xbb\xbf<?xml version=\"1.0\"?>"));
        // Binary doesn't count — a PNG/JPEG/font should only pay for one head read.
        assert!(!looks_like_xml(&[0x89, b'P', b'N', b'G', 0x0d]));
        assert!(!looks_like_xml(b"\xff\xd8\xff\xe0"));
        assert!(!looks_like_xml(b""));
        assert!(!looks_like_xml(b"   "));
        assert!(!looks_like_xml(b"not xml at all"));
    }

    /// **Domains not yet relaxed must all equal `STANDARD_PARTS`.**
    ///
    /// This test is a **relaxation gate**, not tidiness for its own sake:
    /// growing any domain still in this table fails this test, forcing
    /// whoever makes that change to deliberately decide to relax that one
    /// domain, rather than silently relaxing all six at once.
    ///
    /// On failure, **don't just change this test** — first confirm the
    /// relaxation of that domain has been deliberately decided, then remove
    /// that domain from this table.
    ///
    /// **Already relaxed and removed from this table**:
    /// - Domain 4 (the `xlink:href` scan) — now `reference_scan_entries()`
    ///   (every XML entry that sniffing and preflight accept; the five named
    ///   exclusions are documented on that function).
    #[test]
    fn unrelaxed_scan_domains_match_standard_parts() {
        let domains: [(&str, [(XmlPart, &str); 5]); 5] = [
            ("PARTS_FOR_READING", PARTS_FOR_READING),
            ("PARTS_FOR_WELL_FORMEDNESS", PARTS_FOR_WELL_FORMEDNESS),
            (
                "PARTS_FOR_VERSION_DECLARATION",
                PARTS_FOR_VERSION_DECLARATION,
            ),
            ("PARTS_FOR_SCHEMA_VALIDATION", PARTS_FOR_SCHEMA_VALIDATION),
            ("PARTS_FOR_VERDICT_BUDGET", PARTS_FOR_VERDICT_BUDGET),
        ];
        for (name, domain) in domains {
            assert_eq!(
                domain, STANDARD_PARTS,
                "{name} has been relaxed — it needs its own deliberate decision, and this test must be updated in the same change"
            );
        }
        assert_eq!(
            STANDARD_PARTS.len(),
            5,
            "the five standard parts are the specified domain"
        );
    }

    /// **Segment provenance**: a segment from the part's directory prefix is
    /// **not decoded**, while a segment from the relative IRI is decoded.
    ///
    /// This path is now reachable end-to-end (it wasn't when the scan domain
    /// was frozen to the five standard parts, since `d%x/sub.xml` would
    /// never have been scanned), and its behavior is verified correct end
    /// to end (a missing target yields `ODF_REFERENCE_MISSING` with
    /// `part: "d%x/sub.xml"`; an existing target yields zero diagnostics).
    /// This unit-level test is kept too — it pins "the prefix segment isn't
    /// decoded" more directly than the end-to-end test does.
    #[test]
    fn prefix_segment_is_not_decoded_while_iri_segment_is() {
        // The prefix `d%x` is Zip filename syntax: a literal `%` is a
        // literal `%`. Decoding the whole path would turn it into an
        // invalid sequence and reject it — this test exists precisely to
        // catch that.
        assert_eq!(
            resolve_package_reference("d%x/sub.xml", "img.png"),
            Ok(PackageReferenceTarget::Target("d%x/img.png".to_owned()))
        );
        // The IRI segment is decoded once.
        assert_eq!(
            resolve_package_reference("content.xml", "Pictures/a%20b.png"),
            Ok(PackageReferenceTarget::Target(
                "Pictures/a b.png".to_owned()
            ))
        );
        assert_eq!(
            resolve_package_reference("content.xml", "Pictures/a%25b.png"),
            Ok(PackageReferenceTarget::Target(
                "Pictures/a%b.png".to_owned()
            ))
        );
        // Both at once: the prefix is kept as-is, the IRI segment is decoded.
        assert_eq!(
            resolve_package_reference("d%x/sub.xml", "a%20b.png"),
            Ok(PackageReferenceTarget::Target("d%x/a b.png".to_owned()))
        );
    }

    /// **Parse first, decode second.**
    ///
    /// RFC 3986 §2.4: "the components and subcomponents … must be parsed and
    /// separated before the percent-encoded octets within those components can be
    /// safely decoded, as otherwise the data may be mistaken for component
    /// delimiters." The `/` decoded from `%2F` is a **data octet**, not a
    /// delimiter — this segment has already been split, so the only
    /// remaining option is to reject it, not re-split it.
    ///
    /// If this were implemented as "decode the whole thing first, then
    /// split", `a%2Fb.png` would match the literal entry `a/b.png` — exactly
    /// what this test is meant to prevent.
    #[test]
    fn decoding_must_not_happen_before_parsing_and_splitting() {
        assert_eq!(
            resolve_package_reference("content.xml", "a%2Fb.png"),
            Err(PackageReferenceError::PercentEncodingInvalid)
        );
        // Same for `%2E%2E`: the decoded `..` must not navigate.
        assert_eq!(
            resolve_package_reference("Object 1/content.xml", "%2E%2E/a.png"),
            Ok(PackageReferenceTarget::Target(
                "Object 1/../a.png".to_owned()
            )),
            "the decoded `..` is data, not a dot-segment"
        );
        // Invalid sequences are always rejected (RFC 3987 §3.1: `%` MUST NOT be lenient pre-processed).
        for href in ["a%.png", "a%zz.png", "a%2", "a%"] {
            assert_eq!(
                resolve_package_reference("content.xml", href),
                Err(PackageReferenceError::PercentEncodingInvalid),
                "{href}"
            );
        }
        // Decoding to a NUL byte or a backslash is also rejected.
        for href in ["a%00b", "a%5Cb"] {
            assert_eq!(
                resolve_package_reference("content.xml", href),
                Err(PackageReferenceError::PercentEncodingInvalid),
                "{href}"
            );
        }
    }

    /// The three zero-diagnostic cases are **named individually**, and
    /// classification is defined by **the resolved result**, not by the
    /// literal input string.
    ///
    /// The case that matters most is `SelfDirectory`: `.` on a **non-root**
    /// part must not be mistaken for a dangling reference.
    #[test]
    fn three_zero_diagnostic_cases_are_named_individually() {
        // Path-empty after stripping means same-document.
        for href in ["#Frame1", "?x", "", "#"] {
            assert_eq!(
                resolve_package_reference("content.xml", href),
                Ok(PackageReferenceTarget::SameDocument),
                "{href}"
            );
        }
        // An empty buffer is the package root. `.` on the root part falls here, not SelfDirectory.
        assert_eq!(
            resolve_package_reference("content.xml", "."),
            Ok(PackageReferenceTarget::PackageRoot)
        );
        assert_eq!(
            resolve_package_reference("Object 1/content.xml", ".."),
            Ok(PackageReferenceTarget::PackageRoot)
        );
        // The resolved result equals the part's own directory. **This is the case an older implementation misclassified as dangling.**
        assert_eq!(
            resolve_package_reference("META-INF/manifest.xml", "."),
            Ok(PackageReferenceTarget::SelfDirectory)
        );
        assert_eq!(
            resolve_package_reference("Object 1/content.xml", "./"),
            Ok(PackageReferenceTarget::SelfDirectory)
        );
    }

    /// A directory target's existence is judged by **a child-entry prefix
    /// match**, and it must compare against `<target>/`, not `<target>`.
    #[test]
    fn directory_target_is_matched_by_child_prefix_and_rejects_pathological_prefixes() {
        let names: BTreeSet<String> = ["Object 1/content.xml".to_owned(), "mimetype".to_owned()]
            .into_iter()
            .collect();
        assert!(directory_target_present(&names, "Object 1"));
        assert!(!directory_target_present(&names, "Object 2"));

        let pathological: BTreeSet<String> = ["Object 1x/a.png".to_owned()].into_iter().collect();
        assert!(
            !directory_target_present(&pathological, "Object 1"),
            "a **file** with the same prefix must not make a directory look like it exists"
        );

        // A root-level entry must not be mistaken for a child of any directory.
        let roots: BTreeSet<String> = ["mimetype".to_owned(), "META-INF/manifest.xml".to_owned()]
            .into_iter()
            .collect();
        assert!(!directory_target_present(&roots, "mime"));
        assert!(!directory_target_present(&roots, "META"));
        assert!(directory_target_present(&roots, "META-INF"));
    }

    #[test]
    fn relative_reference_resolution_does_not_allow_escaping() {
        assert_eq!(
            resolve_package_reference("content.xml", "Pictures/a.png"),
            Ok(PackageReferenceTarget::Target("Pictures/a.png".to_owned()))
        );
        assert_eq!(
            resolve_package_reference("Object 1/content.xml", "../a.png"),
            Ok(PackageReferenceTarget::Target("a.png".to_owned()))
        );
        assert_eq!(
            resolve_package_reference("content.xml", "../a.png"),
            Err(PackageReferenceError::EscapesRoot)
        );
    }

    #[test]
    fn external_reference_is_only_flagged_not_resolved() {
        assert!(external_reference("https://example.invalid/a.png"));
        assert!(external_reference("//example.invalid/a.png"));
        assert!(!external_reference("Pictures/a.png#x"));
        assert!(!external_reference("#bookmark"));
    }

    /// A non-`validate` code path must also be able to tell which boundary was hit.
    #[test]
    fn diagnose_package_error_preserves_the_original_boundary_code_in_cause() {
        let error = PackageError::new(
            crate::Diagnostic::error("LIMIT_COMPRESSION_RATIO_EXCEEDED").part("Pictures/x.emf"),
        );
        let diagnostic = diagnose_package_error(&error);
        assert_eq!(
            diagnostic.code,
            ValidationCode::OdfValidationResourceLimit,
            "the public code stays frozen"
        );
        assert_eq!(diagnostic.category, ValidationCategory::ResourceLimit);
        assert_eq!(diagnostic.part.as_deref(), Some("Pictures/x.emf"));
        assert_eq!(
            diagnostic.cause.as_deref(),
            Some("LIMIT_COMPRESSION_RATIO_EXCEEDED"),
            "the specific boundary must be identifiable"
        );
        // Different boundaries must be distinguishable, or carrying this is pointless.
        let other = diagnose_package_error(&PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
        assert_ne!(other.cause, diagnostic.cause);
    }

    /// `detail` is appended after the core code with a single `:`, and the
    /// result must **not** exceed the response schema's `maxLength: 128`.
    ///
    /// Exceeding it would turn a "the document has a problem" diagnostic
    /// into a tool failure — worse than having no locator at all.
    #[test]
    fn cause_appends_a_locator_with_a_colon_without_exceeding_the_schema_limit() {
        let diagnostic = diagnose_package_error(&PackageError::new(
            crate::Diagnostic::error("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE")
                .part("content.xml")
                .detail("draw:rect@draw:style-name"),
        ));
        let cause = diagnostic.cause.as_deref().expect("must carry a cause");
        assert_eq!(
            cause,
            "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE:draw:rect@draw:style-name"
        );
        // How a consumer recovers the parts: split on the first `:`.
        let (code, locator) = cause
            .split_once(':')
            .expect("the grammar is <code>:<locator>");
        assert_eq!(code, "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE");
        assert_eq!(locator, "draw:rect@draw:style-name");

        // Nested (repair surfaces a swallowed projection code together with its locator) — split one layer at a time.
        let nested = diagnose_package_error(&PackageError::new(
            crate::Diagnostic::error("REPAIR_POSTCONDITION_PROJECTION_FAILED")
                .detail("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE:draw:rect@draw:style-name"),
        ));
        let nested_cause = nested.cause.as_deref().unwrap();
        assert!(
            nested_cause.chars().count() <= MAX_CAUSE_CHARS,
            "{nested_cause}"
        );
        let (outer, rest) = nested_cause.split_once(':').unwrap();
        assert_eq!(outer, "REPAIR_POSTCONDITION_PROJECTION_FAILED");
        assert_eq!(
            rest,
            "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE:draw:rect@draw:style-name"
        );

        // An extreme locator (an unmapped namespace appearing in its full
        // `{uri}local` form) must be truncated, while the core code stays
        // complete.
        let long = diagnose_package_error(&PackageError::new(
            crate::Diagnostic::error("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE").detail(format!(
                "{{{}}}element@{{{}}}attribute",
                "http://example.invalid/".repeat(6),
                "http://example.invalid/".repeat(6)
            )),
        ));
        let long_cause = long.cause.as_deref().unwrap();
        assert_eq!(long_cause.chars().count(), MAX_CAUSE_CHARS);
        assert!(long_cause.starts_with("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE:"));
        assert!(long_cause.ends_with('…'), "truncation must be identifiable");
    }

    #[test]
    fn resource_errors_and_document_errors_are_not_conflated() {
        let resource = package_error_diagnostic(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
        assert_eq!(resource.code, ValidationCode::OdfValidationResourceLimit);
        assert_eq!(resource.category, ValidationCategory::ResourceLimit);
        let xml = package_error_diagnostic(PackageError::code("XML_DTD_FORBIDDEN"));
        assert_eq!(xml.code, ValidationCode::OdfXmlMalformed);
        assert_eq!(xml.category, ValidationCategory::Xml);
    }

    #[test]
    fn minimal_odf14_odt_passes_validation() {
        let bytes = include_bytes!("../../../fixtures/corpus/CORPUS-ODT-MIN.odt");
        let response = validate_package(
            &mut Cursor::new(bytes.as_slice()),
            Path::new(REPOSITORY_ROOT),
            ValidationProfile::StrictOdf,
            Some(OdfVersion::V1_4),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        );
        assert!(response.ok, "{:?}", response.diagnostics);
        let report = response.report.unwrap();
        assert!(report.valid, "{:?}", report.diagnostics);
        assert!(report.schema_valid);
        assert_eq!(report.validated_parts.len(), 5);
    }

    #[test]
    fn a_part_the_filter_rewrote_has_no_positions() {
        let positions = |bytes: &[u8], profile: ValidationProfile| {
            let response = validate_package(
                &mut Cursor::new(bytes),
                Path::new(REPOSITORY_ROOT),
                profile,
                None,
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            );
            assert!(response.ok, "{:?}", response.diagnostics);
            let report = response.report.unwrap();
            assert!(!report.schema_valid);
            report
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == ValidationCode::OdfSchemaInvalid)
                .map(|diagnostic| (diagnostic.line, diagnostic.column))
                .collect::<Vec<_>>()
        };
        let loext = include_bytes!("../../../fixtures/projection/SYN-LOEXT-ROW.odt");
        // (a) Extended filters the foreign content out of content.xml, so
        // no positions.
        let filtered = positions(loext, ValidationProfile::ExtendedOdf);
        assert!(!filtered.is_empty());
        assert!(
            filtered.iter().all(|&position| position == (None, None)),
            "{filtered:?}"
        );
        // (b) Strict does not filter: positions stay.
        let unfiltered = positions(loext, ValidationProfile::StrictOdf);
        assert!(
            unfiltered.iter().any(|&(line, _)| line == Some(2)),
            "{unfiltered:?}"
        );
        // (c) Extended, nothing to filter: the position stays.
        let untouched = positions(
            include_bytes!("../../../fixtures/invalid/INVALID-SCHEMA-ODT.odt"),
            ValidationProfile::ExtendedOdf,
        );
        assert!(untouched.contains(&(Some(2), Some(2521))), "{untouched:?}");
        // (d) One report with both kinds of part: extended rewrites
        // content.xml but not styles.xml, so the error added to styles.xml
        // keeps its position while those in content.xml have none.
        let mixed = replace_in_part(
            loext,
            "styles.xml",
            "<office:automatic-styles>",
            r#"<office:automatic-styles><style:style style:name="Named"/>"#,
        );
        let response = validate_package(
            &mut Cursor::new(&mixed),
            Path::new(REPOSITORY_ROOT),
            ValidationProfile::ExtendedOdf,
            None,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        );
        assert!(response.ok, "{:?}", response.diagnostics);
        let located = response
            .report
            .unwrap()
            .diagnostics
            .into_iter()
            .filter(|diagnostic| diagnostic.code == ValidationCode::OdfSchemaInvalid)
            .map(|diagnostic| {
                (
                    diagnostic.part.unwrap_or_default(),
                    diagnostic.line,
                    diagnostic.column,
                )
            })
            .collect::<Vec<_>>();
        let in_part = |name: &str| {
            located
                .iter()
                .filter(|(part, _, _)| part == name)
                .map(|&(_, line, column)| (line, column))
                .collect::<Vec<_>>()
        };
        let (content, styles) = (in_part("content.xml"), in_part("styles.xml"));
        assert!(!content.is_empty() && !styles.is_empty(), "{located:?}");
        assert!(
            content.iter().all(|&position| position == (None, None)),
            "{located:?}"
        );
        assert!(
            styles
                .iter()
                .all(|&(line, column)| line.is_some() && column.is_some()),
            "{located:?}"
        );
    }

    /// A UTF-8 byte order mark at the start of a part is an encoding
    /// signature (XML 1.0 §4.3.3, Appendix F): with it, the response is the
    /// one for the part without it, in both profiles.
    #[test]
    fn a_leading_byte_order_mark_gives_the_response_for_the_part_without_it() {
        let base = include_bytes!("../../../fixtures/corpus/CORPUS-ODT-MIN.odt");
        let declaration = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
        let validate = |bytes: &[u8], profile: ValidationProfile| {
            validate_package(
                &mut Cursor::new(bytes),
                Path::new(REPOSITORY_ROOT),
                profile,
                None,
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            )
        };
        for part in ["content.xml", "META-INF/manifest.xml"] {
            for plain in [declaration, ""] {
                let control = replace_in_part(base, part, declaration, plain);
                let marked = replace_in_part(base, part, declaration, &format!("\u{feff}{plain}"));
                for profile in [ValidationProfile::StrictOdf, ValidationProfile::ExtendedOdf] {
                    let expected = validate(&control, profile);
                    let Some(expected_report) = expected.report.as_ref() else {
                        panic!("{part}: {expected:?}");
                    };
                    assert!(expected_report.valid, "{part}: {expected:?}");
                    // The two packages differ in their bytes, so in the hash
                    // of the source and nowhere else.
                    let mut response = validate(&marked, profile);
                    if let Some(report) = response.report.as_mut() {
                        report
                            .source_sha256
                            .clone_from(&expected_report.source_sha256);
                    }
                    assert_eq!(response, expected, "{part}");
                }
            }
        }
    }

    /// `base` with `from` replaced, exactly once, by `to` in one part; every
    /// other entry copied as it is.
    fn replace_in_part(base: &[u8], part: &str, from: &str, to: &str) -> Vec<u8> {
        use std::io::Write;
        use zip::write::{SimpleFileOptions, ZipWriter};
        let mut archive = zip::ZipArchive::new(Cursor::new(base)).unwrap();
        let mut out = ZipWriter::new(Cursor::new(Vec::new()));
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).unwrap();
            if entry.is_dir() {
                out.add_directory(entry.name(), SimpleFileOptions::default())
                    .unwrap();
                continue;
            }
            if entry.name() != part {
                out.raw_copy_file(entry).unwrap();
                continue;
            }
            let mut text = String::new();
            entry.read_to_string(&mut text).unwrap();
            assert_eq!(text.matches(from).count(), 1, "{part}: {from}");
            out.start_file(part, SimpleFileOptions::default()).unwrap();
            out.write_all(text.replacen(from, to, 1).as_bytes())
                .unwrap();
        }
        out.finish().unwrap().into_inner()
    }

    /// The engine witnesses (`fixtures/engine-witnesses`): a verdict, or for
    /// an engine limit hit before any error, a tool failure whose cause
    /// names the limit.
    #[test]
    fn engine_limits_are_tool_failures_that_name_the_limit() {
        let root = Path::new(REPOSITORY_ROOT).join("fixtures/engine-witnesses");
        let valid = Ok(true);
        let cases = [
            ("WITNESS-ANYURI-FRAGMENT-RAW.odt", valid, valid),
            ("WITNESS-ANYURI-FRAGMENT-PCT.odt", valid, valid),
            ("WITNESS-ANYURI-MAILTO-MIXED.odt", valid, valid),
            ("WITNESS-ANYURI-QUERY.odt", valid, valid),
            ("WITNESS-CELL-ADDRESS-DOLLAR.ods", valid, valid),
            (
                "WITNESS-LIMIT-PATTERNS.odt",
                Err("ENGINE_LIMIT_PATTERNS"),
                Err("ENGINE_LIMIT_PATTERNS"),
            ),
            // Extended filters the foreign attributes out before the engine.
            (
                "WITNESS-LIMIT-ATTRIBUTES.odt",
                Err("ENGINE_LIMIT_ATTRIBUTES"),
                valid,
            ),
            (
                "WITNESS-LIMIT-ATTRIBUTE-VALUE-8MIB.odt",
                Err("ENGINE_LIMIT_ATTRIBUTE_VALUE"),
                Err("ENGINE_LIMIT_ATTRIBUTE_VALUE"),
            ),
            (
                "WITNESS-LIMIT-TEXT-8MIB.odt",
                Err("ENGINE_LIMIT_TEXT"),
                Err("ENGINE_LIMIT_TEXT"),
            ),
            // Over the former limits of 1 MiB.
            ("WITNESS-LIMIT-ATTRIBUTE-VALUE.odt", valid, valid),
            ("WITNESS-LIMIT-TEXT.odt", valid, valid),
            // The error comes before the limit: the verdict stands.
            ("WITNESS-ERROR-THEN-LIMIT.odt", Ok(false), Ok(false)),
        ];
        for (name, strict, extended) in cases {
            let bytes = std::fs::read(root.join(name)).unwrap();
            for (profile, expected) in [
                (ValidationProfile::StrictOdf, strict),
                (ValidationProfile::ExtendedOdf, extended),
            ] {
                let response = validate_package(
                    &mut Cursor::new(bytes.as_slice()),
                    Path::new(REPOSITORY_ROOT),
                    profile,
                    None,
                    &ResourceLimits::default(),
                    &ExecutionControl::default(),
                );
                let label = format!("{name} {}", profile.as_str());
                match expected {
                    Ok(valid) => {
                        assert!(response.ok, "{label}: {:?}", response.diagnostics);
                        let report = response.report.unwrap();
                        assert_eq!(report.schema_valid, valid, "{label}");
                        assert_eq!(
                            report
                                .diagnostics
                                .iter()
                                .any(|diagnostic| diagnostic.code
                                    == ValidationCode::OdfSchemaInvalid),
                            !valid,
                            "{label}"
                        );
                    }
                    Err(cause) => {
                        assert!(response.tool_failure, "{label}");
                        assert_eq!(response.diagnostics.len(), 1, "{label}");
                        let diagnostic = &response.diagnostics[0];
                        assert_eq!(
                            diagnostic.code,
                            ValidationCode::OdfValidatorFailure,
                            "{label}"
                        );
                        assert_eq!(diagnostic.cause.as_deref(), Some(cause), "{label}");
                    }
                }
            }
        }
    }

    #[test]
    fn version_summary_is_read_only_and_does_not_run_schema_validation() {
        let bytes = include_bytes!("../../../fixtures/corpus/CORPUS-ODT-MIN.odt");
        let version = detect_content_odf_version(
            &mut Cursor::new(bytes.as_slice()),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(version, "1.4");
    }

    /// This fixture has no `content.xml`, so routing reads `meta.xml`
    /// (which declares 1.4). `styles.xml` is not in the routing order.
    #[test]
    fn version_summary_reads_meta_by_part_order_when_content_is_absent() {
        let bytes =
            include_bytes!("../../../fixtures/package-crosschecks/REQUIRED-CONTENT-MISSING.odt");
        let version = detect_content_odf_version(
            &mut Cursor::new(bytes.as_slice()),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(version, "1.4");
    }

    /// `content.xml` is malformed, but `meta.xml` exists and comes earlier
    /// in the routing order, so routing never touches `content.xml`; that
    /// malformed content is reported separately, by `validate`'s domain 2
    /// (asserted here too).
    #[test]
    fn malformed_content_does_not_affect_routing_to_an_earlier_part() {
        let bytes =
            include_bytes!("../../../fixtures/resource-failures/fixtures/TRUNCATED-XML.odt");
        let version = detect_content_odf_version(
            &mut Cursor::new(bytes.as_slice()),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(version, "1.4");
        let response = validate_package(
            &mut Cursor::new(bytes.as_slice()),
            Path::new(REPOSITORY_ROOT),
            ValidationProfile::StrictOdf,
            None,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        );
        let report = response.report.expect("validate completes");
        assert_eq!(
            report.odf_version, "1.4",
            "the routed value is unaffected by content.xml being malformed"
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == ValidationCode::OdfXmlMalformed),
            "content.xml's malformed content is reported by domain 2: {:?}",
            report.diagnostics
        );
    }

    fn collect_odf_fixtures(root: &Path, fixtures: &mut Vec<std::path::PathBuf>) {
        let mut entries = std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                collect_odf_fixtures(&path, fixtures);
            } else if matches!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("odt" | "ods" | "odp")
            ) {
                fixtures.push(path);
            }
        }
    }

    #[test]
    fn validate_never_emits_source_part_absent_for_any_fixture() {
        let mut fixtures = Vec::new();
        collect_odf_fixtures(&Path::new(REPOSITORY_ROOT).join("fixtures"), &mut fixtures);
        assert!(
            !fixtures.is_empty(),
            "the fixture population must not be empty"
        );

        for path in fixtures {
            let mut source = std::fs::File::open(&path).unwrap();
            let response = validate_package(
                &mut source,
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                None,
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            );
            let diagnostics = response.diagnostics.iter().chain(
                response
                    .report
                    .iter()
                    .flat_map(|report| report.diagnostics.iter()),
            );
            assert!(
                diagnostics
                    .into_iter()
                    .all(|diagnostic| diagnostic.code != ValidationCode::OdfSourcePartAbsent),
                "validate_package() must not emit action-layer vocabulary: {}",
                path.display()
            );
        }
    }

    #[test]
    fn five_package_boundaries_pass_at_the_limit_and_fail_one_over() {
        let bytes = include_bytes!("../../../fixtures/validation/corpus/VALIDATION-ODT-1.4.odt");
        let baseline = inspect_package(
            &mut Cursor::new(bytes.as_slice()),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        let max_entry = baseline
            .entries
            .iter()
            .map(|entry| entry.uncompressed_bytes)
            .max()
            .unwrap();
        let max_ratio = baseline
            .entries
            .iter()
            .filter(|entry| entry.uncompressed_bytes != 0 && entry.compressed_bytes != 0)
            .map(|entry| entry.uncompressed_bytes.div_ceil(entry.compressed_bytes))
            .max()
            .unwrap();

        let mut pairs = Vec::new();
        let exact = ResourceLimits {
            max_source_bytes: bytes.len() as u64,
            ..Default::default()
        };
        let mut exceeded = exact;
        exceeded.max_source_bytes -= 1;
        pairs.push(("sourceBytes", exact, exceeded));

        let exact = ResourceLimits {
            max_entries: baseline.entries.len() as u64,
            ..Default::default()
        };
        let mut exceeded = exact;
        exceeded.max_entries -= 1;
        pairs.push(("entryCount", exact, exceeded));

        let exact = ResourceLimits {
            max_entry_uncompressed_bytes: max_entry,
            ..Default::default()
        };
        let mut exceeded = exact;
        exceeded.max_entry_uncompressed_bytes -= 1;
        pairs.push(("entryBytes", exact, exceeded));

        let exact = ResourceLimits {
            max_total_uncompressed_bytes: baseline.actual_total_uncompressed_bytes,
            ..Default::default()
        };
        let mut exceeded = exact;
        exceeded.max_total_uncompressed_bytes -= 1;
        pairs.push(("totalBytes", exact, exceeded));

        let exact = ResourceLimits {
            max_compression_ratio: max_ratio,
            ..Default::default()
        };
        let mut exceeded = exact;
        exceeded.max_compression_ratio -= 1;
        pairs.push(("compressionRatio", exact, exceeded));

        let mut rows = Vec::new();
        for (id, exact, exceeded) in pairs {
            let at_limit = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                Some(OdfVersion::V1_4),
                &exact,
                &ExecutionControl::for_limits(&exact),
            );
            assert!(at_limit.ok, "{id}: {:?}", at_limit.diagnostics);
            assert!(at_limit.report.unwrap().valid, "{id}");

            let limit_plus_one = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                Some(OdfVersion::V1_4),
                &exceeded,
                &ExecutionControl::for_limits(&exceeded),
            );
            assert!(limit_plus_one.tool_failure, "{id}");
            assert_eq!(
                limit_plus_one.diagnostics[0].code,
                ValidationCode::OdfValidationResourceLimit,
                "{id}"
            );
            rows.push(serde_json::json!({
                "id": id,
                "atLimit": "COMPLETED_VALID",
                "limitPlusOne": "ODF_VALIDATION_RESOURCE_LIMIT",
            }));
        }
        println!(
            "RESOURCE_PACKAGE_BOUNDARIES_JSON={}",
            serde_json::json!({
                "schemaVersion": 1,
                "cases": rows,
            })
        );
    }

    #[test]
    fn panics_and_internal_adapter_errors_are_not_reported_as_document_invalid() {
        let panic = adapter_action::<()>(|| panic!("controlled test panic")).unwrap_err();
        assert_eq!(panic.code, ValidationCode::OdfValidatorFailure);
        assert_eq!(panic.category, ValidationCategory::ToolFailure);
        assert_eq!(panic.cause.as_deref(), Some("VALIDATOR_PANIC"));

        let catalog = SchemaCatalog::load_from_repository_root(REPOSITORY_ROOT).unwrap();
        let schema = catalog
            .compile(OdfVersion::V1_4, odf_relaxng::SchemaRole::Document)
            .unwrap();
        let internal =
            adapter_action(|| schema.validate(XmlPart::Manifest, "<root/>")).unwrap_err();
        assert_eq!(internal.code, ValidationCode::OdfValidatorFailure);
        assert_eq!(internal.category, ValidationCategory::ToolFailure);
        let response = ValidationResponse::tool_failure(vec![internal]);
        assert!(!response.ok);
        assert!(response.tool_failure);
        assert!(response.report.is_none());
    }

    #[test]
    fn malformed_xml_and_execution_control_failures_have_fixed_classification() {
        let root = Path::new(RESOURCE_FIXTURE_ROOT);
        let spec: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("fixtures/fixture-spec.json")).unwrap(),
        )
        .unwrap();
        let mut rows = Vec::new();
        for case in spec["cases"].as_array().unwrap() {
            let bytes = std::fs::read(root.join(case["path"].as_str().unwrap())).unwrap();
            let before = Sha256::digest(&bytes);
            let response = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                Some(OdfVersion::V1_4),
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            );
            assert!(response.ok, "{}", case["id"]);
            assert!(!response.tool_failure, "{}", case["id"]);
            let report = response.report.unwrap();
            assert!(!report.valid, "{}", case["id"]);
            assert!(report.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == ValidationCode::OdfXmlMalformed
                    && diagnostic.category == ValidationCategory::Xml
            }));
            assert_eq!(before.as_slice(), Sha256::digest(&bytes).as_slice());
            rows.push(serde_json::json!({
                "id": case["id"],
                "code": "ODF_XML_MALFORMED",
                "toolFailure": false,
                "sourceUnchanged": true,
            }));
        }

        let bytes = include_bytes!("../../../fixtures/validation/corpus/VALIDATION-ODT-1.4.odt");
        let limits = ResourceLimits::default();
        let controls = {
            let cancelled = ExecutionControl::for_limits(&limits);
            cancelled
                .cancellation_handle()
                .store(true, std::sync::atomic::Ordering::Release);
            [
                ("CANCELLED", cancelled),
                ("DEADLINE", ExecutionControl::new(std::time::Duration::ZERO)),
            ]
        };
        for (id, control) in controls {
            let response = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                Some(OdfVersion::V1_4),
                &limits,
                &control,
            );
            assert!(response.tool_failure, "{id}");
            assert!(response.report.is_none(), "{id}");
            assert_eq!(
                response.diagnostics[0].code,
                ValidationCode::OdfValidationResourceLimit,
                "{id}"
            );
            rows.push(serde_json::json!({
                "id": id,
                "code": "ODF_VALIDATION_RESOURCE_LIMIT",
                "toolFailure": true,
                "sourceUnchanged": true,
            }));
        }
        println!(
            "RESOURCE_FAILURES_JSON={}",
            serde_json::json!({"schemaVersion": 1, "cases": rows})
        );
    }

    #[test]
    fn alien_namespace_in_allowed_or_disallowed_positions_does_not_change_strict_verdict() {
        let root = Path::new(ALIEN_FIXTURE_ROOT);
        let spec: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("fixtures/fixture-spec.json")).unwrap(),
        )
        .unwrap();
        let mut rows = Vec::new();
        for case in spec["cases"].as_array().unwrap() {
            let bytes = std::fs::read(root.join(case["path"].as_str().unwrap())).unwrap();
            let expected_valid = case["expectedSchemaVerdict"] == "VALID";
            let profile = ValidationProfile::StrictOdf;
            let response = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                profile,
                Some(OdfVersion::V1_4),
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            );
            assert!(response.ok);
            let report = response.report.unwrap();
            assert_eq!(report.schema_valid, expected_valid, "{}", case["id"]);
            assert_eq!(report.valid, expected_valid, "{}", case["id"]);
            let observed = serde_json::json!({
                "profile": profile.as_str(),
                "schemaValid": report.schema_valid,
                "valid": report.valid,
                "sourceSha256": report.source_sha256,
            });
            rows.push(serde_json::json!({"id": case["id"], "profiles": [observed]}));
        }
        println!(
            "ALIEN_PROFILE_JSON={}",
            serde_json::json!({"schemaVersion": 1, "cases": rows})
        );
    }
}

#[cfg(test)]
mod odf_version_core_parsing {
    use super::*;
    #[test]
    fn core_parse_version_accepts_exactly_all_members() {
        for v in OdfVersion::ALL {
            assert_eq!(parse_version(v.as_str()), Some(*v));
        }
        for bad in ["1.0", "1.5", "", "1.4 "] {
            assert_eq!(parse_version(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod odf_version_core_detection {
    use super::*;
    use std::io::{Cursor, Write as _};

    /// The core detector rejects every non-member value with `ODF_VERSION_UNSUPPORTED`
    /// and with no other code. The value is written into every part that declares one, so the
    /// assertion holds whichever part the routing rule reads.
    #[test]
    fn core_detect_rejects_every_non_member_value_with_unsupported_code() {
        let base = include_bytes!("../../../fixtures/corpus/CORPUS-ODT-MIN.odt");
        for value in ["1.5", "", " 1.4 ", "1.0"] {
            let package = rewrite_versions(base, value);
            let err = detect_content_odf_version(
                &mut Cursor::new(package.as_slice()),
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            )
            .expect_err(&format!("{value:?} must be rejected"));
            assert_eq!(
                err.diagnostic().code,
                "ODF_VERSION_UNSUPPORTED",
                "{value:?}: wrong code"
            );
        }
        let package = rewrite_versions(base, "1.2");
        assert_eq!(
            detect_content_odf_version(
                &mut Cursor::new(package.as_slice()),
                &ResourceLimits::default(),
                &ExecutionControl::default()
            )
            .unwrap(),
            "1.2",
            "green control: a member value routes"
        );
    }

    fn rewrite_versions(base: &[u8], value: &str) -> Vec<u8> {
        use zip::write::{SimpleFileOptions, ZipWriter};
        let mut archive = zip::ZipArchive::new(Cursor::new(base)).unwrap();
        let mut out = ZipWriter::new(Cursor::new(Vec::new()));
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).unwrap();
            let name = entry.name().to_owned();
            if name.ends_with('/') {
                continue;
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            if matches!(
                name.as_str(),
                "content.xml" | "styles.xml" | "meta.xml" | "settings.xml"
            ) {
                let text = String::from_utf8(bytes).unwrap();
                bytes = text
                    .replacen(
                        "office:version=\"1.4\"",
                        &format!("office:version=\"{value}\""),
                        1,
                    )
                    .into_bytes();
            }
            let options = if name == "mimetype" {
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
            } else {
                SimpleFileOptions::default()
            };
            out.start_file(name, options).unwrap();
            out.write_all(&bytes).unwrap();
        }
        out.finish().unwrap().into_inner()
    }
}
