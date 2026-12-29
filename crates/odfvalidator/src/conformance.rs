//! The conformance report.
//!
//! [`conformance_report`] checks an ODF package against the OpenDocument
//! specification, with the schemas embedded in this executable. It does not
//! run the editing gate (`odf_validation::validation::validate_package`) or
//! `inspect_package`: it assembles the read-side pieces itself, and every
//! error those pieces return is classified by the disposition table
//! ([`mod@crate::disposition`]).
//!
//! The steps run in a fixed order, which decides which of two findings wins:
//!
//! 1. open the file; the source size limit;
//! 2. read the raw ZIP structure;
//! 3. the limits on the entry count, the declared sizes and the compression
//!    ratio;
//! 4. unsafe and duplicate entry names (row 5); encrypted entries (row 8);
//!    the data of every entry whose data descriptor is absent (row 1);
//! 5. the package media type (row 10);
//! 6. the manifest: presence (row 18), preflight and `check_structure`,
//!    the manifest reader, whether it declares anything this report reads
//!    encrypted (row 8);
//! 7. the root `content.xml`, `styles.xml`, `meta.xml` and `settings.xml`:
//!    read, preflight and `check_structure` (rows 6 and 11), root element
//!    (row 15), then row 16. MathML content bypasses the office root
//!    check. Only legacy x-formula content is skipped (row 28).
//! 8. the source length again (row 1), then the root document's version;
//!    then the sub-documents the manifest declares (rows 27 to 29), each
//!    one's parts as in step 7, the source length again, and its own
//!    version. Check the source length before each version decision and
//!    once more after reading any signature files for ODF 1.2 and later.
//! 9. the package rows that need the version or the manifest (17, 19 to
//!    26), then signature warnings for older packages (row 31).
//! 10. the generator;
//! 11. the schemas, part by part, the root document's and then each
//!     sub-document's with its own version, after foreign-content filtering
//!     where row 35 asks for it, then signature files (row 31).
//! 12. the status.
//!
//! Anything that stops validation makes the report undetermined with that one
//! diagnostic: no partial result, even if errors were found before.

mod ids;

use crate::disposition::{Action, OlderSeverity, disposition};
use crate::{Canceller, Conformance};
use flate2::{Decompress, FlushDecompress, Status as InflateStatus};
use odf_package::diagnostic::{Diagnostic, PackageError};
use odf_package::limits::{ExecutionControl, ResourceLimits};
use odf_package::manifest::{ManifestReport, read_manifest_with_namespaces};
use odf_package::zipraw::{RawEntry, read_raw_zip_for_validation};
use odf_relaxng::{
    AdapterError, InstantRules, OdfSchema, OdfVersion, SchemaCatalog, SchemaRole, XmlPart,
};
use odf_validation::validation::first_office_document_version;
use odf_xml::xml::preflight_xml_for_validation;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::NsReader;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, btree_map};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::time::Duration;

/// The media types an ODF package can declare: the ODF Toolkit validator's
/// list, which is the 17 types of ODF 1.3 Part 3 §2.2.3 to §2.2.10 plus
/// `formula-template`. A package whose media type is not byte-for-byte one of
/// these is not an ODF package (row 10).
pub const ODF_MEDIA_TYPES: [&str; 18] = [
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.text-template",
    "application/vnd.oasis.opendocument.graphics",
    "application/vnd.oasis.opendocument.graphics-template",
    "application/vnd.oasis.opendocument.presentation",
    "application/vnd.oasis.opendocument.presentation-template",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.spreadsheet-template",
    "application/vnd.oasis.opendocument.chart",
    "application/vnd.oasis.opendocument.chart-template",
    "application/vnd.oasis.opendocument.image",
    "application/vnd.oasis.opendocument.image-template",
    "application/vnd.oasis.opendocument.formula",
    "application/vnd.oasis.opendocument.formula-template",
    "application/vnd.oasis.opendocument.base",
    "application/vnd.oasis.opendocument.text-master",
    "application/vnd.oasis.opendocument.text-master-template",
    "application/vnd.oasis.opendocument.text-web",
];

const MIMETYPE: &str = "mimetype";
const MANIFEST: &str = "META-INF/manifest.xml";
/// LibreOffice encrypts a whole package into this one entry.
const ENCRYPTED_PACKAGE: &str = "encrypted-package";
const OFFICE_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const META_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:meta:1.0";
const MANIFEST_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
/// SHA-256 of zero bytes: the hash `RawEntry` gives an absent extra field.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The parts of a document, the root document or a sub-document, with the
/// local name of the `office:` element each must have as its root.
const DOCUMENT_PARTS: [(XmlPart, &str, &[u8]); 4] = [
    (XmlPart::Content, "content.xml", b"document-content"),
    (XmlPart::Styles, "styles.xml", b"document-styles"),
    (XmlPart::Meta, "meta.xml", b"document-meta"),
    (XmlPart::Settings, "settings.xml", b"document-settings"),
];

/// The ZIP flags of an encrypted entry (row 8): bit 0 (encrypted), bit 6
/// (strong encryption), bit 13 (encrypted central directory).
const ENCRYPTION_FLAGS: u16 = 0x0001 | 0x0040 | 0x2000;

/// The cause of a signature file's warning (row 31).
const CAUSE_SIGNATURE: &str = "SIGNATURE";

/// The cause of a legacy formula's warning (row 28).
const CAUSE_MATHML: &str = "MATHML";

const FORMULA: &str = "application/vnd.oasis.opendocument.formula";

/// The media types that make a manifest directory entry a sub-document
/// (row 27), after [`sub_document_media_type`] removes an old `x-`: the ODF
/// Toolkit validator's list. Templates are not among them.
const SUB_DOCUMENT_MEDIA_TYPES: [&str; 6] = [
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.graphics",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    FORMULA,
    "application/vnd.oasis.opendocument.chart",
];

/// The parts whose `office:version` decides the version: the first of these
/// that exists.
const VERSION_PARTS: [XmlPart; 3] = [XmlPart::Meta, XmlPart::Settings, XmlPart::Content];

/// The schemas to validate against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaSelection {
    /// The version the document declares.
    Declared,
    /// This version, whatever the document declares. It only selects the
    /// schemas; the reported version is still the declared one.
    Force(OdfVersion),
}

/// How [`conformance_report`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConformanceOptions {
    pub conformance: Conformance,
    pub schema: SchemaSelection,
    /// Counted from the start of the call. It is checked between steps, and
    /// the schema run on one part is not interrupted.
    pub deadline: Duration,
}

/// The verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    /// Validation completed and the document conforms.
    Valid,
    /// Validation completed and the document does not conform.
    Invalid,
    /// Validation did not complete; the report holds the one reason why.
    Undetermined,
}

/// Why a report is undetermined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UndeterminedKind {
    /// The package's media type is not an ODF media type (row 10).
    NotOdf,
    /// Any other reason.
    Other,
}

/// The part of the package a diagnostic counts against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Region {
    Other,
    /// `META-INF/manifest.xml`.
    Manifest,
    /// The `mimetype` entry.
    Mimetype,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Error,
    Warning,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConformanceDiagnostic {
    /// The core code, unchanged, for example `ODF_SCHEMA_INVALID`.
    pub code: String,
    pub severity: Severity,
    pub region: Region,
    /// The path inside the package the finding is about, if any.
    pub part: Option<String>,
    /// 1-based.
    pub line: Option<u32>,
    /// 1-based.
    pub column: Option<u32>,
    pub message: String,
    /// Machine-readable detail.
    pub cause: Option<String>,
}

/// The schema verdict on one part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PartVerdict {
    pub part: String,
    pub schema_asset_id: String,
    pub schema_valid: bool,
}

/// What [`conformance_report`] returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConformanceReport {
    pub status: Status,
    /// `Some` exactly when the status is [`Status::Undetermined`].
    pub undetermined_kind: Option<UndeterminedKind>,
    /// The version the root document declares: the `office:version` of the
    /// first of `meta.xml`, `settings.xml` and `content.xml` that exists,
    /// unchanged. `None` if it declares none, or if validation stopped
    /// before it was read. Without a forced version, a document that
    /// declares none, or an empty one, is validated with the ODF 1.1 schemas, which
    /// `parts[].schema_asset_id` shows. A forced version does not change
    /// this field.
    pub odf_version: Option<String>,
    /// The package media type as read: the `mimetype` entry, or the
    /// manifest's media type for `/` when there is no `mimetype` entry. Also
    /// set when it is not an ODF media type. `None` if it was not read or is
    /// not UTF-8.
    pub mimetype: Option<String>,
    /// The character data of the first `meta:generator` element of the root
    /// `meta.xml`, with leading and trailing spaces, tabs, CRs and LFs
    /// removed. `None` if there is no `meta.xml`, it is not well-formed, or
    /// validation stopped before it was read.
    pub generator: Option<String>,
    /// The parts that were schema-validated, in the order they were.
    pub parts: Vec<PartVerdict>,
    /// Every finding in the order it was made. When the status is
    /// undetermined, the one reason why.
    pub diagnostics: Vec<ConformanceDiagnostic>,
}

impl ConformanceReport {
    /// An undetermined report with `ODF_VALIDATOR_FAILURE` and the given
    /// cause, for a front end that must answer without validating (a bad
    /// argument, a call from the wrong thread, a caught panic).
    #[must_use]
    pub fn validator_failure(cause: &str) -> Self {
        let mut diagnostic = new_diagnostic("ODF_VALIDATOR_FAILURE", Region::Other, None);
        diagnostic.cause = Some(cause.to_owned());
        Self::undetermined(UndeterminedKind::Other, diagnostic, Metadata::default())
    }

    fn undetermined(
        kind: UndeterminedKind,
        diagnostic: ConformanceDiagnostic,
        metadata: Metadata,
    ) -> Self {
        Self {
            status: Status::Undetermined,
            undetermined_kind: Some(kind),
            odf_version: metadata.odf_version,
            mimetype: metadata.mimetype,
            generator: metadata.generator,
            parts: Vec::new(),
            diagnostics: vec![diagnostic],
        }
    }
}

/// Checks the ODF package at `path`.
///
/// A path that cannot be opened, or is not a regular file, gives an
/// undetermined report with `ODF_VALIDATOR_FAILURE` and cause
/// `SOURCE_OPEN_FAILED`, `SOURCE_STAT_FAILED` or `SOURCE_NOT_REGULAR_FILE`.
/// The file type is checked after opening, on the calling thread, so a FIFO
/// without a writer blocks the caller in the open; checking the path before
/// opening it is still to do.
/// Resource limits are the fixed `default-v1` profile. `canceller` can stop
/// the call from another thread.
///
/// Sizes, CRC-32 and deflate completeness are checked only for the entries
/// the report reads: `mimetype`, the manifest, the root document's four
/// parts, those of the sub-documents it validates, and every entry whose
/// announced data descriptor is absent. The other entries are not decoded or checked against their sizes and CRC-32, but the raw ZIP
/// pass may still read their bytes, and a failure to read them stops
/// validation. A valid report does not mean that every entry can be
/// decoded.
///
/// Each call compiles the schemas it needs anew, on the calling thread. A
/// [`crate::Validator`] gives the same report and keeps the compiled schemas
/// between calls.
#[must_use]
pub fn conformance_report(
    path: &Path,
    options: &ConformanceOptions,
    canceller: &Canceller,
) -> ConformanceReport {
    let control = ExecutionControl::new(options.deadline);
    let _registration = canceller.register(&control);
    match open_source(path) {
        Ok(file) => report_from_file(&file, options, &control, &mut SchemaCache::default()),
        Err(report) => report,
    }
}

/// Opens the source and checks that it is a regular file, or gives the
/// report for a source that cannot be read. Both routes do this first, on
/// the calling thread: [`conformance_report`], and [`crate::Validator`]
/// before it queues the job, so the worker reads the file the caller's
/// path named when the call entered.
pub(crate) fn open_source(path: &Path) -> Result<File, ConformanceReport> {
    let file =
        File::open(path).map_err(|_| ConformanceReport::validator_failure("SOURCE_OPEN_FAILED"))?;
    match file.metadata() {
        Ok(metadata) if metadata.is_file() => Ok(file),
        Ok(_) => Err(ConformanceReport::validator_failure(
            "SOURCE_NOT_REGULAR_FILE",
        )),
        Err(_) => Err(ConformanceReport::validator_failure("SOURCE_STAT_FAILED")),
    }
}

/// A job on a validator's worker: as [`conformance_report`] after its open,
/// with the worker's cache and a `control` that started when the call
/// entered. The first step checks `control` before anything is read, so a
/// deadline that passed while the job waited stops it there. A cancel
/// reaches only the job running when the cancel arrives, so a cancel sent
/// while a job is still queued does not carry over to it.
pub(crate) fn report_for_job(
    file: &File,
    options: &ConformanceOptions,
    control: &ExecutionControl,
    canceller: &Canceller,
    schemas: &mut SchemaCache,
) -> ConformanceReport {
    let _registration = canceller.register(control);
    report_from_file(file, options, control, schemas)
}

/// The one report path, from the open source: [`conformance_report`] with a
/// new cache, and [`report_for_job`] with a worker's. `control` already
/// runs, and is registered with the caller's canceller for as long as this
/// call runs.
fn report_from_file(
    file: &File,
    options: &ConformanceOptions,
    control: &ExecutionControl,
    schemas: &mut SchemaCache,
) -> ConformanceReport {
    report_from_reader(&mut BufReader::new(file), options, control, schemas)
}

/// The schemas step 11 validates with: the embedded catalog, loaded when
/// first needed, and the schema of each (version, role), compiled when first
/// needed. Both are kept for as long as the cache lives. A load or a compile
/// that fails is not kept, so the next call tries again and fails the same
/// way.
///
/// The cache stays on the thread that compiled its schemas.
#[derive(Default)]
pub(crate) struct SchemaCache {
    catalog: Option<SchemaCatalog>,
    compiled: BTreeMap<(OdfVersion, SchemaRole), OdfSchema>,
}

impl SchemaCache {
    /// The catalog, loaded now if it is not yet.
    fn catalog(&mut self) -> Result<&SchemaCatalog, Abort> {
        load_catalog(&mut self.catalog)
    }

    /// The schema of `(version, role)`, compiled now if it is not yet.
    fn schema(&mut self, version: OdfVersion, role: SchemaRole) -> Result<&OdfSchema, Abort> {
        match self.compiled.entry((version, role)) {
            btree_map::Entry::Occupied(entry) => Ok(entry.into_mut()),
            btree_map::Entry::Vacant(entry) => {
                let catalog = load_catalog(&mut self.catalog)?;
                Ok(entry.insert(adapter(|| {
                    catalog.compile_with(version, role, InstantRules::ShapeOnly)
                })?))
            }
        }
    }

    /// How many schemas are compiled.
    #[cfg(test)]
    pub(crate) fn compiled_count(&self) -> usize {
        self.compiled.len()
    }
}

fn load_catalog(slot: &mut Option<SchemaCatalog>) -> Result<&SchemaCatalog, Abort> {
    let catalog = match slot.take() {
        Some(catalog) => catalog,
        None => adapter(SchemaCatalog::embedded)?,
    };
    Ok(slot.insert(catalog))
}

/// Steps 1 to 12 on an open source.
pub(crate) fn report_from_reader<R: Read + Seek>(
    reader: &mut R,
    options: &ConformanceOptions,
    control: &ExecutionControl,
    schemas: &mut SchemaCache,
) -> ConformanceReport {
    let mut run = Run {
        reader,
        options: *options,
        control,
        limits: ResourceLimits::default(),
        metadata: Metadata::default(),
        diagnostics: Vec::new(),
        parts: Vec::new(),
        schema_invalid: false,
    };
    match run.run(schemas) {
        Err(abort) => ConformanceReport::undetermined(abort.kind, abort.diagnostic, run.metadata),
        Ok(()) => {
            let has_error = run
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == Severity::Error);
            let status = if has_error || run.schema_invalid {
                Status::Invalid
            } else {
                Status::Valid
            };
            ConformanceReport {
                status,
                undetermined_kind: None,
                odf_version: run.metadata.odf_version,
                mimetype: run.metadata.mimetype,
                generator: run.metadata.generator,
                parts: run.parts,
                diagnostics: run.diagnostics,
            }
        }
    }
}

#[derive(Debug, Default)]
struct Metadata {
    odf_version: Option<String>,
    mimetype: Option<String>,
    generator: Option<String>,
}

/// Validation stops: the report is undetermined with this diagnostic.
#[derive(Debug)]
struct Abort {
    kind: UndeterminedKind,
    diagnostic: ConformanceDiagnostic,
}

fn new_diagnostic(code: &str, region: Region, part: Option<&str>) -> ConformanceDiagnostic {
    ConformanceDiagnostic {
        code: code.to_owned(),
        severity: Severity::Error,
        region,
        part: part.map(str::to_owned),
        line: None,
        column: None,
        message: disposition(code).message.to_owned(),
        cause: None,
    }
}

/// A stop the report decides itself.
fn stop(code: &str, part: Option<&str>) -> Abort {
    let not_odf = matches!(disposition(code).action, Action::Stop { not_odf: true });
    let region = if not_odf {
        Region::Mimetype
    } else {
        Region::Other
    };
    Abort {
        kind: if not_odf {
            UndeterminedKind::NotOdf
        } else {
            UndeterminedKind::Other
        },
        diagnostic: new_diagnostic(code, region, part),
    }
}

/// A piece's error where nothing can continue: whatever its row, it stops.
fn stop_for(error: PackageError, part: Option<&str>) -> Abort {
    let source = error.into_diagnostic();
    let part = part.map(str::to_owned).or(source.part);
    let mut abort = stop(&source.code, part.as_deref());
    abort.diagnostic.cause = source.detail;
    abort
}

/// A piece's error inside one part, as the table says: `Err` if it stops
/// validation, otherwise the error and whether the part is still
/// schema-validated.
fn classify(
    error: PackageError,
    part: &str,
    region: Region,
) -> Result<(ConformanceDiagnostic, bool), Abort> {
    let validate_part = match disposition(&error.diagnostic().code).action {
        Action::ErrorPartNotValidated => false,
        Action::Error => true,
        // A version-dependent code is the report's own; a piece that
        // returned one is unexpected, so it stops like an unknown code.
        Action::Stop { .. } | Action::ErrorFrom1_2 { .. } | Action::Warning => {
            return Err(stop_for(error, Some(part)));
        }
    };
    let source = error.into_diagnostic();
    let mut diagnostic = new_diagnostic(&source.code, region, Some(part));
    diagnostic.cause = source.detail;
    Ok((diagnostic, validate_part))
}

/// What step 5 and step 6 read of the manifest.
struct ManifestRead {
    bytes: Vec<u8>,
    /// The preflight's error; `None` if it passed.
    preflight: Option<PackageError>,
    /// The manifest reader's result; `None` if the preflight failed.
    model: Option<Result<ManifestReport, PackageError>>,
}

/// A part of the root document or of a sub-document, as step 7 read it.
struct Part {
    xml_part: XmlPart,
    /// The entry name: the sub-document's directory, then the file name.
    name: String,
    bytes: Vec<u8>,
    /// It passed the preflight, so it is schema-validated.
    well_formed: bool,
}

/// A path may have more than one manifest declaration. Read the bytes
/// once and check every applicable schema in a deterministic order.
#[derive(Default, Clone, Copy)]
struct ContentKinds {
    document: bool,
    mathml: bool,
    legacy_formula: bool,
}

struct SubDocument<'m> {
    directory: &'m str,
    content: ContentKinds,
}

/// The root document or a sub-document (row 27).
struct Document {
    parts: Vec<Part>,
    content: ContentKinds,
    /// The version its schemas are selected for.
    version: OdfVersion,
}

struct Run<'a, R> {
    reader: &'a mut R,
    options: ConformanceOptions,
    control: &'a ExecutionControl,
    limits: ResourceLimits,
    metadata: Metadata,
    diagnostics: Vec<ConformanceDiagnostic>,
    parts: Vec<PartVerdict>,
    schema_invalid: bool,
}

impl<R: Read + Seek> Run<'_, R> {
    fn check(&self) -> Result<(), Abort> {
        self.control.check().map_err(|error| stop_for(error, None))
    }

    /// An error of the report's own checks.
    fn error(&mut self, code: &str, region: Region, part: Option<&str>) {
        self.diagnostics.push(new_diagnostic(code, region, part));
    }

    /// A warning of the report's own checks, about `part`, with `cause`.
    fn warning(&mut self, code: &str, part: &str, cause: &str) {
        debug_assert_eq!(disposition(code).action, Action::Warning, "{code}");
        self.diagnostics.push(ConformanceDiagnostic {
            severity: Severity::Warning,
            cause: Some(cause.to_owned()),
            ..new_diagnostic(code, Region::Other, Some(part))
        });
    }

    /// A version-dependent finding (rows 24 to 26) for `version`.
    fn by_version(&mut self, code: &str, region: Region, version: OdfVersion, part: Option<&str>) {
        let Action::ErrorFrom1_2 { older } = disposition(code).action else {
            unreachable!("{code} is not version-dependent");
        };
        let severity = if version >= OdfVersion::V1_2 {
            Severity::Error
        } else {
            match older {
                Some(OlderSeverity::Warning) => Severity::Warning,
                None => return,
            }
        };
        let mut diagnostic = new_diagnostic(code, region, part);
        diagnostic.severity = severity;
        self.diagnostics.push(diagnostic);
    }

    /// A piece's error inside one part: records it and returns whether the
    /// part is still schema-validated, or stops.
    fn part_error(
        &mut self,
        error: PackageError,
        part: &str,
        region: Region,
    ) -> Result<bool, Abort> {
        let (diagnostic, validate_part) = classify(error, part, region)?;
        self.diagnostics.push(diagnostic);
        Ok(validate_part)
    }

    fn run(&mut self, schemas: &mut SchemaCache) -> Result<(), Abort> {
        // 1. The source size limit.
        self.check()?;
        let source_bytes = self
            .reader
            .seek(SeekFrom::End(0))
            .map_err(|_| stop("SOURCE_IO_ERROR", None))?;
        if source_bytes > self.limits.max_source_bytes {
            return Err(stop("LIMIT_SOURCE_SIZE_EXCEEDED", None));
        }

        // 2. The raw ZIP structure.
        let archive =
            read_raw_zip_for_validation(self.reader, self.control, self.limits.max_entries)
                .map_err(|error| stop_for(error, None))?;
        let raw = archive.report;

        // 3. Limits on what the central directory declares.
        if raw.entry_count > self.limits.max_entries {
            return Err(stop("LIMIT_ENTRY_COUNT_EXCEEDED", None));
        }
        let mut total = 0_u64;
        for entry in &raw.entries {
            let name = Some(entry.name.as_str());
            if entry.uncompressed_bytes > self.limits.max_entry_uncompressed_bytes {
                return Err(stop("LIMIT_ENTRY_SIZE_EXCEEDED", name));
            }
            total = total
                .checked_add(entry.uncompressed_bytes)
                .ok_or_else(|| stop("TOTAL_UNCOMPRESSED_SIZE_OVERFLOW", None))?;
            if total > self.limits.max_total_uncompressed_bytes {
                return Err(stop("LIMIT_TOTAL_SIZE_EXCEEDED", None));
            }
            if entry.uncompressed_bytes > 0
                && (entry.compressed_bytes == 0
                    || entry.uncompressed_bytes
                        > entry
                            .compressed_bytes
                            .saturating_mul(self.limits.max_compression_ratio))
            {
                return Err(stop("LIMIT_COMPRESSION_RATIO_EXCEEDED", name));
            }
        }

        // 4. Row 5 and row 8, on metadata only.
        let mut seen = BTreeSet::new();
        for entry in &raw.entries {
            if !is_safe_entry_name(&entry.name) {
                return Err(stop("ZIP_ENTRY_PATH_INVALID", Some(&entry.name)));
            }
            if !seen.insert(entry.name.as_str()) {
                return Err(stop("ZIP_ENTRY_EXACT_DUPLICATE", Some(&entry.name)));
            }
        }
        // Row 8: an encrypted entry.
        for entry in &raw.entries {
            if entry.flags & ENCRYPTION_FLAGS != 0 {
                return Err(stop("UNSUPPORTED_ENCRYPTED_ENTRY", Some(&entry.name)));
            }
        }
        // Row 1: with its data descriptor missing, only an entry's data can
        // show that its headers are right. This is asked of every such
        // entry, also of one the report does not read otherwise.
        for index in archive.without_descriptor {
            self.decode_entry(&raw.entries[index], false)?;
        }
        let by_name = raw
            .entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry))
            .collect::<BTreeMap<_, _>>();

        // 5. Row 10: the package media type.
        let mimetype_entry = by_name.get(MIMETYPE).copied();
        let manifest_entry = by_name.get(MANIFEST).copied();
        let mut manifest_read = None;
        let media_type = match mimetype_entry {
            Some(entry) => Some(self.read_entry(entry)?),
            None => match manifest_entry {
                None => None,
                Some(entry) => {
                    let read = self.read_manifest_entry(entry)?;
                    let value =
                        media_type_from_manifest(&read, self.limits.max_entries, self.control)?;
                    manifest_read = Some(read);
                    value
                }
            },
        };
        self.metadata.mimetype = media_type
            .as_ref()
            .and_then(|bytes| String::from_utf8(bytes.clone()).ok());
        let is_odf = media_type.as_deref().is_some_and(|value| {
            ODF_MEDIA_TYPES
                .iter()
                .any(|media_type| media_type.as_bytes() == value)
        });
        if !is_odf {
            let part = match (mimetype_entry, &media_type) {
                (Some(_), _) => Some(MIMETYPE),
                (None, Some(_)) => Some(MANIFEST),
                (None, None) => None,
            };
            // A cancel or the deadline that arrived during the last read
            // still wins over row 10.
            self.check()?;
            return Err(stop("ODF_MIMETYPE_NOT_ODF", part));
        }

        // 6. The manifest.
        let mut manifest_model = None;
        let mut manifest_xml = None;
        match manifest_entry {
            None => self.error(
                "ODF_MANIFEST_ENTRY_COUNT_INVALID",
                Region::Manifest,
                Some(MANIFEST),
            ),
            Some(entry) => {
                let read = match manifest_read.take() {
                    Some(read) => read,
                    None => self.read_manifest_entry(entry)?,
                };
                match (read.preflight, read.model) {
                    (Some(error), _) => {
                        self.part_error(error, MANIFEST, Region::Manifest)?;
                    }
                    (None, Some(Ok(model))) => {
                        // Row 8.
                        if model.encryption_marker && self.encrypts_what_is_read(&model)? {
                            return Err(stop("UNSUPPORTED_ENCRYPTED_PACKAGE", Some(MANIFEST)));
                        }
                        manifest_model = Some(model);
                        manifest_xml = Some(read.bytes);
                    }
                    (None, Some(Err(error))) => {
                        if self.part_error(error, MANIFEST, Region::Manifest)? {
                            manifest_xml = Some(read.bytes);
                        }
                    }
                    (None, None) => {
                        unreachable!("the manifest reader runs after a passing preflight")
                    }
                }
            }
        }

        // 7. The root parts; row 15; row 16.
        let root_formula = self.metadata.mimetype.as_deref() == Some(FORMULA);
        let content = ContentKinds {
            document: !root_formula,
            mathml: root_formula,
            legacy_formula: false,
        };
        let root_parts = self.read_parts(&by_name, "", content)?;
        if !by_name.contains_key("content.xml") && !by_name.contains_key("styles.xml") {
            self.error("ODF_DOCUMENT_PARTS_ABSENT", Region::Other, None);
        }

        // 8. The version. Each document's reads are followed by checking
        // the length of the source again before its version can stop
        // validation, so a version never hides a source that changed (row 1).
        let (routing, declared) = declared_version(&root_parts);
        self.metadata.odf_version.clone_from(&declared);
        self.check_source_length(source_bytes)?;
        let version = self.selected_version(declared.as_deref(), routing)?;
        // The sub-documents (rows 27 to 29): each one's parts as in step 7,
        // then its own version as above.
        let mut documents = vec![Document {
            parts: root_parts,
            content,
            version,
        }];
        if let Some(model) = &manifest_model {
            for selected in self.select_sub_documents(model)? {
                let parts = self.read_parts(&by_name, selected.directory, selected.content)?;
                let (routing, declared) = declared_version(&parts);
                self.check_source_length(source_bytes)?;
                let version = self.selected_version(declared.as_deref(), routing)?;
                documents.push(Document {
                    parts,
                    version,
                    content: selected.content,
                });
            }
        }

        // Row 31 uses the package schema selection, never a sub-document's
        // version or the version claimed by the signature file itself.
        let mut signatures = Vec::new();
        if version >= OdfVersion::V1_2 {
            for entry in raw.entries.iter().filter(|e| is_signature_file(&e.name)) {
                signatures.push(self.read_xml_part(entry, XmlPart::Signature)?);
            }
            if !signatures.is_empty() {
                self.check_source_length(source_bytes)?;
            }
        }

        // 9. Package rows.
        // Row 17: every entry that must be read has been, so any other
        // entry with another method is one the report does not read.
        let read = documents
            .iter()
            .flat_map(|document| &document.parts)
            .chain(&signatures)
            .map(|part| part.name.as_str())
            .collect::<BTreeSet<_>>();
        for entry in &raw.entries {
            let must_read = entry.name == MIMETYPE
                || entry.name == MANIFEST
                || read.contains(entry.name.as_str());
            if !must_read && !matches!(entry.compression_method, 0 | 8) {
                self.diagnostics.push(ConformanceDiagnostic {
                    message: "An entry is neither stored nor deflated".to_owned(),
                    ..new_diagnostic(
                        "ZIP_COMPRESSION_UNSUPPORTED",
                        Region::Other,
                        Some(&entry.name),
                    )
                });
            }
        }
        match mimetype_entry {
            Some(entry) => {
                // Row 19.
                if entry.compression_method != 0 {
                    self.error("ODF_MIMETYPE_NOT_STORED", Region::Mimetype, Some(MIMETYPE));
                }
                if entry.local_extra_sha256 != EMPTY_SHA256
                    || entry.central_extra_sha256 != EMPTY_SHA256
                {
                    self.error("ODF_MIMETYPE_EXTRA_FIELD", Region::Mimetype, Some(MIMETYPE));
                }
                // Row 25, second half.
                if entry.local_order != 0 || entry.central_index != 0 {
                    self.by_version(
                        "ODF_MIMETYPE_NOT_FIRST",
                        Region::Mimetype,
                        version,
                        Some(MIMETYPE),
                    );
                }
            }
            // Row 25, first half: the media type came from the manifest.
            None => self.by_version(
                "ODF_MIMETYPE_ENTRY_COUNT_INVALID",
                Region::Mimetype,
                version,
                Some(MIMETYPE),
            ),
        }
        if let Some(model) = &manifest_model {
            let roots = model
                .file_entries
                .iter()
                .filter(|entry| entry.full_path == "/")
                .collect::<Vec<_>>();
            if let (Some(_), Some(value)) = (mimetype_entry, &media_type) {
                // Row 20.
                if roots
                    .iter()
                    .any(|root| root.media_type.as_bytes() != value.as_slice())
                {
                    self.error(
                        "ODF_MANIFEST_ROOT_MEDIA_TYPE_MISMATCH",
                        Region::Mimetype,
                        Some(MIMETYPE),
                    );
                }
                // Row 21.
                if roots.is_empty() {
                    self.error(
                        "ODF_MANIFEST_ROOT_COUNT_INVALID",
                        Region::Manifest,
                        Some(MANIFEST),
                    );
                }
            }
            // Row 23: the manifest lists the mimetype file or itself.
            for entry in &model.file_entries {
                if is_package_file(&entry.full_path) {
                    self.error(
                        "ODF_MANIFEST_LISTS_PACKAGE_FILE",
                        Region::Manifest,
                        Some(MANIFEST),
                    );
                }
            }
            // Row 22, except for the files row 23 reports.
            for entry in &model.file_entries {
                if !entry.full_path.ends_with('/')
                    && !is_package_file(&entry.full_path)
                    && !by_name.contains_key(entry.full_path.as_str())
                {
                    self.error(
                        "ODF_MANIFEST_RESOURCE_MISSING",
                        Region::Manifest,
                        Some(&entry.full_path),
                    );
                }
            }
            // Row 24.
            let listed = model
                .file_entries
                .iter()
                .map(|entry| entry.full_path.as_str())
                .collect::<BTreeSet<_>>();
            for entry in &raw.entries {
                let name = entry.name.as_str();
                if name == MIMETYPE
                    || name.starts_with("META-INF/")
                    || name.ends_with('/')
                    || listed.contains(name)
                {
                    continue;
                }
                self.by_version(
                    "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED",
                    Region::Manifest,
                    version,
                    Some(name),
                );
            }
            // Row 26: exactly one `file-entry` per file in the package
            // (Pkg §3.2). A directory entry, `/` included, is not a file;
            // `mimetype` and `META-INF/` are rows 23 and 24's business, and
            // a listed file that is missing is row 22's.
            let mut counts = BTreeMap::<&str, usize>::new();
            for entry in &model.file_entries {
                let path = entry.full_path.as_str();
                if !path.ends_with('/')
                    && path != MIMETYPE
                    && !path.starts_with("META-INF/")
                    && by_name.contains_key(path)
                {
                    *counts.entry(path).or_default() += 1;
                }
            }
            for (path, count) in counts {
                if count > 1 {
                    self.by_version(
                        "ODF_MANIFEST_DUPLICATE_PATH",
                        Region::Manifest,
                        version,
                        Some(path),
                    );
                }
            }
        }
        // Before ODF 1.2 there is no signature schema.
        if version < OdfVersion::V1_2 {
            for entry in raw.entries.iter().filter(|e| is_signature_file(&e.name)) {
                self.warning("ODF_PART_NOT_VALIDATED", &entry.name, CAUSE_SIGNATURE);
            }
        }

        // 10. The generator.
        self.metadata.generator = documents[0]
            .parts
            .iter()
            .find(|part| part.xml_part == XmlPart::Meta && part.well_formed)
            .and_then(|part| generator(&part.bytes));

        // 11. The schemas. The catalog is loaded here whether or not a part
        // is validated, and each schema is compiled when first needed.
        self.check()?;
        schemas.catalog()?;
        if let Some(bytes) = &manifest_xml {
            let schema = schemas.schema(version, SchemaRole::Manifest)?;
            self.validate_part(schema, XmlPart::Manifest, MANIFEST, bytes, false)?;
        }
        for document in &documents {
            // Row 35, for the version the document is validated with:
            // extended conformance always filters foreign content; strict
            // conformance does too up to ODF 1.1. The manifest never is.
            let filters = self.options.conformance == Conformance::Extended
                || document.version <= OdfVersion::V1_1;
            for part in document.parts.iter().filter(|part| part.well_formed) {
                // A conflicting pair of declarations needs both checks.
                // Never apply the ODF foreign-content filter to MathML.
                let also_mathml = part.xml_part == XmlPart::Content && document.content.mathml;
                for kind in
                    std::iter::once(part.xml_part).chain(also_mathml.then_some(XmlPart::MathMl))
                {
                    let schema = schemas.schema(document.version, kind.schema_role())?;
                    self.validate_part(
                        schema,
                        kind,
                        &part.name,
                        &part.bytes,
                        filters && kind != XmlPart::MathMl,
                    )?;
                }
            }
        }
        // Validate XML structure only. No signature, certificate or
        // reference is verified, and foreign content is never stripped.
        for part in signatures.iter().filter(|part| part.well_formed) {
            let schema = schemas.schema(version.min(OdfVersion::V1_4), SchemaRole::Dsig)?;
            self.validate_part(schema, part.xml_part, &part.name, &part.bytes, false)?;
        }
        Ok(())
    }

    /// Whether the manifest declares anything encrypted that the verdict
    /// rests on (row 8): a part of the root document or of a sub-document,
    /// `mimetype`, something in `META-INF/`, a whole directory or package, or
    /// what no file entry names. The other entries, such as Basic libraries
    /// and pictures, are not read whether they are encrypted or not.
    fn encrypts_what_is_read(&self, model: &ManifestReport) -> Result<bool, Abort> {
        if model.stray_encryption_data {
            return Ok(true);
        }
        let mut directories = BTreeSet::from([""]);
        for selected in self.select_sub_documents(model)? {
            directories.insert(selected.directory);
        }
        Ok(model
            .file_entries
            .iter()
            .filter(|entry| entry.encrypted)
            .map(|entry| entry.full_path.as_str())
            .any(|path| {
                path == ENCRYPTED_PACKAGE
                    || path == MIMETYPE
                    || path.starts_with("META-INF/")
                    || path.ends_with('/')
                    || DOCUMENT_PARTS.iter().any(|(_, file, _)| {
                        path.strip_suffix(file)
                            .is_some_and(|directory| directories.contains(directory))
                    })
            }))
    }

    /// The directories the manifest declares as sub-documents (rows 27 to
    /// 29), in the order of their first declaration. A directory declared
    /// more than once is one sub-document, whatever the order of its
    /// declarations. A mixed declaration checks both content schemas.
    fn select_sub_documents<'m>(
        &self,
        model: &'m ManifestReport,
    ) -> Result<Vec<SubDocument<'m>>, Abort> {
        let mut selected = Vec::<SubDocument<'m>>::new();
        let mut index = BTreeMap::<&str, usize>::new();
        for entry in &model.file_entries {
            self.check()?;
            let directory = entry.full_path.as_str();
            if directory == "/" || !directory.ends_with('/') {
                continue;
            }
            let Some(media_type) = sub_document_media_type(&entry.media_type) else {
                continue;
            };
            let at = *index.entry(directory).or_insert_with(|| {
                selected.push(SubDocument {
                    directory,
                    content: ContentKinds::default(),
                });
                selected.len() - 1
            });
            let content = &mut selected[at].content;
            if media_type != FORMULA {
                content.document = true;
            } else if entry.media_type == FORMULA {
                content.mathml = true;
            } else {
                content.legacy_formula = true;
            }
        }
        Ok(selected)
    }

    /// Reads the parts of the document in `directory` (empty for the root
    /// document) that exist: read (row 9), preflight (rows 6 and 11), root
    /// element (row 15). A MathML part has no office root and cannot
    /// supply the document's office:version.
    fn read_parts(
        &mut self,
        by_name: &BTreeMap<&str, &RawEntry>,
        directory: &str,
        content: ContentKinds,
    ) -> Result<Vec<Part>, Abort> {
        let mut parts = Vec::new();
        for (mut xml_part, file, root_local_name) in DOCUMENT_PARTS {
            let name = format!("{directory}{file}");
            let Some(entry) = by_name.get(name.as_str()).copied() else {
                continue;
            };
            if xml_part == XmlPart::Content {
                if content.legacy_formula {
                    self.warning("ODF_PART_NOT_VALIDATED", &name, CAUSE_MATHML);
                }
                if !content.document {
                    if !content.mathml {
                        continue;
                    }
                    xml_part = XmlPart::MathMl;
                }
            }
            let part = self.read_xml_part(entry, xml_part)?;
            if part.well_formed
                && xml_part != XmlPart::MathMl
                && !has_office_root(&part.bytes, root_local_name)
            {
                self.error("ODF_ROOT_ELEMENT_INVALID", Region::Other, Some(&name));
            }
            parts.push(part);
        }
        Ok(parts)
    }

    fn read_xml_part(&mut self, entry: &RawEntry, xml_part: XmlPart) -> Result<Part, Abort> {
        let bytes = self.read_entry(entry)?;
        let well_formed = match self.preflight(&bytes, &entry.name) {
            Ok(()) => true,
            Err(error) => {
                self.part_error(error, &entry.name, Region::Other)?;
                false
            }
        };
        Ok(Part {
            xml_part,
            name: entry.name.clone(),
            bytes,
            well_formed,
        })
    }

    /// Called after reads: a source whose length changed since step 1 is not
    /// the one the structure was read from (row 1). Only the length is
    /// compared again: other changes are not looked for.
    fn check_source_length(&mut self, source_bytes: u64) -> Result<(), Abort> {
        let source_bytes_now = self
            .reader
            .seek(SeekFrom::End(0))
            .map_err(|_| stop("SOURCE_IO_ERROR", None))?;
        if source_bytes_now != source_bytes {
            return Err(stop("SOURCE_CHANGED_DURING_INSPECTION", None));
        }
        Ok(())
    }

    /// The version a document's schemas are selected for: the forced one,
    /// otherwise the declared one, otherwise 1.1. An empty `office:version`
    /// counts as none, as in the ODF Toolkit validator; the schemas still see
    /// the attribute. A declared version without a schema stops validation
    /// (row 7).
    fn selected_version(
        &self,
        declared: Option<&str>,
        routing: Option<&str>,
    ) -> Result<OdfVersion, Abort> {
        match self.options.schema {
            SchemaSelection::Force(version) => Ok(version),
            SchemaSelection::Declared => match declared {
                None | Some("") => Ok(OdfVersion::V1_1),
                Some(value) => {
                    parse_version(value).ok_or_else(|| stop("ODF_VERSION_UNSUPPORTED", routing))
                }
            },
        }
    }

    /// Reads a part that must be read. A method other than stored or
    /// deflate stops validation (row 9).
    fn read_entry(&mut self, entry: &RawEntry) -> Result<Vec<u8>, Abort> {
        self.decode_entry(entry, true)
    }

    /// [`read_entry`](Self::read_entry), or only its checks unless `keep`.
    fn decode_entry(&mut self, entry: &RawEntry, keep: bool) -> Result<Vec<u8>, Abort> {
        // A cancel or the deadline wins over what this entry would give.
        self.check()?;
        if !matches!(entry.compression_method, 0 | 8) {
            return Err(stop("ZIP_COMPRESSION_UNSUPPORTED", Some(&entry.name)));
        }
        self.inflate(entry, keep)
            .map_err(|error| stop_for(error, Some(&entry.name)))
    }

    /// The entry's bytes, read from the offsets the raw reader found and
    /// checked against its size and CRC-32; a deflated entry must also end
    /// its deflate stream exactly at the end of its compressed bytes. The
    /// `zip` crate's archive reader is not used: it refuses a whole archive
    /// when one entry has a method it does not know, and row 17 needs the
    /// other entries.
    fn inflate(&mut self, entry: &RawEntry, keep: bool) -> Result<Vec<u8>, PackageError> {
        self.control.check()?;
        self.reader
            .seek(SeekFrom::Start(entry.data_start))
            .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
        let mut payload = (&mut *self.reader).take(entry.compressed_bytes);
        let mut sink = Payload::new(entry, keep);
        if entry.compression_method == 8 {
            read_deflated(&mut payload, &mut sink, self.control)?;
        } else {
            read_stored(&mut payload, &mut sink, self.control)?;
        }
        sink.finish()
    }

    /// The checks a part passes before any other reader looks at it: the
    /// shared preflight, then `check_structure`.
    fn preflight(&self, bytes: &[u8], part: &str) -> Result<(), PackageError> {
        preflight_xml_for_validation(bytes, part, self.control)?;
        check_structure(bytes, part, self.control)
    }

    fn read_manifest_entry(&mut self, entry: &RawEntry) -> Result<ManifestRead, Abort> {
        let bytes = self.read_entry(entry)?;
        Ok(match self.preflight(&bytes, MANIFEST) {
            Err(error) => ManifestRead {
                bytes,
                preflight: Some(error),
                model: None,
            },
            Ok(_) => {
                let model = read_manifest_with_namespaces(
                    bytes.as_slice(),
                    self.limits.max_entries,
                    MANIFEST_MAX_NAMESPACE_DECLARATIONS,
                );
                ManifestRead {
                    bytes,
                    preflight: None,
                    model: Some(model),
                }
            }
        })
    }

    /// Validates one well-formed part against `schema`, after filtering
    /// foreign content if `filter`.
    fn validate_part(
        &mut self,
        schema: &OdfSchema,
        xml_part: XmlPart,
        name: &str,
        bytes: &[u8],
        filter: bool,
    ) -> Result<(), Abort> {
        self.check()?;
        // The preflight accepts UTF-8 and ASCII only.
        let xml =
            std::str::from_utf8(bytes).map_err(|_| stop("XML_ENCODING_UNSUPPORTED", Some(name)))?;
        let filtered;
        let mut rewritten = false;
        let xml = if filter {
            let text = ids::filter(xml, schema.identity().odf_version, self.control)
                .map_err(|error| stop_for(error, Some(name)))?;
            match text {
                None => xml,
                Some(text) => {
                    rewritten = true;
                    filtered = text;
                    filtered.as_str()
                }
            }
        } else {
            xml
        };
        // A position in text the filter rewrote is not one in the part the
        // caller has, so none is given.
        let position = |line: Option<u32>, column: Option<u32>| {
            if rewritten {
                (None, None)
            } else {
                (line, column)
            }
        };
        // The adapter knows the part by its file name only.
        let report =
            adapter(|| schema.validate_with_engine_text(xml_part, xml)).map_err(|mut abort| {
                if abort.diagnostic.part.is_some() {
                    abort.diagnostic.part = Some(name.to_owned());
                }
                abort
            })?;
        self.check()?;
        let region = if xml_part == XmlPart::Manifest {
            Region::Manifest
        } else {
            Region::Other
        };
        for finding in report.findings {
            let source = finding.diagnostic;
            let code = source.code.as_str();
            match disposition(code).action {
                Action::Error => {}
                _ => {
                    let mut abort = stop(code, Some(name));
                    (abort.diagnostic.line, abort.diagnostic.column) =
                        position(source.line, source.column);
                    return Err(abort);
                }
            }
            let (line, column) = position(source.line, source.column);
            self.diagnostics.push(ConformanceDiagnostic {
                code: code.to_owned(),
                severity: Severity::Error,
                region,
                part: Some(name.to_owned()),
                line,
                column,
                message: schema_message(code, finding.engine_text),
                cause: None,
            });
        }
        // ID uniqueness belongs to the conformance report. Preserve the
        // schema verdict even if an otherwise valid part reuses an ID.
        if schema.identity().role == SchemaRole::Document {
            ids::check(
                xml,
                schema.identity().odf_version,
                name,
                filter,
                rewritten,
                self.control,
                &mut self.diagnostics,
            )
            .map_err(|error| stop_for(error, Some(name)))?;
        }
        self.schema_invalid |= !report.schema_valid;
        self.parts.push(PartVerdict {
            part: name.to_owned(),
            schema_asset_id: report.schema_asset_id,
            schema_valid: report.schema_valid,
        });
        Ok(())
    }
}

const READ_CHUNK: usize = 64 * 1024;

/// An entry's decoded bytes as they arrive, held to its declared size and
/// CRC-32.
struct Payload<'a> {
    entry: &'a RawEntry,
    /// Empty unless `keep`.
    bytes: Vec<u8>,
    keep: bool,
    length: u64,
    crc: crc32fast::Hasher,
}

impl<'a> Payload<'a> {
    fn new(entry: &'a RawEntry, keep: bool) -> Self {
        // The declared size is only a claim: start small and grow with what
        // actually arrives.
        let capacity = usize::try_from(entry.uncompressed_bytes)
            .unwrap_or(usize::MAX)
            .min(if keep { READ_CHUNK } else { 0 });
        Self {
            entry,
            bytes: Vec::with_capacity(capacity),
            keep,
            length: 0,
            crc: crc32fast::Hasher::new(),
        }
    }

    fn error(&self, code: &str) -> PackageError {
        PackageError::new(Diagnostic::error(code).part(&self.entry.name))
    }

    /// More than the declared size is a mismatch, found before it is kept.
    fn push(&mut self, chunk: &[u8]) -> Result<(), PackageError> {
        self.length += chunk.len() as u64;
        if self.length > self.entry.uncompressed_bytes {
            return Err(self.error("ENTRY_ACTUAL_SIZE_MISMATCH"));
        }
        if self.keep {
            self.bytes.extend_from_slice(chunk);
        }
        self.crc.update(chunk);
        Ok(())
    }

    fn finish(self) -> Result<Vec<u8>, PackageError> {
        if self.length != self.entry.uncompressed_bytes {
            return Err(self.error("ENTRY_ACTUAL_SIZE_MISMATCH"));
        }
        if self.crc.clone().finalize() != self.entry.crc32 {
            return Err(self.error("ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR"));
        }
        Ok(self.bytes)
    }
}

/// A stored entry: its compressed bytes, as they are.
fn read_stored(
    source: &mut impl Read,
    sink: &mut Payload<'_>,
    control: &ExecutionControl,
) -> Result<(), PackageError> {
    let mut buffer = vec![0_u8; READ_CHUNK];
    loop {
        control.check()?;
        let count = source
            .read(&mut buffer)
            .map_err(|_| sink.error("ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR"))?;
        if count == 0 {
            return Ok(());
        }
        sink.push(&buffer[..count])?;
    }
}

/// A deflated entry. The stream is complete only if the decoder reports its
/// end and it used exactly the entry's compressed bytes: a stream that
/// stops before its final block, or is followed by other bytes, is a read
/// failure even when its output has the right size and CRC-32.
fn read_deflated(
    source: &mut impl Read,
    sink: &mut Payload<'_>,
    control: &ExecutionControl,
) -> Result<(), PackageError> {
    let mut decoder = Decompress::new(false);
    let mut input = vec![0_u8; READ_CHUNK];
    let mut output = vec![0_u8; READ_CHUNK];
    let mut ended = false;
    loop {
        control.check()?;
        let count = source
            .read(&mut input)
            .map_err(|_| sink.error("ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR"))?;
        let mut chunk = &input[..count];
        loop {
            control.check()?;
            let (read_before, written_before) = (decoder.total_in(), decoder.total_out());
            let status = decoder
                .decompress(chunk, &mut output, FlushDecompress::None)
                .map_err(|_| sink.error("ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR"))?;
            let consumed = (decoder.total_in() - read_before) as usize;
            let produced = (decoder.total_out() - written_before) as usize;
            chunk = &chunk[consumed..];
            sink.push(&output[..produced])?;
            if status == InflateStatus::StreamEnd {
                ended = true;
                break;
            }
            if consumed == 0 && produced == 0 {
                // With room for output, the decoder makes progress on any
                // input it has not ended on.
                if !chunk.is_empty() {
                    return Err(sink.error("ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR"));
                }
                break;
            }
        }
        if ended || count == 0 {
            break;
        }
    }
    if !ended || decoder.total_in() != sink.entry.compressed_bytes {
        return Err(sink.error("ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR"));
    }
    Ok(())
}

/// The sub-document media type `media_type` declares (row 27), or `None`.
/// Like the ODF Toolkit validator, an `x-` at the 13th and 14th characters
/// (`application/x-vnd...`) is removed first.
fn sub_document_media_type(media_type: &str) -> Option<&'static str> {
    let bytes = media_type.as_bytes();
    let stripped;
    let bytes = if bytes.len() > 14 && &bytes[12..14] == b"x-" {
        stripped = [&bytes[..12], &bytes[14..]].concat();
        stripped.as_slice()
    } else {
        bytes
    };
    SUB_DOCUMENT_MEDIA_TYPES
        .into_iter()
        .find(|candidate| candidate.as_bytes() == bytes)
}

/// The part whose `office:version` a document declares, and that value: the
/// first of `meta.xml`, `settings.xml` and `content.xml` that was read.
fn declared_version(parts: &[Part]) -> (Option<&str>, Option<String>) {
    let routing = VERSION_PARTS
        .iter()
        .find_map(|wanted| parts.iter().find(|part| part.xml_part == *wanted));
    (
        routing.map(|part| part.name.as_str()),
        routing.and_then(|part| first_office_document_version(&part.bytes)),
    )
}

/// The two files a manifest must not list (row 23).
fn is_package_file(full_path: &str) -> bool {
    full_path == MIMETYPE || full_path == MANIFEST
}

/// A file under `META-INF/` whose name contains `signatures` (row 31).
fn is_signature_file(name: &str) -> bool {
    name.strip_prefix("META-INF/")
        .and_then(|rest| rest.rsplit('/').next())
        .is_some_and(|file| file.contains("signatures"))
}

/// What the shared preflight leaves unchecked, on a part that passed it:
///
/// - (a) a namespace declaration (`xmlns` or `xmlns:*`) whose value holds a
///   character or entity reference. The readers here compare the value as
///   written, while the schema run expands it, so the two would disagree
///   about the same document. Validation stops (row 6,
///   `XML_NAMESPACE_REFERENCE_UNSUPPORTED`).
/// - (b) not exactly one element at the top level, or text other than white
///   space, CDATA or a reference outside it; or a comment that holds `--`
///   or ends in `-` (XML 1.0 §2.5). The part is not well-formed (row 11,
///   `XML_MALFORMED`).
///
/// (a) is looked for in the whole part and wins over (b).
fn check_structure(
    bytes: &[u8],
    part: &str,
    control: &ExecutionControl,
) -> Result<(), PackageError> {
    let error = |code: &str| PackageError::new(Diagnostic::error(code).part(part));
    let mut reader = quick_xml::Reader::from_reader(bytes);
    reader.config_mut().check_end_names = true;
    let mut depth = 0_usize;
    let mut roots = 0_usize;
    let mut outside = false;
    let mut bad_comment = false;
    loop {
        // As in the shared preflight: a cancel or the deadline is looked
        // for before each event (row 2).
        control.check()?;
        let event = reader.read_event().map_err(|_| error("XML_MALFORMED"))?;
        match &event {
            Event::Start(start) | Event::Empty(start) => {
                for attribute in start.attributes().with_checks(false) {
                    let attribute = attribute.map_err(|_| error("XML_MALFORMED"))?;
                    let key = attribute.key.as_ref();
                    if (key == b"xmlns" || key.starts_with(b"xmlns:"))
                        && attribute.value.contains(&b'&')
                    {
                        return Err(error("XML_NAMESPACE_REFERENCE_UNSUPPORTED"));
                    }
                }
                if depth == 0 {
                    roots += 1;
                }
                if matches!(event, Event::Start(_)) {
                    depth += 1;
                }
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            Event::Text(text) if depth == 0 => {
                outside |= !text
                    .iter()
                    .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
            }
            Event::CData(_) | Event::GeneralRef(_) if depth == 0 => outside = true,
            Event::Comment(comment) => {
                bad_comment |=
                    comment.windows(2).any(|pair| pair == b"--") || comment.ends_with(b"-");
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if roots == 1 && !outside && !bad_comment {
        Ok(())
    } else {
        Err(error("XML_MALFORMED"))
    }
}

/// A schema diagnostic's message: the engine's own text (single-line, with
/// no control characters and no line or paragraph separators, at most 512
/// bytes, and it may quote the document), or the fixed message when the
/// engine gave none.
fn schema_message(code: &str, engine_text: Option<String>) -> String {
    engine_text.unwrap_or_else(|| disposition(code).message.to_owned())
}

/// Runs an adapter call; an error or a panic stops validation (row 3).
fn adapter<T>(action: impl FnOnce() -> Result<T, AdapterError>) -> Result<T, Abort> {
    match catch_unwind(AssertUnwindSafe(action)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => {
            // An engine limit names the limit; any other failure, the schema.
            let limit = error.cause();
            let source = error.into_diagnostic();
            let part = (!source.part.is_empty()).then_some(source.part.as_str());
            let mut abort = stop(source.code.as_str(), part);
            abort.diagnostic.cause = limit.map(str::to_owned).or(source.schema_asset_id);
            Err(abort)
        }
        Err(_) => {
            let mut abort = stop("ODF_VALIDATOR_FAILURE", None);
            abort.diagnostic.cause = Some("VALIDATOR_PANIC".to_owned());
            Err(abort)
        }
    }
}

/// Step 5 without a `mimetype` entry: the manifest's media type for `/`.
///
/// - A manifest that is not well-formed (row 11) or that the manifest reader
///   refuses (row 12) gives no value: no reader can get one.
/// - A file entry without an attribute (row 13) leaves no manifest model,
///   but the value is still there: the first `file-entry` for `/` that has
///   a media type gives it ([`root_media_type`]), unless something else in
///   the manifest would stop the reader. What would stop it under row 11 or
///   12 gives no value; what would stop it under another row stops under
///   that row.
/// - Anything else stops, under its own row. That includes row 6: the
///   manifest may well declare an ODF media type that this validator does
///   not read, so the package is undetermined, not "not ODF".
fn media_type_from_manifest(
    read: &ManifestRead,
    max_entries: u64,
    control: &ExecutionControl,
) -> Result<Option<Vec<u8>>, Abort> {
    let error = match (&read.preflight, &read.model) {
        (Some(error), _) | (None, Some(Err(error))) => error,
        (None, Some(Ok(model))) => {
            return Ok(model
                .file_entries
                .iter()
                .find(|entry| entry.full_path == "/")
                .map(|entry| entry.media_type.as_bytes().to_vec()));
        }
        (None, None) => return Ok(None),
    };
    let recovered = match disposition(&error.diagnostic().code).row {
        13 => root_media_type(&read.bytes, max_entries, control),
        _ => Err(error.clone()),
    };
    recovered.or_else(|error| match disposition(&error.diagnostic().code).row {
        11 | 12 => Ok(None),
        _ => Err(stop_for(error, Some(MANIFEST))),
    })
}

/// The manifest reader's depth limit (`odf_package::manifest`), repeated for
/// [`root_media_type`].
const MANIFEST_MAX_DEPTH: u64 = 64;
/// As many as the preflight allows, so neither reader of the manifest ever
/// takes one with more than its own limit for one with a mistake.
const MANIFEST_MAX_NAMESPACE_DECLARATIONS: usize =
    quick_xml::name::DEFAULT_MAX_DECLARATIONS_PER_ELEMENT;

/// The media type of the first `manifest:file-entry` whose
/// `manifest:full-path` is `/` and that has a `manifest:media-type`, for a
/// manifest the reader refused under row 13. The reader stops at the first
/// file entry without an attribute, so this reads the whole manifest again
/// with the reader's configuration and checks, passing over such entries.
/// Like the reader, it counts toward the entry limit only the entries that
/// have both attributes.
///
/// Anything else the reader would refuse ends the scan with the error the
/// reader gives it, in document order, even after a value was found: a
/// reference in text (row 6), too deep or too many entries (row 2), a
/// comment with `--`, a second root or an unknown prefix (row 12), and so
/// on. [`media_type_from_manifest`] sorts the error by its row. A cancel or
/// the deadline is looked for before each event.
fn root_media_type(
    bytes: &[u8],
    max_entries: u64,
    control: &ExecutionControl,
) -> Result<Option<Vec<u8>>, PackageError> {
    let refused = PackageError::code;
    let mut reader = NsReader::from_reader(bytes);
    reader.config_mut().check_comments = true;
    reader.config_mut().check_end_names = true;
    reader
        .resolver_mut()
        .set_max_declarations_per_element(MANIFEST_MAX_NAMESPACE_DECLARATIONS);
    let mut found = None;
    let mut entries = 0_u64;
    let mut root_seen = false;
    let mut root_closed = false;
    let mut depth = 0_u64;
    loop {
        control.check()?;
        let (namespace, event) = reader
            .read_resolved_event()
            .map_err(|_| refused("ODF_MANIFEST_XML_INVALID"))?;
        if matches!(namespace, ResolveResult::Unknown(_)) {
            return Err(refused("ODF_MANIFEST_NAMESPACE_PREFIX_UNKNOWN"));
        }
        let element = match &event {
            Event::Start(start) => {
                if root_closed {
                    return Err(refused("ODF_MANIFEST_MULTIPLE_ROOTS"));
                }
                if !root_seen {
                    if !in_namespace(&namespace, MANIFEST_NS)
                        || start.local_name().as_ref() != b"manifest"
                    {
                        return Err(refused("ODF_MANIFEST_ROOT_INVALID"));
                    }
                    root_seen = true;
                }
                depth += 1;
                if depth > MANIFEST_MAX_DEPTH {
                    return Err(PackageError::new(
                        Diagnostic::error("ODF_MANIFEST_DEPTH_EXCEEDED").boundary(
                            "xmlDepth",
                            depth,
                            MANIFEST_MAX_DEPTH,
                        ),
                    ));
                }
                Some(start)
            }
            Event::Empty(start) => {
                if !root_seen || root_closed {
                    return Err(refused("ODF_MANIFEST_ROOT_INVALID"));
                }
                Some(start)
            }
            Event::End(_) => {
                if depth == 0 {
                    return Err(refused("ODF_MANIFEST_XML_INVALID"));
                }
                depth -= 1;
                if depth == 0 {
                    root_closed = true;
                }
                None
            }
            Event::DocType(_) => return Err(refused("ODF_MANIFEST_DOCTYPE_FORBIDDEN")),
            Event::GeneralRef(_) => return Err(refused("ODF_MANIFEST_ENTITY_REFERENCE_FORBIDDEN")),
            Event::Eof => break,
            _ => None,
        };
        let Some(start) = element else {
            continue;
        };
        if !in_namespace(&namespace, MANIFEST_NS) || start.local_name().as_ref() != b"file-entry" {
            continue;
        }
        let mut full_path = None;
        let mut media_type = None;
        for attribute in start.attributes() {
            let attribute = attribute.map_err(|_| refused("ODF_MANIFEST_ATTRIBUTE_INVALID"))?;
            let (namespace, local) = reader.resolver().resolve_attribute(attribute.key);
            if matches!(namespace, ResolveResult::Unknown(_)) {
                return Err(refused("ODF_MANIFEST_NAMESPACE_PREFIX_UNKNOWN"));
            }
            if !in_namespace(&namespace, MANIFEST_NS) {
                continue;
            }
            let value = attribute
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|_| refused("ODF_MANIFEST_ATTRIBUTE_INVALID"))?
                .into_owned();
            match local.as_ref() {
                b"full-path" => full_path = Some(value),
                b"media-type" => media_type = Some(value),
                _ => {}
            }
        }
        // Without either attribute it is row 13: passed over, and not an
        // entry the reader would have counted.
        let (Some(full_path), Some(media_type)) = (full_path, media_type) else {
            continue;
        };
        entries += 1;
        if entries > max_entries {
            return Err(PackageError::new(
                Diagnostic::error("LIMIT_MANIFEST_ENTRY_COUNT_EXCEEDED").boundary(
                    "manifestFileEntries",
                    entries,
                    max_entries,
                ),
            ));
        }
        if found.is_none() && full_path == "/" {
            found = Some(media_type);
        }
    }
    if !root_seen || !root_closed || depth != 0 {
        return Err(refused("ODF_MANIFEST_ROOT_INVALID"));
    }
    Ok(found.map(String::into_bytes))
}

/// The ODF Toolkit validator's test for an entry name it will load
/// (`ZipHelper.isValidZipEntryFileName`): not empty; no `:` as the second
/// character; no `\`; not starting with `/`; no path segment that is exactly
/// `.` or `..`; no character below U+0020. Positions count UTF-16 code
/// units, as Java does.
///
/// One clause of the Java test is left out: `0xD800 <= c && c <= 0xDFFFF` on
/// a UTF-16 code unit `c`, whose upper bound is always true, so it rejects
/// every code unit from U+D800 up: all characters outside the BMP (emoji,
/// CJK Extension B onwards) and U+E000 to U+FFFF (full-width punctuation and
/// letters, compatibility ideographs). That is an upstream slip, not a rule,
/// and none of those characters makes extraction unsafe. A lone surrogate
/// cannot get here: a name that is not UTF-8 stops in the raw reader
/// (row 1).
fn is_safe_entry_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') {
        return false;
    }
    if name.encode_utf16().nth(1) == Some(u16::from(b':')) {
        return false;
    }
    if name
        .chars()
        .any(|character| character == '\\' || character < '\u{20}')
    {
        return false;
    }
    !name
        .split('/')
        .any(|segment| segment == "." || segment == "..")
}

/// The accepted set is [`OdfVersion::WITH_SCHEMAS`]; the comparison is
/// literal.
fn parse_version(value: &str) -> Option<OdfVersion> {
    OdfVersion::WITH_SCHEMAS
        .iter()
        .copied()
        .find(|version| version.as_str() == value)
}

/// Whether the root element of a well-formed part is
/// `{office}<local_name>`.
fn has_office_root(bytes: &[u8], local_name: &[u8]) -> bool {
    let mut reader = NsReader::from_reader(bytes);
    let mut buffer = Vec::new();
    loop {
        let Ok((namespace, event)) = reader.read_resolved_event_into(&mut buffer) else {
            return false;
        };
        match event {
            Event::Start(start) | Event::Empty(start) => {
                return in_namespace(&namespace, OFFICE_NS)
                    && start.local_name().as_ref() == local_name;
            }
            Event::Eof => return false,
            _ => buffer.clear(),
        }
    }
}

fn in_namespace(resolved: &ResolveResult<'_>, namespace: &[u8]) -> bool {
    matches!(resolved, ResolveResult::Bound(Namespace(value)) if *value == namespace)
}

fn is_generator(resolved: &ResolveResult<'_>, start: &BytesStart<'_>) -> bool {
    in_namespace(resolved, META_NS) && start.local_name().as_ref() == b"generator"
}

/// The character data of the first `meta:generator` element, including that
/// of any child elements, with leading and trailing spaces, tabs, CRs and
/// LFs removed.
fn generator(bytes: &[u8]) -> Option<String> {
    let mut reader = NsReader::from_reader(bytes);
    let mut buffer = Vec::new();
    // 0 outside the element, otherwise the depth inside it.
    let mut depth = 0_usize;
    let mut text = String::new();
    loop {
        let (namespace, event) = reader.read_resolved_event_into(&mut buffer).ok()?;
        match event {
            Event::Start(start) => {
                if depth > 0 {
                    depth += 1;
                } else if is_generator(&namespace, &start) {
                    depth = 1;
                }
            }
            Event::Empty(start) if depth == 0 && is_generator(&namespace, &start) => {
                return Some(String::new());
            }
            Event::End(_) if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    return Some(text.trim_matches([' ', '\t', '\r', '\n']).to_owned());
                }
            }
            Event::Text(content) if depth > 0 => text.push_str(&content.xml10_content().ok()?),
            Event::CData(content) if depth > 0 => text.push_str(&content.xml10_content().ok()?),
            Event::GeneralRef(reference) if depth > 0 => {
                let character = match reference.resolve_char_ref().ok()? {
                    Some(character) => character,
                    None => match reference.decode().ok()?.as_ref() {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "apos" => '\'',
                        "quot" => '"',
                        _ => return None,
                    },
                };
                text.push(character);
            }
            Event::Eof => return None,
            _ => {}
        }
        buffer.clear();
    }
}

#[cfg(test)]
mod tests;
