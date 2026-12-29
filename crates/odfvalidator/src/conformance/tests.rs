//! One test per row of the disposition table that the report implements,
//! named `row_<n>_...`. A test of an undetermined row asserts the code, not
//! only the status: a read failure is undetermined too.

use super::*;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

// Fixtures and runners.

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(relative)
}

fn options(conformance: Conformance, schema: SchemaSelection) -> ConformanceOptions {
    ConformanceOptions {
        conformance,
        schema,
        deadline: crate::default_deadline(),
    }
}

fn strict() -> ConformanceOptions {
    options(Conformance::Strict, SchemaSelection::Declared)
}

fn extended() -> ConformanceOptions {
    options(Conformance::Extended, SchemaSelection::Declared)
}

fn file_report(relative: &str, options: ConformanceOptions) -> ConformanceReport {
    conformance_report(&fixture(relative), &options, &Canceller::new())
}

fn package_report(entries: &[Entry], options: ConformanceOptions) -> ConformanceReport {
    cached_report(entries, options, &mut SchemaCache::default())
}

/// [`package_report`] for a test with many packages.
fn cached_report(
    entries: &[Entry],
    options: ConformanceOptions,
    schemas: &mut SchemaCache,
) -> ConformanceReport {
    let control = ExecutionControl::new(options.deadline);
    report_from_reader(&mut Cursor::new(zip(entries)), &options, &control, schemas)
}

fn json(report: &ConformanceReport) -> String {
    serde_json::to_string_pretty(report).unwrap()
}

/// (code, severity, region, part) of every diagnostic.
fn findings(report: &ConformanceReport) -> Vec<(&str, Severity, Region, Option<&str>)> {
    report
        .diagnostics
        .iter()
        .map(|diagnostic| {
            (
                diagnostic.code.as_str(),
                diagnostic.severity,
                diagnostic.region,
                diagnostic.part.as_deref(),
            )
        })
        .collect()
}

fn validated(report: &ConformanceReport) -> Vec<&str> {
    report.parts.iter().map(|part| part.part.as_str()).collect()
}

/// Undetermined with exactly this one diagnostic code; returns it.
fn assert_stopped<'a>(
    report: &'a ConformanceReport,
    kind: UndeterminedKind,
    code: &str,
) -> &'a ConformanceDiagnostic {
    assert_eq!(report.status, Status::Undetermined, "{}", json(report));
    assert_eq!(report.undetermined_kind, Some(kind), "{}", json(report));
    assert_eq!(report.diagnostics.len(), 1, "{}", json(report));
    assert!(report.parts.is_empty(), "{}", json(report));
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, code, "{}", json(report));
    diagnostic
}

fn assert_status(report: &ConformanceReport, status: Status) {
    assert_eq!(report.status, status, "{}", json(report));
    assert_eq!(report.undetermined_kind, None, "{}", json(report));
}

/// Every error-severity diagnostic is in `region`, and there is one.
fn assert_errors_in(report: &ConformanceReport, region: Region) {
    let errors = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .collect::<Vec<_>>();
    assert!(!errors.is_empty(), "{}", json(report));
    assert!(
        errors.iter().all(|diagnostic| diagnostic.region == region),
        "{}",
        json(report)
    );
}

fn has_code(report: &ConformanceReport, code: &str) -> bool {
    report
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == code)
}

// A ZIP writer that can produce what the tests need: any method value, local
// extra fields, any entry order, duplicate names.

#[derive(Debug, Clone)]
struct Entry {
    name: String,
    payload: Vec<u8>,
    flags: u16,
    method: u16,
    crc32: u32,
    size: u32,
    local_extra: Vec<u8>,
    central_extra: Vec<u8>,
    form: Form,
}

/// How an entry's headers are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Both headers say the same, whatever `flags` says.
    Plain,
    /// As fflate streams: the sizes and the CRC-32 are in a data descriptor
    /// that only the local header announces.
    LocalDescriptor,
    /// ZIP64 in both headers, with a 24-byte data descriptor.
    Zip64,
}

impl Entry {
    fn stored(name: &str, data: impl AsRef<[u8]>) -> Self {
        let data = data.as_ref();
        Self {
            name: name.to_owned(),
            payload: data.to_vec(),
            flags: 0,
            method: 0,
            crc32: crc32(data),
            size: u32::try_from(data.len()).unwrap(),
            local_extra: Vec::new(),
            central_extra: Vec::new(),
            form: Form::Plain,
        }
    }

    /// Deflated by the `zip` crate; the raw compressed bytes are copied.
    fn deflated(name: &str, data: impl AsRef<[u8]>) -> Self {
        let data = data.as_ref();
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            writer
                .start_file(
                    "x",
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated),
                )
                .unwrap();
            writer.write_all(data).unwrap();
            writer.finish().unwrap();
        }
        let mut archive = zip::ZipArchive::new(Cursor::new(cursor.into_inner())).unwrap();
        let mut raw = archive.by_index_raw(0).unwrap();
        let mut payload = Vec::new();
        raw.read_to_end(&mut payload).unwrap();
        Self {
            payload,
            method: 8,
            ..Self::stored(name, data)
        }
    }

    /// The method field in both headers; the payload stays as it is.
    fn method(mut self, method: u16) -> Self {
        self.method = method;
        self
    }

    /// `data`, written as the deflate stream `payload` (which need not be
    /// correct).
    fn deflate_stream(name: &str, data: impl AsRef<[u8]>, payload: Vec<u8>) -> Self {
        Self {
            payload,
            method: 8,
            ..Self::stored(name, data)
        }
    }

    /// The CRC-32 in both headers.
    fn crc(mut self, crc32: u32) -> Self {
        self.crc32 = crc32;
        self
    }

    /// The uncompressed size in both headers.
    fn size(mut self, size: u32) -> Self {
        self.size = size;
        self
    }

    /// The general-purpose flags in both headers.
    fn flags(mut self, flags: u16) -> Self {
        self.flags = flags;
        self
    }

    fn local_extra(mut self, extra: &[u8]) -> Self {
        self.local_extra = extra.to_vec();
        self
    }

    fn central_extra(mut self, extra: &[u8]) -> Self {
        self.central_extra = extra.to_vec();
        self
    }

    fn form(mut self, form: Form) -> Self {
        self.form = form;
        self
    }
}

/// A raw deflate stream of `data`, ended as `flush` says.
fn deflate_raw(data: &[u8], flush: flate2::FlushCompress) -> Vec<u8> {
    let mut compress = flate2::Compress::new(flate2::Compression::default(), false);
    let mut out = Vec::with_capacity(data.len() + 1024);
    compress.compress_vec(data, &mut out, flush).unwrap();
    assert_eq!(compress.total_in(), data.len() as u64);
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn zip(entries: &[Entry]) -> Vec<u8> {
    zip_with_end(entries, false)
}

/// [`zip`], with a ZIP64 end record that has every value if `zip64`.
fn zip_with_end(entries: &[Entry], zip64: bool) -> Vec<u8> {
    let u16le = |value: usize| u16::try_from(value).unwrap().to_le_bytes();
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let offset = u32::try_from(out.len()).unwrap();
        let packed = u32::try_from(entry.payload.len()).unwrap();
        let mut local = (entry.flags, entry.crc32, packed, entry.size);
        let mut in_central = (entry.flags, packed, entry.size, offset);
        let mut local_extra = entry.local_extra.clone();
        let mut central_extra = entry.central_extra.clone();
        let mut descriptor = Vec::new();
        if entry.form != Form::Plain {
            local = (entry.flags | 8, 0, 0, 0);
            descriptor.extend_from_slice(&0x0807_4b50_u32.to_le_bytes());
            descriptor.extend_from_slice(&entry.crc32.to_le_bytes());
        }
        if entry.form == Form::LocalDescriptor {
            descriptor.extend_from_slice(&packed.to_le_bytes());
            descriptor.extend_from_slice(&entry.size.to_le_bytes());
        }
        if entry.form == Form::Zip64 {
            let (packed, size) = (u64::from(packed), u64::from(entry.size));
            descriptor.extend_from_slice(&packed.to_le_bytes());
            descriptor.extend_from_slice(&size.to_le_bytes());
            (local.2, local.3) = (u32::MAX, u32::MAX);
            local_extra.extend_from_slice(&[1, 0, 16, 0]);
            local_extra.extend_from_slice(&[0; 16]);
            in_central = (entry.flags | 8, u32::MAX, u32::MAX, u32::MAX);
            central_extra.extend_from_slice(&[1, 0, 24, 0]);
            for value in [size, packed, u64::from(offset)] {
                central_extra.extend_from_slice(&value.to_le_bytes());
            }
        }
        let header = |signature: u32, out: &mut Vec<u8>| {
            out.extend_from_slice(&signature.to_le_bytes());
        };
        // Local header.
        header(0x0403_4b50, &mut out);
        out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        out.extend_from_slice(&local.0.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // time
        out.extend_from_slice(&0x21_u16.to_le_bytes()); // date: 1980-01-01
        out.extend_from_slice(&local.1.to_le_bytes());
        out.extend_from_slice(&local.2.to_le_bytes());
        out.extend_from_slice(&local.3.to_le_bytes());
        out.extend_from_slice(&u16le(entry.name.len()));
        out.extend_from_slice(&u16le(local_extra.len()));
        out.extend_from_slice(entry.name.as_bytes());
        out.extend_from_slice(&local_extra);
        out.extend_from_slice(&entry.payload);
        out.extend_from_slice(&descriptor);
        // Central header.
        header(0x0201_4b50, &mut central);
        central.extend_from_slice(&20_u16.to_le_bytes()); // made by: MS-DOS
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&in_central.0.to_le_bytes());
        central.extend_from_slice(&entry.method.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0x21_u16.to_le_bytes());
        central.extend_from_slice(&entry.crc32.to_le_bytes());
        central.extend_from_slice(&in_central.1.to_le_bytes());
        central.extend_from_slice(&in_central.2.to_le_bytes());
        central.extend_from_slice(&u16le(entry.name.len()));
        central.extend_from_slice(&u16le(central_extra.len()));
        central.extend_from_slice(&0_u16.to_le_bytes()); // comment
        central.extend_from_slice(&0_u16.to_le_bytes()); // disk
        central.extend_from_slice(&0_u16.to_le_bytes()); // internal attributes
        central.extend_from_slice(&0_u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&in_central.3.to_le_bytes());
        central.extend_from_slice(entry.name.as_bytes());
        central.extend_from_slice(&central_extra);
    }
    let central_offset = u32::try_from(out.len()).unwrap();
    out.extend_from_slice(&central);
    if zip64 {
        let record = out.len() as u64;
        out.extend_from_slice(&0x0606_4b50_u32.to_le_bytes());
        out.extend_from_slice(&44_u64.to_le_bytes());
        out.extend_from_slice(&[45, 0, 45, 0]); // made by, needed
        out.extend_from_slice(&[0; 8]); // disks
        for value in [
            entries.len() as u64,
            entries.len() as u64,
            central.len() as u64,
            u64::from(central_offset),
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&0x0706_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&record.to_le_bytes());
        out.extend_from_slice(&1_u32.to_le_bytes());
        out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        out.extend_from_slice(&[0xff; 16]);
        out.extend_from_slice(&0_u16.to_le_bytes());
        return out;
    }
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&u16le(entries.len()));
    out.extend_from_slice(&u16le(entries.len()));
    out.extend_from_slice(&u32::try_from(central.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

// Synthetic documents.

const TEXT: &str = "application/vnd.oasis.opendocument.text";
const DOCUMENT_NAMESPACES: &str = concat!(
    r#"xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" "#,
    r#"xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#
);

fn content(version: &str) -> String {
    content_with(version, "<text:p>x</text:p>")
}

fn content_with(version: &str, body: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content {DOCUMENT_NAMESPACES} office:version="{version}"><office:body><office:text>{body}</office:text></office:body></office:document-content>"#
    )
}

fn styles(version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles {DOCUMENT_NAMESPACES} office:version="{version}"/>"#
    )
}

fn meta(version: &str, generator: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" office:version="{version}"><office:meta><meta:generator>{generator}</meta:generator></office:meta></office:document-meta>"#
    )
}

/// A manifest listing `/`, `content.xml`, `styles.xml` and `extra` (raw
/// `file-entry` elements). ODF 1.0 and 1.1 have no `manifest:version`.
fn manifest(version: &str, extra: &str) -> String {
    typed_manifest(version, TEXT, extra)
}

/// [`manifest`] with `media_type` for `/`.
fn typed_manifest(version: &str, media_type: &str, extra: &str) -> String {
    let version_attribute = if ["1.0", "1.1"].contains(&version) {
        String::new()
    } else {
        format!(r#" manifest:version="{version}""#)
    };
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"{}>"#,
            r#"<manifest:file-entry manifest:full-path="/" manifest:media-type="{}"/>"#,
            r#"<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>"#,
            r#"<manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/>"#,
            "{}</manifest:manifest>"
        ),
        version_attribute, media_type, extra
    )
}

fn file_entry(path: &str, media_type: &str) -> String {
    format!(
        r#"<manifest:file-entry manifest:full-path="{path}" manifest:media-type="{media_type}"/>"#
    )
}

/// A valid text document of `version`: mimetype, content.xml, styles.xml,
/// META-INF/manifest.xml.
fn document(version: &str) -> Vec<Entry> {
    vec![
        Entry::stored(MIMETYPE, TEXT),
        Entry::stored("content.xml", content(version)),
        Entry::stored("styles.xml", styles(version)),
        Entry::stored(MANIFEST, manifest(version, "")),
    ]
}

/// `entries` with the entry named `name` replaced by `entry`, or `entry`
/// appended if there is none.
fn with(mut entries: Vec<Entry>, entry: Entry) -> Vec<Entry> {
    match entries
        .iter()
        .position(|candidate| candidate.name == entry.name)
    {
        Some(index) => entries[index] = entry,
        None => entries.push(entry),
    }
    entries
}

fn without(mut entries: Vec<Entry>, name: &str) -> Vec<Entry> {
    entries.retain(|entry| entry.name != name);
    entries
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n not really a picture";

const SPREADSHEET: &str = "application/vnd.oasis.opendocument.spreadsheet";
const FORMULA_TYPE: &str = "application/vnd.oasis.opendocument.formula";

/// A spreadsheet `content.xml` with one cell holding `cell`.
fn spreadsheet_content(version: &str, cell: &str) -> String {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content {} "#,
            r#"xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" office:version="{}">"#,
            r#"<office:body><office:spreadsheet><table:table table:name="S"><table:table-column/>"#,
            r#"<table:table-row><table:table-cell>{}</table:table-cell></table:table-row>"#,
            r#"</table:table></office:spreadsheet></office:body></office:document-content>"#
        ),
        DOCUMENT_NAMESPACES, version, cell
    )
}

/// MathML as a formula object's `content.xml`: without a DOCTYPE, as
/// LibreOffice writes it, or with one, as OpenOffice.org did.
fn mathml(doctype: bool) -> &'static str {
    if doctype {
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<!DOCTYPE math:math PUBLIC "-//OpenOffice.org//DTD Modified W3C MathML 1.01//EN" "math.dtd">"#,
            r#"<math:math xmlns:math="http://www.w3.org/1998/Math/MathML"><math:mi>x</math:mi></math:math>"#
        )
    } else {
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<math xmlns="http://www.w3.org/1998/Math/MathML" display="block"><semantics><mi>x</mi>"#,
            r#"<annotation encoding="StarMath 5.0">x</annotation></semantics></math>"#
        )
    }
}

/// `document(version)` with a sub-document of `media_type` in `Object 1/`
/// holding `files`, all of them listed in the manifest.
fn with_object(version: &str, media_type: &str, files: &[(&str, &str)]) -> Vec<Entry> {
    let mut listed = file_entry("Object 1/", media_type);
    for (file, _) in files {
        listed.push_str(&file_entry(&format!("Object 1/{file}"), "text/xml"));
    }
    let mut entries = with(
        document(version),
        Entry::stored(MANIFEST, manifest(version, &listed)),
    );
    for (file, data) in files {
        entries.push(Entry::stored(&format!("Object 1/{file}"), data));
    }
    entries
}

// The controls: the synthetic documents and the valid fixture are valid,
// so a test that expects a finding cannot pass on a broken base.

#[test]
fn synthetic_documents_are_valid_in_every_version_and_mode() {
    for version in ["1.0", "1.1", "1.2", "1.3", "1.4"] {
        for options in [strict(), extended()] {
            let report = package_report(&document(version), options);
            assert_status(&report, Status::Valid);
            assert!(report.diagnostics.is_empty(), "{}", json(&report));
            assert_eq!(report.odf_version.as_deref(), Some(version));
            let schemas = format!("odf-{version}-");
            assert!(
                report
                    .parts
                    .iter()
                    .all(|part| part.schema_asset_id.starts_with(&schemas)),
                "{}",
                json(&report)
            );
            assert_eq!(report.mimetype.as_deref(), Some(TEXT));
            assert_eq!(
                validated(&report),
                [MANIFEST, "content.xml", "styles.xml"],
                "{}",
                json(&report)
            );
        }
    }
}

#[test]
fn valid_fixture_is_valid_with_its_metadata() {
    for options in [strict(), extended()] {
        let report = file_report("corpus/CORPUS-ODT-MIN.odt", options);
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
        assert_eq!(report.odf_version.as_deref(), Some("1.4"));
        assert_eq!(report.mimetype.as_deref(), Some(TEXT));
        assert_eq!(
            validated(&report),
            [
                MANIFEST,
                "content.xml",
                "styles.xml",
                "meta.xml",
                "settings.xml"
            ]
        );
    }
}

#[test]
fn conformance_selects_foreign_content_filtering() {
    let strict = file_report("extended-conformance/EXTENDED-FOREIGN.odt", strict());
    let extended = file_report("extended-conformance/EXTENDED-FOREIGN.odt", extended());
    assert_status(&strict, Status::Invalid);
    assert!(has_code(&strict, "ODF_SCHEMA_INVALID"), "{}", json(&strict));
    assert_status(&extended, Status::Valid);
}

#[test]
fn the_same_input_gives_the_same_report() {
    let first = json(&file_report("invalid/INVALID-SCHEMA-ODT.odt", strict()));
    let second = json(&file_report("invalid/INVALID-SCHEMA-ODT.odt", strict()));
    assert_eq!(first, second);
}

#[test]
fn a_path_that_cannot_be_opened_is_a_tool_failure() {
    for (path, cause) in [
        ("absent/NO-SUCH-FILE.odt", "SOURCE_OPEN_FAILED"),
        ("corpus", "SOURCE_NOT_REGULAR_FILE"),
    ] {
        let report = file_report(path, strict());
        let diagnostic = assert_stopped(&report, UndeterminedKind::Other, "ODF_VALIDATOR_FAILURE");
        assert_eq!(diagnostic.cause.as_deref(), Some(cause));
    }
}

#[test]
fn the_report_serializes_as_camel_case_json() {
    let report = ConformanceReport::validator_failure("WRONG_THREAD");
    assert_eq!(
        serde_json::to_string(&report).unwrap(),
        concat!(
            r#"{"status":"undetermined","undeterminedKind":"other","odfVersion":null,"#,
            r#""mimetype":null,"generator":null,"parts":[],"diagnostics":[{"code":"ODF_VALIDATOR_FAILURE","#,
            r#""severity":"error","region":"other","part":null,"line":null,"column":null,"#,
            r#""message":"The validator could not produce a trustworthy verdict","cause":"WRONG_THREAD"}]}"#
        )
    );
}

// The status rule.

#[test]
fn status_undetermined_beats_invalid() {
    // Step 6 finds the manifest missing (an error); step 7 then stops on a
    // DOCTYPE. The error found first does not survive.
    let doctype = format!(
        "<?xml version=\"1.0\"?><!DOCTYPE office:document-content>{}",
        content("1.3").trim_start_matches(r#"<?xml version="1.0" encoding="UTF-8"?>"#)
    );
    let entries = with(
        without(document("1.3"), MANIFEST),
        Entry::stored("content.xml", doctype),
    );
    let report = package_report(&entries, strict());
    assert_stopped(&report, UndeterminedKind::Other, "XML_DTD_FORBIDDEN");
}

// The rows.

#[test]
fn row_1_an_unreadable_package_is_undetermined() {
    for (path, code) in [
        (
            "invalid/INVALID-CORRUPT-TRUNCATED-CENTRAL.odt",
            "ZIP_EOCD_MISSING",
        ),
        (
            "invalid/INVALID-CORRUPT-CRC.odt",
            "ZIP_DATA_DESCRIPTOR_MISMATCH",
        ),
    ] {
        let report = file_report(path, strict());
        let diagnostic = assert_stopped(&report, UndeterminedKind::Other, code);
        assert_eq!(diagnostic.region, Region::Other);
        assert_eq!(disposition(code).row, 1);
    }
}

#[test]
fn row_1_a_part_that_is_read_must_match_its_sizes_crc_and_deflate_stream() {
    let body = content("1.3");
    let finished = deflate_raw(body.as_bytes(), flate2::FlushCompress::Finish);
    // The control: a complete stream reads.
    let report = package_report(
        &with(
            document("1.3"),
            Entry::deflate_stream("content.xml", &body, finished.clone()),
        ),
        strict(),
    );
    assert_status(&report, Status::Valid);

    let wrong_crc = crc32(body.as_bytes()) ^ 1;
    let unfinished = deflate_raw(body.as_bytes(), flate2::FlushCompress::Sync);
    let mut trailing = finished.clone();
    trailing.extend_from_slice(b"not part of the stream");
    let size = u32::try_from(body.len()).unwrap();
    for (entry, code) in [
        // Both headers agree on the wrong CRC-32.
        (
            Entry::stored("content.xml", &body).crc(wrong_crc),
            "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
        ),
        (
            Entry::deflate_stream("content.xml", &body, finished.clone()).crc(wrong_crc),
            "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
        ),
        // The whole output, but no final block.
        (
            Entry::deflate_stream("content.xml", &body, unfinished),
            "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
        ),
        // A complete stream, then other bytes inside the compressed size.
        (
            Entry::deflate_stream("content.xml", &body, trailing),
            "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
        ),
        // More, or less, than the declared size.
        (
            Entry::stored("content.xml", &body).size(size - 1),
            "ENTRY_ACTUAL_SIZE_MISMATCH",
        ),
        (
            Entry::deflate_stream("content.xml", &body, finished.clone()).size(size + 1),
            "ENTRY_ACTUAL_SIZE_MISMATCH",
        ),
    ] {
        let report = package_report(&with(document("1.3"), entry), strict());
        let diagnostic = assert_stopped(&report, UndeterminedKind::Other, code);
        assert_eq!(diagnostic.part.as_deref(), Some("content.xml"));
        assert_eq!(disposition(code).row, 1);
    }
}

/// A source that appends bytes to itself at the `nth` seek to `position`.
struct GrowingSource {
    inner: Cursor<Vec<u8>>,
    position: u64,
    nth: usize,
    seen: usize,
}

impl Read for GrowingSource {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Seek for GrowingSource {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        if to == SeekFrom::Start(self.position) {
            self.seen += 1;
            if self.seen == self.nth {
                self.inner.get_mut().extend_from_slice(b"appended");
            }
        }
        self.inner.seek(to)
    }
}

#[test]
fn row_1_a_source_whose_length_changes_while_it_is_read_is_undetermined() {
    // The mimetype entry is first, so its data starts at 30 + 8. The raw
    // reader seeks there once to hash it; the second seek is step 5 reading
    // it, after the structure was read.
    let mut source = GrowingSource {
        inner: Cursor::new(zip(&document("1.3"))),
        position: 38,
        nth: 2,
        seen: 0,
    };
    let control = ExecutionControl::new(crate::default_deadline());
    let report = report_from_reader(
        &mut source,
        &strict(),
        &control,
        &mut SchemaCache::default(),
    );
    assert_eq!(source.seen, 2, "the source never grew");
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "SOURCE_CHANGED_DURING_INSPECTION",
    );
}

#[test]
fn row_1_a_changed_source_wins_over_an_unsupported_version() {
    // `nth` 2 is the read of the entry at `position`, after the structure
    // was read; `nth` 0 never grows the source.
    let run = |entries: &[Entry], position: u64, nth: usize| {
        let bytes = zip(entries);
        let length = bytes.len();
        let mut source = GrowingSource {
            inner: Cursor::new(bytes),
            position,
            nth,
            seen: 0,
        };
        let control = ExecutionControl::new(crate::default_deadline());
        let report = report_from_reader(
            &mut source,
            &strict(),
            &control,
            &mut SchemaCache::default(),
        );
        assert_eq!(source.inner.get_ref().len() != length, nth == 2);
        report
    };
    // The review's case: the root declares 1.5 and the source grows on the
    // `mimetype` read.
    let root = document("1.5");
    let report = run(&root, 38, 2);
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "SOURCE_CHANGED_DURING_INSPECTION",
    );
    let report = run(&root, 38, 0);
    assert_stopped(&report, UndeterminedKind::Other, "ODF_VERSION_UNSUPPORTED");
    // A sub-document declares 1.5 and the source grows on its last read.
    let object = with_object("1.3", TEXT, &[("content.xml", &content("1.5"))]);
    let bytes = zip(&object);
    // The name in its local header, which is 30 bytes before it; the
    // manifest names it too.
    let name = b"Object 1/content.xml";
    let at = (30..bytes.len() - name.len())
        .find(|&at| bytes[at..].starts_with(name) && bytes[at - 30..].starts_with(b"PK\x03\x04"))
        .unwrap();
    let position = (at + name.len()) as u64;
    let report = run(&object, position, 2);
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "SOURCE_CHANGED_DURING_INSPECTION",
    );
    let report = run(&object, position, 0);
    let diagnostic = assert_stopped(&report, UndeterminedKind::Other, "ODF_VERSION_UNSUPPORTED");
    assert_eq!(diagnostic.part.as_deref(), Some("Object 1/content.xml"));
}

#[test]
fn row_1_an_entry_that_is_not_read_is_checked_by_its_headers_only() {
    // Both headers agree on a wrong CRC-32; the picture is never decoded.
    let entries = with(
        with(
            document("1.3"),
            Entry::stored(
                MANIFEST,
                manifest("1.3", &file_entry("Pictures/a.png", "image/png")),
            ),
        ),
        Entry::stored("Pictures/a.png", PNG).crc(crc32(PNG) ^ 1),
    );
    let report = package_report(&entries, strict());
    assert_status(&report, Status::Valid);
    assert!(report.diagnostics.is_empty(), "{}", json(&report));
}

/// The forms the raw reader reads for validation only. What each one needs
/// is tested in `odf_package::zipraw`; here, that the report uses them.
#[test]
fn row_1_the_zip_forms_other_writers_produce_are_validated() {
    let schemas = &mut SchemaCache::default();
    let mut verdict = |bytes: Vec<u8>, options: ConformanceOptions| {
        let control = ExecutionControl::new(options.deadline);
        report_from_reader(&mut Cursor::new(bytes), &options, &control, schemas)
    };
    // Every entry, but in the ZIP64 form not `mimetype`, which may have no
    // extra field.
    let written = |form: Form, content_xml: &str| {
        document("1.3")
            .into_iter()
            .map(|entry| match entry.name.as_str() {
                MIMETYPE if form == Form::Zip64 => entry,
                "content.xml" => Entry::deflated("content.xml", content_xml).form(form),
                _ => entry.form(form),
            })
            .collect::<Vec<_>>()
    };
    let bad = content_with("1.3", "<text:no-such-element/>");
    for (form, zip64_end) in [
        (Form::LocalDescriptor, false),
        (Form::Zip64, false),
        (Form::Zip64, true),
        (Form::Plain, true),
    ] {
        let label = format!("{form:?} {zip64_end}");
        let good = zip_with_end(&written(form, &content("1.3")), zip64_end);
        for options in [strict(), extended()] {
            let report = verdict(good.clone(), options);
            assert_status(&report, Status::Valid);
            assert_eq!(validated(&report).len(), 3, "{label}");
            // Reading the package is not finding it valid.
            let bad = zip_with_end(&written(form, &bad), zip64_end);
            let report = verdict(bad, options);
            assert_status(&report, Status::Invalid);
            assert!(has_code(&report, "ODF_SCHEMA_INVALID"), "{label}");
        }
        // Only the validator reads them.
        assert!(
            odf_package::zipraw::read_raw_zip(&mut Cursor::new(good)).is_err(),
            "{label}"
        );
    }
    // The ZIP64 field in the mimetype entry's header is an extra field.
    let entries = with(
        document("1.3"),
        Entry::stored(MIMETYPE, TEXT).form(Form::Zip64),
    );
    let report = package_report(&entries, strict());
    assert_status(&report, Status::Invalid);
    assert!(has_code(&report, "ODF_MIMETYPE_EXTRA_FIELD"));
    // An entry with neither its descriptor nor ZIP64 sizes to go by.
    let mut bytes = zip(&written(Form::LocalDescriptor, &content("1.3")));
    let descriptor = bytes
        .windows(4)
        .position(|window| window == [0x50, 0x4b, 7, 8])
        .unwrap();
    bytes[descriptor + 8] ^= 1;
    let report = verdict(bytes, strict());
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "ZIP_DATA_DESCRIPTOR_MISMATCH",
    );
}

/// A flag announces a data descriptor and there is none: the data decides,
/// also for an entry that is not read otherwise.
#[test]
fn row_1_every_entry_without_its_descriptor_is_decompressed() {
    let schemas = &mut SchemaCache::default();
    let picture = |entry: Entry| {
        with(
            with(
                document("1.3"),
                Entry::stored(
                    MANIFEST,
                    manifest("1.3", &file_entry("Pictures/a.png", "image/png")),
                ),
            ),
            entry,
        )
    };
    // The first one in the LibreOffice document is an empty file, deflated:
    // its CRC-32 and its size are zero.
    for entry in [
        Entry::stored("Pictures/a.png", PNG),
        Entry::deflated("Pictures/a.png", PNG),
        Entry::deflated("Pictures/a.png", []),
        Entry::stored("Pictures/a.png", []),
    ] {
        let report = cached_report(&picture(entry.flags(8)), strict(), schemas);
        assert_status(&report, Status::Valid);
    }
    let wrong = [
        (
            Entry::stored("Pictures/a.png", PNG).crc(crc32(PNG) ^ 1),
            "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
        ),
        (
            Entry::deflated("Pictures/a.png", PNG).size(PNG.len() as u32 + 1),
            "ENTRY_ACTUAL_SIZE_MISMATCH",
        ),
        (
            Entry::stored("Pictures/a.png", PNG).method(8),
            "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
        ),
        (
            Entry::stored("Pictures/a.png", PNG).method(12),
            "ZIP_COMPRESSION_UNSUPPORTED",
        ),
    ];
    for (entry, code) in wrong {
        let report = cached_report(&picture(entry.clone().flags(8)), strict(), schemas);
        let diagnostic = assert_stopped(&report, UndeterminedKind::Other, code);
        assert_eq!(diagnostic.part.as_deref(), Some("Pictures/a.png"));
        // The control: with no flag, nothing asks for the data.
        let report = cached_report(&picture(entry), strict(), schemas);
        assert_eq!(report.undetermined_kind, None, "{}", json(&report));
    }
}

#[test]
fn row_2_each_limit_on_what_the_central_directory_declares_stops_validation() {
    // More entries than the limit.
    let mut many = document("1.3");
    for index in 0..10_000 {
        many.push(Entry::stored(&format!("f{index}"), ""));
    }
    // One entry declaring more than the per-entry limit.
    let large = with(
        document("1.3"),
        Entry::deflate_stream("big.bin", "", b"x".to_vec()).size(256 * 1024 * 1024 + 1),
    );
    // Five entries within the per-entry and ratio limits, over the total.
    let mut total = document("1.3");
    for index in 0..5 {
        total.push(
            Entry::deflate_stream(&format!("t{index}.bin"), "", vec![0; 240_000]).size(230_000_000),
        );
    }
    // Over the compression ratio.
    let ratio = with(
        document("1.3"),
        Entry::deflate_stream("r.bin", "", vec![0; 100]).size(2_000_000),
    );
    for (entries, code) in [
        (many, "LIMIT_ENTRY_COUNT_EXCEEDED"),
        (large, "LIMIT_ENTRY_SIZE_EXCEEDED"),
        (total, "LIMIT_TOTAL_SIZE_EXCEEDED"),
        (ratio, "LIMIT_COMPRESSION_RATIO_EXCEEDED"),
    ] {
        let report = package_report(&entries, strict());
        assert_stopped(&report, UndeterminedKind::Other, code);
        assert_eq!(disposition(code).row, 2);
    }
}

/// A source that cancels the run on the read of exactly the bytes `0..at`:
/// for a package with one entry, the raw reader's last read, the hash of the
/// local record. (Its first read, of the end record, takes the whole small
/// file.)
struct CancellingSource {
    inner: Cursor<Vec<u8>>,
    at: u64,
    flag: Arc<AtomicBool>,
}

impl Read for CancellingSource {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let start = self.inner.position();
        let count = self.inner.read(buffer)?;
        if start == 0 && count as u64 == self.at {
            self.flag.store(true, Ordering::Release);
        }
        Ok(count)
    }
}

impl Seek for CancellingSource {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

#[test]
fn row_2_a_cancel_during_the_last_raw_read_wins_over_row_10() {
    let control = ExecutionControl::new(crate::default_deadline());
    let mut source = CancellingSource {
        // One entry, no mimetype, no manifest: its local record is 30 + 5 +
        // 5 bytes.
        inner: Cursor::new(zip(&[Entry::stored("a.txt", "hello")])),
        at: 40,
        flag: control.cancellation_handle(),
    };
    let report = report_from_reader(
        &mut source,
        &strict(),
        &control,
        &mut SchemaCache::default(),
    );
    assert!(
        source.flag.load(Ordering::Acquire),
        "the run was never cancelled"
    );
    let diagnostic = assert_stopped(&report, UndeterminedKind::Other, "CANCELLED");
    assert_eq!(diagnostic.region, Region::Other);
}

#[test]
fn row_2_a_pending_cancel_wins_at_every_entry_read_and_in_the_sub_document_selection() {
    // A part that must be read and has a method no reader knows: without
    // the cancel it would stop under row 9.
    let mut reader = Cursor::new(zip(
        &[Entry::stored("Object 1/content.xml", "x").method(99)],
    ));
    let control = ExecutionControl::new(crate::default_deadline());
    let raw = read_raw_zip_for_validation(&mut reader, &control, 10_000)
        .unwrap()
        .report;
    let model = odf_package::manifest::read_manifest(
        manifest("1.3", &file_entry("Object 1/", SPREADSHEET)).as_bytes(),
        100,
    )
    .unwrap();
    control.cancellation_handle().store(true, Ordering::Release);
    let mut run = Run {
        reader: &mut reader,
        options: strict(),
        control: &control,
        limits: ResourceLimits::default(),
        metadata: Metadata::default(),
        diagnostics: Vec::new(),
        parts: Vec::new(),
        schema_invalid: false,
    };
    let Err(abort) = run.read_entry(&raw.entries[0]) else {
        panic!("the read went ahead");
    };
    assert_eq!(abort.diagnostic.code, "CANCELLED");
    let Err(abort) = run.select_sub_documents(&model) else {
        panic!("the selection went ahead");
    };
    assert_eq!(abort.diagnostic.code, "CANCELLED");
}

#[test]
fn row_2_a_pending_cancel_wins_in_the_structure_check_and_the_manifest_recovery() {
    let code = |error: PackageError| error.diagnostic().code.clone();
    let control = ExecutionControl::new(crate::default_deadline());
    // A row 6 condition, and a manifest row 13 recovers a value from.
    let reference = content("1.3").replacen("xmlns:office:1.0", "xmlns:office:1.&#48;", 1);
    let missing = manifest(
        "1.3",
        r#"<manifest:file-entry manifest:full-path="Pictures/a.png"/>"#,
    );
    // Controls: without the cancel.
    let error = check_structure(reference.as_bytes(), "content.xml", &control).unwrap_err();
    assert_eq!(code(error), "XML_NAMESPACE_REFERENCE_UNSUPPORTED");
    let recovered = root_media_type(missing.as_bytes(), 100, &control).unwrap();
    assert_eq!(recovered.as_deref(), Some(TEXT.as_bytes()));
    control.cancellation_handle().store(true, Ordering::Release);
    let error = check_structure(reference.as_bytes(), "content.xml", &control).unwrap_err();
    assert_eq!(code(error), "CANCELLED");
    let error = root_media_type(missing.as_bytes(), 100, &control).unwrap_err();
    assert_eq!(code(error), "CANCELLED");
}

#[test]
fn row_1_the_payload_buffer_follows_what_arrives_not_what_is_declared() {
    // An entry that declares 1 MiB.
    let bytes = zip(&[Entry::deflate_stream("a", "", b"x".to_vec()).size(1 << 20)]);
    let control = ExecutionControl::new(crate::default_deadline());
    let raw = read_raw_zip_for_validation(&mut Cursor::new(bytes), &control, 10_000)
        .unwrap()
        .report;
    let entry = &raw.entries[0];
    assert_eq!(entry.uncompressed_bytes, 1 << 20);
    let payload = Payload::new(entry, true);
    assert!(
        payload.bytes.capacity() <= READ_CHUNK,
        "{}",
        payload.bytes.capacity()
    );
    // A chunk that would pass the declared size is refused before it is
    // kept.
    let small = RawEntry {
        uncompressed_bytes: 10,
        ..entry.clone()
    };
    let mut payload = Payload::new(&small, true);
    payload.push(b"1234").unwrap();
    let error = payload.push(b"5678901").unwrap_err();
    assert_eq!(error.diagnostic().code, "ENTRY_ACTUAL_SIZE_MISMATCH");
    assert_eq!(payload.bytes, b"1234");
    // An entry that is only checked is not kept, and checked all the same.
    let checked = |crc32: u32, chunks: &[&[u8]]| {
        let entry = RawEntry {
            crc32,
            ..small.clone()
        };
        let mut payload = Payload::new(&entry, false);
        for chunk in chunks {
            payload.push(chunk)?;
        }
        assert_eq!(payload.bytes.capacity(), 0);
        payload.finish()
    };
    let crc32 = crc32fast::hash(b"1234567890");
    assert_eq!(checked(crc32, &[b"1234", b"567890"]).unwrap(), b"");
    const SIZE: &str = "ENTRY_ACTUAL_SIZE_MISMATCH";
    const CRC: &str = "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR";
    for (crc32, chunks, code) in [
        (crc32, ["1234", ""], SIZE),
        (crc32, ["1234", "5678901"], SIZE),
        (crc32 ^ 1, ["1234", "567890"], CRC),
    ] {
        let error = checked(crc32, &chunks.map(str::as_bytes)).unwrap_err();
        assert_eq!(error.diagnostic().code, code);
    }
}

#[test]
fn row_2_the_deadline_and_a_cancel_stop_validation() {
    let report = file_report(
        "corpus/CORPUS-ODT-MIN.odt",
        ConformanceOptions {
            deadline: Duration::ZERO,
            ..strict()
        },
    );
    assert_stopped(&report, UndeterminedKind::Other, "DEADLINE_EXCEEDED");

    let canceller = Arc::new(Canceller::new());
    let done = Arc::new(AtomicBool::new(false));
    let spinner = {
        let (canceller, done) = (Arc::clone(&canceller), Arc::clone(&done));
        thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                canceller.cancel();
            }
        })
    };
    let report = conformance_report(&fixture("corpus/CORPUS-LARGE.ods"), &strict(), &canceller);
    done.store(true, Ordering::Release);
    spinner.join().unwrap();
    assert_stopped(&report, UndeterminedKind::Other, "CANCELLED");
}

#[test]
fn row_3_a_panic_in_the_schema_adapter_is_undetermined() {
    let abort =
        adapter(|| -> Result<(), AdapterError> { panic!("controlled test panic") }).unwrap_err();
    assert_eq!(abort.kind, UndeterminedKind::Other);
    assert_eq!(abort.diagnostic.code, "ODF_VALIDATOR_FAILURE");
    assert_eq!(abort.diagnostic.cause.as_deref(), Some("VALIDATOR_PANIC"));
}

#[test]
fn row_5_unsafe_and_duplicate_entry_names_are_undetermined() {
    for (path, code, part) in [
        (
            "invalid/INVALID-PATH-BACKSLASH.odt",
            "ZIP_ENTRY_PATH_INVALID",
            "bad\\name.bin",
        ),
        (
            "invalid/INVALID-PATH-ABSOLUTE.odt",
            "ZIP_ENTRY_PATH_INVALID",
            "/absolute.bin",
        ),
        (
            "invalid/INVALID-PATH-TRAVERSAL.odt",
            "ZIP_ENTRY_PATH_INVALID",
            "../escape.bin",
        ),
        (
            "invalid/INVALID-PATH-EXACT-DUPLICATE.odt",
            "ZIP_ENTRY_EXACT_DUPLICATE",
            "duplicate.bin",
        ),
    ] {
        let report = file_report(path, strict());
        let diagnostic = assert_stopped(&report, UndeterminedKind::Other, code);
        assert_eq!(diagnostic.part.as_deref(), Some(part), "{path}");
    }
}

#[test]
fn row_5_entry_names_follow_the_odf_toolkit_discriminant() {
    for unsafe_name in [
        "", "/a", "a\\b", "C:x", ".", "..", "./a", "a/../b", "a/.", "a/..", "a\u{1}b", "a\u{1f}",
        "a:b",
    ] {
        assert!(!is_safe_entry_name(unsafe_name), "{unsafe_name:?}");
    }
    for safe_name in [
        "a",
        "Object 1/content.xml",
        "...",
        ".a/b",
        "a./b",
        "a//b",
        "a/",
        "ab:c",
        "Pictures/é.png",
    ] {
        assert!(is_safe_entry_name(safe_name), "{safe_name:?}");
    }
}

#[test]
fn row_6_xml_the_preflight_does_not_read_is_undetermined() {
    for path in ["DTD.odt", "XXE-INTERNAL.odt", "XXE-EXTERNAL.odt"] {
        let report = file_report(&format!("resource-failures/fixtures/{path}"), strict());
        assert_stopped(&report, UndeterminedKind::Other, "XML_DTD_FORBIDDEN");
    }
    let utf16 = std::iter::once(0xfeff_u16)
        .chain(content("1.3").replace("UTF-8", "UTF-16").encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let report = package_report(
        &with(document("1.3"), Entry::stored("content.xml", utf16)),
        strict(),
    );
    let diagnostic = assert_stopped(&report, UndeterminedKind::Other, "XML_ENCODING_UNSUPPORTED");
    assert_eq!(diagnostic.part.as_deref(), Some("content.xml"));
}

/// Python's ElementTree declares `us-ascii`.
#[test]
fn row_6_an_ascii_declaration_is_read_if_every_byte_is_ascii() {
    let schemas = &mut SchemaCache::default();
    let declared =
        |encoding: &str, body: &str| content_with("1.3", body).replacen("UTF-8", encoding, 1);
    let body = "<text:p>&#x4e2d;</text:p>";
    for encoding in ["us-ascii", "US-ASCII", "ascii", "Ascii"] {
        let entries = document("1.3")
            .into_iter()
            .map(|entry| match entry.name.as_str() {
                MIMETYPE => entry,
                "content.xml" => Entry::stored("content.xml", declared(encoding, body)),
                name => Entry::stored(
                    name,
                    String::from_utf8(entry.payload.clone())
                        .unwrap()
                        .replacen("UTF-8", encoding, 1),
                ),
            })
            .collect::<Vec<_>>();
        for options in [strict(), extended()] {
            let report = cached_report(&entries, options, schemas);
            assert_status(&report, Status::Valid);
            assert_eq!(validated(&report).len(), 3, "{}", json(&report));
        }
        // It is read, so what is wrong in it is found, also after the
        // foreign-content filter rewrote it.
        let bad = declared(
            encoding,
            r#"<text:p xmlns:x="urn:x" x:a="1"/><text:no-such-element/>"#,
        );
        for options in [strict(), extended()] {
            let entries = with(document("1.3"), Entry::stored("content.xml", bad.clone()));
            let report = cached_report(&entries, options, schemas);
            assert_status(&report, Status::Invalid);
        }
        // One other byte, in the text, a comment, or as a BOM.
        for xml in [
            declared(encoding, "<text:p>中</text:p>"),
            declared(encoding, "<text:p/><!-- é -->"),
            format!("\u{feff}{}", declared(encoding, body)),
        ] {
            let entries = with(document("1.3"), Entry::stored("content.xml", xml));
            let report = cached_report(&entries, strict(), schemas);
            assert_stopped(&report, UndeterminedKind::Other, "XML_ENCODING_UNSUPPORTED");
        }
    }
    // Other names, though every byte is ASCII.
    for encoding in ["ISO-8859-1", "windows-1252", "ANSI_X3.4-1968", "Big5"] {
        let entries = with(
            document("1.3"),
            Entry::stored("content.xml", declared(encoding, body)),
        );
        let report = cached_report(&entries, strict(), schemas);
        assert_stopped(&report, UndeterminedKind::Other, "XML_ENCODING_UNSUPPORTED");
    }
}

#[test]
fn row_6_a_reference_in_a_namespace_declaration_is_undetermined() {
    let office = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
    let office_ref = "urn:oasis:names:tc:opendocument:xmlns:office:1.&#48;";
    let meta_ref = "urn:oasis:names:tc:opendocument:xmlns:meta:1.&#48;";
    let manifest_ns = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
    let manifest_ref = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.&#48;";
    let with_meta = |meta: String| {
        let mut entries = with(
            document("1.3"),
            Entry::stored(
                MANIFEST,
                manifest("1.3", &file_entry("meta.xml", "text/xml")),
            ),
        );
        entries.push(Entry::stored("meta.xml", meta));
        entries
    };
    let cases = [
        (
            with(
                document("1.3"),
                Entry::stored(
                    "content.xml",
                    content("1.3").replacen(office, office_ref, 1),
                ),
            ),
            "content.xml",
        ),
        (
            with_meta(meta("1.3", "Generator &amp; build").replacen(
                "urn:oasis:names:tc:opendocument:xmlns:meta:1.0",
                meta_ref,
                1,
            )),
            "meta.xml",
        ),
        (
            with(
                document("1.3"),
                Entry::stored(
                    MANIFEST,
                    manifest("1.3", "").replacen(manifest_ns, manifest_ref, 1),
                ),
            ),
            MANIFEST,
        ),
    ];
    for (entries, part) in cases {
        for options in [strict(), extended()] {
            let report = package_report(&entries, options);
            let diagnostic = assert_stopped(
                &report,
                UndeterminedKind::Other,
                "XML_NAMESPACE_REFERENCE_UNSUPPORTED",
            );
            assert_eq!(diagnostic.region, Region::Other);
            assert_eq!(diagnostic.part.as_deref(), Some(part));
        }
    }
    // The control: the same meta.xml without the reference.
    let report = package_report(&with_meta(meta("1.3", "Generator &amp; build")), strict());
    assert_status(&report, Status::Valid);
    assert_eq!(report.generator.as_deref(), Some("Generator & build"));
}

#[test]
fn row_7_an_unsupported_declared_version_is_undetermined_unless_forced() {
    for declared in ["1.5", "1", " "] {
        let entries = vec![
            Entry::stored(MIMETYPE, TEXT),
            Entry::stored("content.xml", content(declared)),
            Entry::stored("styles.xml", styles(declared)),
            Entry::stored(MANIFEST, manifest("1.3", "")),
        ];
        let report = package_report(&entries, strict());
        let diagnostic =
            assert_stopped(&report, UndeterminedKind::Other, "ODF_VERSION_UNSUPPORTED");
        assert_eq!(diagnostic.part.as_deref(), Some("content.xml"));
        assert_eq!(report.odf_version.as_deref(), Some(declared));

        let forced = package_report(
            &entries,
            options(
                Conformance::Strict,
                SchemaSelection::Force(OdfVersion::V1_3),
            ),
        );
        assert_status(&forced, Status::Invalid);
        assert!(has_code(&forced, "ODF_SCHEMA_INVALID"), "{}", json(&forced));
        assert_eq!(forced.odf_version.as_deref(), Some(declared));
    }
}

/// `office:version=""` selects ODF 1.1, as no version does. The schemas from
/// 1.2 on would not allow the value; the 1.1 schema takes any string.
#[test]
fn row_7_an_empty_version_is_none() {
    let entries = vec![
        Entry::stored(MIMETYPE, TEXT),
        Entry::stored("content.xml", content("")),
        Entry::stored("styles.xml", styles("")),
        Entry::stored(MANIFEST, manifest("1.1", "")),
    ];
    for options in [strict(), extended()] {
        let report = package_report(&entries, options);
        assert_status(&report, Status::Valid);
        assert_eq!(report.odf_version.as_deref(), Some(""));
        // It is validated: content ODF 1.1 does not have is an error.
        let newer = with(
            entries.clone(),
            Entry::stored(
                "content.xml",
                content_with("", r#"<text:p xml:id="a"/><text:no-such-element/>"#),
            ),
        );
        assert_status(&package_report(&newer, options), Status::Invalid);
    }
}

/// More namespace declarations on one element than the readers take is a
/// limit, in every part; up to it the manifest is read like the others.
#[test]
fn row_2_too_many_namespace_declarations_are_a_limit() {
    let schemas = &mut SchemaCache::default();
    let declare = |xml: String, count: usize| {
        let declarations = (0..count).fold(String::new(), |mut text, index| {
            use std::fmt::Write as _;
            write!(text, r#" xmlns:n{index}="urn:n:{index}""#).unwrap();
            text
        });
        xml.replacen(" xmlns:", &format!("{declarations} xmlns:"), 1)
    };
    for (part, xml, own) in [
        ("content.xml", content("1.3"), 2),
        ("styles.xml", styles("1.3"), 2),
        (MANIFEST, manifest("1.3", ""), 1),
    ] {
        for (total, status) in [
            (64, Status::Valid),
            (65, Status::Valid),
            (200, Status::Valid),
            (257, Status::Undetermined),
            (1_000, Status::Undetermined),
        ] {
            let xml = declare(xml.clone(), total - own);
            let entries = with(document("1.3"), Entry::stored(part, xml));
            for options in [strict(), extended()] {
                let report = cached_report(&entries, options, schemas);
                assert_eq!(report.status, status, "{part} {total}: {}", json(&report));
                if status == Status::Undetermined {
                    let diagnostic =
                        assert_stopped(&report, UndeterminedKind::Other, "XML_LIMIT_NAMESPACES");
                    assert_eq!(diagnostic.part.as_deref(), Some(part));
                }
            }
        }
    }
    // The media type comes from a manifest whose reader refused it (row 13).
    let entry = r#"<manifest:file-entry manifest:full-path="x"/>"#;
    for (total, code) in [(65, None), (257, Some("XML_LIMIT_NAMESPACES"))] {
        let xml = declare(manifest("1.3", entry), total - 1);
        let entries = without(
            with(document("1.3"), Entry::stored(MANIFEST, xml)),
            MIMETYPE,
        );
        let report = cached_report(&entries, strict(), schemas);
        match code {
            None => {
                assert_status(&report, Status::Invalid);
                assert!(has_code(&report, "ODF_MANIFEST_MEDIA_TYPE_MISSING"));
            }
            Some(code) => {
                assert_stopped(&report, UndeterminedKind::Other, code);
            }
        }
    }
}

#[test]
fn row_8_an_encrypted_entry_stops_validation() {
    for flags in [0x0001, 0x0040, 0x2000] {
        for name in ["content.xml", "Pictures/a.png"] {
            let entries = with(
                with(
                    document("1.3"),
                    Entry::stored(
                        MANIFEST,
                        manifest("1.3", &file_entry("Pictures/a.png", "image/png")),
                    ),
                ),
                Entry::stored("Pictures/a.png", PNG),
            );
            let entries = entries
                .into_iter()
                .map(|entry| {
                    if entry.name == name {
                        entry.flags(flags)
                    } else {
                        entry
                    }
                })
                .collect::<Vec<_>>();
            let report = package_report(&entries, extended());
            let diagnostic = assert_stopped(
                &report,
                UndeterminedKind::Other,
                "UNSUPPORTED_ENCRYPTED_ENTRY",
            );
            assert_eq!(diagnostic.part.as_deref(), Some(name), "{flags:#06x}");
            assert_eq!(diagnostic.cause, None, "{flags:#06x}");
        }
    }
    // The other flags the raw reader accepts do not stop validation.
    let entries = document("1.3")
        .into_iter()
        .map(|entry| entry.flags(0x0002 | 0x0800))
        .collect::<Vec<_>>();
    assert_status(&package_report(&entries, extended()), Status::Valid);
}

const ENCRYPTION_DATA: &str = concat!(
    r#"<manifest:encryption-data manifest:checksum-type="SHA1/1K" manifest:checksum="AAAA">"#,
    r#"<manifest:algorithm manifest:algorithm-name="Blowfish CFB" manifest:initialisation-vector="AAAA"/>"#,
    r#"<manifest:key-derivation manifest:key-derivation-name="PBKDF2" manifest:iteration-count="1024" manifest:salt="AAAA"/>"#,
    r#"</manifest:encryption-data>"#
);

fn encrypted_entry(path: &str, media_type: &str) -> String {
    file_entry(path, media_type).replace("/>", &format!(">{ENCRYPTION_DATA}</manifest:file-entry>"))
}

fn assert_encrypted_package(entries: &[Entry]) {
    for options in [strict(), extended()] {
        let report = package_report(entries, options);
        let diagnostic = assert_stopped(
            &report,
            UndeterminedKind::Other,
            "UNSUPPORTED_ENCRYPTED_PACKAGE",
        );
        assert_eq!(diagnostic.part.as_deref(), Some(MANIFEST));
        // The reason is the code; there is no further cause.
        assert_eq!(diagnostic.cause, None);
        assert_eq!(report.mimetype.as_deref(), Some(TEXT));
        assert_eq!(report.odf_version, None);
    }
}

/// What the verdict rests on, each declared encrypted on its own. The entry
/// itself is plain here, or absent: the declaration decides.
#[test]
fn row_8_an_encrypted_part_stops_validation() {
    let object =
        |files: &str| file_entry("Object 1/", "application/vnd.oasis.opendocument.chart") + files;
    let extras = [
        encrypted_entry("meta.xml", "text/xml"),
        encrypted_entry("settings.xml", "text/xml"),
        object(&encrypted_entry("Object 1/content.xml", "text/xml")),
        object(&encrypted_entry("Object 1/styles.xml", "text/xml")),
        object(&encrypted_entry("Object 1/meta.xml", "text/xml")),
        object(&encrypted_entry("Object 1/settings.xml", "text/xml")),
        // The order of the declarations does not matter.
        encrypted_entry("Object 1/content.xml", "text/xml") + &object(""),
        encrypted_entry("encrypted-package", ""),
        encrypted_entry("mimetype", ""),
        encrypted_entry("META-INF/documentsignatures.xml", ""),
        encrypted_entry("Pictures/", ""),
        // Declared twice, once encrypted.
        encrypted_entry("content.xml", "text/xml"),
        // Outside any file entry.
        ENCRYPTION_DATA.to_owned(),
    ];
    for extra in extras {
        let entries = with(
            document("1.2"),
            Entry::stored(MANIFEST, manifest("1.2", &extra)),
        );
        assert_encrypted_package(&entries);
    }
    for path in ["/", "content.xml", "styles.xml"] {
        let start = format!(r#"<manifest:file-entry manifest:full-path="{path}""#);
        let xml = manifest("1.2", "");
        let at = xml.find(&start).unwrap();
        let end = at + xml[at..].find("/>").unwrap();
        let xml = format!(
            "{}>{ENCRYPTION_DATA}</manifest:file-entry>{}",
            &xml[..end],
            &xml[end + 2..]
        );
        let entries = with(document("1.2"), Entry::stored(MANIFEST, xml));
        assert_encrypted_package(&entries);
        // It wins over errors in the parts that can be read.
        let entries = with(
            entries,
            Entry::stored("styles.xml", styles("1.2").replace("styles", "zzz")),
        );
        assert_encrypted_package(&entries);
    }
}

/// An encrypted entry the report does not read changes nothing.
#[test]
fn row_8_an_encrypted_entry_that_is_not_read_does_not_stop_validation() {
    for path in [
        "Pictures/a.png",
        "Basic/Standard/Module1.xml",
        "manifest.rdf",
        // Not a sub-document: no such directory is declared.
        "Object 1/content.xml",
    ] {
        let entries = |body: &str| {
            let mut entries = with(
                document("1.2"),
                Entry::stored(MANIFEST, manifest("1.2", &encrypted_entry(path, ""))),
            );
            entries.push(Entry::stored(path, [0x8b, 0xff, 0x00, 0x3c]));
            with(
                entries,
                Entry::stored("content.xml", content_with("1.2", body)),
            )
        };
        for options in [strict(), extended()] {
            let report = package_report(&entries("<text:p>x</text:p>"), options);
            assert_status(&report, Status::Valid);
            assert!(report.diagnostics.is_empty(), "{}", json(&report));
            assert_eq!(validated(&report), [MANIFEST, "content.xml", "styles.xml"]);

            let report = package_report(&entries("<text:zzz/>"), options);
            assert_status(&report, Status::Invalid);
            assert!(has_code(&report, "ODF_SCHEMA_INVALID"), "{}", json(&report));
        }
    }
    // The manifest is still checked, its encryption data included.
    let bad = encrypted_entry("Pictures/a.png", "").replace("manifest:salt=", "manifest:zzz=");
    let entries = with(
        document("1.2"),
        Entry::stored(MANIFEST, manifest("1.2", &bad)),
    );
    let report = package_report(&entries, extended());
    assert_status(&report, Status::Invalid);
    assert_errors_in(&report, Region::Manifest);
}

#[test]
fn row_9_a_part_that_must_be_read_with_another_method_is_undetermined() {
    let entries = with(
        document("1.3"),
        Entry::stored("content.xml", content("1.3")).method(99),
    );
    let report = package_report(&entries, strict());
    let diagnostic = assert_stopped(
        &report,
        UndeterminedKind::Other,
        "ZIP_COMPRESSION_UNSUPPORTED",
    );
    assert_eq!(diagnostic.part.as_deref(), Some("content.xml"));
}

#[test]
fn row_10_a_media_type_that_is_not_odf_is_undetermined_not_odf() {
    let epub = with(
        document("1.3"),
        Entry::stored(MIMETYPE, "application/epub+zip"),
    );
    let bare = vec![Entry::stored("content.xml", content("1.3"))];
    let newline = with(
        document("1.3"),
        Entry::stored(MIMETYPE, format!("{TEXT}\n")),
    );
    for (entries, mimetype) in [
        (epub, Some("application/epub+zip".to_owned())),
        (bare, None),
        (newline, Some(format!("{TEXT}\n"))),
    ] {
        let report = package_report(&entries, strict());
        let diagnostic = assert_stopped(&report, UndeterminedKind::NotOdf, "ODF_MIMETYPE_NOT_ODF");
        assert_eq!(diagnostic.region, Region::Mimetype);
        assert_eq!(report.mimetype, mimetype);
    }
}

#[test]
fn row_10_without_a_mimetype_entry_the_manifest_gives_the_media_type() {
    let no_mimetype = |manifest: Vec<u8>| {
        with(
            without(document("1.3"), MIMETYPE),
            Entry::stored(MANIFEST, manifest),
        )
    };

    // Row 6 stops under row 6, not as "not ODF".
    let doctype = manifest("1.3", "").replacen(
        "?>",
        r#"?><!DOCTYPE manifest:manifest PUBLIC "-//OpenOffice.org//DTD Manifest 1.0//EN" "Manifest.dtd">"#,
        1,
    );
    let utf16 = manifest("1.3", "").replacen("UTF-8", "UTF-16", 1);
    let utf16 = [0xff_u8, 0xfe]
        .into_iter()
        .chain(utf16.encode_utf16().flat_map(u16::to_le_bytes))
        .collect::<Vec<_>>();
    for (bytes, code) in [
        (doctype.into_bytes(), "XML_DTD_FORBIDDEN"),
        (utf16, "XML_ENCODING_UNSUPPORTED"),
    ] {
        let report = package_report(&no_mimetype(bytes), strict());
        let diagnostic = assert_stopped(&report, UndeterminedKind::Other, code);
        assert_eq!(diagnostic.region, Region::Other);
        assert_eq!(diagnostic.part.as_deref(), Some(MANIFEST));
    }

    // Rows 11 and 12: no reader gets a value.
    for broken in [
        manifest("1.3", "").replace("</manifest:manifest>", ""),
        manifest("1.3", "").replace("manifest:manifest", "manifest:wrong-root"),
    ] {
        let report = package_report(&no_mimetype(broken.into_bytes()), strict());
        assert_stopped(&report, UndeterminedKind::NotOdf, "ODF_MIMETYPE_NOT_ODF");
    }

    // Row 13 elsewhere in the manifest: `/` still gives the media type.
    let missing = manifest(
        "1.3",
        r#"<manifest:file-entry manifest:full-path="Pictures/a.png"/>"#,
    );
    let mut entries = no_mimetype(missing.into_bytes());
    entries.push(Entry::stored("Pictures/a.png", PNG));
    let report = package_report(&entries, strict());
    assert_status(&report, Status::Invalid);
    assert_eq!(report.mimetype.as_deref(), Some(TEXT));
    for finding in [
        (
            "ODF_MANIFEST_MEDIA_TYPE_MISSING",
            Severity::Error,
            Region::Manifest,
            Some(MANIFEST),
        ),
        (
            "ODF_MIMETYPE_ENTRY_COUNT_INVALID",
            Severity::Error,
            Region::Mimetype,
            Some(MIMETYPE),
        ),
    ] {
        assert!(findings(&report).contains(&finding), "{}", json(&report));
    }
    assert_eq!(
        validated(&report),
        [MANIFEST, "content.xml", "styles.xml"],
        "{}",
        json(&report)
    );

    // The first entry for `/` that has a media type; none gives no value.
    let root = format!(r#"manifest:full-path="/" manifest:media-type="{TEXT}""#);
    let second = manifest("1.3", "").replacen(
        &root,
        &format!(r#"manifest:full-path="/"/><manifest:file-entry {root}"#),
        1,
    );
    let report = package_report(&no_mimetype(second.into_bytes()), strict());
    assert_status(&report, Status::Invalid);
    assert_eq!(report.mimetype.as_deref(), Some(TEXT));
    let none = manifest("1.3", "").replacen(&root, r#"manifest:full-path="/""#, 1);
    let report = package_report(&no_mimetype(none.into_bytes()), strict());
    assert_stopped(&report, UndeterminedKind::NotOdf, "ODF_MIMETYPE_NOT_ODF");
}

#[test]
fn row_10_the_manifest_gives_no_media_type_through_xml_its_reader_refuses() {
    let no_mimetype = |manifest: String| {
        with(
            without(document("1.3"), MIMETYPE),
            Entry::stored(MANIFEST, manifest),
        )
    };
    let root =
        format!(r#"<manifest:file-entry manifest:full-path="/" manifest:media-type="{TEXT}"/>"#);
    let before_root =
        |inserted: &str| manifest("1.3", "").replacen(&root, &format!("{inserted}{root}"), 1);
    let after_root =
        |inserted: &str| manifest("1.3", "").replacen(&root, &format!("{root}{inserted}"), 1);
    // Row 13 would stop the reader before the comment, but the comment is
    // not well-formed: the manifest is refused under row 11 before any
    // reader runs.
    let missing = r#"<manifest:file-entry manifest:full-path="Pictures/a.png"/>"#;
    let refused = "<!-- a -- b -->";
    // More than 64 namespace declarations on one element, which an editor's
    // manifest reader refuses under row 12, are read here.
    let declarations = (0..65)
        .map(|index| format!(r#" xmlns:p{index}="urn:p{index}""#))
        .collect::<String>();
    let declared = format!("<d{declarations}/>");
    for broken in [
        // The review's case: row 13, the comment, then `/`.
        before_root(&format!("{missing}{refused}")),
        // `/` first: the rest of the manifest is read all the same.
        after_root(&format!("{missing}{refused}")),
        // Control: the comment alone gives no value (row 11).
        before_root(refused),
    ] {
        let report = package_report(&no_mimetype(broken.clone()), strict());
        let diagnostic = assert_stopped(&report, UndeterminedKind::NotOdf, "ODF_MIMETYPE_NOT_ODF");
        assert_eq!(diagnostic.region, Region::Mimetype, "{}", &broken[..300]);
    }
    // Control: with a comment the reader takes, or with those declarations,
    // row 13 still gives the value.
    for read in [
        before_root(&format!("{missing}<!-- a - b -->")),
        before_root(&format!("{missing}{declared}")),
        after_root(&format!("{missing}{declared}")),
    ] {
        let report = package_report(&no_mimetype(read), strict());
        assert_status(&report, Status::Invalid);
        assert_eq!(report.mimetype.as_deref(), Some(TEXT));
        assert!(has_code(&report, "ODF_MANIFEST_MEDIA_TYPE_MISSING"));
    }
}

#[test]
fn row_13_recovery_stops_where_the_reader_would_stop_under_rows_6_and_2() {
    let no_mimetype = |manifest: String| {
        with(
            without(document("1.3"), MIMETYPE),
            Entry::stored(MANIFEST, manifest),
        )
    };
    let root =
        format!(r#"<manifest:file-entry manifest:full-path="/" manifest:media-type="{TEXT}"/>"#);
    let after_root =
        |inserted: &str| manifest("1.3", "").replacen(&root, &format!("{root}{inserted}"), 1);
    let missing = r#"<manifest:file-entry manifest:full-path="Pictures/a.png"/>"#;
    // The manifest root holds `/`, content.xml and styles.xml: with these,
    // 10,001 complete entries.
    let many = file_entry("Pictures/b.png", "image/png").repeat(9_998);
    // 64 nested elements with text, inside the root: depth 65.
    let deep = format!("{}{}", "<d>x".repeat(64), "</d>".repeat(64));
    for (inserted, code) in [
        (
            "&amp;".to_owned(),
            "ODF_MANIFEST_ENTITY_REFERENCE_FORBIDDEN",
        ),
        (deep.clone(), "ODF_MANIFEST_DEPTH_EXCEEDED"),
        (many, "LIMIT_MANIFEST_ENTRY_COUNT_EXCEEDED"),
    ] {
        // After a usable `/` and an entry without its media type.
        let recovered = package_report(
            &no_mimetype(after_root(&format!("{missing}{inserted}"))),
            strict(),
        );
        let diagnostic = assert_stopped(&recovered, UndeterminedKind::Other, code);
        assert_eq!(diagnostic.region, Region::Other, "{}", json(&recovered));
        assert_eq!(
            diagnostic.part.as_deref(),
            Some(MANIFEST),
            "{}",
            json(&recovered)
        );
        // Control: without the missing attribute, the reader itself stops,
        // and the report is the same.
        let read = package_report(&no_mimetype(after_root(&inserted)), strict());
        assert_eq!(json(&recovered), json(&read));
    }
    // The first refusal in document order decides.
    for (inserted, code) in [
        (
            format!("{missing}&amp;{deep}"),
            "ODF_MANIFEST_ENTITY_REFERENCE_FORBIDDEN",
        ),
        (
            format!("{missing}{deep}&amp;"),
            "ODF_MANIFEST_DEPTH_EXCEEDED",
        ),
    ] {
        let report = package_report(&no_mimetype(after_root(&inserted)), strict());
        assert_stopped(&report, UndeterminedKind::Other, code);
    }
}

#[test]
fn row_13_recovery_counts_only_complete_entries_toward_the_limit() {
    let no_mimetype = |manifest: String| {
        with(
            without(document("1.3"), MIMETYPE),
            Entry::stored(MANIFEST, manifest),
        )
    };
    let missing = r#"<manifest:file-entry manifest:full-path="Pictures/a.png"/>"#;
    // `/`, content.xml, styles.xml and 9,997 more: 10,000 complete entries,
    // the limit, and one without its media type.
    let at_limit = manifest(
        "1.3",
        &format!(
            "{missing}{}",
            file_entry("Pictures/b.png", "image/png").repeat(9_997)
        ),
    );
    let report = package_report(&no_mimetype(at_limit), strict());
    assert_status(&report, Status::Invalid);
    assert_eq!(report.mimetype.as_deref(), Some(TEXT));
    // Control: one more complete entry is over the limit.
    let over = manifest(
        "1.3",
        &format!(
            "{missing}{}",
            file_entry("Pictures/b.png", "image/png").repeat(9_998)
        ),
    );
    let report = package_report(&no_mimetype(over), strict());
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "LIMIT_MANIFEST_ENTRY_COUNT_EXCEEDED",
    );
}

#[test]
fn row_10_comes_after_the_rows_1_2_and_5_of_steps_1_to_5_only() {
    let epub = || {
        with(
            document("1.3"),
            Entry::stored(MIMETYPE, "application/epub+zip"),
        )
    };
    // A part that must be read is broken, but a package that is not ODF has
    // none: row 10.
    let body = content("1.3");
    let broken_part = with(
        epub(),
        Entry::stored("content.xml", &body).crc(crc32(body.as_bytes()) ^ 1),
    );
    let report = package_report(&broken_part, strict());
    assert_stopped(&report, UndeterminedKind::NotOdf, "ODF_MIMETYPE_NOT_ODF");
    // The mimetype entry itself cannot be read: row 1.
    let broken_mimetype = with(
        epub(),
        Entry::stored(MIMETYPE, "application/epub+zip").crc(0),
    );
    let report = package_report(&broken_mimetype, strict());
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
    );
    // An unsafe name: row 5.
    let mut unsafe_name = epub();
    unsafe_name.push(Entry::stored("a/../b.txt", "x"));
    let report = package_report(&unsafe_name, strict());
    assert_stopped(&report, UndeterminedKind::Other, "ZIP_ENTRY_PATH_INVALID");
}

#[test]
fn row_10_every_one_of_the_18_media_types_is_odf() {
    // MathML has no office:version, so meta.xml supplies it.
    let listed = file_entry("meta.xml", "text/xml");
    for media_type in ODF_MEDIA_TYPES {
        let mut entries = with(
            with(document("1.3"), Entry::stored(MIMETYPE, media_type)),
            Entry::stored(MANIFEST, typed_manifest("1.3", media_type, &listed)),
        );
        entries.push(Entry::stored("meta.xml", meta("1.3", "test")));
        if media_type == FORMULA_TYPE {
            entries = with(entries, Entry::stored("content.xml", mathml(false)));
        }
        let report = package_report(&entries, strict());
        assert_status(&report, Status::Valid);
        assert!(
            report
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.severity == Severity::Warning),
            "{}",
            json(&report)
        );
        assert_eq!(report.mimetype.as_deref(), Some(media_type));
    }
}

#[test]
fn row_5_names_with_characters_from_u_d800_up_are_loaded() {
    for name in ["Pictures/\u{1f600}.png", "Pictures/\u{ff08}1\u{ff09}.png"] {
        let entries = with(
            with(
                document("1.3"),
                Entry::stored(MANIFEST, manifest("1.3", &file_entry(name, "image/png"))),
            ),
            Entry::stored(name, PNG).flags(0x0800),
        );
        let report = package_report(&entries, strict());
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
    }
}

#[test]
fn row_10_the_other_odf_media_types_are_odf() {
    for media_type in [
        "application/vnd.oasis.opendocument.graphics",
        "application/vnd.oasis.opendocument.text-template",
    ] {
        let entries = with(
            with(document("1.3"), Entry::stored(MIMETYPE, media_type)),
            Entry::stored(MANIFEST, typed_manifest("1.3", media_type, "")),
        );
        let report = package_report(&entries, strict());
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
        assert_eq!(report.mimetype.as_deref(), Some(media_type));
    }
}

#[test]
fn row_11_a_part_that_is_not_well_formed_is_an_error_and_the_rest_is_validated() {
    let report = file_report("resource-failures/fixtures/TRUNCATED-XML.odt", strict());
    assert_status(&report, Status::Invalid);
    assert_eq!(
        findings(&report),
        [(
            "XML_MALFORMED",
            Severity::Error,
            Region::Other,
            Some("content.xml")
        )]
    );
    let parts = validated(&report);
    assert!(parts.contains(&"styles.xml"), "{}", json(&report));
    assert!(!parts.contains(&"content.xml"), "{}", json(&report));
}

#[test]
fn row_11_the_xml_declaration_must_be_well_formed() {
    let schemas = &mut SchemaCache::default();
    for part in ["content.xml", "styles.xml", MANIFEST] {
        let with_declaration = |declaration: &str| {
            let mut entries = document("1.3");
            let entry = entries.iter_mut().find(|entry| entry.name == part).unwrap();
            let xml = String::from_utf8(entry.payload.clone()).unwrap().replacen(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                declaration,
                1,
            );
            *entry = Entry::stored(part, xml);
            entries
        };
        // XML 1.1 is read, but not by the foreign-content filter.
        for declaration in [
            r#"<?xml version="1.1"?>"#,
            "<?xml version='1.1' encoding='UTF-8' standalone='yes'?>",
        ] {
            let report = cached_report(&with_declaration(declaration), strict(), schemas);
            assert_status(&report, Status::Valid);
        }
        for options in [strict(), extended()] {
            for declaration in [
                "",
                "<?xml-stylesheet type='text/css' href='a'?>",
                "<?xml version='1.0'?>",
                r#"<?xml version="1.0" standalone="yes"?>"#,
                "<?xml version='1.0' encoding='UTF-8' ?>",
                "<?xml\tversion = '1.0'\r\nencoding= \"utf-8\"\tstandalone ='no'  ?>",
            ] {
                let report = cached_report(&with_declaration(declaration), options, schemas);
                assert_status(&report, Status::Valid);
            }
            for declaration in [
                r#"<?xml version="1.2"?>"#,
                r#"<?xml version="1.2" encoding="UTF-8"?>"#,
                r#"<?xml version="2.0"?>"#,
                r#"<?xml version="1.0 "?>"#,
                r#"<?xml version=""?>"#,
                r#"<?xml encoding="UTF-8"?>"#,
                "<?XML version='1.0'?>",
                "<?xml version='1.0'?><?xml version='1.0'?>",
                r#"<?xml version="1.0"encoding="us-ascii"?>"#,
                "<?xml version='1.0'standalone='no'?>",
                "<?xml version='1.0' encoding='UTF-8'standalone='yes'?>",
                "<?xml encoding='UTF-8' version='1.0'?>",
                "<?xml version='1.0' standalone='yes' encoding='UTF-8'?>",
                "<?xml version='1.0' version='1.0'?>",
                "<?xml version='1.0' encoding='UTF-8' encoding='UTF-8'?>",
                "<?xml version='1.0' standalone='yes' standalone='no'?>",
                "<?xml version='1.0' other='x'?>",
                "<?xml version='1.0' standalone='Yes'?>",
                "<?xml version='1.0' standalone='no '?>",
                "<?xml version='1.0' standalone=no?>",
                "<?xml version='1.0' standalone='yes\"?>",
                "<?xml version='1.0' standalone 'yes'?>",
                "<?xml version='1.0' encoding=''?>",
                "<?xml version='1.0' encoding='1abc'?>",
                "<?xml version='1.0' encoding='UTF 8'?>",
                "<?xml version='1.0' encoding='UTF8'?>",
                "<?xml version='1.0' encoding='utf8'?>",
                "<?xml version=x1.0x?>",
                "<?xml version=\u{201c}1.0\u{201d}?>",
                "<?xml version='1.0' encoding='UTF-8'\u{c}standalone='yes'?>",
            ] {
                let report = cached_report(&with_declaration(declaration), options, schemas);
                assert_status(&report, Status::Invalid);
                assert_eq!(
                    findings(&report)[0].0,
                    "XML_MALFORMED",
                    "{declaration} {}",
                    json(&report)
                );
                assert!(!validated(&report).contains(&part), "{declaration}");
            }
        }
    }
}

#[test]
fn row_11_not_exactly_one_root_element_is_not_well_formed() {
    let base = || {
        let mut entries = with(
            document("1.3"),
            Entry::stored(
                MANIFEST,
                manifest("1.3", &file_entry("meta.xml", "text/xml")),
            ),
        );
        entries.push(Entry::stored("meta.xml", meta("1.3", "test")));
        entries
    };
    let declaration = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
    let body = content("1.3");
    let element = body.strip_prefix(declaration).unwrap();
    for broken in [
        String::new(),
        format!("{declaration}\n<!-- nothing else -->\n  \n"),
        format!("{body}{element}"),
        format!("{body}text after the root"),
        // Character data outside the root that is not plain text.
        format!("{body}<![CDATA[after the root]]>"),
        format!("{body}&amp;"),
    ] {
        for options in [strict(), extended()] {
            let report = package_report(
                &with(base(), Entry::stored("content.xml", &broken)),
                options,
            );
            assert_status(&report, Status::Invalid);
            assert_eq!(
                findings(&report),
                [(
                    "XML_MALFORMED",
                    Severity::Error,
                    Region::Other,
                    Some("content.xml")
                )],
                "{broken:?}: {}",
                json(&report)
            );
            assert_eq!(
                validated(&report),
                [MANIFEST, "styles.xml", "meta.xml"],
                "{}",
                json(&report)
            );
        }
    }
    // The same check on the manifest and on a sub-document part.
    let two_roots = format!(
        "{}{}",
        manifest("1.3", ""),
        "<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"/>"
    );
    let report = package_report(
        &with(document("1.3"), Entry::stored(MANIFEST, two_roots)),
        strict(),
    );
    assert_status(&report, Status::Invalid);
    assert_eq!(
        findings(&report),
        [(
            "XML_MALFORMED",
            Severity::Error,
            Region::Manifest,
            Some(MANIFEST)
        )],
        "{}",
        json(&report)
    );
    let object = format!("{body}{element}");
    let report = package_report(
        &with_object("1.3", TEXT, &[("content.xml", object.as_str())]),
        strict(),
    );
    assert_status(&report, Status::Invalid);
    assert_eq!(
        findings(&report),
        [(
            "XML_MALFORMED",
            Severity::Error,
            Region::Other,
            Some("Object 1/content.xml")
        )],
        "{}",
        json(&report)
    );
}

#[test]
fn row_11_a_comment_with_two_hyphens_or_ending_in_one_is_not_well_formed() {
    // XML 1.0 §2.5. In the manifest, after a file entry without its media
    // type: there the manifest reader stops (row 13) before it reaches the
    // comment, so only this check sees it. The package has a `mimetype`.
    let missing = r#"<manifest:file-entry manifest:full-path="Pictures/a.png"/>"#;
    for comment in ["<!-- a -- b -->", "<!-- a --->"] {
        let report = package_report(
            &with(
                document("1.3"),
                Entry::stored(MANIFEST, manifest("1.3", &format!("{missing}{comment}"))),
            ),
            strict(),
        );
        assert_status(&report, Status::Invalid);
        assert_eq!(
            findings(&report),
            [(
                "XML_MALFORMED",
                Severity::Error,
                Region::Manifest,
                Some(MANIFEST)
            )],
            "{comment}: {}",
            json(&report)
        );
        assert_eq!(validated(&report), ["content.xml", "styles.xml"]);
        let body = content_with("1.3", &format!("<text:p>x</text:p>{comment}"));
        let report = package_report(
            &with(document("1.3"), Entry::stored("content.xml", body)),
            strict(),
        );
        assert_status(&report, Status::Invalid);
        assert_eq!(
            findings(&report),
            [(
                "XML_MALFORMED",
                Severity::Error,
                Region::Other,
                Some("content.xml")
            )],
            "{comment}: {}",
            json(&report)
        );
        assert_eq!(validated(&report), [MANIFEST, "styles.xml"]);
    }
    // Control: single hyphens, and an empty comment, are well-formed.
    for comment in ["<!-- a - b -->", "<!---->"] {
        let report = package_report(
            &with(
                document("1.3"),
                Entry::stored(MANIFEST, manifest("1.3", comment)),
            ),
            strict(),
        );
        assert_status(&report, Status::Valid);
        let body = content_with("1.3", &format!("<text:p>x</text:p>{comment}"));
        let report = package_report(
            &with(document("1.3"), Entry::stored("content.xml", body)),
            strict(),
        );
        assert_status(&report, Status::Valid);
    }
}

#[test]
fn row_12_a_manifest_that_cannot_be_read_is_an_error_and_the_rest_is_validated() {
    let unclosed = manifest("1.3", "").replace("</manifest:manifest>", "");
    let wrong_root = manifest("1.3", "")
        .replace("<manifest:manifest ", "<manifest:files ")
        .replace("</manifest:manifest>", "</manifest:files>");
    for (bytes, code) in [
        (unclosed, "XML_MALFORMED"),
        (wrong_root, "ODF_MANIFEST_ROOT_INVALID"),
    ] {
        let report = package_report(
            &with(document("1.3"), Entry::stored(MANIFEST, bytes)),
            strict(),
        );
        assert_status(&report, Status::Invalid);
        assert_errors_in(&report, Region::Manifest);
        assert_eq!(
            findings(&report),
            [(code, Severity::Error, Region::Manifest, Some(MANIFEST))]
        );
        assert_eq!(validated(&report), ["content.xml", "styles.xml"]);
    }
}

#[test]
fn row_13_a_file_entry_without_an_attribute_is_an_error_and_the_manifest_is_still_validated() {
    let report = file_report(
        "validation/mutations/VALIDATION-ODT-1.3-MANIFEST-MISSING-MEDIA-TYPE.odt",
        strict(),
    );
    assert_status(&report, Status::Invalid);
    assert_errors_in(&report, Region::Manifest);
    assert!(
        has_code(&report, "ODF_MANIFEST_MEDIA_TYPE_MISSING"),
        "{}",
        json(&report)
    );
    assert!(
        report
            .parts
            .iter()
            .any(|part| part.part == MANIFEST && !part.schema_valid),
        "{}",
        json(&report)
    );
}

#[test]
fn row_14_a_schema_error_carries_the_engine_text() {
    let fixed = disposition("ODF_SCHEMA_INVALID").message;
    for options in [strict(), extended()] {
        let report = file_report("invalid/INVALID-SCHEMA-ODT.odt", options);
        assert_status(&report, Status::Invalid);
        let schema = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "ODF_SCHEMA_INVALID")
            .collect::<Vec<_>>();
        assert!(!schema.is_empty(), "{}", json(&report));
        for diagnostic in schema {
            assert_ne!(diagnostic.message, fixed);
            // The engine's text, then the element's name as written.
            assert_eq!(
                diagnostic.message,
                "element-start not expected here: office:bogus"
            );
        }
    }
    // Without engine text, the fixed message.
    assert_eq!(schema_message("ODF_SCHEMA_INVALID", None), fixed);
    assert_eq!(
        schema_message("ODF_SCHEMA_INVALID", Some("the engine".to_owned())),
        "the engine"
    );
}

#[test]
fn row_14_a_manifest_the_adapter_refuses_before_the_engine_has_the_fixed_message() {
    // An ODF 1.4 manifest of 262,144 bytes or more is planned before the
    // engine runs, and a direct child the grammar does not allow is refused
    // there, with no engine text.
    let fixed = disposition("ODF_SCHEMA_INVALID").message;
    let padding = format!("<!--{}-->", "x".repeat(262_144));
    let schema_findings = |extra: &str| {
        let report = package_report(
            &with(
                document("1.4"),
                Entry::stored(MANIFEST, manifest("1.4", extra)),
            ),
            strict(),
        );
        assert_status(&report, Status::Invalid);
        report
            .diagnostics
            .into_iter()
            .filter(|diagnostic| diagnostic.code == "ODF_SCHEMA_INVALID")
            .map(|diagnostic| (diagnostic.region, diagnostic.message))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        schema_findings(&format!("{padding}<manifest:unknown/>")),
        [(Region::Manifest, fixed.to_owned())]
    );
    // Control: a smaller manifest goes to the engine, which gives its text.
    let engine = schema_findings("<manifest:unknown/>");
    assert!(!engine.is_empty());
    for (region, message) in engine {
        assert_eq!(region, Region::Manifest);
        assert_ne!(message, fixed);
    }
}

#[test]
fn row_14_a_schema_error_counts_against_its_part() {
    let report = file_report("invalid/INVALID-SCHEMA-ODT.odt", strict());
    assert_status(&report, Status::Invalid);
    assert_errors_in(&report, Region::Other);
    assert!(has_code(&report, "ODF_SCHEMA_INVALID"), "{}", json(&report));

    let no_version = manifest("1.3", "").replace(r#" manifest:version="1.3""#, "");
    let report = package_report(
        &with(document("1.3"), Entry::stored(MANIFEST, no_version)),
        strict(),
    );
    assert_status(&report, Status::Invalid);
    assert_errors_in(&report, Region::Manifest);
    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code == "ODF_SCHEMA_INVALID"),
        "{}",
        json(&report)
    );
}

#[test]
fn row_15_a_root_element_that_does_not_match_its_part_is_an_error() {
    let report = package_report(
        &with(document("1.3"), Entry::stored("content.xml", styles("1.3"))),
        strict(),
    );
    assert_status(&report, Status::Invalid);
    assert!(
        findings(&report).contains(&(
            "ODF_ROOT_ELEMENT_INVALID",
            Severity::Error,
            Region::Other,
            Some("content.xml")
        )),
        "{}",
        json(&report)
    );
    assert!(validated(&report).contains(&"content.xml"));
}

#[test]
fn row_16_a_package_without_content_and_styles_is_an_error() {
    let report = file_report(
        "extended-conformance/EXTENDED-BOTH-PARTS-ABSENT.odt",
        strict(),
    );
    assert_status(&report, Status::Invalid);
    assert!(
        findings(&report).contains(&(
            "ODF_DOCUMENT_PARTS_ABSENT",
            Severity::Error,
            Region::Other,
            None
        )),
        "{}",
        json(&report)
    );
}

#[test]
fn row_17_another_method_on_an_entry_that_is_not_read_is_an_error() {
    let entries = with(
        with(
            document("1.3"),
            Entry::stored(
                MANIFEST,
                manifest("1.3", &file_entry("Pictures/a.png", "image/png")),
            ),
        ),
        Entry::stored("Pictures/a.png", PNG).method(99),
    );
    let report = package_report(&entries, strict());
    assert_status(&report, Status::Invalid);
    assert_eq!(
        findings(&report),
        [(
            "ZIP_COMPRESSION_UNSUPPORTED",
            Severity::Error,
            Region::Other,
            Some("Pictures/a.png")
        )]
    );
    assert_eq!(validated(&report), [MANIFEST, "content.xml", "styles.xml"]);
}

#[test]
fn row_18_a_package_without_a_manifest_is_an_error() {
    let report = package_report(&without(document("1.3"), MANIFEST), strict());
    assert_status(&report, Status::Invalid);
    assert_eq!(
        findings(&report),
        [(
            "ODF_MANIFEST_ENTRY_COUNT_INVALID",
            Severity::Error,
            Region::Manifest,
            Some(MANIFEST)
        )]
    );
    assert_eq!(validated(&report), ["content.xml", "styles.xml"]);
}

#[test]
fn row_19_a_compressed_mimetype_and_one_with_an_extra_field_are_errors() {
    let deflated = with(document("1.3"), Entry::deflated(MIMETYPE, TEXT));
    let extra = with(
        document("1.3"),
        Entry::stored(MIMETYPE, TEXT).local_extra(&[0xfe, 0xca, 0, 0]),
    );
    let central_extra = with(
        document("1.3"),
        Entry::stored(MIMETYPE, TEXT).central_extra(&[0xfe, 0xca, 0, 0]),
    );
    for (entries, code) in [
        (deflated, "ODF_MIMETYPE_NOT_STORED"),
        (extra, "ODF_MIMETYPE_EXTRA_FIELD"),
        (central_extra, "ODF_MIMETYPE_EXTRA_FIELD"),
    ] {
        let report = package_report(&entries, strict());
        assert_status(&report, Status::Invalid);
        assert_eq!(
            findings(&report),
            [(code, Severity::Error, Region::Mimetype, Some(MIMETYPE))]
        );
    }
}

#[test]
fn row_20_a_mimetype_that_differs_from_the_manifest_is_an_error() {
    let report = file_report("invalid/INVALID-MANIFEST-ROOT-MIME-CONFLICT.odt", strict());
    assert_status(&report, Status::Invalid);
    assert_errors_in(&report, Region::Mimetype);
    assert!(
        has_code(&report, "ODF_MANIFEST_ROOT_MEDIA_TYPE_MISMATCH"),
        "{}",
        json(&report)
    );
}

#[test]
fn row_21_a_manifest_without_a_root_entry_is_an_error() {
    let report = file_report("invalid/INVALID-MANIFEST-ROOT-MISSING.odt", strict());
    assert_status(&report, Status::Invalid);
    assert_errors_in(&report, Region::Manifest);
    assert!(
        has_code(&report, "ODF_MANIFEST_ROOT_COUNT_INVALID"),
        "{}",
        json(&report)
    );
}

#[test]
fn row_22_a_manifest_that_lists_a_missing_file_is_an_error() {
    let report = file_report("invalid/INVALID-MANIFEST-MISSING-RESOURCE.odt", strict());
    assert_status(&report, Status::Invalid);
    assert_errors_in(&report, Region::Manifest);
    assert!(
        has_code(&report, "ODF_MANIFEST_RESOURCE_MISSING"),
        "{}",
        json(&report)
    );
}

#[test]
fn row_23_a_manifest_that_lists_the_mimetype_file_or_itself_is_an_error() {
    let listed = [
        file_entry(MIMETYPE, "text/plain"),
        file_entry(MANIFEST, "text/xml"),
    ]
    .concat();
    let expected = [(
        "ODF_MANIFEST_LISTS_PACKAGE_FILE",
        Severity::Error,
        Region::Manifest,
        Some(MANIFEST),
    ); 2];
    for version in ["1.1", "1.3"] {
        let entries = with(
            document(version),
            Entry::stored(MANIFEST, manifest(version, &listed)),
        );
        for options in [strict(), extended()] {
            let report = package_report(&entries, options);
            assert_status(&report, Status::Invalid);
            assert_eq!(findings(&report), expected, "{}", json(&report));
        }

        // Row 22 does not report a listed mimetype file that is missing.
        let entries = without(entries, MIMETYPE);
        let report = package_report(&entries, strict());
        assert!(
            !has_code(&report, "ODF_MANIFEST_RESOURCE_MISSING"),
            "{}",
            json(&report)
        );
        assert_eq!(
            findings(&report)
                .into_iter()
                .filter(|finding| finding.0 == "ODF_MANIFEST_LISTS_PACKAGE_FILE")
                .count(),
            2,
            "{}",
            json(&report)
        );
    }
}

#[test]
fn row_23_counts_one_error_per_declaration_and_row_26_adds_none() {
    let listed = [
        file_entry(MIMETYPE, "text/plain"),
        file_entry(MIMETYPE, "text/plain"),
        file_entry(MANIFEST, "text/xml"),
    ]
    .concat();
    for version in ["1.1", "1.3"] {
        let entries = with(
            document(version),
            Entry::stored(MANIFEST, manifest(version, &listed)),
        );
        let report = package_report(&entries, strict());
        assert_status(&report, Status::Invalid);
        assert_eq!(
            findings(&report),
            [(
                "ODF_MANIFEST_LISTS_PACKAGE_FILE",
                Severity::Error,
                Region::Manifest,
                Some(MANIFEST)
            ); 3],
            "{}",
            json(&report)
        );
    }
}

#[test]
fn row_24_an_unlisted_file_is_an_error_from_odf_1_2_and_a_warning_before() {
    let report = file_report("invalid/INVALID-PATH-SYMLINK.odt", strict());
    assert_status(&report, Status::Invalid);
    assert_errors_in(&report, Region::Manifest);
    assert!(
        findings(&report).contains(&(
            "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED",
            Severity::Error,
            Region::Manifest,
            Some("link.bin")
        )),
        "{}",
        json(&report)
    );

    let report = package_report(
        &with(document("1.1"), Entry::stored("Pictures/a.png", PNG)),
        strict(),
    );
    assert_status(&report, Status::Valid);
    assert_eq!(
        findings(&report),
        [(
            "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED",
            Severity::Warning,
            Region::Manifest,
            Some("Pictures/a.png")
        )]
    );
}

#[test]
fn row_25_a_missing_or_late_mimetype_is_an_error_from_odf_1_2_and_a_warning_before() {
    for (version, status, severity) in [
        ("1.3", Status::Invalid, Severity::Error),
        ("1.1", Status::Valid, Severity::Warning),
    ] {
        let missing = without(document(version), MIMETYPE);
        let mut late = document(version);
        late.swap(0, 1);
        for (entries, code) in [
            (missing, "ODF_MIMETYPE_ENTRY_COUNT_INVALID"),
            (late, "ODF_MIMETYPE_NOT_FIRST"),
        ] {
            let report = package_report(&entries, strict());
            assert_status(&report, status);
            assert_eq!(
                findings(&report),
                [(code, severity, Region::Mimetype, Some(MIMETYPE))]
            );
            assert_eq!(report.mimetype.as_deref(), Some(TEXT));
        }
    }
}

#[test]
fn row_25_mimetype_must_be_first_in_both_orders() {
    let schemas = &mut SchemaCache::default();
    for local_first in [true, false] {
        let mut entries = document("1.3");
        if !local_first {
            entries.swap(0, 1);
        }
        for central_first in [true, false] {
            let mut bytes = zip(&entries);
            if central_first != local_first {
                // Exchange only the two central headers, keeping their local offsets.
                let start = bytes.len() - 6;
                let offset = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
                let first = 46 + entries[0].name.len();
                let both = first + 46 + entries[1].name.len();
                bytes[offset as usize..][..both].rotate_left(first);
            }
            let report = report_from_reader(
                &mut Cursor::new(bytes),
                &strict(),
                &ExecutionControl::default(),
                schemas,
            );
            if local_first && central_first {
                assert_status(&report, Status::Valid);
                assert!(report.diagnostics.is_empty());
            } else {
                assert_status(&report, Status::Invalid);
                assert_eq!(
                    findings(&report),
                    [(
                        "ODF_MIMETYPE_NOT_FIRST",
                        Severity::Error,
                        Region::Mimetype,
                        Some(MIMETYPE)
                    )]
                );
            }
        }
    }
}

#[test]
fn row_26_a_file_listed_twice_is_an_error_from_odf_1_2_and_nothing_before() {
    for (version, expected) in [
        (
            "1.3",
            vec![(
                "ODF_MANIFEST_DUPLICATE_PATH",
                Severity::Error,
                Region::Manifest,
                Some("Pictures/a.png"),
            )],
        ),
        ("1.1", Vec::new()),
    ] {
        let twice = format!("{0}{0}", file_entry("Pictures/a.png", "image/png"));
        let entries = with(
            with(
                document(version),
                Entry::stored(MANIFEST, manifest(version, &twice)),
            ),
            Entry::stored("Pictures/a.png", PNG),
        );
        let report = package_report(&entries, strict());
        assert_status(
            &report,
            if expected.is_empty() {
                Status::Valid
            } else {
                Status::Invalid
            },
        );
        assert_eq!(findings(&report), expected);
    }

    // Only files in the package count: a directory (here with a ZIP entry
    // of its own), `mimetype`, a file under `META-INF/` and a listed file
    // that is missing do not.
    let twice = |path: &str| format!("{0}{0}", file_entry(path, "application/binary"));
    let listed = [twice("Pictures/"), twice("META-INF/macrosignatures.xml")].concat();
    let mut entries = with(
        document("1.3"),
        Entry::stored(MANIFEST, manifest("1.3", &listed)),
    );
    entries.push(Entry::stored("Pictures/", ""));
    entries.push(Entry::stored(
        "META-INF/macrosignatures.xml",
        signature(Some("1.3")),
    ));
    let report = package_report(&entries, strict());
    assert!(
        !has_code(&report, "ODF_MANIFEST_DUPLICATE_PATH"),
        "{}",
        json(&report)
    );
    assert_status(&report, Status::Valid);
    let report = package_report(
        &with(
            document("1.3"),
            Entry::stored(MANIFEST, manifest("1.3", &twice(MIMETYPE))),
        ),
        strict(),
    );
    assert!(
        !has_code(&report, "ODF_MANIFEST_DUPLICATE_PATH"),
        "{}",
        json(&report)
    );
    let missing = twice("Pictures/b.png");
    let report = package_report(
        &with(
            document("1.3"),
            Entry::stored(MANIFEST, manifest("1.3", &missing)),
        ),
        strict(),
    );
    assert!(
        !has_code(&report, "ODF_MANIFEST_DUPLICATE_PATH"),
        "{}",
        json(&report)
    );
}

#[test]
fn row_27_a_sub_document_is_validated_and_its_parts_are_named_by_directory() {
    let cell = "<text:p>1</text:p>";
    let error = "<text:p>1</text:p><text:no-such-element/>";
    for version in ["1.2", "1.3"] {
        for options in [strict(), extended()] {
            // The control.
            let good = spreadsheet_content(version, cell);
            let good_styles = styles(version);
            let files = [
                ("content.xml", good.as_str()),
                ("styles.xml", good_styles.as_str()),
            ];
            let report = package_report(&with_object(version, SPREADSHEET, &files), options);
            assert_status(&report, Status::Valid);
            assert!(report.diagnostics.is_empty(), "{}", json(&report));
            assert_eq!(
                validated(&report),
                [
                    MANIFEST,
                    "content.xml",
                    "styles.xml",
                    "Object 1/content.xml",
                    "Object 1/styles.xml"
                ],
                "{}",
                json(&report)
            );

            // A schema error (row 14).
            let bad = spreadsheet_content(version, error);
            let files = [
                ("content.xml", bad.as_str()),
                ("styles.xml", good_styles.as_str()),
            ];
            let report = package_report(&with_object(version, SPREADSHEET, &files), options);
            assert_status(&report, Status::Invalid);
            assert_errors_in(&report, Region::Other);
            assert!(
                report.diagnostics.iter().all(|diagnostic| {
                    diagnostic.code == "ODF_SCHEMA_INVALID"
                        && diagnostic.part.as_deref() == Some("Object 1/content.xml")
                }),
                "{}",
                json(&report)
            );

            // Rows 11 and 15 apply too.
            let files = [
                ("content.xml", "<office:document-content"),
                ("styles.xml", good.as_str()),
            ];
            let report = package_report(&with_object(version, SPREADSHEET, &files), options);
            assert_status(&report, Status::Invalid);
            assert_eq!(
                findings(&report)
                    .into_iter()
                    .filter(|finding| finding.0 != "ODF_SCHEMA_INVALID")
                    .collect::<Vec<_>>(),
                [
                    (
                        "XML_MALFORMED",
                        Severity::Error,
                        Region::Other,
                        Some("Object 1/content.xml")
                    ),
                    (
                        "ODF_ROOT_ELEMENT_INVALID",
                        Severity::Error,
                        Region::Other,
                        Some("Object 1/styles.xml")
                    ),
                ],
                "{}",
                json(&report)
            );
            assert!(!validated(&report).contains(&"Object 1/content.xml"));
            assert!(validated(&report).contains(&"Object 1/styles.xml"));
        }
    }
}

#[test]
fn row_27_an_old_x_media_type_declares_a_sub_document_and_a_template_does_not() {
    let bad = spreadsheet_content("1.3", "<text:no-such-element/>");
    let files = [("content.xml", bad.as_str())];
    for media_type in [
        SPREADSHEET,
        "application/x-vnd.oasis.opendocument.spreadsheet",
    ] {
        let report = package_report(&with_object("1.3", media_type, &files), strict());
        assert_status(&report, Status::Invalid);
        assert_errors_in(&report, Region::Other);
        assert!(
            report
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.part.as_deref() == Some("Object 1/content.xml")),
            "{}",
            json(&report)
        );
    }
    for media_type in [
        "application/vnd.oasis.opendocument.spreadsheet-template",
        "application/vnd.oasis.opendocument.x-spreadsheet",
        "application/x-vnd.oasis.opendocument.spreadsheet-template",
    ] {
        let report = package_report(&with_object("1.3", media_type, &files), strict());
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
    }
}

#[test]
fn row_27_a_sub_document_is_validated_with_its_own_version() {
    // `text:drop-down` is new in ODF 1.3; it is on the second line.
    let drop_down = |version: &str| {
        content_with(
            version,
            "\n<text:p><text:drop-down text:name=\"d\"><text:label text:value=\"a\"/>a</text:drop-down></text:p>",
        )
    };
    for options in [strict(), extended()] {
        // Root 1.3, sub-document 1.2: the 1.2 schema does not know the
        // element. With the root's version the error would be on the first
        // line, at office:version.
        let content = drop_down("1.2");
        let report = package_report(
            &with_object("1.3", TEXT, &[("content.xml", content.as_str())]),
            options,
        );
        assert_status(&report, Status::Invalid);
        assert!(
            report.diagnostics.iter().all(|diagnostic| {
                diagnostic.part.as_deref() == Some("Object 1/content.xml")
                    && diagnostic.line == Some(2)
            }),
            "{}",
            json(&report)
        );
        assert_eq!(report.odf_version.as_deref(), Some("1.3"));

        // Root 1.2, sub-document 1.3: valid.
        let content = drop_down("1.3");
        let report = package_report(
            &with_object("1.2", TEXT, &[("content.xml", content.as_str())]),
            options,
        );
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
        assert_eq!(report.odf_version.as_deref(), Some("1.2"));
    }

    // Row 7: a sub-document version without a schema stops validation,
    // unless a version is forced.
    let content = content("1.5");
    let entries = with_object("1.3", TEXT, &[("content.xml", content.as_str())]);
    let report = package_report(&entries, strict());
    let diagnostic = assert_stopped(&report, UndeterminedKind::Other, "ODF_VERSION_UNSUPPORTED");
    assert_eq!(diagnostic.part.as_deref(), Some("Object 1/content.xml"));
    assert_eq!(report.odf_version.as_deref(), Some("1.3"));
    let forced = package_report(
        &entries,
        options(
            Conformance::Strict,
            SchemaSelection::Force(OdfVersion::V1_3),
        ),
    );
    assert_status(&forced, Status::Invalid);
    assert!(
        forced
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.part.as_deref() == Some("Object 1/content.xml")),
        "{}",
        json(&forced)
    );
}

#[test]
fn row_28_formula_content_is_validated_as_mathml() {
    for options in [strict(), extended()] {
        let entries = with_object(
            "1.3",
            FORMULA_TYPE,
            &[
                ("content.xml", mathml(false)),
                ("styles.xml", &styles("1.1")),
            ],
        );
        let report = package_report(&entries, options);
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
        assert!(report.parts.iter().any(|p| p.part == "Object 1/content.xml"
            && p.schema_asset_id == "mathml-3-rng"
            && p.schema_valid));
        assert!(report.parts.iter().any(
            |p| p.part == "Object 1/styles.xml" && p.schema_asset_id == "odf-1.1-document-rng"
        ));
    }
}

#[test]
fn row_28_foreign_elements_in_mathml_are_schema_errors() {
    let bad = mathml(false).replace("<mi>x</mi>", r#"<other xmlns="urn:example:foreign"/>"#);
    let entries = with_object("1.3", FORMULA_TYPE, &[("content.xml", &bad)]);
    for options in [strict(), extended()] {
        let report = package_report(&entries, options);
        assert_status(&report, Status::Invalid);
        assert!(report.parts.iter().any(|p| p.part == "Object 1/content.xml"
            && p.schema_asset_id == "mathml-3-rng"
            && !p.schema_valid));
        assert!(findings(&report).contains(&(
            "ODF_SCHEMA_INVALID",
            Severity::Error,
            Region::Other,
            Some("Object 1/content.xml")
        )));
        assert!(!has_code(&report, "ODF_ROOT_ELEMENT_INVALID"));
    }
}

#[test]
fn row_28_root_formula_uses_mathml_and_keeps_its_odf_metadata() {
    let listed = file_entry("meta.xml", "text/xml");
    let entries = vec![
        Entry::stored(MIMETYPE, FORMULA_TYPE),
        Entry::stored("content.xml", mathml(false)),
        Entry::stored("styles.xml", styles("1.3")),
        Entry::stored("meta.xml", meta("1.3", "test")),
        Entry::stored(MANIFEST, typed_manifest("1.3", FORMULA_TYPE, &listed)),
    ];
    for options in [strict(), extended()] {
        let report = package_report(&entries, options);
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
        assert_eq!(
            validated(&report),
            [MANIFEST, "content.xml", "styles.xml", "meta.xml"]
        );
        assert_eq!(report.parts[1].schema_asset_id, "mathml-3-rng");
        assert_eq!(report.odf_version.as_deref(), Some("1.3"));
        let bad = with(entries.clone(), Entry::stored("content.xml", "<other/>"));
        let report = package_report(&bad, options);
        assert_status(&report, Status::Invalid);
        assert!(has_code(&report, "ODF_SCHEMA_INVALID"));
        assert!(!has_code(&report, "ODF_ROOT_ELEMENT_INVALID"));
    }
}

#[test]
fn row_28_formula_doctype_stops_at_xml_preflight() {
    for options in [strict(), extended()] {
        let entries = with_object("1.3", FORMULA_TYPE, &[("content.xml", mathml(true))]);
        let report = package_report(&entries, options);
        let d = assert_stopped(&report, UndeterminedKind::Other, "XML_DTD_FORBIDDEN");
        assert_eq!(d.part.as_deref(), Some("Object 1/content.xml"));

        // The legacy media type keeps its warning even with a DOCTYPE.
        for doctype in [false, true] {
            let entries = with_object(
                "1.3",
                "application/x-vnd.oasis.opendocument.formula",
                &[("content.xml", mathml(doctype))],
            );
            let report = package_report(&entries, options);
            assert_status(&report, Status::Valid);
            assert_eq!(
                findings(&report),
                [(
                    "ODF_PART_NOT_VALIDATED",
                    Severity::Warning,
                    Region::Other,
                    Some("Object 1/content.xml")
                )]
            );
            assert_eq!(report.diagnostics[0].cause.as_deref(), Some("MATHML"));
            assert!(!validated(&report).contains(&"Object 1/content.xml"));
        }
    }
}

/// An ODF 1.1 document whose `Object 1/` is declared once for each media
/// type in `declarations`, in that order, and holds `content_xml`.
fn declared_object(declarations: &[&str], content_xml: &str) -> Vec<Entry> {
    let mut listed = declarations
        .iter()
        .map(|media_type| file_entry("Object 1/", media_type))
        .collect::<String>();
    listed.push_str(&file_entry("Object 1/content.xml", "text/xml"));
    let mut entries = with(
        document("1.1"),
        Entry::stored(MANIFEST, manifest("1.1", &listed)),
    );
    entries.push(Entry::stored("Object 1/content.xml", content_xml));
    entries
}

/// The reports for both orders of a formula and a spreadsheet declaration
/// of the same directory, which must be the same report.
fn both_orders(content_xml: &str, options: ConformanceOptions) -> ConformanceReport {
    let first = package_report(
        &declared_object(&[FORMULA_TYPE, SPREADSHEET], content_xml),
        options,
    );
    let second = package_report(
        &declared_object(&[SPREADSHEET, FORMULA_TYPE], content_xml),
        options,
    );
    assert_eq!(first, second, "{}\n{}", json(&first), json(&second));
    first
}

#[test]
fn rows_27_and_28_a_directory_declared_as_formula_and_as_another_type_gets_both() {
    for options in [strict(), extended()] {
        // T1: the content is read as a document, so a DOCTYPE stops.
        let report = both_orders(mathml(true), options);
        let diagnostic = assert_stopped(&report, UndeterminedKind::Other, "XML_DTD_FORBIDDEN");
        assert_eq!(diagnostic.part.as_deref(), Some("Object 1/content.xml"));

        // T2: the spreadsheet passes its document schema but fails MathML.
        let good = spreadsheet_content("1.1", "<text:p>1</text:p>");
        let report = both_orders(&good, options);
        assert_status(&report, Status::Invalid);
        let verdicts: Vec<_> = report
            .parts
            .iter()
            .filter(|p| p.part == "Object 1/content.xml")
            .map(|p| (p.schema_asset_id.as_str(), p.schema_valid))
            .collect();
        assert_eq!(
            verdicts,
            [("odf-1.1-document-rng", true), ("mathml-3-rng", false)]
        );

        // T3: a schema error in the spreadsheet counts too.
        let bad = spreadsheet_content("1.1", "<text:p>1</text:p><text:no-such-element/>");
        let report = both_orders(&bad, options);
        assert_status(&report, Status::Invalid);
        assert_eq!(report.parts.iter().filter(|p| !p.schema_valid).count(), 2);
        let found = findings(&report);
        assert!(
            found.contains(&(
                "ODF_SCHEMA_INVALID",
                Severity::Error,
                Region::Other,
                Some("Object 1/content.xml")
            )),
            "{}",
            json(&report)
        );

        // T4: the same type declared twice is the same as once.
        for (media_type, content_xml) in
            [(SPREADSHEET, bad.as_str()), (FORMULA_TYPE, mathml(false))]
        {
            let twice = package_report(
                &declared_object(&[media_type, media_type], content_xml),
                options,
            );
            let once = package_report(&declared_object(&[media_type], content_xml), options);
            assert_eq!(twice, once, "{}\n{}", json(&twice), json(&once));
        }
    }
}

#[test]
fn row_27_the_part_rules_apply_to_sub_document_parts_too() {
    let object = |entry: Entry| {
        let listed = [
            file_entry("Object 1/", SPREADSHEET),
            file_entry("Object 1/content.xml", "text/xml"),
        ]
        .concat();
        let mut entries = with(
            document("1.3"),
            Entry::stored(MANIFEST, manifest("1.3", &listed)),
        );
        entries.push(entry);
        entries
    };
    let name = "Object 1/content.xml";
    let body = spreadsheet_content("1.3", "<text:p>1</text:p>");
    // Row 1: a deflate stream without its final block, and one followed by
    // other bytes.
    let finished = deflate_raw(body.as_bytes(), flate2::FlushCompress::Finish);
    let mut trailing = finished.clone();
    trailing.extend_from_slice(b"not part of the stream");
    for payload in [
        deflate_raw(body.as_bytes(), flate2::FlushCompress::Sync),
        trailing,
    ] {
        let report = package_report(
            &object(Entry::deflate_stream(name, &body, payload)),
            strict(),
        );
        let diagnostic = assert_stopped(
            &report,
            UndeterminedKind::Other,
            "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
        );
        assert_eq!(diagnostic.part.as_deref(), Some(name));
    }
    // The control: the complete stream.
    let report = package_report(
        &object(Entry::deflate_stream(name, &body, finished)),
        strict(),
    );
    assert_status(&report, Status::Valid);
    // Row 11: an empty part, and a part with a second root element.
    let declaration = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
    let element = body.strip_prefix(declaration).unwrap();
    for xml in [String::new(), format!("{body}{element}")] {
        let report = package_report(&object(Entry::stored(name, xml)), strict());
        assert_status(&report, Status::Invalid);
        assert_eq!(
            findings(&report),
            [("XML_MALFORMED", Severity::Error, Region::Other, Some(name))],
            "{}",
            json(&report)
        );
        assert_eq!(validated(&report), [MANIFEST, "content.xml", "styles.xml"]);
    }
    // Row 6: a reference in a namespace declaration.
    let reference = body.replacen("xmlns:office:1.0", "xmlns:office:1.&#48;", 1);
    let report = package_report(&object(Entry::stored(name, reference)), strict());
    let diagnostic = assert_stopped(
        &report,
        UndeterminedKind::Other,
        "XML_NAMESPACE_REFERENCE_UNSUPPORTED",
    );
    assert_eq!(diagnostic.part.as_deref(), Some(name));
}

#[test]
fn row_27_only_a_directory_declaration_is_a_sub_document() {
    // The ODF Toolkit validator has no such condition: it would read
    // `Objectcontent.xml` here. A sub-document is a document in a
    // directory, so only a full path ending in `/` is one.
    let bad = spreadsheet_content("1.3", "<text:p>1</text:p><text:no-such-element/>");
    let listed = [
        file_entry("Object", SPREADSHEET),
        file_entry("Objectcontent.xml", "text/xml"),
    ]
    .concat();
    let mut entries = with(
        document("1.3"),
        Entry::stored(MANIFEST, manifest("1.3", &listed)),
    );
    entries.push(Entry::stored("Object", "not a directory"));
    entries.push(Entry::stored("Objectcontent.xml", bad));
    for options in [strict(), extended()] {
        let report = package_report(&entries, options);
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
        assert!(!validated(&report).contains(&"Objectcontent.xml"));
    }
}

#[test]
fn row_29_other_and_undeclared_directories_are_not_checked() {
    for version in ["1.1", "1.3"] {
        // Declared with another media type.
        let entries = with_object(
            version,
            "application/vnd.sun.star.oleobject",
            &[("content.xml", "<not xml")],
        );
        let report = package_report(&entries, strict());
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));

        // Not declared: only the file is listed.
        let mut entries = with(
            document(version),
            Entry::stored(
                MANIFEST,
                manifest(version, &file_entry("Object 2/content.xml", "text/xml")),
            ),
        );
        entries.push(Entry::stored("Object 2/content.xml", "<not xml"));
        let report = package_report(&entries, strict());
        assert_status(&report, Status::Valid);
        assert!(report.diagnostics.is_empty(), "{}", json(&report));
        assert_eq!(validated(&report), [MANIFEST, "content.xml", "styles.xml"]);
    }
}

#[test]
fn row_30_macros_are_not_reported() {
    for version in ["1.1", "1.3"] {
        let basic = concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<library:libraries xmlns:library="http://openoffice.org/2000/library"/>"#
        );
        let listed = [
            file_entry("Basic/", "application/binary"),
            file_entry("Basic/Standard/", "application/binary"),
            file_entry("Basic/script-lc.xml", "text/xml"),
            file_entry("Basic/Standard/Module1.xml", "text/xml"),
        ]
        .concat();
        let mut entries = with(
            document(version),
            Entry::stored(MANIFEST, manifest(version, &listed)),
        );
        entries.push(Entry::stored("Basic/script-lc.xml", basic));
        entries.push(Entry::stored(
            "Basic/Standard/Module1.xml",
            "Sub Main\nEnd Sub\n",
        ));
        for options in [strict(), extended()] {
            let report = package_report(&entries, options);
            assert_status(&report, Status::Valid);
            assert!(report.diagnostics.is_empty(), "{}", json(&report));
        }
    }
}

fn signature(version: Option<&str>) -> String {
    let attr = version
        .map(|v| format!(r#" dsig:version="{v}""#))
        .unwrap_or_default();
    format!(
        r##"<dsig:document-signatures xmlns:dsig="urn:oasis:names:tc:opendocument:xmlns:digitalsignature:1.0" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"{attr}><ds:Signature/></dsig:document-signatures>"##
    )
}

#[test]
fn row_31_missing_version_is_a_schema_error() {
    let name = "META-INF/documentsignatures.xml";
    for version in ["1.2", "1.3", "1.4"] {
        let entries = with(document(version), Entry::stored(name, signature(None)));
        for options in [strict(), extended()] {
            let report = package_report(&entries, options);
            assert_status(&report, Status::Invalid);
            assert!(report.parts.iter().any(|p| p.part == name
                && !p.schema_valid
                && p.schema_asset_id == format!("odf-{version}-dsig-rng")));
            assert_eq!(
                findings(&report),
                [(
                    "ODF_SCHEMA_INVALID",
                    Severity::Error,
                    Region::Other,
                    Some(name)
                )]
            );
            // A missing attribute names its element in the engine text.
            assert!(
                report.diagnostics[0]
                    .message
                    .ends_with(": dsig:document-signatures"),
                "{}",
                json(&report)
            );
        }
    }
}

#[test]
fn row_31_versioned_signatures_use_the_package_schema_in_both_modes() {
    let names = [
        "META-INF/documentsignatures.xml",
        "META-INF/macrosignatures.xml",
        "META-INF/nested/othersignatures.bin",
    ];
    for version in ["1.2", "1.3", "1.4"] {
        let mut entries = document(version);
        for name in names {
            entries.push(Entry::stored(name, signature(Some(version))));
        }
        entries.push(Entry::stored("META-INF/signatures/other.xml", "<not xml"));
        for options in [strict(), extended()] {
            let report = package_report(&entries, options);
            assert_status(&report, Status::Valid);
            assert!(report.diagnostics.is_empty(), "{}", json(&report));
            for name in names {
                assert!(report.parts.iter().any(|p| p.part == name
                    && p.schema_valid
                    && p.schema_asset_id == format!("odf-{version}-dsig-rng")));
            }
        }
    }
}

#[test]
fn row_31_signature_preflight_starts_at_odf_1_2() {
    let names = [
        "META-INF/documentsignatures.xml",
        "META-INF/macrosignatures.xml",
    ];
    for options in [strict(), extended()] {
        for version in ["1.1", "1.2"] {
            let mut entries = document(version);
            for name in names {
                entries.push(Entry::stored(name, "<not xml"));
            }
            let report = package_report(&entries, options);
            if version == "1.1" {
                assert_status(&report, Status::Valid);
                assert_eq!(
                    findings(&report),
                    names.map(|part| (
                        "ODF_PART_NOT_VALIDATED",
                        Severity::Warning,
                        Region::Other,
                        Some(part)
                    ))
                );
                assert!(
                    report
                        .diagnostics
                        .iter()
                        .all(|d| d.cause.as_deref() == Some("SIGNATURE"))
                );
            } else {
                assert_status(&report, Status::Invalid);
                assert_eq!(
                    findings(&report),
                    names.map(|part| ("XML_MALFORMED", Severity::Error, Region::Other, Some(part)))
                );
            }
            assert!(
                !validated(&report)
                    .iter()
                    .any(|part| part.contains("signatures"))
            );
        }
    }
}

#[test]
fn row_32_a_forced_version_only_selects_the_schemas() {
    let entries = with(document("1.3"), Entry::stored("styles.xml", styles("1.2")));
    let report = package_report(&entries, strict());
    assert_status(&report, Status::Invalid);
    assert!(!report.diagnostics.is_empty());
    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code == "ODF_SCHEMA_INVALID"
                && diagnostic.part.as_deref() == Some("styles.xml")),
        "{}",
        json(&report)
    );

    let report = package_report(
        &document("1.3"),
        options(
            Conformance::Strict,
            SchemaSelection::Force(OdfVersion::V1_2),
        ),
    );
    assert_status(&report, Status::Invalid);
    assert_eq!(report.odf_version.as_deref(), Some("1.3"));
}

#[test]
fn row_33_checks_without_a_shall_report_nothing() {
    let report = file_report("extended-conformance/EXTENDED-DANGLING-REF.odt", strict());
    assert_status(&report, Status::Valid);
    assert!(report.diagnostics.is_empty(), "{}", json(&report));
}

#[test]
fn row_34_inspect_checks_without_a_rule_report_nothing() {
    let report = file_report("invalid/INVALID-MANIFEST-DUPLICATE-PATH.odt", strict());
    assert_status(&report, Status::Valid);
    assert!(report.diagnostics.is_empty(), "{}", json(&report));

    let report = file_report("invalid/INVALID-PATH-NFC-COLLISION.odt", strict());
    assert_status(&report, Status::Invalid);
    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code == "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED"),
        "{}",
        json(&report)
    );
}

#[test]
fn row_35_strict_filters_foreign_content_before_odf_1_2_only() {
    let foreign = r#"<text:p xmlns:foo="urn:example:foreign" foo:bar="1">x</text:p>"#;
    for (version, options, status) in [
        ("1.0", strict(), Status::Valid),
        ("1.1", strict(), Status::Valid),
        ("1.2", strict(), Status::Invalid),
        ("1.3", strict(), Status::Invalid),
        ("1.3", extended(), Status::Valid),
    ] {
        let entries = with(
            document(version),
            Entry::stored("content.xml", content_with(version, foreign)),
        );
        let report = package_report(&entries, options);
        assert_status(&report, status);
    }
}

/// What the ODF Toolkit validator calls foreign, by version; every row was
/// checked against it.
#[test]
fn row_35_the_foreign_vocabulary_is_the_odf_toolkit_validators() {
    const ALL: [&str; 5] = ["1.0", "1.1", "1.2", "1.3", "1.4"];
    let page = |body: &str| {
        format!(
            r#"<draw:page xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:anim="urn:oasis:names:tc:opendocument:xmlns:animation:1.0" draw:master-page-name="M">{body}</draw:page>"#
        )
    };
    // Whether it is valid in extended mode in each version of `ALL`.
    let mut schemas = SchemaCache::default();
    let mut outcomes = |entries: &dyn Fn(&str) -> Vec<Entry>, expected: [bool; 5]| {
        for (version, valid) in ALL.into_iter().zip(expected) {
            let report = cached_report(&entries(version), extended(), &mut schemas);
            let status = if valid {
                Status::Valid
            } else {
                Status::Invalid
            };
            assert_eq!(report.status, status, "{version}: {}", json(&report));
        }
    };
    // Animations are dropped whole, whatever is wrong with them.
    for body in ["<anim:par/>", r#"<anim:par anim:zzz="1"/>"#, "<anim:zzz/>"] {
        outcomes(&|v| presentation_with_ids(v, &page(body)), [true; 5]);
    }
    // The content of a foreign element is kept before ODF 1.2, later only
    // inside a paragraph.
    let animated = page("<anim:par><text:p>x</text:p></anim:par>");
    outcomes(
        &|v| presentation_with_ids(v, &animated),
        [false, false, true, true, true],
    );
    let text = |body: &'static str| {
        move |version: &str| {
            with(
                document(version),
                Entry::stored("content.xml", content_with(version, body)),
            )
        }
    };
    let loose = r#"<text:p/><foo:a xmlns:foo="urn:example:foreign">loose</foo:a>"#;
    outcomes(&text(loose), [false, false, true, true, true]);
    let inline = r#"<text:p><foo:a xmlns:foo="urn:example:foreign"><text:zzz/></foo:a></text:p>"#;
    outcomes(&text(inline), [false; 5]);
    // What an element says itself wins, in every version.
    let dropped = r#"<text:p/><foo:a xmlns:foo="urn:example:foreign" office:process-content="false">loose</foo:a>"#;
    outcomes(&text(dropped), [true; 5]);
    let kept = r#"<text:p/><foo:a xmlns:foo="urn:example:foreign" office:process-content="true">loose</foo:a>"#;
    outcomes(&text(kept), [false; 5]);
    // A name in no namespace is foreign; so is MathML.
    outcomes(&text(r#"<text:p zzz="1">x</text:p>"#), [true; 5]);
    outcomes(&text("<text:p>x<zzz/></text:p>"), [true; 5]);
    outcomes(
        &text(r#"<text:p>x<m:zzz xmlns:m="http://www.w3.org/1998/Math/MathML"/></text:p>"#),
        [true; 5],
    );
    // XHTML, GRDDL, database and xml:* names are known from ODF 1.2.
    for body in [
        r#"<text:p>x<h:zzz xmlns:h="http://www.w3.org/1999/xhtml"/></text:p>"#,
        r#"<text:p>x<g:zzz xmlns:g="http://www.w3.org/2003/g/data-view#"/></text:p>"#,
        r#"<text:p>x<db:zzz xmlns:db="urn:oasis:names:tc:opendocument:xmlns:database:1.0"/></text:p>"#,
        r#"<text:p xml:zzz="1">x</text:p>"#,
    ] {
        outcomes(&text(body), [true, true, false, false, false]);
    }
    // The rest of the schemas' vocabulary stays checked in every version.
    for namespace in [
        "http://purl.org/dc/elements/1.1/",
        "http://www.w3.org/1999/xlink",
        "http://www.w3.org/2002/xforms",
        "urn:oasis:names:tc:opendocument:xmlns:chart:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:config:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:dr3d:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:form:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:meta:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:office:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:presentation:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:script:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:smil-compatible:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:style:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:table:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:text:1.0",
        "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0",
    ] {
        let body = format!(r#"<text:p>x<q:zzz xmlns:q="{namespace}"/></text:p>"#);
        let entries = |version: &str| {
            with(
                document(version),
                Entry::stored("content.xml", content_with(version, &body)),
            )
        };
        outcomes(&entries, [false; 5]);
    }
    // The root element's own attributes are filtered too.
    let on_the_root = |version: &str| {
        let xml = content(version).replacen(" office:version=", r#" zzz="1" office:version="#, 1);
        with(document(version), Entry::stored("content.xml", xml))
    };
    outcomes(&on_the_root, [true; 5]);
}

/// Strict conformance filters nothing from ODF 1.2, so animations stay.
#[test]
fn row_35_strict_checks_animations_from_odf_1_2() {
    let body = r#"<draw:page xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:anim="urn:oasis:names:tc:opendocument:xmlns:animation:1.0" draw:master-page-name="M"><anim:zzz/></draw:page>"#;
    for (version, status) in [
        ("1.0", Status::Valid),
        ("1.1", Status::Valid),
        ("1.2", Status::Invalid),
        ("1.4", Status::Invalid),
    ] {
        assert_status(
            &package_report(&presentation_with_ids(version, body), strict()),
            status,
        );
    }
}

/// ODF 1.0 has its own schemas: `draw:nav-order` came with 1.1.
#[test]
fn odf_1_0_is_validated_with_its_own_schemas() {
    let body = r#"<draw:page xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" draw:master-page-name="M" draw:id="a" draw:nav-order="a"/>"#;
    for (version, status) in [("1.0", Status::Invalid), ("1.1", Status::Valid)] {
        let report = package_report(&presentation_with_ids(version, body), extended());
        assert_status(&report, status);
        // Forcing the other version turns the verdict round.
        let (force, forced) = if version == "1.0" {
            (OdfVersion::V1_1, Status::Valid)
        } else {
            (OdfVersion::V1_0, Status::Invalid)
        };
        let options = options(Conformance::Extended, SchemaSelection::Force(force));
        let report = package_report(&presentation_with_ids(version, body), options);
        assert_status(&report, forced);
    }
}

/// Dates and times are checked for their shape only, as by the ODF Toolkit
/// validator. LibreOffice has written the first one for a time of day.
#[test]
fn dates_and_times_are_checked_by_shape() {
    let mut schemas = SchemaCache::default();
    let time = |value: &str| {
        format!(r#"<text:p><text:time text:time-value="{value}">x</text:time></text:p>"#)
    };
    let date = |value: &str| {
        format!(
            r#"<text:p><office:annotation><dc:date xmlns:dc="http://purl.org/dc/elements/1.1/">{value}</dc:date></office:annotation></text:p>"#
        )
    };
    for (body, status) in [
        (time("0000-00-00T10:42:44"), Status::Valid),
        (time("25:61:61"), Status::Valid),
        (time("2025-01-01"), Status::Invalid),
        (time("10:42"), Status::Invalid),
        (date("0000-00-00T00:00:00"), Status::Valid),
        (date(" 2025-13-45T99:99:99.5+99:99\n"), Status::Valid),
        (date("2025-01-01"), Status::Invalid),
        (date("2025-1-1T00:00:00"), Status::Invalid),
        (date(""), Status::Invalid),
    ] {
        for version in ["1.0", "1.2", "1.4"] {
            for options in [strict(), extended()] {
                let entries = with(
                    document(version),
                    Entry::stored("content.xml", content_with(version, &body)),
                );
                let report = cached_report(&entries, options, &mut schemas);
                assert_eq!(report.status, status, "{version} {body}: {}", json(&report));
            }
        }
    }
}

/// A 1.1 text document whose root parts declare no version.
fn undeclared() -> Vec<Entry> {
    let strip = |xml: String| xml.replace(r#" office:version="1.1""#, "");
    vec![
        Entry::stored(MIMETYPE, TEXT),
        Entry::stored("content.xml", strip(content("1.1"))),
        Entry::stored("styles.xml", strip(styles("1.1"))),
        Entry::stored("meta.xml", strip(meta("1.1", "test"))),
        Entry::stored(
            MANIFEST,
            manifest("1.1", &file_entry("meta.xml", "text/xml")),
        ),
    ]
}

#[test]
fn odf_version_is_the_declaration_and_none_without_one() {
    let report = package_report(&undeclared(), strict());
    assert_status(&report, Status::Valid);
    assert_eq!(report.odf_version, None, "{}", json(&report));
    assert!(
        report
            .parts
            .iter()
            .all(|part| part.schema_asset_id.starts_with("odf-1.1-")),
        "{}",
        json(&report)
    );
    // The control: the same document declaring 1.1.
    let mut declared = document("1.1");
    declared.push(Entry::stored("meta.xml", meta("1.1", "test")));
    let report = package_report(&declared, strict());
    assert_eq!(
        report.odf_version.as_deref(),
        Some("1.1"),
        "{}",
        json(&report)
    );
}

/// The engine witnesses (`fixtures/engine-witnesses`): a verdict, or for an
/// engine limit hit before any error, row 3 with the limit as the cause.
#[test]
fn row_3_an_engine_limit_names_itself_and_the_witnesses_get_their_verdicts() {
    let valid = Ok(Status::Valid);
    let limit = |cause| Err(cause);
    let cases = [
        ("WITNESS-ANYURI-FRAGMENT-RAW.odt", valid, valid),
        ("WITNESS-ANYURI-FRAGMENT-PCT.odt", valid, valid),
        ("WITNESS-ANYURI-MAILTO-MIXED.odt", valid, valid),
        ("WITNESS-ANYURI-QUERY.odt", valid, valid),
        ("WITNESS-CELL-ADDRESS-DOLLAR.ods", valid, valid),
        (
            "WITNESS-LIMIT-PATTERNS.odt",
            limit("ENGINE_LIMIT_PATTERNS"),
            limit("ENGINE_LIMIT_PATTERNS"),
        ),
        // Extended filters the foreign attributes out before the engine.
        (
            "WITNESS-LIMIT-ATTRIBUTES.odt",
            limit("ENGINE_LIMIT_ATTRIBUTES"),
            valid,
        ),
        (
            "WITNESS-LIMIT-ATTRIBUTE-VALUE-8MIB.odt",
            limit("ENGINE_LIMIT_ATTRIBUTE_VALUE"),
            limit("ENGINE_LIMIT_ATTRIBUTE_VALUE"),
        ),
        (
            "WITNESS-LIMIT-TEXT-8MIB.odt",
            limit("ENGINE_LIMIT_TEXT"),
            limit("ENGINE_LIMIT_TEXT"),
        ),
        // Over the former limits of 1 MiB.
        ("WITNESS-LIMIT-ATTRIBUTE-VALUE.odt", valid, valid),
        ("WITNESS-LIMIT-TEXT.odt", valid, valid),
        // The error comes before the limit: the verdict stands.
        (
            "WITNESS-ERROR-THEN-LIMIT.odt",
            Ok(Status::Invalid),
            Ok(Status::Invalid),
        ),
    ];
    for (name, strict_outcome, extended_outcome) in cases {
        for (options, expected) in [(strict(), strict_outcome), (extended(), extended_outcome)] {
            let report = file_report(&format!("engine-witnesses/{name}"), options);
            match expected {
                Ok(status) => {
                    assert_status(&report, status);
                    if status == Status::Invalid {
                        assert!(
                            report
                                .diagnostics
                                .iter()
                                .any(|diagnostic| diagnostic.code == "ODF_SCHEMA_INVALID"),
                            "{name}: {}",
                            json(&report)
                        );
                    }
                }
                Err(cause) => {
                    let diagnostic =
                        assert_stopped(&report, UndeterminedKind::Other, "ODF_VALIDATOR_FAILURE");
                    assert_eq!(diagnostic.cause.as_deref(), Some(cause), "{name}");
                }
            }
        }
    }
}

#[test]
fn row_35_a_part_the_filter_rewrote_has_no_positions() {
    let positions = |relative: &str, options: ConformanceOptions| {
        let report = file_report(relative, options);
        assert_status(&report, Status::Invalid);
        report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "ODF_SCHEMA_INVALID")
            .map(|diagnostic| (diagnostic.line, diagnostic.column))
            .collect::<Vec<_>>()
    };
    // (a) Extended filters the foreign content out, so no positions.
    let filtered = positions("projection/SYN-LOEXT-ROW.odt", extended());
    assert!(!filtered.is_empty());
    assert!(
        filtered.iter().all(|&position| position == (None, None)),
        "{filtered:?}"
    );
    // (b) Strict does not filter 1.2 and later: positions stay.
    let unfiltered = positions("projection/SYN-LOEXT-ROW.odt", strict());
    assert!(
        unfiltered.iter().any(|&(line, _)| line == Some(2)),
        "{unfiltered:?}"
    );
    // (c) Extended, nothing to filter: the position stays.
    let untouched = positions("invalid/INVALID-SCHEMA-ODT.odt", extended());
    assert!(untouched.contains(&(Some(2), Some(2521))), "{untouched:?}");
}

#[test]
fn row_35_the_manifest_is_never_filtered() {
    let entry = r#"manifest:full-path="content.xml" manifest:media-type="text/xml""#;
    let foreign = format!(r#"{entry} xmlns:foo="urn:example:foreign" foo:bar="1""#);
    for (version, options) in [("1.3", extended()), ("1.1", strict())] {
        // The control: the same mode and version without it.
        let report = package_report(&document(version), options);
        assert_status(&report, Status::Valid);
        let entries = with(
            document(version),
            Entry::stored(MANIFEST, manifest(version, "").replacen(entry, &foreign, 1)),
        );
        let report = package_report(&entries, options);
        assert_status(&report, Status::Invalid);
        assert_errors_in(&report, Region::Manifest);
        assert!(
            report
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.code == "ODF_SCHEMA_INVALID"),
            "{}",
            json(&report)
        );
    }
}

#[test]
fn row_35_applies_to_every_document_part_with_its_own_version() {
    let foreign = r#" xmlns:foo="urn:example:foreign" foo:bar="1""#;
    let mark =
        |xml: String| xml.replacen(" office:version=", &format!("{foreign} office:version="), 1);
    for (version, options, status) in [
        ("1.1", strict(), Status::Valid),
        ("1.3", strict(), Status::Invalid),
        ("1.3", extended(), Status::Valid),
    ] {
        let styles_entries = with(
            document(version),
            Entry::stored("styles.xml", mark(styles(version))),
        );
        let mut meta_entries = with(
            document(version),
            Entry::stored(
                MANIFEST,
                manifest(version, &file_entry("meta.xml", "text/xml")),
            ),
        );
        meta_entries.push(Entry::stored("meta.xml", mark(meta(version, "test"))));
        for entries in [styles_entries, meta_entries] {
            let report = package_report(&entries, options);
            assert_status(&report, status);
        }
    }
    // A sub-document is filtered by its own version, not the root's.
    for (root, object, status) in [
        ("1.3", "1.1", Status::Valid),
        ("1.1", "1.3", Status::Invalid),
    ] {
        let object_content = mark(content(object));
        let report = package_report(
            &with_object(root, TEXT, &[("content.xml", object_content.as_str())]),
            strict(),
        );
        assert_status(&report, status);
    }
}

#[test]
fn generator_is_the_trimmed_text_of_the_first_meta_generator() {
    let report = file_report("corpus/CORPUS-ODT-MIN.odt", strict());
    assert_eq!(
        report.generator.as_deref(),
        Some("LibreOffice/26.2.4.2$Linux_X86_64 LibreOffice_project/620$Build-2")
    );

    let entries = with(
        with(
            document("1.3"),
            Entry::stored(
                MANIFEST,
                manifest("1.3", &file_entry("meta.xml", "text/xml")),
            ),
        ),
        Entry::stored(
            "meta.xml",
            meta("1.3", "\n \tGen/1.0 A &amp; B build 7\t\r\n"),
        ),
    );
    let report = package_report(&entries, strict());
    assert_status(&report, Status::Valid);
    assert_eq!(report.generator.as_deref(), Some("Gen/1.0 A & B build 7"));

    let report = package_report(&document("1.3"), strict());
    assert_eq!(report.generator, None);

    // The first of two.
    let two = meta("1.3", "first").replacen(
        "</meta:generator>",
        "</meta:generator><meta:generator>second</meta:generator>",
        1,
    );
    let entries = with(
        with(
            document("1.3"),
            Entry::stored(
                MANIFEST,
                manifest("1.3", &file_entry("meta.xml", "text/xml")),
            ),
        ),
        Entry::stored("meta.xml", two),
    );
    let report = package_report(&entries, strict());
    assert_eq!(
        report.generator.as_deref(),
        Some("first"),
        "{}",
        json(&report)
    );
}

// A UTF-8 byte order mark at the start of a part is an encoding signature,
// not a character of the document (XML 1.0 §4.3.3, Appendix F).

const BYTE_ORDER_MARK: &str = "\u{feff}";

/// `xml` without its XML declaration.
fn without_declaration(xml: &str) -> &str {
    xml.strip_prefix(r#"<?xml version="1.0" encoding="UTF-8"?>"#)
        .expect("an XML declaration")
}

#[test]
fn a_leading_byte_order_mark_gives_the_report_of_the_part_without_it() {
    let foreign = r#"<text:p xmlns:foo="urn:example:foreign" foo:bar="1">x</text:p>"#;
    let plain_content = content("1.3");
    let foreign_content = content_with("1.3", foreign);
    let plain_manifest = manifest("1.3", "");
    // (part, text with its declaration, strict status, extended status)
    let cases = [
        ("content.xml", &plain_content, Status::Valid, Status::Valid),
        (MANIFEST, &plain_manifest, Status::Valid, Status::Valid),
        // Strict reports the foreign content; extended filters it out.
        (
            "content.xml",
            &foreign_content,
            Status::Invalid,
            Status::Valid,
        ),
    ];
    for (part, declared, strict_status, extended_status) in cases {
        for plain in [declared.as_str(), without_declaration(declared)] {
            let marked = format!("{BYTE_ORDER_MARK}{plain}");
            for (options, status) in [(strict(), strict_status), (extended(), extended_status)] {
                let control =
                    package_report(&with(document("1.3"), Entry::stored(part, plain)), options);
                assert_status(&control, status);
                let report = package_report(
                    &with(document("1.3"), Entry::stored(part, &marked)),
                    options,
                );
                assert_eq!(report, control, "{part}: {}", json(&report));
            }
        }
    }
}

#[test]
fn a_position_after_a_leading_byte_order_mark_is_that_of_the_part_without_it() {
    let plain = content_with("1.3", "<text:bogus/>");
    let column = plain[..plain.find("<text:bogus").unwrap()].chars().count() + 1;
    let expected = [(Some(1), Some(u32::try_from(column).unwrap()))];
    for xml in [plain.clone(), format!("{BYTE_ORDER_MARK}{plain}")] {
        let report = package_report(
            &with(document("1.3"), Entry::stored("content.xml", &xml)),
            strict(),
        );
        assert_status(&report, Status::Invalid);
        let positions = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "ODF_SCHEMA_INVALID")
            .map(|diagnostic| (diagnostic.line, diagnostic.column))
            .collect::<Vec<_>>();
        assert_eq!(positions, expected, "{}", json(&report));
    }
}

// ID uniqueness is a conformance check on one schema-validated part.
fn id_document(version: &str, body: &str) -> Vec<Entry> {
    with(
        document(version),
        Entry::stored("content.xml", content_with(version, body)),
    )
}

fn rectangles(first: &str, second: &str) -> String {
    format!(
        r#"<text:p xmlns:d="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0">
<d:rect {first} svg:x="0cm" svg:y="0cm" svg:width="1cm" svg:height="1cm"/>
<d:rect {second} svg:x="0cm" svg:y="0cm" svg:width="1cm" svg:height="1cm"/>
</text:p>"#
    )
}

#[test]
fn duplicate_id_excludes_modern_draw_ids() {
    let draw = rectangles(r#"d:id="a" xml:id="first""#, r#"d:id="a" xml:id="second""#);
    for mode in [strict(), extended()] {
        for version in ["1.2", "1.3", "1.4"] {
            assert_status(
                &package_report(&id_document(version, &draw), mode),
                Status::Valid,
            );
        }
    }
}

#[test]
fn duplicate_id_scope_is_one_part() {
    let p = r#"<text:p xml:id="a"/>"#;
    let styles = format!(
        r#"<office:document-styles {DOCUMENT_NAMESPACES} office:version="1.4" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0">
<office:master-styles><style:master-page style:name="Default" style:page-layout-name="P"><style:header>{p}</style:header></style:master-page></office:master-styles>
</office:document-styles>"#
    );
    let entries = with(id_document("1.4", p), Entry::stored("styles.xml", styles));
    for mode in [strict(), extended()] {
        assert_status(&package_report(&entries, mode), Status::Valid);
    }
}

#[test]
fn duplicate_id_uses_filtered_content() {
    let shape =
        r#"<draw:rect draw:id="a" svg:x="0cm" svg:y="0cm" svg:width="1cm" svg:height="1cm"/>"#;
    let body = format!(
        r#"<text:p xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0">{shape}<x:f xmlns:x="urn:example:foreign" office:process-content="false">{shape}</x:f></text:p>"#
    );
    assert_status(
        &package_report(&id_document("1.1", &body), extended()),
        Status::Valid,
    );
    let retained = body.replace("false", "true");
    let report = package_report(&id_document("1.1", &retained), extended());
    assert_status(&report, Status::Invalid);
    assert_eq!(
        findings(&report),
        [(
            "ODF_DUPLICATE_ID",
            Severity::Error,
            Region::Other,
            Some("content.xml")
        )]
    );
    assert!(report.diagnostics[0].line.is_none());
}

#[test]
fn duplicate_id_reports_each_repeated_value_once_in_a_subdocument() {
    let body = concat!(
        r#"<text:p xml:id="a"/>"#,
        "\r\n",
        r#"<text:p>漢字</text:p><text:p xml:id="&#97;"/>"#,
        r#"<text:p xml:id="b"/><text:p xml:id="b"/><text:p xml:id="b"/>"#,
    );
    let entries = with_object(
        "1.1",
        TEXT,
        &[
            ("content.xml", &content_with("1.4", body)),
            ("styles.xml", &styles("1.4")),
        ],
    );
    for mode in [strict(), extended()] {
        let report = package_report(&entries, mode);
        assert_status(&report, Status::Invalid);
        assert_eq!(
            findings(&report),
            [(
                "ODF_DUPLICATE_ID",
                Severity::Error,
                Region::Other,
                Some("Object 1/content.xml")
            ); 2],
            "{}",
            json(&report)
        );
        // The reference repeats "a" after one CRLF and 19 Unicode characters.
        let first = &report.diagnostics[0];
        assert_eq!((first.line, first.column), (Some(2), Some(20)));
    }
}

#[test]
fn duplicate_id_skips_wildcard_descendants() {
    let p = r#"<text:p xml:id="a"/>"#;
    let scripts = format!(
        r#"<office:scripts xmlns:script="urn:oasis:names:tc:opendocument:xmlns:script:1.0" xmlns:x="urn:example:foreign">
<office:script script:language="x"><x:y><x:z/><x:w>t</x:w></x:y>{p}</office:script>
</office:scripts><office:body>"#
    );
    let xml = content_with("1.4", p).replace("<office:body>", &scripts);
    let entries = with(document("1.4"), Entry::stored("content.xml", xml));
    for mode in [strict(), extended()] {
        assert_status(&package_report(&entries, mode), Status::Valid);
    }
}

#[test]
fn duplicate_id_check_does_not_resolve_references() {
    let body = r#"<text:list text:continue-list="missing"><text:list-item><text:p>x</text:p></text:list-item></text:list>"#;
    for mode in [strict(), extended()] {
        assert_status(
            &package_report(&id_document("1.4", body), mode),
            Status::Valid,
        );
    }
}

fn assert_duplicate_id(report: &ConformanceReport) {
    assert_status(report, Status::Invalid);
    assert_eq!(
        findings(report),
        [(
            "ODF_DUPLICATE_ID",
            Severity::Error,
            Region::Other,
            Some("content.xml")
        )],
        "{}",
        json(report)
    );
    assert!(report.parts.iter().all(|part| part.schema_valid));
    assert!(report.diagnostics[0].line.is_some());
}

fn animation_ids(version: &str, other: &str) -> Vec<Entry> {
    let attr = if version == "1.1" {
        "anim:id"
    } else {
        "xml:id"
    };
    let body = format!(
        r#"<draw:page xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:anim="urn:oasis:names:tc:opendocument:xmlns:animation:1.0" draw:master-page-name="M"><anim:par {attr}="a"><anim:seq {attr}="{other}"/></anim:par></draw:page>"#
    );
    presentation_with_ids(version, &body)
}

fn page_ids(version: &str, other: &str) -> Vec<Entry> {
    let id = if version == "1.1" {
        "draw:id"
    } else {
        "xml:id"
    };
    let page = |value: &str| {
        format!(
            r#"<draw:page xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" draw:master-page-name="M" {id}="{value}"/>"#
        )
    };
    presentation_with_ids(version, &(page("a") + &page(other)))
}

fn presentation_with_ids(version: &str, body: &str) -> Vec<Entry> {
    let xml = content_with(version, body).replace("office:text", "office:presentation");
    let media = "application/vnd.oasis.opendocument.presentation";
    vec![
        Entry::stored(MIMETYPE, media),
        Entry::stored("content.xml", xml),
        Entry::stored("styles.xml", styles(version)),
        Entry::stored(MANIFEST, typed_manifest(version, media, "")),
    ]
}

// Each pair differs only in the second ID. Both JAR modes ignore 1.1
// animations and numeric glue-point IDs, but report the other duplicates.
#[test]
fn duplicate_id_legacy_families_follow_the_jar() {
    let change = |id: &str| {
        format!(
            r#"<text:changed-region text:id="{id}"><text:insertion><office:change-info xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>a</dc:creator><dc:date>2025-01-01T03:00:00</dc:date></office:change-info></text:insertion></text:changed-region>"#
        )
    };
    for other in ["b", "a"] {
        let rect = rectangles(r#"d:id="a""#, &format!(r#"d:id="{other}""#));
        let forms = format!(
            r#"<office:forms xmlns:form="urn:oasis:names:tc:opendocument:xmlns:form:1.0"><form:form form:name="abc"><form:hidden form:id="a"/><form:hidden form:id="{other}"/></form:form></office:forms>"#
        );
        let changes = format!(
            "<text:tracked-changes>{}{}</text:tracked-changes>",
            change("a"),
            change(other)
        );
        let number = if other == "a" { 7 } else { 8 };
        let glue = format!(
            r#"<text:p xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0">
<draw:rect draw:id="a" svg:x="0cm" svg:y="0cm" svg:width="1cm" svg:height="1cm">
<draw:glue-point draw:id="7" svg:x="0cm" svg:y="0cm"/>
<draw:glue-point draw:id="{number}" svg:x="0cm" svg:y="0cm"/>
</draw:rect></text:p>"#
        );
        for mode in [strict(), extended()] {
            for body in [
                &rect,
                &rect.replace("d:rect", "d:frame"),
                &rect.replace("d:rect", "d:page-thumbnail"),
                &forms,
                &changes,
            ] {
                let report = package_report(&id_document("1.1", body), mode);
                if other == "a" {
                    assert_duplicate_id(&report);
                } else {
                    assert_status(&report, Status::Valid);
                }
            }
            let pages = package_report(&page_ids("1.1", other), mode);
            if other == "a" {
                assert_duplicate_id(&pages);
            } else {
                assert_status(&pages, Status::Valid);
            }
            assert_status(
                &package_report(&id_document("1.1", &glue), mode),
                Status::Valid,
            );
            assert_status(
                &package_report(&animation_ids("1.1", other), mode),
                Status::Valid,
            );
        }
    }
}

#[test]
fn duplicate_id_xml_id_in_legacy_text() {
    for mode in [strict(), extended()] {
        let same = r#"<text:p xml:id="a"/><text:p xml:id="a"/>"#;
        assert_status(
            &package_report(&id_document("1.1", same), mode),
            Status::Valid,
        );

        let distinct = r#"<text:p xml:id="a"/><text:p xml:id="b"/>"#;
        assert_status(
            &package_report(&id_document("1.1", distinct), mode),
            Status::Valid,
        );
        // Ignore only the attribute. Keep unrelated failures on this part.
        let bad = r#"<text:p xml:id='a' text:unknown='xml:id="x"'/>"#;
        let report = package_report(&id_document("1.1", bad), mode);
        assert_status(&report, Status::Invalid);
        assert!(has_code(&report, "ODF_SCHEMA_INVALID"));
        assert!(report.diagnostics.iter().all(|d| d.line.is_none()));
    }
}

#[test]
fn duplicate_id_modern_families_follow_the_jar() {
    let shape = |name: &str, attributes: &str| {
        format!(
            r#"<text:p xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0"><draw:{name} {attributes}/></text:p>"#
        )
    };
    let place = r#"svg:x="0cm" svg:y="0cm" svg:width="1cm" svg:height="1cm""#;
    let line = r#"svg:x1="0cm" svg:y1="0cm" svg:x2="1cm" svg:y2="1cm""#;
    // One document holds every family. Each repeats, or does not repeat,
    // the ID of a paragraph of its own.
    let families = |other: &str| {
        let id = |n: usize| format!(r#"xml:id="{other}{n}""#);
        [
            format!("<text:p {}/>", id(0)),
            format!(r#"<text:h text:outline-level="1" {}/>"#, id(1)),
            format!(
                r#"<text:section text:name="s" {}><text:p/></text:section>"#,
                id(2)
            ),
            format!(
                "<text:list><text:list-header {}><text:p/></text:list-header></text:list>",
                id(3)
            ),
            format!(
                r#"<table:table table:name="t" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"><table:table-column/><table:table-row {}><table:table-cell/></table:table-row></table:table>"#,
                id(4)
            ),
            shape("rect", &format!("{} {place}", id(5))),
            shape("frame", &format!("{} {place}", id(6))),
            shape("page-thumbnail", &format!("{} {place}", id(7))),
            shape("custom-shape", &format!("{} {place}", id(8))),
            shape("ellipse", &format!("{} {place}", id(9))),
            shape("line", &format!("{} {line}", id(10))),
            shape("g", &id(11)),
        ]
    };
    for version in ["1.2", "1.3", "1.4"] {
        for other in ["b", "a"] {
            let families = families(other);
            let body = (0..families.len())
                .map(|n| format!(r#"<text:p xml:id="a{n}"/>"#))
                .chain(families.iter().cloned())
                .collect::<String>();
            for (entries, repeated, in_extended) in [
                (id_document(version, &body), families.len(), true),
                (page_ids(version, other), 1, true),
                // The JAR drops animations when it filters.
                (animation_ids(version, other), 1, false),
            ] {
                for mode in [strict(), extended()] {
                    let report = package_report(&entries, mode);
                    let counts = in_extended || mode.conformance == Conformance::Strict;
                    let expected = if other == "a" && counts { repeated } else { 0 };
                    let codes = report
                        .diagnostics
                        .iter()
                        .map(|diagnostic| diagnostic.code.as_str())
                        .collect::<Vec<_>>();
                    assert_eq!(
                        codes,
                        vec!["ODF_DUPLICATE_ID"; expected],
                        "{}",
                        json(&report)
                    );
                    let status = if expected > 0 {
                        Status::Invalid
                    } else {
                        Status::Valid
                    };
                    assert_status(&report, status);
                }
            }
        }
    }
}

// Xot stops at a repeated xml:id before the filter runs. The filter still
// has to decide what counts, and to leave every other name and value alone.
#[test]
fn duplicate_id_is_judged_after_filtering() {
    let p = r#"<text:p xml:id="a"/>"#;
    let foreign = |keep: bool, content: &str| {
        format!(
            r#"<x:f xmlns:x="urn:example:foreign" office:process-content="{keep}">{content}</x:f>"#
        )
    };
    for (body, repeated) in [
        (format!("{p}{}", foreign(false, p)), false),
        (format!("{p}{}", foreign(true, p)), true),
        (format!("{p}{p}{}", foreign(false, "x")), true),
        // Elements with content, and any white space around the attribute.
        (r#"<text:p xml:id="a">x</text:p>"#.repeat(2), true),
        ("<text:p\nxml:id\t=\r\n'a'>x</text:p>".repeat(2), true),
        (format!("{}{p}", foreign(false, &format!("{p}{p}"))), false),
    ] {
        let report = package_report(&id_document("1.4", &body), extended());
        if repeated {
            assert_status(&report, Status::Invalid);
            assert_eq!(report.diagnostics.len(), 1, "{}", json(&report));
            assert_eq!(report.diagnostics[0].code, "ODF_DUPLICATE_ID");
            let rewritten = body.contains("x:f");
            assert_eq!(report.diagnostics[0].line.is_none(), rewritten);
        } else {
            assert_status(&report, Status::Valid);
        }
    }
    // ODF 1.1 drops the attribute under its temporary name too.
    let legacy = format!("{p}{p}{}", foreign(false, "x"));
    for mode in [strict(), extended()] {
        assert_status(
            &package_report(&id_document("1.1", &legacy), mode),
            Status::Valid,
        );
    }

    // The same words in text, in values and as a real attribute name.
    let text = format!(
        r#"{p}<text:p text:style-name="S">xml:id_0 xml:id="a" xml:id&#95;1</text:p>{}"#,
        foreign(false, p)
    );
    assert_status(
        &package_report(&id_document("1.4", &text), extended()),
        Status::Valid,
    );
    let named = format!(r#"{p}<text:p xml:id_0="a"/>{}"#, foreign(false, p));
    let report = package_report(&id_document("1.4", &named), extended());
    assert_status(&report, Status::Invalid);
    assert!(has_code(&report, "ODF_SCHEMA_INVALID"), "{}", json(&report));

    // The temporary name is free, and stays short whatever the text holds.
    for (text, name) in [
        (String::new(), "xml:id_0"),
        (format!("xml:id{}", "_".repeat(100_000)), "xml:id_0"),
        (
            "xml:id_0 xml:id_01 xml:id_1x xml:id_3".to_owned(),
            "xml:id_2",
        ),
    ] {
        let control = ExecutionControl::default();
        assert_eq!(ids::unused_name(&text, &control).unwrap(), name);
    }

    // One element with the attribute twice is malformed, not a repeated ID.
    for twice in [
        r#"<text:p xml:id="a" xml:id="a"/>"#,
        r#"<text:p xml:id="a" xmlns:y="http://www.w3.org/XML/1998/namespace" y:id="a"/>"#,
    ] {
        let body = format!("{p}{p}{twice}");
        for mode in [strict(), extended()] {
            let report = package_report(&id_document("1.4", &body), mode);
            assert_ne!(report.status, Status::Valid, "{}", json(&report));
            assert!(
                report
                    .diagnostics
                    .iter()
                    .all(|diagnostic| diagnostic.code.starts_with("XML_")),
                "{}",
                json(&report)
            );
        }
    }
}

fn page_and_animation_ids(other: &str) -> Vec<Entry> {
    let body = format!(
        r#"<draw:page xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:anim="urn:oasis:names:tc:opendocument:xmlns:animation:1.0" draw:master-page-name="M" xml:id="a"><anim:par xml:id="{other}"/></draw:page>"#
    );
    presentation_with_ids("1.4", &body)
}

// A page and a nested animation share the same XML ID space in strict
// ODF 1.4. Extended mode ignores the animation, as the JAR does.
#[test]
fn duplicate_id_page_and_animation_share_one_part() {
    for other in ["b", "a"] {
        let entries = page_and_animation_ids(other);
        let report = package_report(&entries, strict());
        let filtered = package_report(&entries, extended());
        if other == "a" {
            assert_duplicate_id(&report);
        } else {
            assert_status(&report, Status::Valid);
        }
        assert_status(&filtered, Status::Valid);
    }
}

// The leading spaces let Xot parse both IDs. They compare equal as schema IDs.
#[test]
fn duplicate_id_filtered_page_and_animation() {
    let entries = page_and_animation_ids("  a");
    assert_status(&package_report(&entries, extended()), Status::Valid);
    assert_duplicate_id(&package_report(&entries, strict()));
}

#[test]
fn duplicate_id_filtered_nested_animations() {
    let entries = animation_ids("1.4", "  a");
    assert_status(&package_report(&entries, extended()), Status::Valid);
    assert_duplicate_id(&package_report(&entries, strict()));
}

fn picture(name: &str) -> Entry {
    Entry::stored(name, PNG)
}

/// A document with two pictures.
fn with_pictures(first: Entry, second: Entry) -> Vec<Entry> {
    let files =
        file_entry("Pictures/a.png", "image/png") + &file_entry("Pictures/b.png", "image/png");
    with(
        with(
            with(
                document("1.3"),
                Entry::stored(MANIFEST, manifest("1.3", &files)),
            ),
            first,
        ),
        second,
    )
}

#[test]
fn row_1_each_of_two_entries_without_a_descriptor_is_checked() {
    let bad = |name| picture(name).crc(crc32(PNG) ^ 1).flags(8);
    for (a, b, part) in [
        (
            picture("Pictures/a.png").flags(8),
            bad("Pictures/b.png"),
            "Pictures/b.png",
        ),
        (
            bad("Pictures/a.png"),
            picture("Pictures/b.png").flags(8),
            "Pictures/a.png",
        ),
    ] {
        let report = package_report(&with_pictures(a, b), strict());
        let diagnostic = assert_stopped(
            &report,
            UndeterminedKind::Other,
            "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR",
        );
        assert_eq!(diagnostic.part.as_deref(), Some(part));
    }
}

#[test]
fn row_1_the_data_of_an_entry_comes_after_rows_2_5_and_8() {
    let bad = |name| picture(name).crc(crc32(PNG) ^ 1);
    let report = package_report(
        &with_pictures(bad("Pictures/a.png").flags(9), picture("Pictures/b.png")),
        strict(),
    );
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "UNSUPPORTED_ENCRYPTED_ENTRY",
    );
    let report = package_report(
        &with_pictures(bad("Pictures/a.png").flags(8), picture("../b.png")),
        strict(),
    );
    assert_stopped(&report, UndeterminedKind::Other, "ZIP_ENTRY_PATH_INVALID");
    let report = package_report(
        &with_pictures(
            bad("Pictures/a.png").flags(8),
            picture("Pictures/b.png").size(300 << 20),
        ),
        strict(),
    );
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "LIMIT_ENTRY_SIZE_EXCEEDED",
    );
}

#[test]
fn row_2_a_zip64_entry_count_over_the_limit() {
    let mut bytes = zip_with_end(&document("1.3"), true);
    let record = bytes.len() - 22 - 20 - 56;
    for at in [24, 32] {
        bytes[record + at..record + at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    }
    let options = strict();
    let control = ExecutionControl::new(options.deadline);
    let report = report_from_reader(
        &mut Cursor::new(bytes),
        &options,
        &control,
        &mut SchemaCache::default(),
    );
    assert_stopped(
        &report,
        UndeterminedKind::Other,
        "LIMIT_ENTRY_COUNT_EXCEEDED",
    );
}

#[test]
fn row_11_a_wrong_end_tag() {
    let xml = content("1.3").replace("</office:body>", "</office:bodx>");
    let report = package_report(
        &with(document("1.3"), Entry::stored("content.xml", xml)),
        strict(),
    );
    assert_status(&report, Status::Invalid);
    assert_eq!(findings(&report)[0].0, "XML_MALFORMED");
}

#[test]
fn row_7_an_empty_version_is_1_1_and_not_1_0() {
    // ODF 1.1 introduced text:soft-page-break.
    let body = "<text:p>a<text:soft-page-break/>b</text:p>";
    let entries = |version: &str| {
        vec![
            Entry::stored(MIMETYPE, TEXT),
            Entry::stored("content.xml", content_with(version, body)),
            Entry::stored("styles.xml", styles(version)),
            Entry::stored(MANIFEST, manifest("1.1", "")),
        ]
    };
    assert_status(&package_report(&entries(""), strict()), Status::Valid);
    assert_status(&package_report(&entries("1.0"), strict()), Status::Invalid);
}

#[test]
fn rows_1_and_2_know_the_new_codes() {
    use crate::disposition::disposition;
    assert_eq!(disposition("ZIP64_RECORD_INVALID").row, 1);
    assert_eq!(disposition("XML_LIMIT_NAMESPACES").row, 2);
}
