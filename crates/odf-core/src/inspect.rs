use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::{ExecutionControl, ResourceLimits};
use crate::manifest::{ManifestReport, read_manifest};
use crate::zipraw::{RawZipReport, read_raw_zip_with_control};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read, Seek, SeekFrom};
use unicode_normalization::UnicodeNormalization;
use zip::ZipArchive;

const ODT_MIME: &str = "application/vnd.oasis.opendocument.text";
const ODS_MIME: &str = "application/vnd.oasis.opendocument.spreadsheet";
const ODP_MIME: &str = "application/vnd.oasis.opendocument.presentation";
const MANIFEST_PATH: &str = "META-INF/manifest.xml";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectReport {
    pub verdict: String,
    pub resource_profile: String,
    pub package_media_type: String,
    pub source_sha256: String,
    pub source_bytes: u64,
    pub declared_total_uncompressed_bytes: u64,
    pub actual_total_uncompressed_bytes: u64,
    pub content_xml_parse_count: u64,
    pub entries: Vec<EntryObservation>,
    pub manifest: ManifestReport,
    pub raw: RawZipReport,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryObservation {
    pub order: u64,
    pub name: String,
    pub kind: EntryKind,
    pub compression_method: u16,
    pub crc32: u32,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub actual_uncompressed_bytes: u64,
    pub content_sha256: String,
    pub raw_payload_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EntryKind {
    File,
    Directory,
}

/// A source fingerprint that is **independent of structural validity**.
///
/// `inspect_package()` computes the same value, but only returns it
/// after every structural check has passed. The protocol layer needs to
/// compare fingerprints **before** structural validation runs ("this
/// isn't the bytes you said it was" is a contract-layer concern that
/// comes before "those bytes have a content problem"), so this
/// computation is factored out into its own function.
///
/// **Both call sites share `hash_stream()`** — there is no separate
/// hashing implementation, avoiding the drift that comes from stating
/// the same fact twice. The only precondition is the source size limit,
/// which has nothing to do with any package structural property.
pub fn source_fingerprint<R: Read + Seek>(
    reader: &mut R,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<(String, u64)> {
    control.check()?;
    let source_bytes = reader
        .seek(SeekFrom::End(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    enforce_limit(
        "LIMIT_SOURCE_SIZE_EXCEEDED",
        "sourceBytes",
        source_bytes,
        limits.max_source_bytes,
    )?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let digest = hash_stream(reader, source_bytes, control)?.0;
    Ok((digest, source_bytes))
}

pub fn inspect_package<R: Read + Seek>(
    reader: &mut R,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<InspectReport> {
    control.check()?;
    let source_bytes = reader
        .seek(SeekFrom::End(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    enforce_limit(
        "LIMIT_SOURCE_SIZE_EXCEEDED",
        "sourceBytes",
        source_bytes,
        limits.max_source_bytes,
    )?;

    let raw = read_raw_zip_with_control(reader, control)?;
    enforce_limit(
        "LIMIT_ENTRY_COUNT_EXCEEDED",
        "entryCount",
        raw.entry_count,
        limits.max_entries,
    )?;
    if raw.entries.is_empty() {
        return Err(PackageError::code("EMPTY_PACKAGE"));
    }

    let declared_total = validate_metadata(&raw, limits)?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let (entries, actual_total, mimetype_bytes) = stream_entries(reader, &raw, limits, control)?;
    let package_media_type = validate_mimetype(&raw, &mimetype_bytes)?;

    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let manifest = parse_manifest_part(reader, limits, control)?;
    validate_manifest(&manifest, &raw, &package_media_type)?;

    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let source_sha256 = hash_stream(reader, source_bytes, control)?.0;

    Ok(InspectReport {
        verdict: "PASS".to_owned(),
        resource_profile: "default-v1".to_owned(),
        package_media_type,
        source_sha256,
        source_bytes,
        declared_total_uncompressed_bytes: declared_total,
        actual_total_uncompressed_bytes: actual_total,
        content_xml_parse_count: 0,
        entries,
        manifest,
        raw,
        warnings: Vec::new(),
    })
}

fn validate_metadata(raw: &RawZipReport, limits: &ResourceLimits) -> Result<u64> {
    let mut exact = BTreeSet::new();
    let mut normalized = BTreeMap::new();
    let mut files = BTreeSet::new();
    let mut directories = BTreeSet::new();
    let mut total = 0u64;

    for entry in &raw.entries {
        validate_zip_flags(entry.flags, &entry.name)?;
        if !matches!(entry.compression_method, 0 | 8) {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_COMPRESSION_UNSUPPORTED").part(&entry.name),
            ));
        }
        let kind = validate_archive_path(&entry.name)?;
        validate_unix_type(
            entry.version_made_by,
            entry.external_attributes,
            kind,
            &entry.name,
        )?;
        if !exact.insert(entry.name.clone()) {
            if entry.name == "mimetype" {
                return Err(PackageError::code("ODF_MIMETYPE_ENTRY_COUNT_INVALID"));
            }
            return Err(PackageError::new(
                Diagnostic::error("ZIP_ENTRY_EXACT_DUPLICATE").part(&entry.name),
            ));
        }
        let nfc = entry.name.nfc().collect::<String>();
        if normalized.insert(nfc, entry.name.clone()).is_some() {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_ENTRY_NFC_COLLISION").part(&entry.name),
            ));
        }
        let base = entry.name.trim_end_matches('/').to_owned();
        match kind {
            EntryKind::File => {
                files.insert(base);
            }
            EntryKind::Directory => {
                directories.insert(base);
                if entry.uncompressed_bytes != 0 || entry.compressed_bytes != 0 {
                    return Err(PackageError::new(
                        Diagnostic::error("ZIP_ENTRY_DIRECTORY_HAS_PAYLOAD").part(&entry.name),
                    ));
                }
            }
        }
        enforce_limit(
            "LIMIT_ENTRY_SIZE_EXCEEDED",
            "entryUncompressedBytes",
            entry.uncompressed_bytes,
            limits.max_entry_uncompressed_bytes,
        )?;
        total = total
            .checked_add(entry.uncompressed_bytes)
            .ok_or_else(|| PackageError::code("TOTAL_UNCOMPRESSED_SIZE_OVERFLOW"))?;
        enforce_limit(
            "LIMIT_TOTAL_SIZE_EXCEEDED",
            "totalUncompressedBytes",
            total,
            limits.max_total_uncompressed_bytes,
        )?;
        validate_ratio(
            entry.compressed_bytes,
            entry.uncompressed_bytes,
            limits.max_compression_ratio,
            &entry.name,
        )?;
        validate_forbidden_part(&entry.name)?;
    }

    for file in &files {
        if directories.contains(file) {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_ENTRY_FILE_DIRECTORY_COLLISION").part(file),
            ));
        }
    }
    for entry in files.iter().chain(directories.iter()) {
        let mut prefix = String::new();
        let components = entry.split('/').collect::<Vec<_>>();
        for component in components.iter().take(components.len().saturating_sub(1)) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            if files.contains(&prefix) {
                return Err(PackageError::new(
                    Diagnostic::error("ZIP_ENTRY_FILE_PREFIX_COLLISION").part(entry),
                ));
            }
        }
    }
    Ok(total)
}

fn stream_entries<R: Read + Seek>(
    reader: &mut R,
    raw: &RawZipReport,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<(Vec<EntryObservation>, u64, Vec<u8>)> {
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    if archive.len() as u64 != raw.entry_count {
        return Err(PackageError::code("ZIP_DECODER_ENTRY_COUNT_MISMATCH"));
    }
    let mut output = Vec::with_capacity(raw.entries.len());
    let mut total = 0u64;
    let mut mimetype_bytes = Vec::new();
    for (index, raw_entry) in raw.entries.iter().enumerate() {
        control.check()?;
        let mut file = archive
            .by_index(index)
            .map_err(|_| PackageError::code("ZIP_DECODER_ENTRY_ERROR"))?;
        let method_matches = match raw_entry.compression_method {
            0 => file.compression() == zip::CompressionMethod::Stored,
            8 => file.compression() == zip::CompressionMethod::Deflated,
            _ => false,
        };
        if file.name_raw() != raw_entry.name.as_bytes()
            || !method_matches
            || file.crc32() != raw_entry.crc32
            || file.compressed_size() != raw_entry.compressed_bytes
            || file.size() != raw_entry.uncompressed_bytes
        {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_DECODER_METADATA_MISMATCH").part(&raw_entry.name),
            ));
        }

        let mut hasher = Sha256::new();
        let mut actual = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            control.check()?;
            let count = file.read(&mut buffer).map_err(|_| {
                PackageError::new(
                    Diagnostic::error("ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR").part(&raw_entry.name),
                )
            })?;
            if count == 0 {
                break;
            }
            actual = actual
                .checked_add(count as u64)
                .ok_or_else(|| PackageError::code("ENTRY_SIZE_OVERFLOW"))?;
            enforce_limit(
                "LIMIT_ENTRY_SIZE_EXCEEDED",
                "entryActualUncompressedBytes",
                actual,
                limits.max_entry_uncompressed_bytes,
            )?;
            total = total
                .checked_add(count as u64)
                .ok_or_else(|| PackageError::code("TOTAL_UNCOMPRESSED_SIZE_OVERFLOW"))?;
            enforce_limit(
                "LIMIT_TOTAL_SIZE_EXCEEDED",
                "totalActualUncompressedBytes",
                total,
                limits.max_total_uncompressed_bytes,
            )?;
            hasher.update(&buffer[..count]);
            if raw_entry.name == "mimetype" {
                if mimetype_bytes.len() + count > 128 {
                    return Err(PackageError::code("ODF_MIMETYPE_LENGTH_INVALID"));
                }
                mimetype_bytes.extend_from_slice(&buffer[..count]);
            }
        }
        if actual != raw_entry.uncompressed_bytes {
            return Err(PackageError::new(
                Diagnostic::error("ENTRY_ACTUAL_SIZE_MISMATCH").part(&raw_entry.name),
            ));
        }
        output.push(EntryObservation {
            order: index as u64,
            name: raw_entry.name.clone(),
            kind: if raw_entry.name.ends_with('/') {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            compression_method: raw_entry.compression_method,
            crc32: raw_entry.crc32,
            compressed_bytes: raw_entry.compressed_bytes,
            uncompressed_bytes: raw_entry.uncompressed_bytes,
            actual_uncompressed_bytes: actual,
            content_sha256: hex_digest(hasher.finalize()),
            raw_payload_sha256: raw_entry.raw_payload_sha256.clone(),
        });
    }
    Ok((output, total, mimetype_bytes))
}

fn parse_manifest_part<R: Read + Seek>(
    reader: &mut R,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<ManifestReport> {
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    let indexes = archive
        .file_names()
        .enumerate()
        .filter_map(|(index, name)| (name == MANIFEST_PATH).then_some(index))
        .collect::<Vec<_>>();
    if indexes.len() != 1 {
        return Err(PackageError::code("ODF_MANIFEST_ENTRY_COUNT_INVALID"));
    }
    let file = archive
        .by_index(indexes[0])
        .map_err(|_| PackageError::code("ODF_MANIFEST_ENTRY_READ_ERROR"))?;
    let controlled = ControlledRead {
        inner: file,
        control,
    };
    read_manifest(BufReader::new(controlled), limits.max_entries)
}

fn validate_mimetype(raw: &RawZipReport, bytes: &[u8]) -> Result<String> {
    let entries = raw
        .entries
        .iter()
        .filter(|entry| entry.name == "mimetype")
        .collect::<Vec<_>>();
    if entries.len() != 1 {
        return Err(PackageError::code("ODF_MIMETYPE_ENTRY_COUNT_INVALID"));
    }
    let entry = entries[0];
    if entry.local_order != 0 {
        return Err(PackageError::code("ODF_MIMETYPE_NOT_FIRST"));
    }
    if entry.compression_method != 0 {
        return Err(PackageError::code("ODF_MIMETYPE_NOT_STORED"));
    }
    if entry.flags & 0x0008 != 0 {
        return Err(PackageError::code("ODF_MIMETYPE_USES_DATA_DESCRIPTOR"));
    }
    let value =
        std::str::from_utf8(bytes).map_err(|_| PackageError::code("ODF_MIMETYPE_NOT_UTF8"))?;
    if bytes.starts_with(&[0xef, 0xbb, 0xbf])
        || value.contains(['\0', '\r', '\n'])
        || value.trim() != value
    {
        return Err(PackageError::code("ODF_MIMETYPE_CONTENT_INVALID"));
    }
    if !matches!(value, ODT_MIME | ODS_MIME | ODP_MIME) {
        return Err(PackageError::code("ODF_MIMETYPE_UNSUPPORTED"));
    }
    Ok(value.to_owned())
}

fn validate_manifest(
    manifest: &ManifestReport,
    raw: &RawZipReport,
    package_media_type: &str,
) -> Result<()> {
    if manifest.encryption_marker {
        return Err(PackageError::code("UNSUPPORTED_ENCRYPTED_PACKAGE"));
    }
    let mut exact = BTreeSet::new();
    let mut normalized = BTreeMap::new();
    let mut root_count = 0u64;
    let mut represented = BTreeSet::new();
    let mut declared_directories: Vec<String> = Vec::new();
    let archive_names = raw
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect::<BTreeSet<_>>();

    for entry in &manifest.file_entries {
        // **Not decoded.** `manifest:full-path`, per the ODF Packages
        // specification, is defined as "the name of a file or folder
        // within the Zip file ... The notation is the same as for the
        // 'filename' fields of the Zip file's central directory", with
        // data type `string` — **not an IRI**.
        // The APPNOTE 6.2.0 text that ODF quotes verbatim across its
        // versions has zero `%` / percent / escape rules, so `%` inside
        // a ZIP filename is an ordinary character: a literal `%` is
        // just a literal `%`.
        //
        // A previous implementation decoded this field, which caused
        // the legal declaration `Pictures/100%.png` to be rejected as
        // `ODF_MANIFEST_PATH_PERCENT_ENCODING_INVALID` (failing the
        // whole package closed). The decoder now lives in
        // `validation.rs::decode_iri_segment()`, on the IRI side.
        //
        // **The DUPLICATE and NFC checks below therefore now compare
        // literal strings**: this narrows the detection domain (that's
        // a fix — `a%20b.png` and `a b.png` were always two different
        // ZIP names, so the old behavior manufactured a false
        // duplicate), but it is an observable behavior change and has
        // been recorded as such.
        let path = entry.full_path.clone();
        if !exact.insert(path.clone()) {
            return Err(PackageError::new(
                Diagnostic::error("ODF_MANIFEST_DUPLICATE_PATH").part(path),
            ));
        }
        let nfc = path.nfc().collect::<String>();
        if normalized.insert(nfc, path.clone()).is_some() {
            return Err(PackageError::new(
                Diagnostic::error("ODF_MANIFEST_NFC_PATH_COLLISION").part(path),
            ));
        }
        if path == "/" {
            root_count += 1;
            if entry.media_type != package_media_type {
                return Err(PackageError::code("ODF_MANIFEST_ROOT_MEDIA_TYPE_MISMATCH"));
            }
            continue;
        }
        validate_archive_path(&path)?;
        // A directory declaration's existence is determined by its
        // children (ZIP does not require a stored directory entry); a
        // file declaration remains strict and must have a matching
        // entry.
        let present = if path.ends_with('/') {
            archive_names.contains(path.as_str())
                || archive_names.iter().any(|name| name.starts_with(&path))
        } else {
            archive_names.contains(path.as_str())
        };
        if !present {
            return Err(PackageError::new(
                Diagnostic::error("ODF_MANIFEST_RESOURCE_MISSING").part(path),
            ));
        }
        if path.ends_with('/') {
            declared_directories.push(path.clone());
        }
        represented.insert(path);
    }
    if root_count != 1 {
        return Err(PackageError::code("ODF_MANIFEST_ROOT_COUNT_INVALID"));
    }
    for name in archive_names {
        if matches!(name, "mimetype" | MANIFEST_PATH) || represented.contains(name) {
            continue;
        }
        // A **directory** entry under a declared directory is
        // considered represented; an undeclared **file** entry is
        // still rejected (to prevent smuggling in undeclared content).
        if name.ends_with('/')
            && declared_directories
                .iter()
                .any(|directory| name.starts_with(directory.as_str()))
        {
            continue;
        }
        return Err(PackageError::new(
            Diagnostic::error("ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED").part(name),
        ));
    }
    Ok(())
}

fn validate_archive_path(name: &str) -> Result<EntryKind> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\0')
        || name.contains('\\')
        || name.contains(':')
    {
        return Err(PackageError::code("ZIP_ENTRY_PATH_INVALID"));
    }
    let kind = if name.ends_with('/') {
        EntryKind::Directory
    } else {
        EntryKind::File
    };
    let body = name.trim_end_matches('/');
    if body.is_empty() || body.len() > 4096 {
        return Err(PackageError::code("ZIP_ENTRY_PATH_INVALID"));
    }
    let mut depth = 0u64;
    for component in body.split('/') {
        depth += 1;
        if component.is_empty() || matches!(component, "." | "..") || component.len() > 255 {
            return Err(PackageError::code("ZIP_ENTRY_PATH_INVALID"));
        }
    }
    if depth > 64 {
        return Err(PackageError::code("ZIP_ENTRY_PATH_TOO_DEEP"));
    }
    Ok(kind)
}

fn validate_zip_flags(flags: u16, name: &str) -> Result<()> {
    if flags & (0x0001 | 0x0040 | 0x2000) != 0 {
        return Err(PackageError::new(
            Diagnostic::error("UNSUPPORTED_ENCRYPTED_ENTRY").part(name),
        ));
    }
    let allowed = 0x0002 | 0x0004 | 0x0008 | 0x0800;
    if flags & !allowed != 0 {
        return Err(PackageError::new(
            Diagnostic::error("ZIP_ENTRY_FLAG_UNSUPPORTED").part(name),
        ));
    }
    Ok(())
}

fn validate_unix_type(
    version_made_by: u16,
    external_attributes: u32,
    kind: EntryKind,
    name: &str,
) -> Result<()> {
    let creator_os = (version_made_by >> 8) as u8;
    if creator_os != 3 {
        return Ok(());
    }
    let mode = external_attributes >> 16;
    let file_type = mode & 0o170000;
    if !matches!(file_type, 0 | 0o040000 | 0o100000) {
        return Err(PackageError::new(
            Diagnostic::error("ZIP_ENTRY_SPECIAL_UNIX_UNSUPPORTED").part(name),
        ));
    }
    if (file_type == 0o040000) != (kind == EntryKind::Directory) && file_type != 0 {
        return Err(PackageError::new(
            Diagnostic::error("ZIP_ENTRY_UNIX_TYPE_MISMATCH").part(name),
        ));
    }
    Ok(())
}

fn validate_ratio(compressed: u64, uncompressed: u64, allowed: u64, name: &str) -> Result<()> {
    if uncompressed == 0 {
        return Ok(());
    }
    if compressed == 0 || uncompressed > compressed.saturating_mul(allowed) {
        let actual = if compressed == 0 {
            u64::MAX
        } else {
            uncompressed.div_ceil(compressed)
        };
        return Err(PackageError::new(
            Diagnostic::error("LIMIT_COMPRESSION_RATIO_EXCEEDED")
                .part(name)
                .boundary("compressionRatio", actual, allowed),
        ));
    }
    Ok(())
}

fn validate_forbidden_part(name: &str) -> Result<()> {
    let folded = name.to_ascii_lowercase();
    if matches!(
        folded.as_str(),
        "meta-inf/documentsignatures.xml"
            | "meta-inf/macrosignatures.xml"
            | "meta-inf/xadessignatures.xml"
    ) {
        return Err(PackageError::new(
            Diagnostic::error("UNSUPPORTED_SIGNED_PACKAGE").part(name),
        ));
    }
    if folded.starts_with("basic/") || folded.starts_with("scripts/") {
        return Err(PackageError::new(
            Diagnostic::error("UNSUPPORTED_SCRIPT_PACKAGE").part(name),
        ));
    }
    Ok(())
}

fn enforce_limit(code: &str, limit: &str, actual: u64, allowed: u64) -> Result<()> {
    if actual > allowed {
        return Err(PackageError::new(
            Diagnostic::error(code).boundary(limit, actual, allowed),
        ));
    }
    Ok(())
}

fn hash_stream<R: Read>(
    reader: &mut R,
    expected: u64,
    control: &ExecutionControl,
) -> Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut actual = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        control.check()?;
        let count = reader
            .read(&mut buffer)
            .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
        if count == 0 {
            break;
        }
        actual = actual
            .checked_add(count as u64)
            .ok_or_else(|| PackageError::code("SOURCE_SIZE_OVERFLOW"))?;
        if actual > expected {
            return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
        }
        hasher.update(&buffer[..count]);
    }
    if actual != expected {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }
    Ok((hex_digest(hasher.finalize()), actual))
}

fn hex_digest(digest: impl AsRef<[u8]>) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("String write cannot fail");
    }
    output
}

struct ControlledRead<'a, R> {
    inner: R,
    control: &'a ExecutionControl,
}

impl<R: Read> Read for ControlledRead<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.control.check().map_err(std::io::Error::other)?;
        self.inner.read(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    fn package_with(content_name: &str, manifest_extra: &str) -> Vec<u8> {
        let mime = ODT_MIME;
        let manifest = format!(
            r#"<?xml version="1.0"?><m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><m:file-entry m:full-path="/" m:media-type="{mime}"/><m:file-entry m:full-path="{content_name}" m:media-type="text/xml"/>{manifest_extra}</m:manifest>"#
        );
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .start_file(
                    "mimetype",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(mime.as_bytes()).unwrap();
            writer
                .start_file(content_name, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"<not-parsed>").unwrap();
            writer
                .start_file(MANIFEST_PATH, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(manifest.as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    /// Test helper: builds a package with freely specified manifest
    /// declarations and ZIP entries.
    fn package_with_entries(manifest_paths: &[&str], archive_dirs: &[&str]) -> Vec<u8> {
        let mime = ODT_MIME;
        let declarations = manifest_paths
            .iter()
            .map(|path| format!(r#"<m:file-entry m:full-path="{path}" m:media-type="text/xml"/>"#))
            .collect::<String>();
        let manifest = format!(
            r#"<?xml version="1.0"?><m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><m:file-entry m:full-path="/" m:media-type="{mime}"/><m:file-entry m:full-path="content.xml" m:media-type="text/xml"/>{declarations}</m:manifest>"#
        );
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .start_file(
                    "mimetype",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(mime.as_bytes()).unwrap();
            writer
                .start_file("content.xml", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"<not-parsed>").unwrap();
            for entry in archive_dirs {
                if entry.ends_with('/') {
                    writer
                        .add_directory(entry.trim_end_matches('/'), SimpleFileOptions::default())
                        .unwrap();
                } else {
                    writer
                        .start_file(*entry, SimpleFileOptions::default())
                        .unwrap();
                    writer.write_all(b"payload").unwrap();
                }
            }
            writer
                .start_file(MANIFEST_PATH, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(manifest.as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn inspect(bytes: Vec<u8>) -> Result<InspectReport> {
        inspect_package(
            &mut Cursor::new(bytes),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
    }

    fn package_with_duplicate_mimetype() -> Vec<u8> {
        fn u16le(target: &mut Vec<u8>, value: u16) {
            target.extend_from_slice(&value.to_le_bytes());
        }
        fn u32le(target: &mut Vec<u8>, value: u32) {
            target.extend_from_slice(&value.to_le_bytes());
        }

        let name = b"mimetype";
        let data = ODT_MIME.as_bytes();
        let crc = 0x0c32_c65e;
        let mut local = Vec::new();
        let mut central = Vec::new();
        for _ in 0..2 {
            let offset = local.len() as u32;
            u32le(&mut local, 0x0403_4b50);
            for value in [20, 0, 0, 0, 0] {
                u16le(&mut local, value);
            }
            u32le(&mut local, crc);
            u32le(&mut local, data.len() as u32);
            u32le(&mut local, data.len() as u32);
            u16le(&mut local, name.len() as u16);
            u16le(&mut local, 0);
            local.extend_from_slice(name);
            local.extend_from_slice(data);

            u32le(&mut central, 0x0201_4b50);
            for value in [20, 20, 0, 0, 0, 0] {
                u16le(&mut central, value);
            }
            u32le(&mut central, crc);
            u32le(&mut central, data.len() as u32);
            u32le(&mut central, data.len() as u32);
            for value in [name.len() as u16, 0, 0, 0, 0] {
                u16le(&mut central, value);
            }
            u32le(&mut central, 0);
            u32le(&mut central, offset);
            central.extend_from_slice(name);
        }
        let central_offset = local.len() as u32;
        local.extend_from_slice(&central);
        u32le(&mut local, 0x0605_4b50);
        for value in [0, 0, 2, 2] {
            u16le(&mut local, value);
        }
        u32le(&mut local, central.len() as u32);
        u32le(&mut local, central_offset);
        u16le(&mut local, 0);
        local
    }

    #[test]
    fn a_minimal_valid_odt_passes_without_parsing_content_xml() {
        let report = inspect(package_with("content.xml", "")).unwrap();
        assert_eq!(report.package_media_type, ODT_MIME);
        assert_eq!(report.content_xml_parse_count, 0);
        assert_eq!(report.entries.len(), 3);
        assert_eq!(
            report.actual_total_uncompressed_bytes,
            report.declared_total_uncompressed_bytes
        );
    }

    #[test]
    fn schema_invalid_content_still_passes_the_structural_control() {
        let report = inspect(package_with("content.xml", "")).unwrap();
        let content = report
            .entries
            .iter()
            .find(|entry| entry.name == "content.xml")
            .unwrap();
        assert_eq!(content.content_sha256.len(), 64);
        assert_eq!(report.content_xml_parse_count, 0);
    }

    #[test]
    fn duplicate_mimetype_returns_an_odf_specific_diagnostic() {
        assert_eq!(
            inspect(package_with_duplicate_mimetype())
                .unwrap_err()
                .to_string(),
            "ODF_MIMETYPE_ENTRY_COUNT_INVALID"
        );
    }

    #[test]
    fn rejects_manifest_encryption_marker() {
        let extra = "<m:encryption-data/>";
        assert_eq!(
            inspect(package_with("content.xml", extra))
                .unwrap_err()
                .to_string(),
            "UNSUPPORTED_ENCRYPTED_PACKAGE"
        );
    }

    #[test]
    fn path_adversarial_matrix() {
        for name in ["../x", "/x", "a//b", "a\\b", "C:x", "a/./b"] {
            assert!(inspect(package_with(name, "")).is_err(), "{name}");
        }
    }

    /// The manifest side **no longer decodes** percent sequences.
    ///
    /// This test replaces an older test that pinned behavior later
    /// judged to be on the **wrong side** of the question (treating ZIP
    /// filename notation as an IRI).
    ///
    /// Load-bearing case: `Pictures/100%.png` is a legal ZIP filename
    /// (the APPNOTE 6.2.0 text has zero `%` / escape rules), so under
    /// the literal-notation semantics of the manifest spec, declaring
    /// it this way is correct; the old behavior rejected the whole
    /// package as `ODF_MANIFEST_PATH_PERCENT_ENCODING_INVALID`.
    #[test]
    fn literal_percent_in_manifest_is_no_longer_treated_as_encoding() {
        let package = package_with_entries(&["Pictures/100%.png"], &["Pictures/100%.png"]);
        let report =
            inspect(package).expect("a legal ZIP filename with a literal % must not be rejected");
        assert!(
            report
                .entries
                .iter()
                .any(|entry| entry.name == "Pictures/100%.png"),
            "the declaration and entry are matched by **literal** identity"
        );
    }

    /// The converse: a declaration of `a%20b.png` no longer matches a
    /// literal `a b.png` entry.
    ///
    /// The old behavior only matched them because it decoded first,
    /// which treated two different ZIP names as the same one (a
    /// valid -> invalid direction change).
    #[test]
    fn manifest_declaration_no_longer_matches_a_differently_named_entry_via_decoding() {
        let package = package_with_entries(&["Pictures/a%20b.png"], &["Pictures/a b.png"]);
        assert!(
            inspect(package).is_err(),
            "declaring `a%20b.png` while `a b.png` actually exists: two different ZIP names, should be resource missing"
        );
    }

    #[test]
    fn fixed_seed_fuzz_of_ten_thousand_entry_names_does_not_panic() {
        let alphabet = b"abcXYZ019./\\:_-%";
        let mut state = 0x7a69_7065_6e74_u64;
        for _ in 0..10_000 {
            state = state
                .wrapping_mul(2_862_933_555_777_941_757)
                .wrapping_add(3_037_000_493);
            let len = (state as usize % 96) + 1;
            let mut value = String::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(2_862_933_555_777_941_757)
                    .wrapping_add(3_037_000_493);
                value.push(alphabet[state as usize % alphabet.len()] as char);
            }
            let _ = validate_archive_path(&value);
        }
    }

    // ---- Existence semantics for manifest directory entries ----

    #[test]
    fn directory_declaration_existence_is_determined_by_children() {
        // The real-world shape produced by the LibreOffice family: it
        // declares Configurations2/, while the ZIP only contains its
        // subdirectories.
        let bytes = package_with_entries(
            &["Configurations2/"],
            &["Configurations2/toolbar/", "Configurations2/menubar/"],
        );
        assert!(inspect(bytes).is_ok());
    }

    #[test]
    fn directory_declaration_still_accepted_with_matching_entry() {
        let bytes = package_with_entries(&["Configurations2/"], &["Configurations2/"]);
        assert!(inspect(bytes).is_ok());
    }

    #[test]
    fn a_wholly_nonexistent_directory_declaration_is_still_rejected() {
        let bytes = package_with_entries(&["Ghost/"], &[]);
        let error = inspect(bytes).unwrap_err();
        assert_eq!(error.diagnostic().code, "ODF_MANIFEST_RESOURCE_MISSING");
    }

    #[test]
    fn a_missing_file_declaration_is_still_rejected() {
        // A non-directory declaration remains strict; having children
        // with the same prefix does not let it pass.
        let bytes = package_with_entries(&["Missing/resource.bin"], &["Missing/resource.bin/x/"]);
        let error = inspect(bytes).unwrap_err();
        assert_eq!(error.diagnostic().code, "ODF_MANIFEST_RESOURCE_MISSING");
    }

    #[test]
    fn an_undeclared_file_under_a_declared_directory_is_still_rejected() {
        // The relaxation only applies to directories; undeclared file
        // content must still be blocked.
        let bytes = package_with_entries(
            &["Configurations2/"],
            &["Configurations2/toolbar/", "Configurations2/smuggled.bin"],
        );
        let error = inspect(bytes).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED"
        );
    }

    #[test]
    fn an_undeclared_directory_outside_any_declared_directory_is_still_rejected() {
        let bytes = package_with_entries(
            &["Configurations2/"],
            &["Configurations2/toolbar/", "Other/"],
        );
        let error = inspect(bytes).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED"
        );
    }

    /// **An undocumented load-bearing invariant**: the `i`-th name from
    /// `file_names().enumerate()` must be the very same entry as
    /// `by_index(i)`.
    ///
    /// This assumption is relied on in **three** places in core:
    /// `parse_manifest_part()` (reads the manifest itself), `read_part()`
    /// (reads `content.xml` / `styles.xml`), and
    /// `collect_extra_xml_parts()` (classification — the name determines
    /// the media type, the bytes determine the content). If
    /// `file_names()` were ever reordered by hash, all three would
    /// **silently** end up with another entry's bytes: classification
    /// would look at entry A's declaration while reading entry B's
    /// content. No existing test pins this down, and a single
    /// dependency upgrade could break it.
    ///
    /// This test builds a package with names deliberately out of
    /// lexicographic order, and compares both orderings index by index.
    #[test]
    fn file_names_enumeration_order_must_match_by_index_order() {
        let names = ["zzz.xml", "aaa.bin", "Mmm/deep.xml", "0start.txt", "yy.xml"];
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            for name in names {
                writer
                    .start_file(name, SimpleFileOptions::default())
                    .unwrap();
                writer.write_all(name.as_bytes()).unwrap();
            }
            writer.finish().unwrap();
        }
        let mut archive = ZipArchive::new(Cursor::new(cursor.into_inner())).unwrap();
        let listed: Vec<String> = archive.file_names().map(str::to_owned).collect();
        assert_eq!(
            listed, names,
            "file_names() must be the **write order**, not hash order"
        );
        for (index, expected) in listed.iter().enumerate() {
            let entry = archive.by_index(index).unwrap();
            assert_eq!(
                entry.name(),
                expected,
                "index {index}: the name used for classification and the bytes read must come from the same entry"
            );
        }
    }

    // ---- Manifest absence, or an entry count other than one, is
    // blocked **before** classification runs ----
    //
    // This covers both failure paths of `indexes.len() != 1`: below
    // (missing entirely, tested directly below) and above (present more
    // than once, tested next).

    fn package_with_manifest_copies(copies: usize) -> Vec<u8> {
        let manifest = format!(
            r#"<?xml version="1.0"?><m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><m:file-entry m:full-path="/" m:media-type="{ODT_MIME}"/><m:file-entry m:full-path="content.xml" m:media-type="text/xml"/></m:manifest>"#
        );
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .start_file(
                    "mimetype",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(ODT_MIME.as_bytes()).unwrap();
            writer
                .start_file("content.xml", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"<not-parsed>").unwrap();
            // The `zip` writer explicitly rejects duplicate entry names,
            // so additional copies are written with an **equal-length**
            // placeholder name, then patched back to the real name in
            // the raw bytes afterward — since the name length is
            // unchanged in both the local header and the central
            // directory, offsets and CRCs are unaffected.
            for i in 0..copies {
                let name = if i == 0 {
                    MANIFEST_PATH.to_owned()
                } else {
                    format!("META-INF/manifest.XQ{i}")
                };
                assert_eq!(
                    name.len(),
                    MANIFEST_PATH.len(),
                    "placeholder name must be the same length"
                );
                writer
                    .start_file(name, SimpleFileOptions::default())
                    .unwrap();
                writer.write_all(manifest.as_bytes()).unwrap();
            }
            writer.finish().unwrap();
        }
        let mut bytes = cursor.into_inner();
        for i in 1..copies {
            let placeholder = format!("META-INF/manifest.XQ{i}").into_bytes();
            let mut replaced = 0_usize;
            let mut at = 0;
            while let Some(found) = bytes[at..]
                .windows(placeholder.len())
                .position(|window| window == placeholder.as_slice())
            {
                let start = at + found;
                bytes[start..start + placeholder.len()].copy_from_slice(MANIFEST_PATH.as_bytes());
                at = start + placeholder.len();
                replaced += 1;
            }
            // A failed anchor match here would silently do nothing, so
            // this asserts that exactly two occurrences were replaced
            // (one in the local header, one in the central directory).
            assert_eq!(
                replaced, 2,
                "placeholder name should appear in exactly two places"
            );
        }
        bytes
    }

    #[test]
    fn manifest_absence_is_rejected() {
        let error = inspect(package_with_manifest_copies(0)).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "ODF_MANIFEST_ENTRY_COUNT_INVALID",
            "with no manifest there are no declarations to read, so classification can never reach that step"
        );
    }

    /// The other side of `!= 1` is unreachable in practice, caught by
    /// an earlier gate — this test pins that down.
    ///
    /// Two entries with the same name are already rejected as
    /// `ZIP_ENTRY_EXACT_DUPLICATE` during the raw ZIP scan (duplicate
    /// names are rejected regardless of content), so execution never
    /// reaches the entry-count check in `parse_manifest_part`. The load
    /// actually carried by the count check is the `== 0` half, plus
    /// this earlier ZIP gate — not literally both sides of "reject when
    /// count isn't one". **This is defense in depth, not a gap.**
    #[test]
    fn duplicate_manifest_is_blocked_by_the_earlier_zip_gate() {
        let error = inspect(package_with_manifest_copies(2)).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "ZIP_ENTRY_EXACT_DUPLICATE",
            "if this ever reverts to ODF_MANIFEST_ENTRY_COUNT_INVALID, the ZIP-layer duplicate-name gate is gone"
        );
        assert_eq!(error.diagnostic().part.as_deref(), Some(MANIFEST_PATH));
    }

    /// Control case: this code must **not** be emitted when there is
    /// exactly one manifest — otherwise both tests above could be
    /// satisfied by an unconditional rejection.
    #[test]
    fn emits_neither_code_with_exactly_one_manifest() {
        let report = inspect(package_with_manifest_copies(1))
            .expect("a legal package with exactly one manifest must not be rejected");
        assert_eq!(report.manifest.file_entries.len(), 2);
    }

    // ---- Compression ratio boundary ----

    #[test]
    fn default_ratio_limit_is_1000() {
        assert_eq!(ResourceLimits::default().max_compression_ratio, 1000);
    }

    #[test]
    fn ratio_at_limit_is_accepted_and_beyond_is_rejected() {
        let allowed = ResourceLimits::default().max_compression_ratio;
        // exactly 1000:1
        assert!(validate_ratio(1_000, 1_000_000, allowed, "entry").is_ok());
        // 1001:1
        let error = validate_ratio(1_000, 1_001_000, allowed, "entry").unwrap_err();
        assert_eq!(error.diagnostic().code, "LIMIT_COMPRESSION_RATIO_EXCEEDED");
    }

    #[test]
    fn a_real_vector_graphic_ratio_is_no_longer_falsely_rejected() {
        // An EMF from a procurement spec document: 171,504 -> 19,388,952
        // (113.1:1); the old limit of 100 would have rejected it.
        let allowed = ResourceLimits::default().max_compression_ratio;
        assert!(validate_ratio(171_504, 19_388_952, allowed, "Pictures/x.emf").is_ok());
        assert!(validate_ratio(171_504, 19_388_952, 100, "Pictures/x.emf").is_err());
    }
}
