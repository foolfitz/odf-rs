use crate::diagnostic::{Diagnostic, PackageError, Result};
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{Namespace, NamespaceResolver, ResolveResult};
use quick_xml::reader::NsReader;
use serde::{Deserialize, Serialize};
use std::io::BufRead;

const MANIFEST_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
const MAX_XML_DEPTH: u64 = 64;
const MAX_NAMESPACE_DECLARATIONS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestReport {
    pub file_entries: Vec<ManifestEntry>,
    pub encryption_marker: bool,
    /// An `encryption-data` element is not a child of a `file-entry`, so no
    /// entry's [`ManifestEntry::encrypted`] stands for it. Not serialized.
    #[serde(skip)]
    pub stray_encryption_data: bool,
    pub xml_event_count: u64,
    pub max_depth: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestEntry {
    pub full_path: String,
    pub media_type: String,
    /// The entry has an `encryption-data` child. Not serialized.
    #[serde(skip)]
    pub encrypted: bool,
}

/// Read-only parser for the package-level required fields of
/// `META-INF/manifest.xml`.
///
/// Callers must not pass any other ODF XML stream into this function;
/// this module does not provide a writer.
pub fn read_manifest<R: BufRead>(input: R, max_file_entries: u64) -> Result<ManifestReport> {
    read_manifest_with_namespaces(input, max_file_entries, MAX_NAMESPACE_DECLARATIONS)
}

/// [`read_manifest`] with another limit on the namespace declarations of
/// one element. Beyond the limit a manifest is `ODF_MANIFEST_XML_INVALID`,
/// so a caller that has to tell a limit from a mistake checks it first.
#[doc(hidden)]
pub fn read_manifest_with_namespaces<R: BufRead>(
    input: R,
    max_file_entries: u64,
    max_namespace_declarations: usize,
) -> Result<ManifestReport> {
    let mut reader = NsReader::from_reader(input);
    reader.config_mut().check_comments = true;
    reader.config_mut().check_end_names = true;
    reader
        .resolver_mut()
        .set_max_declarations_per_element(max_namespace_declarations);

    let mut buffer = Vec::new();
    let mut file_entries: Vec<ManifestEntry> = Vec::new();
    // The file-entry whose start tag was read last and is still open: its
    // depth and index. A file-entry inside it replaces it for good.
    let mut open_entry: Option<(u64, usize)> = None;
    let mut encryption_marker = false;
    let mut stray_encryption_data = false;
    let mut root_seen = false;
    let mut root_closed = false;
    let mut depth = 0u64;
    let mut max_depth = 0u64;
    let mut xml_event_count = 0u64;

    loop {
        let (resolved, event) = reader
            .read_resolved_event_into(&mut buffer)
            .map_err(|_| PackageError::code("ODF_MANIFEST_XML_INVALID"))?;
        xml_event_count = xml_event_count
            .checked_add(1)
            .ok_or_else(|| PackageError::code("ODF_MANIFEST_EVENT_OVERFLOW"))?;
        if matches!(resolved, ResolveResult::Unknown(_)) {
            return Err(PackageError::code("ODF_MANIFEST_NAMESPACE_PREFIX_UNKNOWN"));
        }

        match event {
            Event::Start(element) => {
                if root_closed {
                    return Err(PackageError::code("ODF_MANIFEST_MULTIPLE_ROOTS"));
                }
                let is_manifest_ns = is_manifest_namespace(&resolved);
                let local = element.local_name();
                if !root_seen {
                    if !is_manifest_ns || local.as_ref() != b"manifest" {
                        return Err(PackageError::code("ODF_MANIFEST_ROOT_INVALID"));
                    }
                    root_seen = true;
                }
                depth = depth
                    .checked_add(1)
                    .ok_or_else(|| PackageError::code("ODF_MANIFEST_DEPTH_EXCEEDED"))?;
                max_depth = max_depth.max(depth);
                if depth > MAX_XML_DEPTH {
                    return Err(PackageError::new(
                        Diagnostic::error("ODF_MANIFEST_DEPTH_EXCEEDED").boundary(
                            "xmlDepth",
                            depth,
                            MAX_XML_DEPTH,
                        ),
                    ));
                }
                if is_manifest_ns && local.as_ref() == b"file-entry" {
                    open_entry = Some((depth, file_entries.len()));
                    file_entries.push(parse_file_entry(&element, reader.resolver())?);
                    enforce_entry_limit(file_entries.len() as u64, max_file_entries)?;
                } else if is_manifest_ns && local.as_ref() == b"encryption-data" {
                    encryption_marker = true;
                    // This element is one level below its parent.
                    match open_entry {
                        Some((parent, index)) if parent + 1 == depth => {
                            file_entries[index].encrypted = true;
                        }
                        _ => stray_encryption_data = true,
                    }
                }
            }
            Event::Empty(element) => {
                if !root_seen || root_closed {
                    return Err(PackageError::code("ODF_MANIFEST_ROOT_INVALID"));
                }
                let is_manifest_ns = is_manifest_namespace(&resolved);
                let local = element.local_name();
                if is_manifest_ns && local.as_ref() == b"file-entry" {
                    file_entries.push(parse_file_entry(&element, reader.resolver())?);
                    enforce_entry_limit(file_entries.len() as u64, max_file_entries)?;
                } else if is_manifest_ns && local.as_ref() == b"encryption-data" {
                    encryption_marker = true;
                    match open_entry {
                        Some((parent, index)) if parent == depth => {
                            file_entries[index].encrypted = true;
                        }
                        _ => stray_encryption_data = true,
                    }
                }
            }
            Event::End(_) => {
                if depth == 0 {
                    return Err(PackageError::code("ODF_MANIFEST_XML_INVALID"));
                }
                if open_entry.is_some_and(|(entry, _)| entry == depth) {
                    open_entry = None;
                }
                depth -= 1;
                if depth == 0 {
                    root_closed = true;
                }
            }
            Event::DocType(_) => {
                return Err(PackageError::code("ODF_MANIFEST_DOCTYPE_FORBIDDEN"));
            }
            Event::Eof => break,
            Event::Decl(_)
            | Event::PI(_)
            | Event::Comment(_)
            | Event::Text(_)
            | Event::CData(_) => {}
            Event::GeneralRef(_) => {
                return Err(PackageError::code(
                    "ODF_MANIFEST_ENTITY_REFERENCE_FORBIDDEN",
                ));
            }
        }
        buffer.clear();
    }

    if !root_seen || !root_closed || depth != 0 {
        return Err(PackageError::code("ODF_MANIFEST_ROOT_INVALID"));
    }
    Ok(ManifestReport {
        file_entries,
        encryption_marker,
        stray_encryption_data,
        xml_event_count,
        max_depth,
    })
}

fn parse_file_entry(
    element: &BytesStart<'_>,
    resolver: &NamespaceResolver,
) -> Result<ManifestEntry> {
    let mut full_path = None;
    let mut media_type = None;
    for attribute in element.attributes() {
        let attribute =
            attribute.map_err(|_| PackageError::code("ODF_MANIFEST_ATTRIBUTE_INVALID"))?;
        let (namespace, local) = resolver.resolve_attribute(attribute.key);
        if matches!(namespace, ResolveResult::Unknown(_)) {
            return Err(PackageError::code("ODF_MANIFEST_NAMESPACE_PREFIX_UNKNOWN"));
        }
        if !is_manifest_namespace(&namespace) {
            continue;
        }
        let value = attribute
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|_| PackageError::code("ODF_MANIFEST_ATTRIBUTE_INVALID"))?
            .into_owned();
        match local.as_ref() {
            b"full-path" => full_path = Some(value),
            b"media-type" => media_type = Some(value),
            _ => {}
        }
    }
    Ok(ManifestEntry {
        full_path: full_path.ok_or_else(|| PackageError::code("ODF_MANIFEST_FULL_PATH_MISSING"))?,
        media_type: media_type
            .ok_or_else(|| PackageError::code("ODF_MANIFEST_MEDIA_TYPE_MISSING"))?,
        encrypted: false,
    })
}

fn is_manifest_namespace(namespace: &ResolveResult<'_>) -> bool {
    matches!(namespace, ResolveResult::Bound(Namespace(value)) if *value == MANIFEST_NS)
}

fn enforce_entry_limit(actual: u64, allowed: u64) -> Result<()> {
    if actual > allowed {
        return Err(PackageError::new(
            Diagnostic::error("LIMIT_MANIFEST_ENTRY_COUNT_EXCEEDED").boundary(
                "manifestFileEntries",
                actual,
                allowed,
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse(xml: &str) -> Result<ManifestReport> {
        read_manifest(Cursor::new(xml.as_bytes()), 10)
    }

    #[test]
    fn namespace_aware_reading_of_required_fields() {
        let report = parse(
            r#"<?xml version="1.0"?>
<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
  <m:file-entry m:full-path="/" m:media-type="application/vnd.oasis.opendocument.text"/>
  <m:file-entry m:full-path="content.xml" m:media-type="text/xml"/>
</m:manifest>"#,
        )
        .unwrap();
        assert_eq!(report.file_entries.len(), 2);
        assert_eq!(report.file_entries[0].full_path, "/");
        assert!(!report.encryption_marker);
    }

    #[test]
    fn prefix_name_is_arbitrary_but_namespace_must_be_correct() {
        let report = parse(
            r#"<z:manifest xmlns:z="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><z:file-entry z:full-path="/" z:media-type="x"/></z:manifest>"#,
        )
        .unwrap();
        assert_eq!(report.file_entries[0].media_type, "x");
    }

    #[test]
    fn detects_encryption_marker() {
        let report = parse(
            r#"<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><m:file-entry m:full-path="/" m:media-type="x"><m:encryption-data/></m:file-entry></m:manifest>"#,
        )
        .unwrap();
        assert!(report.encryption_marker);
    }

    #[test]
    fn encryption_data_belongs_to_the_file_entry_it_is_a_child_of() {
        let read = |body: &str| {
            let report = parse(&format!(
                r#"<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">{body}</m:manifest>"#
            ))
            .unwrap();
            assert!(report.encryption_marker, "{body}");
            let encrypted: Vec<_> = report
                .file_entries
                .iter()
                .filter(|entry| entry.encrypted)
                .map(|entry| entry.full_path.clone())
                .collect();
            (encrypted, report.stray_encryption_data)
        };
        let open = |path: &str| format!(r#"<m:file-entry m:full-path="{path}" m:media-type="x">"#);
        let end = "</m:file-entry>";
        for data in [
            "<m:encryption-data/>",
            "<m:encryption-data><m:algorithm/></m:encryption-data>",
        ] {
            let (a, b, c) = (open("a"), open("b"), open("c"));
            for (body, encrypted, stray) in [
                (
                    format!("{a}{end}{b}<m:x/>{data}{end}{c}{end}"),
                    vec!["b"],
                    false,
                ),
                // Outside every entry, or deeper inside one.
                (format!("{a}{end}{data}"), vec![], true),
                (format!("{a}<m:x>{data}</m:x>{end}"), vec![], true),
                (format!("{a}{end}<m:x>{data}</m:x>"), vec![], true),
                // An entry inside an entry: each one's own data.
                (format!("{a}{b}{data}{end}{end}"), vec!["b"], false),
                (format!("{a}{b}{end}{data}{end}"), vec![], true),
                (
                    format!(r#"{a}<m:file-entry m:full-path="b" m:media-type="x"/>{data}{end}"#),
                    vec!["a"],
                    false,
                ),
            ] {
                assert_eq!(
                    read(&body),
                    (encrypted.into_iter().map(str::to_owned).collect(), stray),
                    "{body}"
                );
            }
        }
        // The two fields stay out of the serialized report.
        let report = parse(&format!(
            r#"<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">{}<m:encryption-data/>{end}</m:manifest>"#,
            open("a")
        ))
        .unwrap();
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            serde_json::json!({
                "fileEntries": [{"fullPath": "a", "mediaType": "x"}],
                "encryptionMarker": true,
                "xmlEventCount": report.xml_event_count,
                "maxDepth": report.max_depth,
            })
        );
    }

    #[test]
    fn rejects_doctype_and_entity() {
        let xml = r#"<!DOCTYPE x [<!ENTITY y "z">]><m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">&y;</m:manifest>"#;
        assert_eq!(
            parse(xml).unwrap_err().to_string(),
            "ODF_MANIFEST_DOCTYPE_FORBIDDEN"
        );
    }

    #[test]
    fn rejects_undeclared_prefix() {
        let xml = r#"<m:manifest><m:file-entry m:full-path="/" m:media-type="x"/></m:manifest>"#;
        assert_eq!(
            parse(xml).unwrap_err().to_string(),
            "ODF_MANIFEST_NAMESPACE_PREFIX_UNKNOWN"
        );
    }

    #[test]
    fn file_entry_limit_aborts_early() {
        let xml = r#"<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><m:file-entry m:full-path="/" m:media-type="x"/><m:file-entry m:full-path="a" m:media-type="x"/></m:manifest>"#;
        assert_eq!(
            read_manifest(Cursor::new(xml.as_bytes()), 1)
                .unwrap_err()
                .to_string(),
            "LIMIT_MANIFEST_ENTRY_COUNT_EXCEEDED"
        );
    }

    #[test]
    fn read_manifest_still_refuses_65_namespace_declarations() {
        let xml = |count: usize| {
            let more = (1..count)
                .map(|i| format!(" xmlns:n{i}='u:{i}'"))
                .collect::<String>();
            format!(
                "<m:manifest xmlns:m='urn:oasis:names:tc:opendocument:xmlns:manifest:1.0'{more}></m:manifest>"
            )
        };
        assert!(read_manifest(xml(64).as_bytes(), 10).is_ok());
        assert_eq!(
            read_manifest(xml(65).as_bytes(), 10)
                .unwrap_err()
                .to_string(),
            "ODF_MANIFEST_XML_INVALID"
        );
    }
}
