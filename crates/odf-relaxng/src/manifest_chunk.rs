use crate::{SchemaAssetIdentity, SourcePosition};
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub(crate) const ACTIVATION_MIN_BYTES: usize = 262_144;
pub(crate) const CHUNK_MAX_FILE_ENTRIES: usize = 128;
// 128 is the hard maximum; the fixed target of 16 avoids the engine's
// non-linear cost for repeated siblings.
const CHUNK_TARGET_FILE_ENTRIES: usize = 16;
const ODF_1_4_MANIFEST_ASSET_ID: &str = "odf-1.4-manifest-rng";
const ODF_1_4_MANIFEST_SHA256: &str =
    "f96e1fe95f4e3609717a307c28e2fe0654c890fe70ea03eb8a53caa20b684782";
const MANIFEST_NAMESPACE: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ManifestPlan {
    FullEngine(&'static str),
    InvalidDirect(Option<SourcePosition>),
    Chunked(ChunkPlan),
    ToolFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChunkPlan {
    pub chunks: Vec<String>,
    pub file_entry_count: usize,
    pub source_sequence_sha256: String,
    pub chunk_sequence_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectKind {
    FileEntry,
    EncryptedKey,
}

/// Plans bounded chunking against the exact ODF 1.4 manifest grammar; any
/// case that cannot be proven safe is never activated.
pub(crate) fn plan(identity: &SchemaAssetIdentity, xml: &str) -> ManifestPlan {
    if CHUNK_TARGET_FILE_ENTRIES == 0 || CHUNK_TARGET_FILE_ENTRIES > CHUNK_MAX_FILE_ENTRIES {
        return ManifestPlan::ToolFailure;
    }
    if identity.asset_id != ODF_1_4_MANIFEST_ASSET_ID || identity.sha256 != ODF_1_4_MANIFEST_SHA256
    {
        return ManifestPlan::FullEngine("ASSET_NOT_ALLOWLISTED");
    }
    if xml.len() < ACTIVATION_MIN_BYTES {
        return ManifestPlan::FullEngine("BELOW_THRESHOLD");
    }

    let mut reader = NsReader::from_str(xml);
    reader.config_mut().check_end_names = true;
    reader.config_mut().allow_unmatched_ends = false;
    let mut depth = 0_usize;
    let mut root_seen = false;
    let mut root_closed = false;
    let mut root_start = None::<(usize, usize)>;
    let mut root_end = None::<(usize, usize)>;
    let mut current_direct = None::<(DirectKind, usize)>;
    let mut file_entries = Vec::<(usize, usize)>::new();
    let mut saw_file_entry = false;
    let mut saw_encrypted_key = false;

    loop {
        let event_start = match usize::try_from(reader.buffer_position()) {
            Ok(value) => value,
            Err(_) => return ManifestPlan::ToolFailure,
        };
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return ManifestPlan::ToolFailure,
        };
        let event_end = match usize::try_from(reader.buffer_position()) {
            Ok(value) => value,
            Err(_) => return ManifestPlan::ToolFailure,
        };
        match event {
            Event::Start(start) if depth == 0 => {
                if root_seen || root_closed || !is_manifest_name(&reader, &start, b"manifest") {
                    return ManifestPlan::InvalidDirect(position_at(xml, event_start));
                }
                root_seen = true;
                root_start = Some((event_start, event_end));
                depth = 1;
            }
            Event::Start(start) if depth == 1 => {
                let Some(kind) = direct_kind(&reader, &start) else {
                    return ManifestPlan::InvalidDirect(position_at(xml, event_start));
                };
                if kind == DirectKind::EncryptedKey && saw_file_entry {
                    return ManifestPlan::InvalidDirect(position_at(xml, event_start));
                }
                saw_file_entry |= kind == DirectKind::FileEntry;
                saw_encrypted_key |= kind == DirectKind::EncryptedKey;
                current_direct = Some((kind, event_start));
                depth = 2;
            }
            Event::Start(_) => {
                depth = match depth.checked_add(1) {
                    Some(value) => value,
                    None => return ManifestPlan::ToolFailure,
                }
            }
            Event::Empty(_) if depth == 0 => {
                return ManifestPlan::InvalidDirect(position_at(xml, event_start));
            }
            Event::Empty(start) if depth == 1 => {
                let Some(kind) = direct_kind(&reader, &start) else {
                    return ManifestPlan::InvalidDirect(position_at(xml, event_start));
                };
                if kind == DirectKind::EncryptedKey && saw_file_entry {
                    return ManifestPlan::InvalidDirect(position_at(xml, event_start));
                }
                match kind {
                    DirectKind::FileEntry => {
                        saw_file_entry = true;
                        file_entries.push((event_start, event_end));
                    }
                    DirectKind::EncryptedKey => saw_encrypted_key = true,
                }
            }
            Event::Empty(_) => {}
            Event::End(_) if depth == 0 => {
                return ManifestPlan::InvalidDirect(position_at(xml, event_start));
            }
            Event::End(_) if depth == 1 => {
                root_end = Some((event_start, event_end));
                depth = 0;
                root_closed = true;
            }
            Event::End(_) if depth == 2 => {
                let Some((kind, start)) = current_direct.take() else {
                    return ManifestPlan::ToolFailure;
                };
                if kind == DirectKind::FileEntry {
                    file_entries.push((start, event_end));
                }
                depth = 1;
            }
            Event::End(_) => depth -= 1,
            Event::Text(text) => {
                if depth <= 1 && text.iter().any(|byte| !is_xml_space(*byte)) {
                    return ManifestPlan::InvalidDirect(position_at(xml, event_start));
                }
            }
            Event::CData(text) => {
                if depth <= 1 && text.iter().any(|byte| !is_xml_space(*byte)) {
                    return ManifestPlan::InvalidDirect(position_at(xml, event_start));
                }
            }
            Event::GeneralRef(_) if depth <= 1 => {
                return ManifestPlan::InvalidDirect(position_at(xml, event_start));
            }
            Event::DocType(_) => return ManifestPlan::ToolFailure,
            Event::Decl(_) if root_seen => return ManifestPlan::ToolFailure,
            Event::Eof => break,
            _ => {}
        }
    }

    if depth != 0 || !root_closed || current_direct.is_some() {
        return ManifestPlan::ToolFailure;
    }
    if !saw_file_entry || file_entries.is_empty() {
        return ManifestPlan::InvalidDirect(
            root_start.and_then(|(start, _)| position_at(xml, start)),
        );
    }
    if saw_encrypted_key {
        return ManifestPlan::FullEngine("HAS_ENCRYPTED_KEY");
    }

    let Some((root_start_begin, root_start_end)) = root_start else {
        return ManifestPlan::ToolFailure;
    };
    let Some((root_end_begin, root_end_end)) = root_end else {
        return ManifestPlan::ToolFailure;
    };
    let Some(root_open) = xml.get(root_start_begin..root_start_end) else {
        return ManifestPlan::ToolFailure;
    };
    let Some(root_close) = xml.get(root_end_begin..root_end_end) else {
        return ManifestPlan::ToolFailure;
    };

    let source_sequence_sha256 = sequence_sha256(xml, &file_entries);
    let mut reconstructed = Sha256::new();
    let mut chunks = Vec::new();
    for group in file_entries.chunks(CHUNK_TARGET_FILE_ENTRIES) {
        let child_bytes = group.iter().map(|(start, end)| end - start).sum::<usize>();
        let mut chunk = String::with_capacity(root_open.len() + child_bytes + root_close.len());
        chunk.push_str(root_open);
        for &(start, end) in group {
            let Some(child) = xml.get(start..end) else {
                return ManifestPlan::ToolFailure;
            };
            update_sequence(&mut reconstructed, child.as_bytes());
            chunk.push_str(child);
        }
        chunk.push_str(root_close);
        chunks.push(chunk);
    }
    ManifestPlan::Chunked(ChunkPlan {
        chunks,
        file_entry_count: file_entries.len(),
        source_sequence_sha256,
        chunk_sequence_sha256: hex(&reconstructed.finalize()),
    })
}

fn direct_kind(reader: &NsReader<&[u8]>, start: &BytesStart<'_>) -> Option<DirectKind> {
    if is_manifest_name(reader, start, b"file-entry") {
        Some(DirectKind::FileEntry)
    } else if is_manifest_name(reader, start, b"encrypted-key") {
        Some(DirectKind::EncryptedKey)
    } else {
        None
    }
}

fn is_manifest_name(reader: &NsReader<&[u8]>, start: &BytesStart<'_>, local: &[u8]) -> bool {
    let (namespace, actual_local) = reader.resolver().resolve_element(start.name());
    actual_local.as_ref() == local
        && matches!(namespace, ResolveResult::Bound(value) if value.as_ref() == MANIFEST_NAMESPACE)
}

fn is_xml_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn sequence_sha256(xml: &str, spans: &[(usize, usize)]) -> String {
    let mut hasher = Sha256::new();
    for &(start, end) in spans {
        if let Some(child) = xml.get(start..end) {
            update_sequence(&mut hasher, child.as_bytes());
        }
    }
    hex(&hasher.finalize())
}

fn update_sequence(hasher: &mut Sha256, child: &[u8]) {
    hasher.update((child.len() as u64).to_be_bytes());
    hasher.update(child);
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

fn position_at(xml: &str, offset: usize) -> Option<SourcePosition> {
    if offset > xml.len() || !xml.is_char_boundary(offset) {
        return None;
    }
    let mut line = 1_u32;
    let mut column = 1_u32;
    let mut previous_was_cr = false;
    for character in xml[..offset].chars() {
        match character {
            '\r' => {
                line = line.checked_add(1)?;
                column = 1;
                previous_was_cr = true;
            }
            '\n' if previous_was_cr => previous_was_cr = false,
            '\n' => {
                line = line.checked_add(1)?;
                column = 1;
            }
            _ => {
                column = column.checked_add(1)?;
                previous_was_cr = false;
            }
        }
    }
    SourcePosition::new(line, column)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OdfVersion, SchemaCatalog, SchemaRole, XmlPart};
    use oxixml_relaxng::{NoResolver, RelaxNgBuilder};
    use serde_json::json;
    use std::path::PathBuf;

    fn identity() -> SchemaAssetIdentity {
        SchemaAssetIdentity {
            asset_id: ODF_1_4_MANIFEST_ASSET_ID.to_owned(),
            odf_version: OdfVersion::V1_4,
            role: SchemaRole::Manifest,
            local_path: PathBuf::from("schemas/odf/1.4/manifest.rng"),
            bytes: 1,
            sha256: ODF_1_4_MANIFEST_SHA256.to_owned(),
        }
    }

    fn manifest(entries: usize, padding: usize) -> String {
        let mut xml = String::from(
            r#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.4">"#,
        );
        for index in 0..entries {
            xml.push_str(&format!(
                r#"<manifest:file-entry manifest:full-path="r/{index}/{}" manifest:media-type=""/>"#,
                "x".repeat(padding)
            ));
        }
        xml.push_str("</manifest:manifest>");
        xml
    }

    fn synthetic(entries: usize, mutation: &str) -> String {
        let version = if mutation == "ROOT_VERSION_1_3" {
            "1.3"
        } else {
            "1.4"
        };
        let padding = if entries > 8 { 1024 } else { 0 };
        let mut xml = format!(
            r#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="{version}">"#,
        );
        if mutation == "ENCRYPTED_KEY_BEFORE_FILE_ENTRY" {
            xml.push_str("<manifest:encrypted-key/>");
        }
        for index in 0..entries {
            if mutation == "UNKNOWN_DIRECT_CHILD_AT_256" && index == 256 {
                xml.push_str("<manifest:unknown/>");
            }
            let media = if mutation == "MISSING_MEDIA_TYPE_AT_256" && index == 256 {
                ""
            } else {
                r#" manifest:media-type="""#
            };
            xml.push_str(&format!(
                r#"<manifest:file-entry manifest:full-path="r/{index}/{}"{media}/>"#,
                "x".repeat(padding)
            ));
            if mutation == "ENCRYPTED_KEY_AFTER_FILE_ENTRY" && index == 0 {
                xml.push_str("<manifest:encrypted-key/>");
            }
        }
        xml.push_str("</manifest:manifest>");
        xml
    }

    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn planner_name(plan: &ManifestPlan) -> &'static str {
        match plan {
            ManifestPlan::FullEngine(_) => "FULL_ENGINE",
            ManifestPlan::InvalidDirect(_) => "INVALID_DIRECT",
            ManifestPlan::Chunked(_) => "CHUNKED",
            ManifestPlan::ToolFailure => "TOOL_FAILURE",
        }
    }

    #[test]
    fn below_threshold_never_activates() {
        assert_eq!(
            plan(&identity(), &manifest(8, 0)),
            ManifestPlan::FullEngine("BELOW_THRESHOLD")
        );
    }

    #[test]
    fn large_file_entry_count_chunks_and_preserves_children() {
        let xml = manifest(257, 1024);
        let ManifestPlan::Chunked(plan) = plan(&identity(), &xml) else {
            panic!("expected chunking to activate");
        };
        assert_eq!(plan.file_entry_count, 257);
        assert_eq!(plan.chunks.len(), 17);
        assert!(
            plan.chunks.len() >= plan.file_entry_count.div_ceil(CHUNK_MAX_FILE_ENTRIES),
            "the actual chunk count must not exceed the pre-registered hard maximum"
        );
        assert_eq!(plan.source_sequence_sha256, plan.chunk_sequence_sha256);
        assert!(plan.chunks.iter().all(|chunk| chunk.len() < xml.len()));
    }

    #[test]
    fn encrypted_key_and_unknown_child_take_the_conservative_path() {
        let mut encrypted = manifest(257, 1024);
        let root_end = encrypted.find('>').unwrap() + 1;
        encrypted.insert_str(root_end, "<manifest:encrypted-key/>");
        assert_eq!(
            plan(&identity(), &encrypted),
            ManifestPlan::FullEngine("HAS_ENCRYPTED_KEY")
        );

        let mut unknown = manifest(257, 1024);
        let root_end = unknown.find('>').unwrap() + 1;
        unknown.insert_str(root_end, "<manifest:unknown/>");
        assert!(matches!(
            plan(&identity(), &unknown),
            ManifestPlan::InvalidDirect(Some(_))
        ));
    }

    #[test]
    fn formal_manifest_chunk_matrix() {
        let repository_root = repository_root();
        let catalog = SchemaCatalog::load_from_repository_root(&repository_root).unwrap();
        let adapter = catalog
            .compile(OdfVersion::V1_4, SchemaRole::Manifest)
            .unwrap();
        let (canonical_identity, schema_text) = catalog
            .read_verified_asset(OdfVersion::V1_4, SchemaRole::Manifest)
            .unwrap();
        let full_engine = RelaxNgBuilder::new()
            .resolver(Box::new(NoResolver))
            .compile_xml(&schema_text)
            .unwrap();
        let cases = [
            ("VALID-SMALL-8", 8, "NONE", "FULL_ENGINE", true),
            ("VALID-TRACTABLE-257", 257, "NONE", "CHUNKED", true),
            (
                "INVALID-LATE-MISSING-MEDIA",
                257,
                "MISSING_MEDIA_TYPE_AT_256",
                "CHUNKED",
                false,
            ),
            (
                "INVALID-ROOT-VERSION",
                257,
                "ROOT_VERSION_1_3",
                "CHUNKED",
                false,
            ),
            (
                "INVALID-DIRECT-CHILD",
                257,
                "UNKNOWN_DIRECT_CHILD_AT_256",
                "INVALID_DIRECT",
                false,
            ),
            (
                "FALLBACK-ENCRYPTED-KEY",
                257,
                "ENCRYPTED_KEY_BEFORE_FILE_ENTRY",
                "FULL_ENGINE",
                false,
            ),
            (
                "INVALID-ENCRYPTED-KEY-ORDER",
                257,
                "ENCRYPTED_KEY_AFTER_FILE_ENTRY",
                "INVALID_DIRECT",
                false,
            ),
        ];
        let mut rows = Vec::new();
        for (id, count, mutation, expected_planner, expected_valid) in cases {
            let xml = synthetic(count, mutation);
            let planned = plan(&canonical_identity, &xml);
            let planner = planner_name(&planned);
            let (chunk_count, source_sequence, chunk_sequence) = match &planned {
                ManifestPlan::Chunked(plan) => (
                    plan.chunks.len(),
                    Some(plan.source_sequence_sha256.clone()),
                    Some(plan.chunk_sequence_sha256.clone()),
                ),
                _ => (0, None, None),
            };
            let adapter_report = adapter.validate(XmlPart::Manifest, &xml).unwrap();
            let adapter_valid = adapter_report.schema_valid;
            let full_valid = full_engine.validate(&xml).is_ok();
            assert_eq!(planner, expected_planner, "{id}");
            assert_eq!(adapter_valid, expected_valid, "{id}");
            assert_eq!(full_valid, expected_valid, "{id}");
            assert!(
                adapter_report.diagnostics.iter().all(|diagnostic| {
                    diagnostic.line != Some(0) && diagnostic.column != Some(0)
                })
            );
            assert_eq!(source_sequence, chunk_sequence, "{id}");
            rows.push(json!({
                "id": id,
                "bytes": xml.len(),
                "fileEntryCount": count,
                "expectedPlanner": expected_planner,
                "planner": planner,
                "chunkCount": chunk_count,
                "sourceSequenceSha256": source_sequence,
                "chunkSequenceSha256": chunk_sequence,
                "expected": if expected_valid { "VALID" } else { "INVALID" },
                "adapter": if adapter_valid { "VALID" } else { "INVALID" },
                "fullEngine": if full_valid { "VALID" } else { "INVALID" },
                "zeroPositionCount": adapter_report.diagnostics.iter().filter(|diagnostic| {
                    diagnostic.line == Some(0) || diagnostic.column == Some(0)
                }).count(),
                "matchesExpected": adapter_valid == expected_valid && full_valid == expected_valid,
            }));
        }

        if let Some(path) = std::env::var_os("ODF_RELAXNG_LARGE_MANIFEST") {
            let xml = std::fs::read_to_string(path).unwrap();
            let planned = plan(&canonical_identity, &xml);
            let ManifestPlan::Chunked(chunked) = &planned else {
                panic!("expected the fixed large manifest to activate chunking");
            };
            assert_eq!(chunked.file_entry_count, 9999);
            assert_eq!(
                chunked.source_sequence_sha256,
                chunked.chunk_sequence_sha256
            );
            let conserved = chunked.source_sequence_sha256 == chunked.chunk_sequence_sha256;
            rows.push(json!({
                "id": "CORPUS-LARGE-MANIFEST",
                "bytes": xml.len(),
                "fileEntryCount": chunked.file_entry_count,
                "expectedPlanner": "CHUNKED",
                "planner": planner_name(&planned),
                "chunkCount": chunked.chunks.len(),
                "sourceSequenceSha256": chunked.source_sequence_sha256,
                "chunkSequenceSha256": chunked.chunk_sequence_sha256,
                "expected": "VALID",
                "adapter": null,
                "fullEngine": null,
                "zeroPositionCount": 0,
                "matchesExpected": conserved,
            }));
        }
        println!(
            "ODF_MANIFEST_CHUNK_MATRIX={}",
            serde_json::to_string(&json!({
                "schemaVersion": 1,
                "activationMinBytes": ACTIVATION_MIN_BYTES,
                "chunkMaxFileEntries": CHUNK_MAX_FILE_ENTRIES,
                "chunkTargetFileEntries": CHUNK_TARGET_FILE_ENTRIES,
                "cases": rows,
                "allPassed": true,
            }))
            .unwrap()
        );
    }
}
