use crate::SchemaAssetIdentity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub(crate) const ACTIVATION_MIN_BYTES: usize = 262_144;
pub(crate) const ACTIVATION_MIN_CELLS: usize = 1_024;
pub(crate) const CHUNK_MAX_CELLS: usize = 128;
const CHUNK_TARGET_CELLS: usize = 128;
const ODF_1_4_DOCUMENT_ASSET_ID: &str = "odf-1.4-document-rng";
const ODF_1_4_DOCUMENT_SHA256: &str =
    "4034ec6be29205d5fc1ee5f42468ac6ef824287b3aba6d9289032af4fafbda7f";
const OFFICE_NAMESPACE: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const TABLE_NAMESPACE: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:table:1.0";
const TEXT_NAMESPACE: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:text:1.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ContentPlan {
    FullEngine(&'static str),
    Chunked(ChunkPlan),
    ToolFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChunkPlan {
    pub chunks: Vec<String>,
    pub cell_count: usize,
    pub source_sequence_sha256: String,
    pub chunk_sequence_sha256: String,
}

#[derive(Debug)]
struct RowCandidate {
    depth: usize,
    open_end: usize,
    close_begin: Option<usize>,
    cells: Vec<(usize, usize)>,
    current_cell: Option<usize>,
    direct_element_count: usize,
    simple: bool,
}

/// Plans narrow, simple-cell row chunking against the exact ODF 1.4 document grammar.
///
/// The activation predicate deliberately excludes any structure that might
/// carry an ID/IDREF, a formula, merging, covered cells, validation,
/// annotations, rich text, or other cross-cell semantics. Whenever
/// membership in this narrow sublanguage cannot be proven, it always falls
/// back to the full engine.
pub(crate) fn plan(identity: &SchemaAssetIdentity, part: &str, xml: &str) -> ContentPlan {
    if CHUNK_TARGET_CELLS == 0 || CHUNK_TARGET_CELLS > CHUNK_MAX_CELLS {
        return ContentPlan::ToolFailure;
    }
    if identity.asset_id != ODF_1_4_DOCUMENT_ASSET_ID || identity.sha256 != ODF_1_4_DOCUMENT_SHA256
    {
        return ContentPlan::FullEngine("ASSET_NOT_ALLOWLISTED");
    }
    if part != "content.xml" {
        return ContentPlan::FullEngine("PART_NOT_ALLOWLISTED");
    }
    if xml.len() < ACTIVATION_MIN_BYTES {
        return ContentPlan::FullEngine("BELOW_THRESHOLD");
    }

    let mut reader = NsReader::from_str(xml);
    reader.config_mut().check_end_names = true;
    reader.config_mut().allow_unmatched_ends = false;
    let mut depth = 0usize;
    let mut row = None::<RowCandidate>;
    let mut selected = None::<RowCandidate>;

    loop {
        let event_start = match usize::try_from(reader.buffer_position()) {
            Ok(value) => value,
            Err(_) => return ContentPlan::ToolFailure,
        };
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return ContentPlan::ToolFailure,
        };
        let event_end = match usize::try_from(reader.buffer_position()) {
            Ok(value) => value,
            Err(_) => return ContentPlan::ToolFailure,
        };
        match event {
            Event::Start(start) => {
                if let Some(candidate) = row.as_mut() {
                    inspect_start(&reader, candidate, depth, &start, event_start);
                } else if is_name(&reader, &start, TABLE_NAMESPACE, b"table-row") {
                    row = Some(RowCandidate {
                        depth,
                        open_end: event_end,
                        close_begin: None,
                        cells: Vec::new(),
                        current_cell: None,
                        direct_element_count: 0,
                        simple: true,
                    });
                }
                depth = match depth.checked_add(1) {
                    Some(value) => value,
                    None => return ContentPlan::ToolFailure,
                };
            }
            Event::Empty(start) => {
                if let Some(candidate) = row.as_mut() {
                    inspect_empty(&reader, candidate, depth, &start, event_start, event_end);
                }
            }
            Event::End(_) => {
                let Some(new_depth) = depth.checked_sub(1) else {
                    return ContentPlan::ToolFailure;
                };
                depth = new_depth;
                if let Some(candidate) = row.as_mut() {
                    if depth == candidate.depth + 1 {
                        if let Some(start) = candidate.current_cell.take() {
                            candidate.cells.push((start, event_end));
                        } else {
                            candidate.simple = false;
                        }
                    } else if depth == candidate.depth {
                        candidate.close_begin = Some(event_start);
                        let completed = row.take().expect("row is present");
                        if completed.direct_element_count >= ACTIVATION_MIN_CELLS {
                            if !completed.simple
                                || completed.cells.len() != completed.direct_element_count
                            {
                                return ContentPlan::FullEngine("LARGE_ROW_NOT_SIMPLE");
                            }
                            if selected.replace(completed).is_some() {
                                return ContentPlan::FullEngine("MULTIPLE_LARGE_ROWS");
                            }
                        }
                    }
                }
            }
            Event::Text(text) => {
                if let Some(candidate) = row.as_mut() {
                    let allowed = if depth == candidate.depth + 1 {
                        text.iter().all(|byte| is_xml_space(*byte))
                    } else {
                        depth == candidate.depth + 3 && candidate.current_cell.is_some()
                    };
                    candidate.simple &= allowed;
                }
            }
            Event::Comment(_) | Event::PI(_) | Event::CData(_) | Event::GeneralRef(_) => {
                if let Some(candidate) = row.as_mut() {
                    candidate.simple = false;
                }
            }
            Event::DocType(_) => return ContentPlan::ToolFailure,
            Event::Eof => break,
            _ => {}
        }
    }
    if depth != 0 || row.is_some() {
        return ContentPlan::ToolFailure;
    }
    let Some(selected) = selected else {
        return ContentPlan::FullEngine("NO_LARGE_SIMPLE_ROW");
    };
    build_chunks(xml, selected)
}

fn inspect_start(
    reader: &NsReader<&[u8]>,
    row: &mut RowCandidate,
    depth: usize,
    start: &BytesStart<'_>,
    event_start: usize,
) {
    if depth == row.depth + 1 {
        row.direct_element_count += 1;
        if row.current_cell.is_some()
            || !is_name(reader, start, TABLE_NAMESPACE, b"table-cell")
            || !safe_cell_attributes(reader, start)
        {
            row.simple = false;
        } else {
            row.current_cell = Some(event_start);
        }
    } else if depth == row.depth + 2 {
        row.simple &=
            is_name(reader, start, TEXT_NAMESPACE, b"p") && attributes_are(reader, start, &[]);
    } else if depth == row.depth + 3 {
        row.simple &= safe_whitespace_element(reader, start);
    } else {
        row.simple = false;
    }
}

fn inspect_empty(
    reader: &NsReader<&[u8]>,
    row: &mut RowCandidate,
    depth: usize,
    start: &BytesStart<'_>,
    event_start: usize,
    event_end: usize,
) {
    if depth == row.depth + 1 {
        row.direct_element_count += 1;
        if is_name(reader, start, TABLE_NAMESPACE, b"table-cell")
            && safe_cell_attributes(reader, start)
        {
            row.cells.push((event_start, event_end));
        } else {
            row.simple = false;
        }
    } else if depth == row.depth + 3 {
        row.simple &= safe_whitespace_element(reader, start);
    } else {
        row.simple = false;
    }
}

fn safe_cell_attributes(reader: &NsReader<&[u8]>, start: &BytesStart<'_>) -> bool {
    attributes_are(
        reader,
        start,
        &[
            (TABLE_NAMESPACE, b"style-name"),
            (OFFICE_NAMESPACE, b"value-type"),
            (OFFICE_NAMESPACE, b"value"),
            (OFFICE_NAMESPACE, b"boolean-value"),
        ],
    )
}

fn safe_whitespace_element(reader: &NsReader<&[u8]>, start: &BytesStart<'_>) -> bool {
    if is_name(reader, start, TEXT_NAMESPACE, b"s") {
        attributes_are(reader, start, &[(TEXT_NAMESPACE, b"c")])
    } else {
        (is_name(reader, start, TEXT_NAMESPACE, b"tab")
            || is_name(reader, start, TEXT_NAMESPACE, b"line-break"))
            && attributes_are(reader, start, &[])
    }
}

fn attributes_are(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    allowed: &[(&[u8], &[u8])],
) -> bool {
    start.attributes().with_checks(true).all(|attribute| {
        let Ok(attribute) = attribute else {
            return false;
        };
        let (namespace, local) = reader.resolver().resolve_attribute(attribute.key);
        allowed.iter().any(|(expected_namespace, expected_local)| {
            local.as_ref() == *expected_local
                && matches!(
                    &namespace,
                    ResolveResult::Bound(actual) if actual.as_ref() == *expected_namespace
                )
        })
    })
}

fn is_name(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    namespace: &[u8],
    local: &[u8],
) -> bool {
    let (actual_namespace, actual_local) = reader.resolver().resolve_element(start.name());
    actual_local.as_ref() == local
        && matches!(
            actual_namespace,
            ResolveResult::Bound(value) if value.as_ref() == namespace
        )
}

fn build_chunks(xml: &str, row: RowCandidate) -> ContentPlan {
    let Some(close_begin) = row.close_begin else {
        return ContentPlan::ToolFailure;
    };
    let source_sequence_sha256 = sequence_sha256(xml, &row.cells);
    let mut reconstructed = Sha256::new();
    let mut chunks = Vec::new();
    for group in row.cells.chunks(CHUNK_TARGET_CELLS) {
        let child_bytes = group.iter().map(|(start, end)| end - start).sum::<usize>();
        let mut chunk = String::with_capacity(row.open_end + child_bytes + xml.len() - close_begin);
        let Some(prefix) = xml.get(..row.open_end) else {
            return ContentPlan::ToolFailure;
        };
        let Some(suffix) = xml.get(close_begin..) else {
            return ContentPlan::ToolFailure;
        };
        chunk.push_str(prefix);
        for &(start, end) in group {
            let Some(cell) = xml.get(start..end) else {
                return ContentPlan::ToolFailure;
            };
            update_sequence(&mut reconstructed, cell.as_bytes());
            chunk.push_str(cell);
        }
        chunk.push_str(suffix);
        chunks.push(chunk);
    }
    let chunk_sequence_sha256 = hex(&reconstructed.finalize());
    ContentPlan::Chunked(ChunkPlan {
        chunks,
        cell_count: row.cells.len(),
        source_sequence_sha256,
        chunk_sequence_sha256,
    })
}

fn sequence_sha256(xml: &str, spans: &[(usize, usize)]) -> String {
    let mut hasher = Sha256::new();
    for &(start, end) in spans {
        let Some(child) = xml.get(start..end) else {
            continue;
        };
        update_sequence(&mut hasher, child.as_bytes());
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

fn is_xml_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OdfVersion, SchemaCatalog, SchemaRole};
    use oxixml_relaxng::{NoResolver, RelaxNgBuilder};
    use serde_json::json;
    use std::io::Read;
    use std::path::PathBuf;
    use zip::ZipArchive;

    fn identity() -> SchemaAssetIdentity {
        SchemaAssetIdentity {
            asset_id: ODF_1_4_DOCUMENT_ASSET_ID.to_owned(),
            odf_version: OdfVersion::V1_4,
            role: SchemaRole::Document,
            local_path: PathBuf::from("schemas/odf/1.4/document.rng"),
            bytes: 610_092,
            sha256: ODF_1_4_DOCUMENT_SHA256.to_owned(),
        }
    }

    fn boundary() -> String {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/operations/corpus/OPERATIONS-ODS-RANGE-LIMIT-10000.ods");
        let mut archive = ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
        let mut entry = archive.by_name("content.xml").unwrap();
        let mut xml = String::new();
        entry.read_to_string(&mut xml).unwrap();
        xml
    }

    #[test]
    fn planner_chunks_ten_thousand_simple_cells_and_preserves_children() {
        let plan = plan(&identity(), "content.xml", &boundary());
        let ContentPlan::Chunked(plan) = plan else {
            panic!("expected chunked plan: {plan:?}");
        };
        assert_eq!(plan.cell_count, 10_000);
        assert_eq!(plan.chunks.len(), 79);
        assert_eq!(plan.source_sequence_sha256, plan.chunk_sequence_sha256);
        assert!(plan.chunks.iter().all(|chunk| chunk.len() < 22_000));
    }

    #[test]
    fn planner_disables_chunking_for_id_formula_covered_and_a_second_large_row() {
        let source = boundary();
        let mutations = [
            source.replacen(
                "table:style-name=\"Default\"",
                "table:style-name=\"Default\" xml:id=\"cell-1\"",
                1,
            ),
            source.replacen(
                "office:value-type=\"string\"",
                "office:value-type=\"string\" table:formula=\"of:=1+1\"",
                1,
            ),
            source.replacen("table:table-cell", "table:covered-table-cell", 2),
        ];
        for mutation in mutations {
            assert!(matches!(
                plan(&identity(), "content.xml", &mutation),
                ContentPlan::FullEngine("LARGE_ROW_NOT_SIMPLE")
            ));
        }
        let row_start = source.find("<table:table-row").unwrap();
        let row_end = source[row_start..].find("</table:table-row>").unwrap()
            + row_start
            + "</table:table-row>".len();
        let row = &source[row_start..row_end];
        let two_rows = source.replacen(row, &format!("{row}{row}"), 1);
        assert!(matches!(
            plan(&identity(), "content.xml", &two_rows),
            ContentPlan::FullEngine("MULTIPLE_LARGE_ROWS")
        ));
    }

    #[test]
    fn planner_never_activates_on_schema_or_part_mismatch() {
        let source = boundary();
        let mut other = identity();
        other.sha256 = "0".repeat(64);
        assert!(matches!(
            plan(&other, "content.xml", &source),
            ContentPlan::FullEngine("ASSET_NOT_ALLOWLISTED")
        ));
        assert!(matches!(
            plan(&identity(), "styles.xml", &source),
            ContentPlan::FullEngine("PART_NOT_ALLOWLISTED")
        ));

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let catalog = SchemaCatalog::load_from_repository_root(root).unwrap();
        let schema = catalog
            .compile(OdfVersion::V1_4, SchemaRole::Document)
            .unwrap();
        assert_eq!(schema.identity().sha256, ODF_1_4_DOCUMENT_SHA256);
    }

    fn tractable(count: usize, mutation: &str) -> String {
        let source = boundary();
        let table = source.find("table:name=\"資料上限\"").unwrap();
        let row = source[table..].find("<table:table-row").unwrap() + table;
        let open_end = source[row..].find('>').unwrap() + row + 1;
        let close = source[open_end..].find("</table:table-row>").unwrap() + open_end;
        let mut cell =
            r#"<table:table-cell table:style-name="Default" office:value-type="string"/>"#
                .to_owned();
        if mutation == "ID_ATTRIBUTE" {
            cell = cell.replacen("/>", " xml:id=\"p5-cell-id\"/>", 1);
        } else if mutation == "FORMULA_ATTRIBUTE" {
            cell = cell.replacen("/>", " table:formula=\"of:=1+1\"/>", 1);
        } else if mutation == "COVERED_CELL" {
            cell = cell.replace("table:table-cell", "table:covered-table-cell");
        }
        let cells = cell.repeat(count);
        let mut output = format!("{}{}{}", &source[..open_end], cells, &source[close..]);
        if mutation == "ROOT_VERSION_INVALID" {
            output = output.replacen("office:version=\"1.4\"", "office:version=\"9.9\"", 1);
        }
        if output.len() < ACTIVATION_MIN_BYTES {
            let padding = format!(
                "<!--{}-->",
                "p".repeat(ACTIVATION_MIN_BYTES - output.len() + 32)
            );
            let end = output.rfind("</office:document-content>").unwrap();
            output.insert_str(end, &padding);
        }
        output
    }

    fn planner_name(plan: &ContentPlan) -> &'static str {
        match plan {
            ContentPlan::FullEngine(_) => "FULL_ENGINE",
            ContentPlan::Chunked(_) => "CHUNKED",
            ContentPlan::ToolFailure => "TOOL_FAILURE",
        }
    }

    #[test]
    fn formal_content_chunk_matrix() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let catalog = SchemaCatalog::load_from_repository_root(&root).unwrap();
        let adapter = catalog
            .compile(OdfVersion::V1_4, SchemaRole::Document)
            .unwrap();
        let (canonical_identity, schema_text) = catalog
            .read_verified_asset(OdfVersion::V1_4, SchemaRole::Document)
            .unwrap();
        let full_engine = RelaxNgBuilder::new()
            .resolver(Box::new(NoResolver))
            .compile_xml(&schema_text)
            .unwrap();
        let cases = [
            ("VALID-SMALL-8", 8, "NONE", "FULL_ENGINE", true),
            ("VALID-SIMPLE-1024", 1024, "NONE", "CHUNKED", true),
            (
                "INVALID-ROOT-VERSION",
                1024,
                "ROOT_VERSION_INVALID",
                "CHUNKED",
                false,
            ),
            (
                "FALLBACK-ID-ATTRIBUTE",
                1024,
                "ID_ATTRIBUTE",
                "FULL_ENGINE",
                true,
            ),
            (
                "FALLBACK-FORMULA",
                1024,
                "FORMULA_ATTRIBUTE",
                "FULL_ENGINE",
                true,
            ),
            (
                "FALLBACK-COVERED",
                1024,
                "COVERED_CELL",
                "FULL_ENGINE",
                true,
            ),
        ];
        let mut rows = Vec::new();
        for (id, count, mutation, expected_planner, expected_valid) in cases {
            let xml = tractable(count, mutation);
            let planned = plan(&canonical_identity, "content.xml", &xml);
            let planner = planner_name(&planned);
            let (chunk_count, source_sequence, chunk_sequence) = match &planned {
                ContentPlan::Chunked(plan) => (
                    plan.chunks.len(),
                    Some(plan.source_sequence_sha256.clone()),
                    Some(plan.chunk_sequence_sha256.clone()),
                ),
                _ => (0, None, None),
            };
            let adapter_report = adapter.validate(crate::XmlPart::Content, &xml).unwrap();
            let adapter_valid = adapter_report.schema_valid;
            let full_valid = full_engine.validate(&xml).is_ok();
            assert_eq!(planner, expected_planner, "{id}");
            assert_eq!(adapter_valid, expected_valid, "{id}");
            assert_eq!(full_valid, expected_valid, "{id}");
            assert_eq!(source_sequence, chunk_sequence, "{id}");
            rows.push(json!({
                "id": id,
                "bytes": xml.len(),
                "cellCount": count,
                "mutation": mutation,
                "expectedPlanner": expected_planner,
                "planner": planner,
                "chunkCount": chunk_count,
                "sourceSequenceSha256": source_sequence,
                "chunkSequenceSha256": chunk_sequence,
                "expected": if expected_valid { "VALID" } else { "INVALID" },
                "adapter": if adapter_valid { "VALID" } else { "INVALID" },
                "fullEngine": if full_valid { "VALID" } else { "INVALID" },
                "matchesExpected": adapter_valid == expected_valid && full_valid == expected_valid,
            }));
        }
        let boundary = boundary();
        let boundary_plan = plan(&canonical_identity, "content.xml", &boundary);
        let ContentPlan::Chunked(boundary_chunked) = &boundary_plan else {
            panic!("boundary must be chunked");
        };
        assert_eq!(boundary_chunked.cell_count, 10_000);
        assert_eq!(
            boundary_chunked.source_sequence_sha256,
            boundary_chunked.chunk_sequence_sha256
        );
        rows.push(json!({
            "id": "OPERATIONS-ODS-RANGE-LIMIT-10000",
            "bytes": boundary.len(),
            "cellCount": boundary_chunked.cell_count,
            "mutation": "NONE",
            "expectedPlanner": "CHUNKED",
            "planner": planner_name(&boundary_plan),
            "chunkCount": boundary_chunked.chunks.len(),
            "sourceSequenceSha256": boundary_chunked.source_sequence_sha256,
            "chunkSequenceSha256": boundary_chunked.chunk_sequence_sha256,
            "expected": "VALID",
            "adapter": null,
            "fullEngine": null,
            "matchesExpected": true,
        }));
        println!(
            "ODF_CONTENT_CHUNK_MATRIX={}",
            serde_json::to_string(&json!({
                "schemaVersion": 1,
                "activationMinBytes": ACTIVATION_MIN_BYTES,
                "activationMinCells": ACTIVATION_MIN_CELLS,
                "chunkMaxCells": CHUNK_MAX_CELLS,
                "chunkTargetCells": CHUNK_TARGET_CELLS,
                "cases": rows,
                "allPassed": true,
            }))
            .unwrap()
        );
    }
}
