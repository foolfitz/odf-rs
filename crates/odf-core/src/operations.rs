use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::ExecutionControl;
use crate::xml::{DRAW_NAMESPACE, TEXT_NAMESPACE, preflight_xml};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use xot::{Node, Value, Xot};

const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const STYLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
const TABLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";

/// Registered version for each operation. `RepresentativeOperation::version()` and the
/// mutation report both read from these constants so the two cannot drift by being
/// hard-coded separately in two places.
///
/// A version is bumped whenever the accepted-input surface for that operation changes,
/// for example when a classification or validation change causes previously-rejected
/// sources to be accepted instead.
const REPLACE_TEXT_BLOCK_VERSION: u64 = 3;
const SET_CELL_RANGE_VALUES_VERSION: u64 = 3;
/// The ODP contract carries its own version because it additionally enforces an
/// EditEngine paragraph-length limit and an autogrow precondition.
const REPLACE_TEXT_FRAME_TEXT_VERSION: u64 = 4;

/// Upper bound for ODT block and ODS scalar strings; Writer and Calc are not subject to
/// the EditEngine paragraph limit that applies to ODP text frames.
const TEXT_MAX_SCALARS: usize = 100_000;
/// Upper bound for ODP text frame text. LibreOffice's EditEngine `MAXCHARSINPARA`
/// (`0x3FFF - CHARPOSGROW` = 16,367) silently splits a single paragraph longer than that
/// into several paragraphs on import, so the contract limit is set below it with some
/// headroom instead of being pinned to that version-dependent internal constant.
const FRAME_TEXT_MAX_SCALARS: usize = 16_000;

pub const ODT_MIME: &str = "application/vnd.oasis.opendocument.text";
pub const ODS_MIME: &str = "application/vnd.oasis.opendocument.spreadsheet";
pub const ODP_MIME: &str = "application/vnd.oasis.opendocument.presentation";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperationPrecondition {
    pub expected_matches: u64,
    pub expected_value_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TextBlockOperation {
    pub anchor: String,
    pub text: String,
    pub precondition: OperationPrecondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentationTextOperation {
    pub slide_name: String,
    pub frame_name: String,
    pub text: String,
    pub precondition: OperationPrecondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "type", content = "value")]
pub enum ScalarValue {
    String(String),
    Number(String),
    Boolean(bool),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CellRangeOperation {
    pub sheet_name: String,
    pub range: String,
    pub values: Vec<Vec<ScalarValue>>,
    pub precondition: OperationPrecondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "name", content = "operation")]
pub enum RepresentativeOperation {
    ReplaceTextBlock(TextBlockOperation),
    SetCellRangeValues(CellRangeOperation),
    ReplaceTextFrameText(PresentationTextOperation),
}

impl RepresentativeOperation {
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::ReplaceTextBlock(_) => "replace_text_block",
            Self::SetCellRangeValues(_) => "set_cell_range_values",
            Self::ReplaceTextFrameText(_) => "replace_text_frame_text",
        }
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        match self {
            Self::ReplaceTextBlock(_) => REPLACE_TEXT_BLOCK_VERSION,
            Self::SetCellRangeValues(_) => SET_CELL_RANGE_VALUES_VERSION,
            Self::ReplaceTextFrameText(_) => REPLACE_TEXT_FRAME_TEXT_VERSION,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationMutationReport {
    pub index: u64,
    pub name: String,
    pub operation_version: u64,
    pub matched_target: String,
    pub match_count: u64,
    pub changed_count: u64,
    pub changed_part: String,
    pub current_value_sha256: String,
    pub replacement_value_sha256: String,
    pub target_postcondition: bool,
    pub preservation_postcondition: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationBatchMutation {
    pub bytes: Vec<u8>,
    pub reports: Vec<OperationMutationReport>,
    pub protected_semantic_sha256: String,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub node_count_before: u64,
    pub node_count_after_reload: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtectedKind {
    OdtBlock,
    OdpParagraph,
    OdsCell,
}

struct ResolvedOperation {
    target_nodes: Vec<Node>,
    protected: Vec<(Node, ProtectedKind)>,
    report: OperationMutationReport,
}

#[derive(Debug, Clone, Copy)]
struct Rectangle {
    start_row: usize,
    start_column: usize,
    end_row: usize,
    end_column: usize,
}

#[allow(clippy::too_many_lines)]
pub fn mutate_representative_operations(
    xml: &[u8],
    package_media_type: &str,
    operations: &[RepresentativeOperation],
    control: &ExecutionControl,
) -> Result<OperationBatchMutation> {
    if operations.is_empty() || operations.len() > 100 {
        return Err(operation_error("OPERATION_COUNT_INVALID"));
    }
    preflight_xml(xml, control)?;
    let input =
        std::str::from_utf8(xml).map_err(|_| operation_error("XML_ENCODING_UNSUPPORTED"))?;
    let mut xot = Xot::new();
    let document = xot
        .parse(input)
        .map_err(|_| operation_error("XML_TREE_PARSE_FAILED"))?;
    let node_count_before = xot.descendants(document).count() as u64;

    let mut resolved = Vec::with_capacity(operations.len());
    let mut all_targets = HashSet::new();
    let mut protected = HashMap::new();
    for (index, operation) in operations.iter().enumerate() {
        control.check()?;
        let value = resolve_operation(&xot, document, package_media_type, operation, index)?;
        for node in &value.target_nodes {
            if !all_targets.insert(*node) {
                return Err(operation_error("OPERATION_TARGET_OVERLAP"));
            }
        }
        for (node, kind) in &value.protected {
            protected.insert(*node, *kind);
        }
        resolved.push(value);
    }
    let protected_before = protected_semantic_hash(&xot, document, &protected)?;

    for (operation, target) in operations.iter().zip(&resolved) {
        control.check()?;
        apply_operation(&mut xot, operation, target)?;
    }
    let protected_after = protected_semantic_hash(&xot, document, &protected)?;
    if protected_after != protected_before {
        return Err(operation_error("OPERATION_PRESERVATION_FAILED"));
    }

    let output = crate::xml::serialize_tree_to_string(&xot, document)
        .map_err(|_| operation_error("XML_SERIALIZE_FAILED"))?;
    control.check()?;
    preflight_xml(output.as_bytes(), control)?;
    let mut reload = Xot::new();
    let reload_document = reload
        .parse(&output)
        .map_err(|_| operation_error("XML_RELOAD_FAILED"))?;
    let node_count_after_reload = reload.descendants(reload_document).count() as u64;
    let mut reload_protected = HashMap::new();
    let mut reports = Vec::with_capacity(operations.len());
    for (index, operation) in operations.iter().enumerate() {
        let current = resolve_operation_without_precondition(
            &reload,
            reload_document,
            package_media_type,
            operation,
            index,
        )?;
        let expected_after = replacement_hash(operation)?;
        if current.report.current_value_sha256 != expected_after {
            return Err(operation_error("OPERATION_POSTCONDITION_FAILED"));
        }
        for (node, kind) in current.protected {
            reload_protected.insert(node, kind);
        }
        let mut report = resolved[index].report.clone();
        report.target_postcondition = true;
        report.preservation_postcondition = true;
        reports.push(report);
    }
    let protected_reload = protected_semantic_hash(&reload, reload_document, &reload_protected)?;
    if protected_reload != protected_before {
        return Err(operation_error("OPERATION_PRESERVATION_FAILED"));
    }

    Ok(OperationBatchMutation {
        bytes: output.as_bytes().to_vec(),
        reports,
        protected_semantic_sha256: protected_before,
        input_bytes: xml.len() as u64,
        output_bytes: output.len() as u64,
        node_count_before,
        node_count_after_reload,
    })
}

fn resolve_operation(
    xot: &Xot,
    document: Node,
    media_type: &str,
    operation: &RepresentativeOperation,
    index: usize,
) -> Result<ResolvedOperation> {
    let resolved =
        resolve_operation_without_precondition(xot, document, media_type, operation, index)?;
    let precondition = precondition(operation);
    if precondition.expected_matches != 1 || resolved.report.match_count != 1 {
        return Err(operation_error(if resolved.report.match_count == 0 {
            "TARGET_MISSING"
        } else {
            "TARGET_DUPLICATE"
        }));
    }
    if resolved.report.current_value_sha256 != precondition.expected_value_sha256 {
        return Err(operation_error("TARGET_BEFORE_HASH_MISMATCH"));
    }
    if resolved.report.current_value_sha256 == resolved.report.replacement_value_sha256 {
        return Err(operation_error("OPERATION_NO_CHANGE"));
    }
    Ok(resolved)
}

fn resolve_operation_without_precondition(
    xot: &Xot,
    document: Node,
    media_type: &str,
    operation: &RepresentativeOperation,
    index: usize,
) -> Result<ResolvedOperation> {
    match operation {
        RepresentativeOperation::ReplaceTextBlock(operation) => {
            require_family(media_type, ODT_MIME)?;
            resolve_odt(xot, document, operation, index)
        }
        RepresentativeOperation::SetCellRangeValues(operation) => {
            require_family(media_type, ODS_MIME)?;
            resolve_ods(xot, document, operation, index)
        }
        RepresentativeOperation::ReplaceTextFrameText(operation) => {
            require_family(media_type, ODP_MIME)?;
            resolve_odp(xot, document, operation, index)
        }
    }
}

fn resolve_odt(
    xot: &Xot,
    document: Node,
    operation: &TextBlockOperation,
    index: usize,
) -> Result<ResolvedOperation> {
    validate_identifier(&operation.anchor)?;
    validate_text(&operation.text)?;
    let bookmarks = xot
        .descendants(document)
        .filter(|node| {
            is_element(xot, *node, TEXT_NAMESPACE, "bookmark")
                && attribute(xot, *node, TEXT_NAMESPACE, "name") == Some(operation.anchor.as_str())
        })
        .collect::<Vec<_>>();
    if bookmarks.len() != 1 {
        return target_count_error(bookmarks.len());
    }
    let block = xot
        .parent(bookmarks[0])
        .filter(|node| {
            is_element(xot, *node, TEXT_NAMESPACE, "p")
                || is_element(xot, *node, TEXT_NAMESPACE, "h")
        })
        .ok_or_else(|| operation_error("TARGET_NOT_SIMPLE_TEXT"))?;
    let current = read_plain_text(xot, block, Some(bookmarks[0]))?;
    let current_hash = text_value_hash(&current)?;
    let replacement_hash = text_value_hash(&operation.text)?;
    Ok(ResolvedOperation {
        target_nodes: vec![block],
        protected: vec![(block, ProtectedKind::OdtBlock)],
        report: report(
            index,
            "replace_text_block",
            REPLACE_TEXT_BLOCK_VERSION,
            format!("bookmark:{}", operation.anchor),
            1,
            1,
            current_hash,
            replacement_hash,
        ),
    })
}

fn resolve_odp(
    xot: &Xot,
    document: Node,
    operation: &PresentationTextOperation,
    index: usize,
) -> Result<ResolvedOperation> {
    validate_identifier(&operation.slide_name)?;
    validate_identifier(&operation.frame_name)?;
    validate_text_within(&operation.text, FRAME_TEXT_MAX_SCALARS)?;
    let slides = xot
        .descendants(document)
        .filter(|node| {
            is_element(xot, *node, DRAW_NAMESPACE, "page")
                && attribute(xot, *node, DRAW_NAMESPACE, "name")
                    == Some(operation.slide_name.as_str())
        })
        .collect::<Vec<_>>();
    if slides.len() != 1 {
        return target_count_error(slides.len());
    }
    let frames = xot
        .descendants(slides[0])
        .filter(|node| {
            is_element(xot, *node, DRAW_NAMESPACE, "frame")
                && attribute(xot, *node, DRAW_NAMESPACE, "name")
                    == Some(operation.frame_name.as_str())
        })
        .collect::<Vec<_>>();
    if frames.len() != 1 {
        return target_count_error(frames.len());
    }
    if attribute(
        xot,
        frames[0],
        "urn:oasis:names:tc:opendocument:xmlns:presentation:1.0",
        "placeholder",
    )
    .is_some()
    {
        return Err(operation_error("TARGET_NOT_SIMPLE_TEXT"));
    }
    require_auto_grow_height_disabled(xot, document, frames[0])?;
    let text_box = only_simple_element_child(xot, frames[0], DRAW_NAMESPACE, "text-box")?;
    let paragraph = only_simple_element_child(xot, text_box, TEXT_NAMESPACE, "p")?;
    let current = read_plain_text(xot, paragraph, None)?;
    let current_hash = text_value_hash(&current)?;
    let replacement_hash = text_value_hash(&operation.text)?;
    Ok(ResolvedOperation {
        target_nodes: vec![paragraph],
        protected: vec![(paragraph, ProtectedKind::OdpParagraph)],
        report: report(
            index,
            "replace_text_frame_text",
            REPLACE_TEXT_FRAME_TEXT_VERSION,
            format!(
                "slide:{}/frame:{}",
                operation.slide_name, operation.frame_name
            ),
            1,
            1,
            current_hash,
            replacement_hash,
        ),
    })
}

/// The target frame must directly declare `draw:auto-grow-height="false"` on its own
/// graphic style, inside this document's `content.xml` `office:automatic-styles`.
///
/// This is a conservative subset of "resolves to false": it does not follow the
/// `style:parent-style-name` inheritance chain across parts, so it may reject frames
/// that would in fact be safe, but it never accepts an autogrow frame by mistake.
/// An autogrow frame's layout size is recomputed by LibreOffice on load and cannot be
/// verified without relaxing the geometry checks.
fn require_auto_grow_height_disabled(xot: &Xot, document: Node, frame: Node) -> Result<()> {
    let unsupported = || operation_error("TARGET_AUTO_GROW_HEIGHT_NOT_DISABLED");
    let style_name = attribute(xot, frame, DRAW_NAMESPACE, "style-name").ok_or_else(unsupported)?;
    let styles = xot
        .descendants(document)
        .filter(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"))
        .flat_map(|root| xot.descendants(root))
        .filter(|node| {
            is_element(xot, *node, STYLE_NAMESPACE, "style")
                && attribute(xot, *node, STYLE_NAMESPACE, "name") == Some(style_name)
                && attribute(xot, *node, STYLE_NAMESPACE, "family") == Some("graphic")
        })
        .collect::<Vec<_>>();
    if styles.len() != 1 {
        return Err(unsupported());
    }
    let declarations = xot
        .descendants(styles[0])
        .filter(|node| is_element(xot, *node, STYLE_NAMESPACE, "graphic-properties"))
        .filter_map(|node| attribute(xot, node, DRAW_NAMESPACE, "auto-grow-height"))
        .collect::<Vec<_>>();
    if declarations.len() != 1 || declarations[0] != "false" {
        return Err(unsupported());
    }
    Ok(())
}

fn only_simple_element_child(
    xot: &Xot,
    parent: Node,
    namespace: &str,
    local_name: &str,
) -> Result<Node> {
    let mut matched = None;
    for child in xot.children(parent) {
        if let Some(text) = xot.text_str(child)
            && text.chars().all(char::is_whitespace)
        {
            continue;
        }
        if matched.is_none() && is_element(xot, child, namespace, local_name) {
            matched = Some(child);
            continue;
        }
        return Err(operation_error("TARGET_NOT_SIMPLE_TEXT"));
    }
    matched.ok_or_else(|| operation_error("TARGET_NOT_SIMPLE_TEXT"))
}

fn resolve_ods(
    xot: &Xot,
    document: Node,
    operation: &CellRangeOperation,
    index: usize,
) -> Result<ResolvedOperation> {
    validate_sheet_name(&operation.sheet_name)?;
    let rectangle = parse_a1(&operation.range)?;
    let rows = rectangle.end_row - rectangle.start_row + 1;
    let columns = rectangle.end_column - rectangle.start_column + 1;
    let changed_count = rows
        .checked_mul(columns)
        .ok_or_else(|| operation_error("OPERATION_ARGUMENT_INVALID"))?;
    if changed_count > 10_000
        || operation.values.len() != rows
        || operation.values.iter().any(|row| row.len() != columns)
    {
        return Err(operation_error("OPERATION_ARGUMENT_INVALID"));
    }
    validate_scalar_matrix(&operation.values)?;
    let sheets = xot
        .descendants(document)
        .filter(|node| {
            is_element(xot, *node, TABLE_NAMESPACE, "table")
                && attribute(xot, *node, TABLE_NAMESPACE, "name")
                    == Some(operation.sheet_name.as_str())
        })
        .collect::<Vec<_>>();
    if sheets.len() != 1 {
        return target_count_error(sheets.len());
    }
    let target_nodes = range_cells(xot, sheets[0], rectangle)?;
    if target_nodes.len() != changed_count {
        return Err(operation_error("TARGET_MISSING"));
    }
    let mut current = Vec::with_capacity(rows);
    for row in target_nodes.chunks(columns) {
        current.push(
            row.iter()
                .map(|node| read_scalar_cell(xot, *node))
                .collect::<Result<Vec<_>>>()?,
        );
    }
    let current_hash = scalar_matrix_hash(&current)?;
    let replacement_hash = scalar_matrix_hash(&operation.values)?;
    Ok(ResolvedOperation {
        target_nodes: target_nodes.clone(),
        protected: target_nodes
            .into_iter()
            .map(|node| (node, ProtectedKind::OdsCell))
            .collect(),
        report: report(
            index,
            "set_cell_range_values",
            SET_CELL_RANGE_VALUES_VERSION,
            format!("sheet:{}/range:{}", operation.sheet_name, operation.range),
            1,
            changed_count as u64,
            current_hash,
            replacement_hash,
        ),
    })
}

fn apply_operation(
    xot: &mut Xot,
    operation: &RepresentativeOperation,
    resolved: &ResolvedOperation,
) -> Result<()> {
    match operation {
        RepresentativeOperation::ReplaceTextBlock(operation) => replace_plain_text(
            xot,
            resolved.target_nodes[0],
            Some(&operation.anchor),
            &operation.text,
        ),
        RepresentativeOperation::ReplaceTextFrameText(operation) => {
            replace_plain_text(xot, resolved.target_nodes[0], None, &operation.text)
        }
        RepresentativeOperation::SetCellRangeValues(operation) => {
            for (node, value) in resolved
                .target_nodes
                .iter()
                .zip(operation.values.iter().flatten())
            {
                write_scalar_cell(xot, *node, value)?;
            }
            Ok(())
        }
    }
}

fn replace_plain_text(
    xot: &mut Xot,
    block: Node,
    bookmark_name: Option<&str>,
    replacement: &str,
) -> Result<()> {
    let keep = if let Some(name) = bookmark_name {
        xot.children(block)
            .find(|node| {
                is_element(xot, *node, TEXT_NAMESPACE, "bookmark")
                    && attribute(xot, *node, TEXT_NAMESPACE, "name") == Some(name)
            })
            .ok_or_else(|| operation_error("TARGET_MISSING"))?
            .into()
    } else {
        None
    };
    let children = xot.children(block).collect::<Vec<_>>();
    for child in children {
        if Some(child) != keep {
            xot.remove(child)
                .map_err(|_| operation_error("XML_MUTATION_FAILED"))?;
        }
    }
    append_plain_text(xot, block, replacement)
}

fn append_plain_text(xot: &mut Xot, parent: Node, text: &str) -> Result<()> {
    let text_namespace = xot.add_namespace(TEXT_NAMESPACE);
    let space_name = xot.add_name_ns("s", text_namespace);
    let count_name = xot.add_name_ns("c", text_namespace);
    let tab_name = xot.add_name_ns("tab", text_namespace);
    let line_break_name = xot.add_name_ns("line-break", text_namespace);
    let mut ordinary = String::new();
    let flush = |xot: &mut Xot, parent: Node, ordinary: &mut String| -> Result<()> {
        if !ordinary.is_empty() {
            let node = xot.new_text(ordinary);
            xot.append(parent, node)
                .map_err(|_| operation_error("XML_MUTATION_FAILED"))?;
            ordinary.clear();
        }
        Ok(())
    };
    let characters = text.chars().collect::<Vec<_>>();
    let mut index = 0;
    while index < characters.len() {
        match characters[index] {
            ' ' => {
                flush(xot, parent, &mut ordinary)?;
                let start = index;
                while index < characters.len() && characters[index] == ' ' {
                    index += 1;
                }
                let node = xot.new_element(space_name);
                let count = index - start;
                if count > 1 {
                    xot.attributes_mut(node)
                        .insert(count_name, count.to_string());
                }
                xot.append(parent, node)
                    .map_err(|_| operation_error("XML_MUTATION_FAILED"))?;
                continue;
            }
            '\t' => {
                flush(xot, parent, &mut ordinary)?;
                let node = xot.new_element(tab_name);
                xot.append(parent, node)
                    .map_err(|_| operation_error("XML_MUTATION_FAILED"))?;
            }
            '\n' => {
                flush(xot, parent, &mut ordinary)?;
                let node = xot.new_element(line_break_name);
                xot.append(parent, node)
                    .map_err(|_| operation_error("XML_MUTATION_FAILED"))?;
            }
            value => ordinary.push(value),
        }
        index += 1;
    }
    flush(xot, parent, &mut ordinary)
}

fn read_plain_text(xot: &Xot, block: Node, bookmark: Option<Node>) -> Result<String> {
    let mut output = String::new();
    let mut bookmark_count = 0;
    for child in xot.children(block) {
        if Some(child) == bookmark {
            bookmark_count += 1;
            continue;
        }
        if let Some(text) = xot.text_str(child) {
            output.push_str(text);
            continue;
        }
        if is_element(xot, child, TEXT_NAMESPACE, "s") {
            let count = attribute(xot, child, TEXT_NAMESPACE, "c")
                .unwrap_or("1")
                .parse::<usize>()
                .map_err(|_| operation_error("TARGET_NOT_SIMPLE_TEXT"))?;
            if count == 0 || xot.children(child).next().is_some() {
                return Err(operation_error("TARGET_NOT_SIMPLE_TEXT"));
            }
            output.extend(std::iter::repeat_n(' ', count));
        } else if is_element(xot, child, TEXT_NAMESPACE, "tab") {
            ensure_empty_element(xot, child)?;
            output.push('\t');
        } else if is_element(xot, child, TEXT_NAMESPACE, "line-break") {
            ensure_empty_element(xot, child)?;
            output.push('\n');
        } else {
            return Err(operation_error("TARGET_NOT_SIMPLE_TEXT"));
        }
    }
    if bookmark.is_some() && bookmark_count != 1 {
        return Err(operation_error("TARGET_NOT_SIMPLE_TEXT"));
    }
    Ok(output)
}

fn ensure_empty_element(xot: &Xot, node: Node) -> Result<()> {
    if xot.children(node).next().is_some() || xot.attributes(node).iter().next().is_some() {
        Err(operation_error("TARGET_NOT_SIMPLE_TEXT"))
    } else {
        Ok(())
    }
}

fn range_cells(xot: &Xot, sheet: Node, rectangle: Rectangle) -> Result<Vec<Node>> {
    let mut targets = Vec::new();
    let mut logical_row = 0usize;
    for row in xot
        .children(sheet)
        .filter(|node| is_element(xot, *node, TABLE_NAMESPACE, "table-row"))
    {
        let repeat = repeat_count(xot, row, "number-rows-repeated")?;
        let row_end = logical_row
            .checked_add(repeat)
            .ok_or_else(|| operation_error("TARGET_NOT_SIMPLE_CELL"))?;
        let intersects = logical_row <= rectangle.end_row && row_end > rectangle.start_row;
        if intersects {
            if repeat != 1 {
                return Err(operation_error("TARGET_NOT_SIMPLE_CELL"));
            }
            let mut logical_column = 0usize;
            for cell in xot.children(row).filter(|node| {
                is_element(xot, *node, TABLE_NAMESPACE, "table-cell")
                    || is_element(xot, *node, TABLE_NAMESPACE, "covered-table-cell")
            }) {
                let cell_repeat = repeat_count(xot, cell, "number-columns-repeated")?;
                let column_end = logical_column
                    .checked_add(cell_repeat)
                    .ok_or_else(|| operation_error("TARGET_NOT_SIMPLE_CELL"))?;
                let cell_intersects =
                    logical_column <= rectangle.end_column && column_end > rectangle.start_column;
                if cell_intersects {
                    if cell_repeat != 1 || !is_element(xot, cell, TABLE_NAMESPACE, "table-cell") {
                        return Err(operation_error("TARGET_NOT_SIMPLE_CELL"));
                    }
                    validate_simple_cell(xot, cell)?;
                    targets.push(cell);
                }
                logical_column = column_end;
                if logical_column > rectangle.end_column {
                    break;
                }
            }
            if logical_column <= rectangle.end_column {
                return Err(operation_error("TARGET_MISSING"));
            }
        }
        logical_row = row_end;
        if logical_row > rectangle.end_row {
            break;
        }
    }
    if logical_row <= rectangle.end_row {
        return Err(operation_error("TARGET_MISSING"));
    }
    Ok(targets)
}

fn validate_simple_cell(xot: &Xot, cell: Node) -> Result<()> {
    for forbidden in [
        "formula",
        "number-columns-spanned",
        "number-rows-spanned",
        "number-matrix-columns-spanned",
        "number-matrix-rows-spanned",
        "content-validation-name",
    ] {
        if attribute(xot, cell, TABLE_NAMESPACE, forbidden).is_some() {
            return Err(operation_error("TARGET_NOT_SIMPLE_CELL"));
        }
    }
    Ok(())
}

fn read_scalar_cell(xot: &Xot, cell: Node) -> Result<ScalarValue> {
    validate_simple_cell(xot, cell)?;
    match attribute(xot, cell, OFFICE_NAMESPACE, "value-type") {
        Some("string") | None => Ok(ScalarValue::String(cell_display_text(xot, cell)?)),
        Some("float") => {
            let lexical = attribute(xot, cell, OFFICE_NAMESPACE, "value")
                .ok_or_else(|| operation_error("TARGET_NOT_SIMPLE_CELL"))?;
            Ok(ScalarValue::Number(canonical_finite_number(lexical)?))
        }
        Some("boolean") => match attribute(xot, cell, OFFICE_NAMESPACE, "boolean-value") {
            Some("true") => Ok(ScalarValue::Boolean(true)),
            Some("false") => Ok(ScalarValue::Boolean(false)),
            _ => Err(operation_error("TARGET_NOT_SIMPLE_CELL")),
        },
        _ => Err(operation_error("TARGET_NOT_SIMPLE_CELL")),
    }
}

fn cell_display_text(xot: &Xot, cell: Node) -> Result<String> {
    let children = xot.children(cell).collect::<Vec<_>>();
    if children.is_empty() {
        return Ok(String::new());
    }
    if children.len() != 1 || !is_element(xot, children[0], TEXT_NAMESPACE, "p") {
        return Err(operation_error("TARGET_NOT_SIMPLE_CELL"));
    }
    read_plain_text(xot, children[0], None).map_err(|_| operation_error("TARGET_NOT_SIMPLE_CELL"))
}

fn write_scalar_cell(xot: &mut Xot, cell: Node, value: &ScalarValue) -> Result<()> {
    let office = xot.add_namespace(OFFICE_NAMESPACE);
    let value_type = xot.add_name_ns("value-type", office);
    let office_value = xot.add_name_ns("value", office);
    let boolean_value = xot.add_name_ns("boolean-value", office);
    xot.attributes_mut(cell).remove(office_value);
    xot.attributes_mut(cell).remove(boolean_value);
    let display = match value {
        ScalarValue::String(value) => {
            xot.attributes_mut(cell)
                .insert(value_type, "string".to_owned());
            value.clone()
        }
        ScalarValue::Number(value) => {
            let value = canonical_finite_number(value)?;
            xot.attributes_mut(cell)
                .insert(value_type, "float".to_owned());
            xot.attributes_mut(cell).insert(office_value, value.clone());
            value
        }
        ScalarValue::Boolean(value) => {
            xot.attributes_mut(cell)
                .insert(value_type, "boolean".to_owned());
            xot.attributes_mut(cell).insert(
                boolean_value,
                if *value { "true" } else { "false" }.to_owned(),
            );
            if *value { "TRUE" } else { "FALSE" }.to_owned()
        }
    };
    for child in xot.children(cell).collect::<Vec<_>>() {
        xot.remove(child)
            .map_err(|_| operation_error("XML_MUTATION_FAILED"))?;
    }
    let text_namespace = xot.add_namespace(TEXT_NAMESPACE);
    let paragraph_name = xot.add_name_ns("p", text_namespace);
    let paragraph = xot.new_element(paragraph_name);
    xot.append(cell, paragraph)
        .map_err(|_| operation_error("XML_MUTATION_FAILED"))?;
    append_plain_text(xot, paragraph, &display)
}

fn protected_semantic_hash(
    xot: &Xot,
    document: Node,
    protected: &HashMap<Node, ProtectedKind>,
) -> Result<String> {
    let mut digest = Sha256::new();
    hash_node(xot, document, protected, &mut digest)?;
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn hash_node(
    xot: &Xot,
    node: Node,
    protected: &HashMap<Node, ProtectedKind>,
    digest: &mut Sha256,
) -> Result<()> {
    match xot.value(node) {
        Value::Document => {
            feed(digest, "document");
            for child in xot.children(node) {
                hash_node(xot, child, protected, digest)?;
            }
        }
        Value::Element(element) => {
            feed(digest, "element");
            let (local, namespace) = xot.name_ns_str(element.name());
            feed(digest, namespace);
            feed(digest, local);
            let kind = protected.get(&node).copied();
            let mut attributes = xot
                .attributes(node)
                .iter()
                .filter_map(|(name, value)| {
                    let (local, namespace) = xot.name_ns_str(name);
                    let allowed_ods = kind == Some(ProtectedKind::OdsCell)
                        && namespace == OFFICE_NAMESPACE
                        && matches!(local, "value-type" | "value" | "boolean-value");
                    (!allowed_ods).then_some((namespace, local, value.as_str()))
                })
                .collect::<Vec<_>>();
            attributes.sort_unstable();
            for (namespace, local, value) in attributes {
                feed(digest, namespace);
                feed(digest, local);
                feed(digest, value);
            }
            match kind {
                Some(ProtectedKind::OdtBlock) => {
                    let bookmark = xot
                        .children(node)
                        .find(|child| is_element(xot, *child, TEXT_NAMESPACE, "bookmark"))
                        .ok_or_else(|| operation_error("OPERATION_PRESERVATION_FAILED"))?;
                    read_plain_text(xot, node, Some(bookmark))?;
                    hash_node(xot, bookmark, &HashMap::new(), digest)?;
                    feed(digest, "allowed-text-value");
                }
                Some(ProtectedKind::OdpParagraph) => {
                    read_plain_text(xot, node, None)?;
                    feed(digest, "allowed-text-value");
                }
                Some(ProtectedKind::OdsCell) => {
                    read_scalar_cell(xot, node)?;
                    feed(digest, "allowed-cell-value");
                }
                None => {
                    for child in xot.children(node) {
                        hash_node(xot, child, protected, digest)?;
                    }
                }
            }
        }
        Value::Text(text) => {
            feed(digest, "text");
            feed(digest, text.get());
        }
        Value::Comment(comment) => {
            feed(digest, "comment");
            feed(digest, comment.get());
        }
        Value::ProcessingInstruction(pi) => {
            feed(digest, "pi");
            feed(digest, xot.local_name_str(pi.target()));
            feed(digest, pi.data().unwrap_or_default());
        }
        Value::Attribute(_) | Value::Namespace(_) => {
            return Err(operation_error("OPERATION_PRESERVATION_FAILED"));
        }
    }
    Ok(())
}

fn feed(digest: &mut Sha256, value: &str) {
    digest.update(value.len().to_be_bytes());
    digest.update(value.as_bytes());
}

#[allow(clippy::too_many_arguments)]
fn report(
    index: usize,
    name: &str,
    operation_version: u64,
    matched_target: String,
    match_count: u64,
    changed_count: u64,
    current_value_sha256: String,
    replacement_value_sha256: String,
) -> OperationMutationReport {
    OperationMutationReport {
        index: index as u64,
        name: name.to_owned(),
        operation_version,
        matched_target,
        match_count,
        changed_count,
        changed_part: "content.xml".to_owned(),
        current_value_sha256,
        replacement_value_sha256,
        target_postcondition: false,
        preservation_postcondition: false,
    }
}

fn precondition(operation: &RepresentativeOperation) -> &OperationPrecondition {
    match operation {
        RepresentativeOperation::ReplaceTextBlock(value) => &value.precondition,
        RepresentativeOperation::SetCellRangeValues(value) => &value.precondition,
        RepresentativeOperation::ReplaceTextFrameText(value) => &value.precondition,
    }
}

fn replacement_hash(operation: &RepresentativeOperation) -> Result<String> {
    match operation {
        RepresentativeOperation::ReplaceTextBlock(value) => text_value_hash(&value.text),
        RepresentativeOperation::SetCellRangeValues(value) => scalar_matrix_hash(&value.values),
        RepresentativeOperation::ReplaceTextFrameText(value) => text_value_hash(&value.text),
    }
}

fn text_value_hash(text: &str) -> Result<String> {
    let encoded =
        serde_json::to_string(text).map_err(|_| operation_error("OPERATION_VALUE_INVALID"))?;
    Ok(sha256(format!("{{\"text\":{encoded}}}").as_bytes()))
}

fn scalar_matrix_hash(values: &[Vec<ScalarValue>]) -> Result<String> {
    let mut bytes = b"{\"values\":[".to_vec();
    for (row_index, row) in values.iter().enumerate() {
        if row_index != 0 {
            bytes.push(b',');
        }
        bytes.push(b'[');
        for (column_index, value) in row.iter().enumerate() {
            if column_index != 0 {
                bytes.push(b',');
            }
            match value {
                ScalarValue::String(value) => {
                    let value = serde_json::to_string(value)
                        .map_err(|_| operation_error("OPERATION_VALUE_INVALID"))?;
                    bytes.extend_from_slice(
                        format!("{{\"type\":\"string\",\"value\":{value}}}").as_bytes(),
                    );
                }
                ScalarValue::Number(value) => {
                    let value = canonical_finite_number(value)?;
                    bytes.extend_from_slice(
                        format!("{{\"type\":\"number\",\"value\":{value}}}").as_bytes(),
                    );
                }
                ScalarValue::Boolean(value) => {
                    bytes.extend_from_slice(
                        format!(
                            "{{\"type\":\"boolean\",\"value\":{}}}",
                            if *value { "true" } else { "false" }
                        )
                        .as_bytes(),
                    );
                }
            }
        }
        bytes.push(b']');
    }
    bytes.extend_from_slice(b"]}");
    Ok(sha256(&bytes))
}

fn validate_scalar_matrix(values: &[Vec<ScalarValue>]) -> Result<()> {
    for value in values.iter().flatten() {
        match value {
            ScalarValue::String(value) => validate_text(value)?,
            ScalarValue::Number(value) => {
                canonical_finite_number(value)?;
            }
            ScalarValue::Boolean(_) => {}
        }
    }
    Ok(())
}

/// Produces an RFC 8785 / ECMAScript number representation from the shortest
/// round-trippable finite IEEE-754 value.
///
/// The input is first parsed as `f64` to fix it within the I-JSON numeric domain;
/// `serde_json` supplies the shortest round-trip digits, and this function then chooses
/// decimal or exponential notation according to ECMAScript's `1e-6` and `1e21`
/// boundaries. Negative zero is rejected because its sign is semantically ambiguous.
pub fn canonical_finite_number(value: &str) -> Result<String> {
    let number = value
        .parse::<f64>()
        .map_err(|_| operation_error("OPERATION_NUMBER_INVALID"))?;
    if !number.is_finite() || (number == 0.0 && number.is_sign_negative()) {
        return Err(operation_error("OPERATION_NUMBER_INVALID"));
    }
    if number == 0.0 {
        return Ok("0".to_owned());
    }

    let shortest =
        serde_json::to_string(&number).map_err(|_| operation_error("OPERATION_NUMBER_INVALID"))?;
    let (negative, unsigned) = shortest
        .strip_prefix('-')
        .map_or((false, shortest.as_str()), |value| (true, value));
    let (mantissa, exponent) =
        unsigned
            .split_once(['e', 'E'])
            .map_or((unsigned, 0i32), |(mantissa, exponent)| {
                exponent
                    .parse::<i32>()
                    .map(|value| (mantissa, value))
                    .unwrap_or((mantissa, i32::MIN))
            });
    if exponent == i32::MIN {
        return Err(operation_error("OPERATION_NUMBER_INVALID"));
    }
    let fraction_digits = mantissa
        .split_once('.')
        .map_or(0i32, |(_, fraction)| fraction.len() as i32);
    let mut digits = mantissa
        .bytes()
        .filter(|byte| *byte != b'.')
        .collect::<Vec<_>>();
    let first_nonzero = digits
        .iter()
        .position(|byte| *byte != b'0')
        .ok_or_else(|| operation_error("OPERATION_NUMBER_INVALID"))?;
    digits.drain(..first_nonzero);
    let mut power = exponent - fraction_digits;
    while digits.last() == Some(&b'0') {
        digits.pop();
        power += 1;
    }
    let scientific_exponent = power + digits.len() as i32 - 1;
    let mut output = String::new();
    if negative {
        output.push('-');
    }
    if !(-6..21).contains(&scientific_exponent) {
        output.push(digits[0] as char);
        if digits.len() > 1 {
            output.push('.');
            output.extend(digits[1..].iter().map(|byte| *byte as char));
        }
        output.push('e');
        if scientific_exponent >= 0 {
            output.push('+');
        }
        output.push_str(&scientific_exponent.to_string());
        return Ok(output);
    }

    let decimal_position = digits.len() as i32 + power;
    if decimal_position <= 0 {
        output.push_str("0.");
        output.extend(std::iter::repeat_n('0', (-decimal_position) as usize));
        output.extend(digits.iter().map(|byte| *byte as char));
    } else if decimal_position >= digits.len() as i32 {
        output.extend(digits.iter().map(|byte| *byte as char));
        output.extend(std::iter::repeat_n(
            '0',
            (decimal_position - digits.len() as i32) as usize,
        ));
    } else {
        let split = decimal_position as usize;
        output.extend(digits[..split].iter().map(|byte| *byte as char));
        output.push('.');
        output.extend(digits[split..].iter().map(|byte| *byte as char));
    }
    Ok(output)
}

fn parse_a1(value: &str) -> Result<Rectangle> {
    let mut parts = value.split(':');
    let start = parse_a1_cell(parts.next().unwrap_or_default())?;
    let end = match parts.next() {
        Some(value) => parse_a1_cell(value)?,
        None => start,
    };
    if parts.next().is_some() || start.0 > end.0 || start.1 > end.1 {
        return Err(operation_error("OPERATION_RANGE_INVALID"));
    }
    let canonical = if start == end {
        a1_cell(start.0, start.1)
    } else {
        format!("{}:{}", a1_cell(start.0, start.1), a1_cell(end.0, end.1))
    };
    if canonical != value {
        return Err(operation_error("OPERATION_RANGE_INVALID"));
    }
    Ok(Rectangle {
        start_row: start.0,
        start_column: start.1,
        end_row: end.0,
        end_column: end.1,
    })
}

fn parse_a1_cell(value: &str) -> Result<(usize, usize)> {
    let split = value
        .find(|character: char| character.is_ascii_digit())
        .ok_or_else(|| operation_error("OPERATION_RANGE_INVALID"))?;
    let (column, row) = value.split_at(split);
    if column.is_empty()
        || row.is_empty()
        || !column.bytes().all(|byte| byte.is_ascii_uppercase())
        || !row.bytes().all(|byte| byte.is_ascii_digit())
        || row.starts_with('0')
    {
        return Err(operation_error("OPERATION_RANGE_INVALID"));
    }
    let mut column_number = 0usize;
    for byte in column.bytes() {
        column_number = column_number
            .checked_mul(26)
            .and_then(|value| value.checked_add((byte - b'A' + 1) as usize))
            .ok_or_else(|| operation_error("OPERATION_RANGE_INVALID"))?;
    }
    let row_number = row
        .parse::<usize>()
        .map_err(|_| operation_error("OPERATION_RANGE_INVALID"))?;
    if column_number == 0 || column_number > 16_384 || row_number == 0 || row_number > 1_048_576 {
        return Err(operation_error("OPERATION_RANGE_INVALID"));
    }
    Ok((row_number - 1, column_number - 1))
}

fn a1_cell(row: usize, column: usize) -> String {
    let mut value = column + 1;
    let mut letters = Vec::new();
    while value != 0 {
        value -= 1;
        letters.push((b'A' + (value % 26) as u8) as char);
        value /= 26;
    }
    letters.reverse();
    format!("{}{}", letters.into_iter().collect::<String>(), row + 1)
}

fn repeat_count(xot: &Xot, node: Node, local: &str) -> Result<usize> {
    match attribute(xot, node, TABLE_NAMESPACE, local) {
        None => Ok(1),
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| operation_error("TARGET_NOT_SIMPLE_CELL")),
    }
}

fn attribute<'a>(xot: &'a Xot, node: Node, namespace: &str, local: &str) -> Option<&'a str> {
    xot.attributes(node).iter().find_map(|(name, value)| {
        let (actual_local, actual_namespace) = xot.name_ns_str(name);
        (actual_local == local && actual_namespace == namespace).then_some(value.as_str())
    })
}

fn is_element(xot: &Xot, node: Node, namespace: &str, local: &str) -> bool {
    xot.element(node).is_some_and(|element| {
        let (actual_local, actual_namespace) = xot.name_ns_str(element.name());
        actual_local == local && actual_namespace == namespace
    })
}

fn validate_identifier(value: &str) -> Result<()> {
    if !(1..=128).contains(&value.chars().count())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(operation_error("OPERATION_TARGET_INVALID"));
    }
    Ok(())
}

fn validate_sheet_name(value: &str) -> Result<()> {
    if !(1..=128).contains(&value.chars().count()) || !value.chars().all(is_xml_character) {
        return Err(operation_error("OPERATION_TARGET_INVALID"));
    }
    Ok(())
}

fn validate_text(value: &str) -> Result<()> {
    validate_text_within(value, TEXT_MAX_SCALARS)
}

fn validate_text_within(value: &str, max_scalars: usize) -> Result<()> {
    if value.chars().count() > max_scalars || !value.chars().all(is_xml_character) {
        return Err(operation_error("OPERATION_ARGUMENT_INVALID"));
    }
    Ok(())
}

fn is_xml_character(character: char) -> bool {
    matches!(character, '\u{9}' | '\u{A}' | '\u{D}')
        || ('\u{20}'..='\u{D7FF}').contains(&character)
        || ('\u{E000}'..='\u{FFFD}').contains(&character)
        || ('\u{10000}'..='\u{10FFFF}').contains(&character)
}

fn require_family(actual: &str, expected: &str) -> Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(operation_error("OPERATION_FAMILY_MISMATCH"))
    }
}

fn target_count_error(count: usize) -> Result<ResolvedOperation> {
    Err(operation_error(if count == 0 {
        "TARGET_MISSING"
    } else {
        "TARGET_DUPLICATE"
    }))
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn operation_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code).part("content.xml"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use zip::ZipArchive;

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn content(path: &str) -> Vec<u8> {
        let file = fs::File::open(root().join(path)).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        let mut entry = archive.by_name("content.xml").unwrap();
        let mut output = Vec::new();
        entry.read_to_end(&mut output).unwrap();
        output
    }

    #[test]
    fn canonical_finite_number_fixes_notation_boundaries_and_rejects_negative_zero() {
        let cases = [
            ("333333333.33333329", "333333333.3333333"),
            ("1E30", "1e+30"),
            ("4.50", "4.5"),
            ("2e-3", "0.002"),
            ("1e-27", "1e-27"),
            ("1e-6", "0.000001"),
            ("1e-7", "1e-7"),
            ("1e20", "100000000000000000000"),
            ("1e21", "1e+21"),
            ("0.0", "0"),
        ];
        for (input, expected) in cases {
            assert_eq!(canonical_finite_number(input).unwrap(), expected, "{input}");
        }
        for input in ["-0", "-0.0", "NaN", "Infinity", "-Infinity"] {
            assert_eq!(
                canonical_finite_number(input).unwrap_err().to_string(),
                "OPERATION_NUMBER_INVALID",
                "{input}"
            );
        }
    }

    #[test]
    fn replace_text_block_writes_canonical_whitespace_encoding() {
        let before = "原始執行摘要";
        let operation = RepresentativeOperation::ReplaceTextBlock(TextBlockOperation {
            anchor: "section-summary".to_owned(),
            text: "更新  後\t摘要\n😀".to_owned(),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: text_value_hash(before).unwrap(),
            },
        });
        let result = mutate_representative_operations(
            &content("fixtures/operations/corpus/OPERATIONS-ODT-MIN.odt"),
            ODT_MIME,
            &[operation],
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(result.reports[0].changed_count, 1);
        assert!(result.reports[0].target_postcondition);
        assert!(String::from_utf8(result.bytes).unwrap().contains("<text:s"));
    }

    #[test]
    fn replace_text_frame_text_resolves_by_slide_and_frame_name() {
        let operation = RepresentativeOperation::ReplaceTextFrameText(PresentationTextOperation {
            slide_name: "summary-slide".to_owned(),
            frame_name: "summary-text".to_owned(),
            text: "更新後投影片".to_owned(),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: text_value_hash("原始投影片摘要").unwrap(),
            },
        });
        let result = mutate_representative_operations(
            &content("fixtures/operations/corpus/OPERATIONS-ODP-MIN.odp"),
            ODP_MIME,
            &[operation],
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(
            result.reports[0].matched_target,
            "slide:summary-slide/frame:summary-text"
        );
    }

    #[test]
    fn replace_text_frame_text_rejects_unsupported_frame_structures() {
        let source =
            String::from_utf8(content("fixtures/operations/corpus/OPERATIONS-ODP-MIN.odp"))
                .unwrap();
        let operation = RepresentativeOperation::ReplaceTextFrameText(PresentationTextOperation {
            slide_name: "summary-slide".to_owned(),
            frame_name: "summary-text".to_owned(),
            text: "不應套用".to_owned(),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: text_value_hash("原始投影片摘要").unwrap(),
            },
        });
        let target = "<draw:text-box><text:p>原始投影片摘要</text:p></draw:text-box>";
        let variants = [
            source.replacen(
                target,
                "<office:event-listeners/><draw:text-box><text:p>原始投影片摘要</text:p></draw:text-box>",
                1,
            ),
            source.replacen(
                target,
                "<draw:text-box><text:list><text:list-item><text:p>原始投影片摘要</text:p></text:list-item></text:list></draw:text-box>",
                1,
            ),
            source.replacen(
                target,
                "<draw:text-box><text:p>原始投影片摘要</text:p><text:p>第二段</text:p></draw:text-box>",
                1,
            ),
            source.replacen(
                "draw:name=\"summary-text\"",
                "draw:name=\"summary-text\" presentation:placeholder=\"true\"",
                1,
            ),
        ];
        for variant in variants {
            let error = mutate_representative_operations(
                variant.as_bytes(),
                ODP_MIME,
                std::slice::from_ref(&operation),
                &ExecutionControl::default(),
            )
            .unwrap_err();
            assert_eq!(error.diagnostic().code, "TARGET_NOT_SIMPLE_TEXT");
        }
    }

    fn odp_operation(text: String) -> RepresentativeOperation {
        RepresentativeOperation::ReplaceTextFrameText(PresentationTextOperation {
            slide_name: "summary-slide".to_owned(),
            frame_name: "summary-text".to_owned(),
            text,
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: text_value_hash("原始投影片摘要").unwrap(),
            },
        })
    }

    /// ODP's limit is 16,000; ODT is not subject to the EditEngine paragraph
    /// limit and stays at 100,000.
    #[test]
    fn text_length_limits_differ_between_odp_and_odt() {
        let source = content("fixtures/operations/corpus/OPERATIONS-ODP-MIN.odp");
        let accepted = mutate_representative_operations(
            &source,
            ODP_MIME,
            &[odp_operation("字".repeat(FRAME_TEXT_MAX_SCALARS))],
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(accepted.reports[0].changed_count, 1);

        let rejected = mutate_representative_operations(
            &source,
            ODP_MIME,
            &[odp_operation("字".repeat(FRAME_TEXT_MAX_SCALARS + 1))],
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(rejected.diagnostic().code, "OPERATION_ARGUMENT_INVALID");

        let odt = RepresentativeOperation::ReplaceTextBlock(TextBlockOperation {
            anchor: "section-summary".to_owned(),
            text: "字".repeat(TEXT_MAX_SCALARS),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: text_value_hash("原始執行摘要").unwrap(),
            },
        });
        assert!(
            mutate_representative_operations(
                &content("fixtures/operations/corpus/OPERATIONS-ODT-MIN.odt"),
                ODT_MIME,
                &[odt],
                &ExecutionControl::default(),
            )
            .is_ok()
        );
    }

    /// A frame that does not directly declare `auto-grow-height="false"` must fail closed.
    #[test]
    fn replace_text_frame_text_requires_auto_grow_height_disabled() {
        let source =
            String::from_utf8(content("fixtures/operations/corpus/OPERATIONS-ODP-MIN.odp"))
                .unwrap();
        let declaration = " draw:auto-grow-height=\"false\"";
        assert!(source.contains(declaration));
        let variants = [
            // Not declared at all: falls back to LibreOffice's built-in
            // default, and must be rejected.
            source.replacen(declaration, "", 1),
            // Explicitly declared as true.
            source.replacen(declaration, " draw:auto-grow-height=\"true\"", 1),
            // The target frame has no `draw:style-name` to resolve (gr1 has
            // two other non-target users, so the target frame's `draw:name`
            // must be used as the anchor rather than replacing the first
            // occurrence).
            source.replacen(
                "draw:name=\"summary-text\" draw:style-name=\"gr1\"",
                "draw:name=\"summary-text\"",
                1,
            ),
        ];
        for variant in variants {
            let error = mutate_representative_operations(
                variant.as_bytes(),
                ODP_MIME,
                &[odp_operation("不應套用".to_owned())],
                &ExecutionControl::default(),
            )
            .unwrap_err();
            assert_eq!(
                error.diagnostic().code,
                "TARGET_AUTO_GROW_HEIGHT_NOT_DISABLED"
            );
        }
    }

    /// The mutation report's `operationVersion` must match `version()`: the host
    /// compares the request and the normalized operation field by field, and any
    /// drift between the two is rejected with `HOST_OPERATION_RESULT_MISMATCH`.
    #[test]
    fn mutation_report_version_matches_registered_version() {
        let odp = mutate_representative_operations(
            &content("fixtures/operations/corpus/OPERATIONS-ODP-MIN.odp"),
            ODP_MIME,
            &[odp_operation("版本一致性".to_owned())],
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(odp.reports[0].operation_version, 4);

        let odt = mutate_representative_operations(
            &content("fixtures/operations/corpus/OPERATIONS-ODT-MIN.odt"),
            ODT_MIME,
            &[RepresentativeOperation::ReplaceTextBlock(
                TextBlockOperation {
                    anchor: "section-summary".to_owned(),
                    text: "版本一致性".to_owned(),
                    precondition: OperationPrecondition {
                        expected_matches: 1,
                        expected_value_sha256: text_value_hash("原始執行摘要").unwrap(),
                    },
                },
            )],
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(odt.reports[0].operation_version, 3);
    }

    #[test]
    fn registered_version_differs_per_operation_family() {
        assert_eq!(odp_operation("摘要".to_owned()).version(), 4);
        assert_eq!(
            RepresentativeOperation::ReplaceTextBlock(TextBlockOperation {
                anchor: "section-summary".to_owned(),
                text: "摘要".to_owned(),
                precondition: OperationPrecondition {
                    expected_matches: 1,
                    expected_value_sha256: text_value_hash("原始執行摘要").unwrap(),
                },
            })
            .version(),
            3
        );
    }

    #[test]
    fn set_cell_range_values_preserves_typed_matrix_and_untouched_cells() {
        let current = vec![
            vec![
                ScalarValue::String("甲".to_owned()),
                ScalarValue::Number("1.5".to_owned()),
            ],
            vec![
                ScalarValue::Boolean(true),
                ScalarValue::String("乙".to_owned()),
            ],
        ];
        let replacement = vec![
            vec![
                ScalarValue::String("新甲".to_owned()),
                ScalarValue::Number("2.5".to_owned()),
            ],
            vec![
                ScalarValue::Boolean(false),
                ScalarValue::String("新乙".to_owned()),
            ],
        ];
        let operation = RepresentativeOperation::SetCellRangeValues(CellRangeOperation {
            sheet_name: "資料".to_owned(),
            range: "A2:B3".to_owned(),
            values: replacement,
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: scalar_matrix_hash(&current).unwrap(),
            },
        });
        let result = mutate_representative_operations(
            &content("fixtures/operations/corpus/OPERATIONS-ODS-MIN.ods"),
            ODS_MIME,
            &[operation],
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(result.reports[0].changed_count, 4);
    }

    #[test]
    fn stale_precondition_in_second_operation_aborts_batch() {
        let first = RepresentativeOperation::ReplaceTextBlock(TextBlockOperation {
            anchor: "section-summary".to_owned(),
            text: "第一筆".to_owned(),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: text_value_hash("原始執行摘要").unwrap(),
            },
        });
        let second = RepresentativeOperation::ReplaceTextBlock(TextBlockOperation {
            anchor: "section-details".to_owned(),
            text: "第二筆".to_owned(),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: "0".repeat(64),
            },
        });
        let error = mutate_representative_operations(
            &content("fixtures/operations/corpus/OPERATIONS-ODT-MIN.odt"),
            ODT_MIME,
            &[first, second],
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.diagnostic().code, "TARGET_BEFORE_HASH_MISMATCH");
    }

    #[test]
    fn set_cell_range_values_supports_ten_thousand_cell_boundary() {
        let source = content("fixtures/operations/corpus/OPERATIONS-ODS-RANGE-LIMIT-10000.ods");
        let current = vec![vec![ScalarValue::String(String::new()); 10_000]];
        let replacement = vec![vec![ScalarValue::String("界".to_owned()); 10_000]];
        let operation = RepresentativeOperation::SetCellRangeValues(CellRangeOperation {
            sheet_name: "資料上限".to_owned(),
            range: "A1:NTP1".to_owned(),
            values: replacement,
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: scalar_matrix_hash(&current).unwrap(),
            },
        });
        let result = mutate_representative_operations(
            &source,
            ODS_MIME,
            &[operation],
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(result.reports[0].changed_count, 10_000);
        assert!(result.reports[0].preservation_postcondition);
    }

    #[test]
    fn unsupported_structure_and_non_canonical_range_fail_closed() {
        let styled = r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:p><text:bookmark text:name="section-summary"/><text:span>不可刪除</text:span></text:p></office:text></office:body></office:document-content>"#;
        let odt = RepresentativeOperation::ReplaceTextBlock(TextBlockOperation {
            anchor: "section-summary".to_owned(),
            text: "新值".to_owned(),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: text_value_hash("不可刪除").unwrap(),
            },
        });
        assert_eq!(
            mutate_representative_operations(
                styled.as_bytes(),
                ODT_MIME,
                &[odt],
                &ExecutionControl::default(),
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "TARGET_NOT_SIMPLE_TEXT"
        );

        let current = vec![
            vec![
                ScalarValue::String("甲".to_owned()),
                ScalarValue::Number("1.5".to_owned()),
            ],
            vec![
                ScalarValue::Boolean(true),
                ScalarValue::String("乙".to_owned()),
            ],
        ];
        let ods = RepresentativeOperation::SetCellRangeValues(CellRangeOperation {
            sheet_name: "資料".to_owned(),
            range: "a2:B3".to_owned(),
            values: current.clone(),
            precondition: OperationPrecondition {
                expected_matches: 1,
                expected_value_sha256: scalar_matrix_hash(&current).unwrap(),
            },
        });
        assert_eq!(
            mutate_representative_operations(
                &content("fixtures/operations/corpus/OPERATIONS-ODS-MIN.ods"),
                ODS_MIME,
                &[ods],
                &ExecutionControl::default(),
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "OPERATION_RANGE_INVALID"
        );
    }
}
