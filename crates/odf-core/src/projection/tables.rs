//! Read-only logical grids for the tables of a text document.
//!
//! Every `table:table` under `office:text`, nested ones included, becomes a
//! row-major grid in which each position is exactly one of: the anchor of a
//! cell (with its spans and text), a position covered by an earlier anchor's
//! span, or a position no cell element occupies. A reader can then answer
//! "what is at row r, column c" without replaying ODF's repeat and span
//! rules. Table, column and row sizes are the raw style values, resolved the
//! same way the projection resolves them (node style, then the
//! `style:parent-style-name` chain, then the family's `style:default-style`).
//!
//! This reader does not depend on the full projection succeeding: it shares
//! the projection's parsing, body lookup and style resolution, but none of
//! the projection's refusals that have nothing to do with tables.
//!
//! Every table's structure is validated before any table is returned, so a
//! structural conflict fails the whole document. Cells and text are only
//! materialized by [`TextTables::grid`], one table at a time, so a caller
//! paging through a large document holds one window of tables at a time.

use std::collections::HashMap;

use serde::Serialize;
use xot::{Node, Xot};

use super::{
    ChainStats, DRAW_NAMESPACE, OFFICE_NAMESPACE, StyleDb, StyleSegment, TABLE_NAMESPACE,
    TEXT_NAMESPACE, attribute, build_style_db, document_body, element_children, format_address,
    is_element, parse_part, projection_error, resolve_chain,
};
use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::ExecutionControl;

const SVG_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0";

/// The most grid positions (`rowCount × columnCount`) one table may have,
/// and the most logical columns it may declare.
pub const MAX_TABLE_GRID_POSITIONS: usize = 100_000;

/// A grid position, 1-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct GridPosition {
    pub row: usize,
    pub col: usize,
}

/// The table that encloses a nested table, and the position of the cell
/// element the nested table sits in. `row`/`col` are absent only when the
/// nested table is not inside a cell of the enclosing table's grid, which a
/// schema-valid document cannot express.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TableParent {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
}

/// One declared logical column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TableColumn {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rel_width: Option<String>,
}

/// One logical row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TableRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_height: Option<String>,
    /// The row sits inside `table:table-header-rows`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub header: bool,
}

/// The position of a `table:table-cell`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnchorCell {
    pub row: usize,
    pub col: usize,
    pub row_span: usize,
    pub col_span: usize,
    pub text: String,
    /// Addresses of the tables nested in this cell, in document order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<String>,
}

/// A position inside an anchor's span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoveredCell {
    pub row: usize,
    pub col: usize,
    pub covered_by: GridPosition,
    /// Text of a `table:covered-table-cell` at this position. A consumer
    /// renders covered cells as hidden, so this is reported rather than
    /// dropped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden_text: Option<String>,
}

/// A position that no cell element and no span occupies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MissingCell {
    pub row: usize,
    pub col: usize,
    /// Always `true`.
    pub missing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TableCell {
    Anchor(AnchorCell),
    Covered(CoveredCell),
    Missing(MissingCell),
}

/// One table as a logical grid. Optional values are omitted, never `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TableGrid {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<TableParent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rel_width: Option<String>,
    pub row_count: usize,
    pub column_count: usize,
    /// One entry per declared logical column; may be shorter than
    /// `column_count`.
    pub columns: Vec<TableColumn>,
    /// One entry per logical row.
    pub rows: Vec<TableRow>,
    /// Every position, row-major.
    pub cells: Vec<TableCell>,
}

struct ParentLink {
    table: usize,
    /// The nearest cell element between the nested table and its enclosing table.
    cell: Option<Node>,
    /// That cell element's first grid position in the enclosing table.
    position: Option<GridPosition>,
}

struct TableEntry {
    node: Node,
    address: String,
    parent: Option<ParentLink>,
    children: Vec<usize>,
}

/// The tables of one text document, structurally validated.
pub struct TextTables {
    xot: Xot,
    db: StyleDb,
    tables: Vec<TableEntry>,
}

fn conflict(kind: &str, address: &str, position: GridPosition) -> PackageError {
    PackageError::new(Diagnostic::error("TABLE_GRID_CONFLICT").detail(format!(
        "{kind}:{address}:{}:{}",
        position.row, position.col
    )))
}

/// `which` is `grid-positions`, `declared-columns` or `window-budget`.
fn exceeds(which: &str, address: &str) -> PackageError {
    PackageError::new(
        Diagnostic::error("TABLE_GRID_EXCEEDS_LIMIT").detail(format!("{which}:{address}")),
    )
}

/// A positive count attribute (`*-repeated`, `*-spanned`, `text:c`).
///
/// Absent, zero or non-numeric counts as 1, as the projection's repeat
/// reading does. A run of digits too large for `usize` saturates, so the size
/// limit rejects it instead of it silently becoming 1.
fn count(xot: &Xot, node: Node, namespace: &str, local: &str) -> usize {
    let Some(value) = attribute(xot, node, namespace, local) else {
        return 1;
    };
    let digits = value.strip_prefix('+').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return 1;
    }
    match digits.parse::<usize>() {
        Ok(0) => 1,
        Ok(value) => value,
        Err(_) => usize::MAX,
    }
}

fn table_count(xot: &Xot, node: Node, local: &str) -> usize {
    count(xot, node, TABLE_NAMESPACE, local)
}

struct RowElement {
    node: Node,
    header: bool,
    repeat: usize,
}

struct ColumnElement {
    node: Node,
    repeat: usize,
}

fn collect_rows(xot: &Xot, parent: Node, header: bool, rows: &mut Vec<RowElement>) {
    for child in element_children(xot, parent) {
        if is_element(xot, child, TABLE_NAMESPACE, "table-row") {
            rows.push(RowElement {
                node: child,
                header,
                repeat: table_count(xot, child, "number-rows-repeated"),
            });
        } else if is_element(xot, child, TABLE_NAMESPACE, "table-header-rows") {
            collect_rows(xot, child, true, rows);
        } else if ["table-rows", "table-row-group"]
            .into_iter()
            .any(|local| is_element(xot, child, TABLE_NAMESPACE, local))
        {
            collect_rows(xot, child, header, rows);
        }
    }
}

fn collect_columns(xot: &Xot, parent: Node, columns: &mut Vec<ColumnElement>) {
    for child in element_children(xot, parent) {
        if is_element(xot, child, TABLE_NAMESPACE, "table-column") {
            columns.push(ColumnElement {
                node: child,
                repeat: table_count(xot, child, "number-columns-repeated"),
            });
        } else if [
            "table-header-columns",
            "table-columns",
            "table-column-group",
        ]
        .into_iter()
        .any(|local| is_element(xot, child, TABLE_NAMESPACE, local))
        {
            collect_columns(xot, child, columns);
        }
    }
}

/// The cell elements of a row: `(element, is an anchor)`. Other children,
/// such as `text:soft-page-break`, are not cells.
fn row_cells(xot: &Xot, row: Node) -> impl Iterator<Item = (Node, bool)> + '_ {
    element_children(xot, row)
        .into_iter()
        .filter_map(move |child| {
            if is_element(xot, child, TABLE_NAMESPACE, "table-cell") {
                Some((child, true))
            } else if is_element(xot, child, TABLE_NAMESPACE, "covered-table-cell") {
                Some((child, false))
            } else {
                None
            }
        })
}

#[derive(Clone, Copy)]
enum Slot {
    Missing,
    Anchor {
        element: Node,
        row_span: usize,
        col_span: usize,
    },
    Covered {
        anchor: GridPosition,
        element: Option<Node>,
    },
}

struct Grid {
    row_count: usize,
    column_count: usize,
    columns: Vec<ColumnElement>,
    rows: Vec<RowElement>,
    /// Row-major, `row_count × column_count`.
    slots: Vec<Slot>,
    /// The first grid position of every cell element.
    positions: HashMap<Node, GridPosition>,
}

/// Lay one table out as a grid, failing on any structural conflict.
///
/// The row and column counts are computed with checked arithmetic, and the
/// size limit is applied, before anything proportional to a repeat count is
/// allocated.
fn build_grid(xot: &Xot, table: Node, address: &str, control: &ExecutionControl) -> Result<Grid> {
    let mut columns = Vec::new();
    collect_columns(xot, table, &mut columns);
    let declared = columns
        .iter()
        .try_fold(0usize, |sum, column| sum.checked_add(column.repeat))
        .filter(|declared| *declared <= MAX_TABLE_GRID_POSITIONS)
        .ok_or_else(|| exceeds("declared-columns", address))?;

    let mut rows = Vec::new();
    collect_rows(xot, table, false, &mut rows);
    let too_large = || exceeds("grid-positions", address);
    let mut row_count = 0usize;
    let mut column_count = declared;
    for row in &rows {
        control.check()?;
        row_count = row_count.checked_add(row.repeat).ok_or_else(too_large)?;
        let mut end = 0usize;
        for (cell, anchor) in row_cells(xot, row.node) {
            end = end
                .checked_add(table_count(xot, cell, "number-columns-repeated"))
                .ok_or_else(too_large)?;
            // The last repetition of an anchor starts at column `end` and
            // reaches `end - 1 + colSpan`.
            let extent = if anchor {
                (end - 1)
                    .checked_add(table_count(xot, cell, "number-columns-spanned"))
                    .ok_or_else(too_large)?
            } else {
                end
            };
            column_count = column_count.max(extent);
        }
    }
    // A table with rows but no cells still costs one entry per row.
    row_count
        .checked_mul(column_count.max(1))
        .filter(|positions| *positions <= MAX_TABLE_GRID_POSITIONS)
        .ok_or_else(too_large)?;

    let index = |position: GridPosition| (position.row - 1) * column_count + (position.col - 1);
    let mut slots = vec![Slot::Missing; row_count * column_count];
    let mut positions = HashMap::new();
    let mut row_number = 0usize;
    for row in &rows {
        for _ in 0..row.repeat {
            control.check()?;
            row_number += 1;
            let mut col = 0usize;
            for (cell, anchor) in row_cells(xot, row.node) {
                for _ in 0..table_count(xot, cell, "number-columns-repeated") {
                    col += 1;
                    let here = GridPosition {
                        row: row_number,
                        col,
                    };
                    positions.entry(cell).or_insert(here);
                    if !anchor {
                        match slots[index(here)] {
                            Slot::Covered {
                                anchor,
                                element: None,
                            } => {
                                slots[index(here)] = Slot::Covered {
                                    anchor,
                                    element: Some(cell),
                                };
                            }
                            _ => return Err(conflict("orphan-covered", address, here)),
                        }
                        continue;
                    }
                    if !matches!(slots[index(here)], Slot::Missing) {
                        return Err(conflict("cell-under-span", address, here));
                    }
                    let row_span = table_count(xot, cell, "number-rows-spanned");
                    let col_span = table_count(xot, cell, "number-columns-spanned");
                    let last_row = row_number
                        .checked_add(row_span - 1)
                        .filter(|last| *last <= row_count)
                        .ok_or_else(|| conflict("span-beyond-rows", address, here))?;
                    // The column extent above already covers `col + col_span - 1`.
                    let last_col = col + (col_span - 1);
                    for covered_row in row_number..=last_row {
                        for covered_col in col..=last_col {
                            let position = GridPosition {
                                row: covered_row,
                                col: covered_col,
                            };
                            if position == here {
                                continue;
                            }
                            if !matches!(slots[index(position)], Slot::Missing) {
                                return Err(conflict("span-overlap", address, here));
                            }
                            slots[index(position)] = Slot::Covered {
                                anchor: here,
                                element: None,
                            };
                        }
                    }
                    slots[index(here)] = Slot::Anchor {
                        element: cell,
                        row_span,
                        col_span,
                    };
                }
            }
        }
    }
    Ok(Grid {
        row_count,
        column_count,
        columns,
        rows,
        slots,
        positions,
    })
}

/// Tables in document pre-order (an outer table before the tables nested in
/// it), with their element paths from the body root.
fn collect_tables(
    xot: &Xot,
    parent: Node,
    path: &mut Vec<usize>,
    found: &mut Vec<(Node, Vec<usize>)>,
    control: &ExecutionControl,
) -> Result<()> {
    for (index, child) in element_children(xot, parent).into_iter().enumerate() {
        control.check()?;
        path.push(index);
        if is_element(xot, child, TABLE_NAMESPACE, "table") {
            found.push((child, path.clone()));
        }
        collect_tables(xot, child, path, found, control)?;
        path.pop();
    }
    Ok(())
}

/// Read and structurally validate every table of a text document.
///
/// Other document families fail with `PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED`;
/// a table address the element-path format cannot represent fails with
/// `PROJECTION_ADDRESS_UNREPRESENTABLE`; a structural conflict fails with
/// `TABLE_GRID_CONFLICT`; a table over [`MAX_TABLE_GRID_POSITIONS`] fails with
/// `TABLE_GRID_EXCEEDS_LIMIT`.
pub fn read_text_tables(
    content_xml: &[u8],
    styles_xml: &[u8],
    control: &ExecutionControl,
) -> Result<TextTables> {
    let (xot, content_document) = parse_part(content_xml, control)?;
    let (styles_xot, styles_document) = parse_part(styles_xml, control)?;
    control.check()?;
    let ("text", body_root) = document_body(&xot, content_document)? else {
        return Err(projection_error("PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED"));
    };
    let db = build_style_db(&xot, content_document, &styles_xot, styles_document);

    let mut found = Vec::new();
    collect_tables(&xot, body_root, &mut Vec::new(), &mut found, control)?;
    let index_of: HashMap<Node, usize> = found
        .iter()
        .enumerate()
        .map(|(index, (node, _))| (*node, index))
        .collect();
    let mut tables = found
        .into_iter()
        .map(|(node, path)| {
            Ok(TableEntry {
                node,
                address: format_address(&path)?,
                parent: None,
                children: Vec::new(),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    for nested in 0..tables.len() {
        let mut cell = None;
        let mut current = xot.parent(tables[nested].node);
        while let Some(node) = current
            && node != body_root
        {
            if let Some(&table) = index_of.get(&node) {
                tables[nested].parent = Some(ParentLink {
                    table,
                    cell,
                    position: None,
                });
                tables[table].children.push(nested);
                break;
            }
            if cell.is_none()
                && (is_element(&xot, node, TABLE_NAMESPACE, "table-cell")
                    || is_element(&xot, node, TABLE_NAMESPACE, "covered-table-cell"))
            {
                cell = Some(node);
            }
            current = xot.parent(node);
        }
    }

    for table in 0..tables.len() {
        let grid = build_grid(&xot, tables[table].node, &tables[table].address, control)?;
        for child in tables[table].children.clone() {
            if let Some(link) = tables[child].parent.as_mut() {
                link.position = link
                    .cell
                    .and_then(|cell| grid.positions.get(&cell).copied());
            }
        }
    }

    Ok(TextTables { xot, db, tables })
}

/// Bytes of cell text charged to one table, against the caller's budget.
///
/// A table's serialized form contains every charged byte, so running out
/// here means the table cannot fit the budget anyway; checking while
/// expanding `text:s` keeps a huge space count from being allocated.
struct TextBudget<'a> {
    used: usize,
    limit: usize,
    address: &'a str,
}

impl TextBudget<'_> {
    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.used = self
            .used
            .checked_add(bytes)
            .filter(|used| *used <= self.limit)
            .ok_or_else(|| exceeds("window-budget", self.address))?;
        Ok(())
    }
}

enum Piece<'a> {
    /// Character data.
    Data(&'a str),
    /// `text:s`, `text:tab` or `text:line-break`: a character and its count.
    Literal(char, usize),
}

/// Subtrees whose text is not the cell's visible text. A nested table has
/// its own entry.
fn skipped_subtree(namespace: &str, local: &str) -> bool {
    matches!(
        (namespace, local),
        (
            OFFICE_NAMESPACE,
            "annotation" | "annotation-end" | "binary-data"
        ) | (TEXT_NAMESPACE, "note-body" | "tracked-changes")
            | (SVG_NAMESPACE, "title" | "desc")
            | (DRAW_NAMESPACE, "object" | "object-ole" | "image")
            | (TABLE_NAMESPACE, "table")
    )
}

fn collect_paragraphs<'a>(
    xot: &'a Xot,
    node: Node,
    current: Option<usize>,
    paragraphs: &mut Vec<Vec<Piece<'a>>>,
    budget: &mut TextBudget<'_>,
) -> Result<()> {
    for child in xot.children(node) {
        if let Some(text) = xot.text_str(child) {
            if let Some(paragraph) = current {
                paragraphs[paragraph].push(Piece::Data(text));
            }
            continue;
        }
        let Some(element) = xot.element(child) else {
            continue;
        };
        let (local, namespace) = xot.name_ns_str(element.name());
        if skipped_subtree(namespace, local) {
            continue;
        }
        if namespace == TEXT_NAMESPACE && matches!(local, "p" | "h") {
            paragraphs.push(Vec::new());
            collect_paragraphs(xot, child, Some(paragraphs.len() - 1), paragraphs, budget)?;
            continue;
        }
        if namespace == TEXT_NAMESPACE
            && let Some(paragraph) = current
        {
            let literal = match local {
                "s" => Some((' ', count(xot, child, TEXT_NAMESPACE, "c"))),
                "tab" => Some(('\t', 1)),
                "line-break" => Some(('\n', 1)),
                _ => None,
            };
            if let Some((character, repeat)) = literal {
                budget.charge(repeat)?;
                paragraphs[paragraph].push(Piece::Literal(character, repeat));
                continue;
            }
        }
        collect_paragraphs(xot, child, current, paragraphs, budget)?;
    }
    Ok(())
}

/// ODF 1.2 Part 1 §6.1.2 white-space processing of one paragraph.
///
/// Tab, CR and LF in character data become spaces; over the concatenated
/// character data, leading and trailing spaces are removed and runs of spaces
/// collapse to one. `text:s`, `text:tab` and `text:line-break` are not
/// character data: they are inserted as written and take no part in the
/// collapsing.
fn paragraph_text(pieces: &[Piece<'_>]) -> String {
    let normalize = |character: char| {
        if matches!(character, '\t' | '\r' | '\n') {
            ' '
        } else {
            character
        }
    };
    let data: Vec<char> = pieces
        .iter()
        .filter_map(|piece| match piece {
            Piece::Data(text) => Some(*text),
            Piece::Literal(..) => None,
        })
        .flat_map(str::chars)
        .map(normalize)
        .collect();
    let first = data.iter().position(|character| *character != ' ');
    let last = data.iter().rposition(|character| *character != ' ');
    let mut text = String::new();
    let mut index = 0usize;
    for piece in pieces {
        match piece {
            Piece::Data(value) => {
                for character in value.chars().map(normalize) {
                    let keep = character != ' '
                        || matches!((first, last), (Some(first), Some(last))
                            if first < index && index < last && data[index - 1] != ' ');
                    if keep {
                        text.push(character);
                    }
                    index += 1;
                }
            }
            Piece::Literal(character, repeat) => {
                text.extend(std::iter::repeat_n(*character, *repeat));
            }
        }
    }
    text
}

/// A cell's text: its paragraphs (`text:p`, `text:h`, wherever they sit in
/// the cell) in document order, joined with `\n`.
fn cell_text(xot: &Xot, cell: Node, budget: &mut TextBudget<'_>) -> Result<String> {
    let before = budget.used;
    let mut paragraphs = Vec::new();
    collect_paragraphs(xot, cell, None, &mut paragraphs, budget)?;
    let text = paragraphs
        .iter()
        .map(|pieces| paragraph_text(pieces))
        .collect::<Vec<_>>()
        .join("\n");
    // Literal characters were charged while collecting; charge the rest.
    let literals = budget.used - before;
    budget.charge(text.len() - literals)?;
    Ok(text)
}

impl TextTables {
    /// The number of tables in the document.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tables.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    /// Table addresses in document order.
    pub fn addresses(&self) -> impl Iterator<Item = &str> {
        self.tables.iter().map(|table| table.address.as_str())
    }

    /// The first declared value of each key along the style chain of
    /// `style` in `family`.
    fn resolve<const N: usize>(
        &self,
        family: &str,
        style: Option<&str>,
        properties: &str,
        keys: [&str; N],
    ) -> Result<[Option<String>; N]> {
        let chain = resolve_chain(
            &self.db,
            family,
            &[StyleSegment {
                family,
                start: style,
            }],
            &mut ChainStats::default(),
        )?;
        Ok(keys.map(|key| {
            chain.iter().find_map(|level| {
                level
                    .properties
                    .iter()
                    .find(|(element, attribute, _)| element == properties && attribute == key)
                    .map(|(_, _, value)| value.clone())
            })
        }))
    }

    /// Materialize table `index` (document order).
    ///
    /// Fails with `TABLE_GRID_EXCEEDS_LIMIT` as soon as the table's cell text
    /// alone exceeds `byte_budget` bytes.
    pub fn grid(
        &self,
        index: usize,
        byte_budget: usize,
        control: &ExecutionControl,
    ) -> Result<TableGrid> {
        let xot = &self.xot;
        let entry = &self.tables[index];
        let grid = build_grid(xot, entry.node, &entry.address, control)?;
        let mut budget = TextBudget {
            used: 0,
            limit: byte_budget,
            address: &entry.address,
        };

        let table_style = attribute(xot, entry.node, TABLE_NAMESPACE, "style-name");
        let [width, rel_width] = self.resolve(
            "table",
            table_style,
            "style:table-properties",
            ["style:width", "style:rel-width"],
        )?;

        let mut columns = Vec::new();
        for column in &grid.columns {
            let style = attribute(xot, column.node, TABLE_NAMESPACE, "style-name");
            let [width, rel_width] = self.resolve(
                "table-column",
                style,
                "style:table-column-properties",
                ["style:column-width", "style:rel-column-width"],
            )?;
            columns.extend(std::iter::repeat_n(
                TableColumn { width, rel_width },
                column.repeat,
            ));
        }

        let mut rows = Vec::with_capacity(grid.row_count);
        for row in &grid.rows {
            control.check()?;
            let style = attribute(xot, row.node, TABLE_NAMESPACE, "style-name");
            let [height, min_height] = self.resolve(
                "table-row",
                style,
                "style:table-row-properties",
                ["style:row-height", "style:min-row-height"],
            )?;
            rows.extend(std::iter::repeat_n(
                TableRow {
                    height,
                    min_height,
                    header: row.header,
                },
                row.repeat,
            ));
        }

        let mut nested: HashMap<GridPosition, Vec<String>> = HashMap::new();
        for child in &entry.children {
            let child = &self.tables[*child];
            if let Some(ParentLink {
                cell: Some(cell),
                position: Some(position),
                ..
            }) = child.parent
                && is_element(xot, cell, TABLE_NAMESPACE, "table-cell")
            {
                nested
                    .entry(position)
                    .or_default()
                    .push(child.address.clone());
            }
        }

        let mut texts: HashMap<Node, String> = HashMap::new();
        let mut text_of = |element: Node, budget: &mut TextBudget<'_>| -> Result<String> {
            if let Some(text) = texts.get(&element) {
                budget.charge(text.len())?;
                return Ok(text.clone());
            }
            let text = cell_text(xot, element, budget)?;
            texts.insert(element, text.clone());
            Ok(text)
        };
        let mut cells = Vec::with_capacity(grid.slots.len());
        for (slot_index, slot) in grid.slots.iter().enumerate() {
            if slot_index % 1024 == 0 {
                control.check()?;
            }
            let row = slot_index / grid.column_count + 1;
            let col = slot_index % grid.column_count + 1;
            cells.push(match *slot {
                Slot::Missing => TableCell::Missing(MissingCell {
                    row,
                    col,
                    missing: true,
                }),
                Slot::Anchor {
                    element,
                    row_span,
                    col_span,
                } => TableCell::Anchor(AnchorCell {
                    row,
                    col,
                    row_span,
                    col_span,
                    text: text_of(element, &mut budget)?,
                    tables: nested
                        .remove(&GridPosition { row, col })
                        .unwrap_or_default(),
                }),
                Slot::Covered { anchor, element } => {
                    let hidden_text = match element {
                        Some(element) => Some(text_of(element, &mut budget)?),
                        None => None,
                    };
                    TableCell::Covered(CoveredCell {
                        row,
                        col,
                        covered_by: anchor,
                        hidden_text: hidden_text.filter(|text| !text.is_empty()),
                    })
                }
            });
        }

        Ok(TableGrid {
            address: entry.address.clone(),
            name: attribute(xot, entry.node, TABLE_NAMESPACE, "name").map(str::to_owned),
            parent: entry.parent.as_ref().map(|link| TableParent {
                address: self.tables[link.table].address.clone(),
                row: link.position.map(|position| position.row),
                col: link.position.map(|position| position.col),
            }),
            width,
            rel_width,
            row_count: grid.row_count,
            column_count: grid.column_count,
            columns,
            rows,
            cells,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projection::project_text_document;
    use serde_json::{Value, json};

    const NS: &str = concat!(
        r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
        r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
        r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
        r#" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0""#,
        r#" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0""#,
        r#" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0""#,
        r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
        r#" xmlns:dc="http://purl.org/dc/elements/1.1/""#,
    );

    fn control() -> ExecutionControl {
        ExecutionControl::new(std::time::Duration::from_secs(30))
    }

    fn content_with(automatic: &str, family: &str, body: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content{NS}><office:automatic-styles>{automatic}</office:automatic-styles><office:body><office:{family}>{body}</office:{family}></office:body></office:document-content>"#
        )
    }

    fn styles_with(common: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles{NS}><office:styles>{common}</office:styles></office:document-styles>"#
        )
    }

    fn read(body: &str) -> Result<TextTables> {
        read_text_tables(
            content_with("", "text", body).as_bytes(),
            styles_with("").as_bytes(),
            &control(),
        )
    }

    fn only_grid(body: &str) -> TableGrid {
        let tables = read(body).unwrap();
        assert_eq!(tables.len(), 1);
        tables.grid(0, usize::MAX, &control()).unwrap()
    }

    /// One line per position: `r,c A(rowSpan x colSpan)'text'`, `r,c C(r,c)`
    /// or `r,c M`.
    fn layout(grid: &TableGrid) -> Vec<String> {
        grid.cells
            .iter()
            .map(|cell| match cell {
                TableCell::Anchor(cell) => format!(
                    "{},{} A({}x{}){:?}",
                    cell.row, cell.col, cell.row_span, cell.col_span, cell.text
                ),
                TableCell::Covered(cell) => format!(
                    "{},{} C({},{})",
                    cell.row, cell.col, cell.covered_by.row, cell.covered_by.col
                ),
                TableCell::Missing(cell) => format!("{},{} M", cell.row, cell.col),
            })
            .collect()
    }

    fn error_of(result: Result<TextTables>) -> (String, Option<String>) {
        let error = result.err().expect("the document must be refused");
        let diagnostic = error.diagnostic();
        (diagnostic.code.clone(), diagnostic.detail.clone())
    }

    fn cell(text: &str) -> String {
        format!("<table:table-cell><text:p>{text}</text:p></table:table-cell>")
    }

    #[test]
    fn repeated_rows_and_columns_expand_into_logical_positions() {
        let grid = only_grid(concat!(
            r#"<table:table><table:table-column table:number-columns-repeated="3"/>"#,
            r#"<table:table-row table:number-rows-repeated="2">"#,
            r#"<table:table-cell table:number-columns-repeated="2"><text:p>x</text:p></table:table-cell>"#,
            r#"<table:table-cell><text:p>y</text:p></table:table-cell>"#,
            r#"</table:table-row></table:table>"#,
        ));
        assert_eq!((grid.row_count, grid.column_count), (2, 3));
        assert_eq!(grid.columns.len(), 3);
        assert_eq!(grid.rows.len(), 2);
        assert_eq!(
            layout(&grid),
            [
                r#"1,1 A(1x1)"x""#,
                r#"1,2 A(1x1)"x""#,
                r#"1,3 A(1x1)"y""#,
                r#"2,1 A(1x1)"x""#,
                r#"2,2 A(1x1)"x""#,
                r#"2,3 A(1x1)"y""#,
            ]
        );
    }

    #[test]
    fn a_column_span_covers_the_positions_to_its_right() {
        let grid = only_grid(&format!(
            concat!(
                "<table:table><table:table-row>",
                r#"<table:table-cell table:number-columns-spanned="2"><text:p>a</text:p></table:table-cell>"#,
                "<table:covered-table-cell/>{b}</table:table-row>",
                "<table:table-row>{c}{d}{e}</table:table-row></table:table>",
            ),
            b = cell("b"),
            c = cell("c"),
            d = cell("d"),
            e = cell("e"),
        ));
        assert_eq!(
            layout(&grid),
            [
                r#"1,1 A(1x2)"a""#,
                "1,2 C(1,1)",
                r#"1,3 A(1x1)"b""#,
                r#"2,1 A(1x1)"c""#,
                r#"2,2 A(1x1)"d""#,
                r#"2,3 A(1x1)"e""#,
            ]
        );
    }

    #[test]
    fn a_row_span_covers_the_positions_below() {
        let grid = only_grid(&format!(
            concat!(
                "<table:table><table:table-row>",
                r#"<table:table-cell table:number-rows-spanned="2"><text:p>a</text:p></table:table-cell>"#,
                "{b}</table:table-row>",
                "<table:table-row><table:covered-table-cell/>{c}</table:table-row></table:table>",
            ),
            b = cell("b"),
            c = cell("c"),
        ));
        assert_eq!(
            layout(&grid),
            [
                r#"1,1 A(2x1)"a""#,
                r#"1,2 A(1x1)"b""#,
                "2,1 C(1,1)",
                r#"2,2 A(1x1)"c""#,
            ]
        );
    }

    #[test]
    fn a_two_by_two_span_covers_three_positions() {
        let grid = only_grid(&format!(
            concat!(
                "<table:table><table:table-row>",
                r#"<table:table-cell table:number-rows-spanned="2" table:number-columns-spanned="2"><text:p>a</text:p></table:table-cell>"#,
                "<table:covered-table-cell/>{b}</table:table-row>",
                r#"<table:table-row><table:covered-table-cell table:number-columns-repeated="2"/>{c}</table:table-row>"#,
                "<table:table-row>{d}{e}{f}</table:table-row></table:table>",
            ),
            b = cell("b"),
            c = cell("c"),
            d = cell("d"),
            e = cell("e"),
            f = cell("f"),
        ));
        assert_eq!(
            layout(&grid),
            [
                r#"1,1 A(2x2)"a""#,
                "1,2 C(1,1)",
                r#"1,3 A(1x1)"b""#,
                "2,1 C(1,1)",
                "2,2 C(1,1)",
                r#"2,3 A(1x1)"c""#,
                r#"3,1 A(1x1)"d""#,
                r#"3,2 A(1x1)"e""#,
                r#"3,3 A(1x1)"f""#,
            ]
        );
    }

    #[test]
    fn a_short_row_leaves_missing_positions_and_a_span_may_outrun_its_row() {
        let grid = only_grid(&format!(
            concat!(
                "<table:table><table:table-row>{a}{b}{c}</table:table-row>",
                r#"<table:table-row>{d}</table:table-row>"#,
                r#"<table:table-row><table:table-cell table:number-columns-spanned="2"/></table:table-row>"#,
                "</table:table>",
            ),
            a = cell("a"),
            b = cell("b"),
            c = cell("c"),
            d = cell("d"),
        ));
        assert_eq!(grid.column_count, 3);
        assert_eq!(
            layout(&grid),
            [
                r#"1,1 A(1x1)"a""#,
                r#"1,2 A(1x1)"b""#,
                r#"1,3 A(1x1)"c""#,
                r#"2,1 A(1x1)"d""#,
                "2,2 M",
                "2,3 M",
                r#"3,1 A(1x2)"""#,
                "3,2 C(3,1)",
                "3,3 M",
            ]
        );
    }

    #[test]
    fn the_column_count_is_the_wider_of_declared_and_used_columns() {
        let declared_wider = only_grid(&format!(
            r#"<table:table><table:table-column table:number-columns-repeated="4"/><table:table-row>{a}</table:table-row></table:table>"#,
            a = cell("a"),
        ));
        assert_eq!(declared_wider.column_count, 4);
        assert_eq!(declared_wider.columns.len(), 4);
        let used_wider = only_grid(&format!(
            r#"<table:table><table:table-column/><table:table-row>{a}<table:table-cell table:number-columns-spanned="2"/></table:table-row></table:table>"#,
            a = cell("a"),
        ));
        assert_eq!(used_wider.column_count, 3);
        assert_eq!(used_wider.columns.len(), 1, "one entry per declared column");
    }

    #[test]
    fn header_rows_and_row_groups_contribute_rows_in_order() {
        let grid = only_grid(&format!(
            concat!(
                "<table:table>",
                "<table:table-header-rows><table:table-row>{h}</table:table-row></table:table-header-rows>",
                "<table:table-row-group><table:table-row>{g}</table:table-row></table:table-row-group>",
                "<table:table-rows><table:table-row>{r}</table:table-row></table:table-rows>",
                "<table:table-row>{s}<text:soft-page-break/></table:table-row>",
                "</table:table>",
            ),
            h = cell("h"),
            g = cell("g"),
            r = cell("r"),
            s = cell("s"),
        ));
        assert_eq!(
            grid.rows.iter().map(|row| row.header).collect::<Vec<_>>(),
            [true, false, false, false]
        );
        assert_eq!(
            layout(&grid),
            [
                r#"1,1 A(1x1)"h""#,
                r#"2,1 A(1x1)"g""#,
                r#"3,1 A(1x1)"r""#,
                r#"4,1 A(1x1)"s""#,
            ]
        );
    }

    #[test]
    fn nested_tables_follow_their_parent_and_point_back_to_its_cell() {
        let body = format!(
            concat!(
                r#"<text:p>intro</text:p><table:table table:name="outer">"#,
                r#"<table:table-column table:number-columns-repeated="2"/><table:table-row>{a}"#,
                "<table:table-cell><text:p>before</text:p>",
                r#"<table:table table:name="inner"><table:table-row>{inner}</table:table-row></table:table>"#,
                "<text:p>after</text:p></table:table-cell></table:table-row></table:table>",
                r#"<table:table table:name="last"><table:table-row>{z}</table:table-row></table:table>"#,
            ),
            a = cell("a"),
            inner = cell("inner"),
            z = cell("z"),
        );
        let tables = read(&body).unwrap();
        assert_eq!(
            tables.addresses().collect::<Vec<_>>(),
            ["1", "1/1/1/1", "2"]
        );
        let outer = tables.grid(0, usize::MAX, &control()).unwrap();
        assert!(outer.parent.is_none());
        let TableCell::Anchor(host) = &outer.cells[1] else {
            panic!("the nested table's cell is an anchor");
        };
        assert_eq!(host.text, "before\nafter", "nested table text stays out");
        assert_eq!(host.tables, ["1/1/1/1"]);
        let inner = tables.grid(1, usize::MAX, &control()).unwrap();
        assert_eq!(inner.name.as_deref(), Some("inner"));
        assert_eq!(
            inner.parent,
            Some(TableParent {
                address: "1".to_owned(),
                row: Some(1),
                col: Some(2),
            })
        );
        assert_eq!(layout(&inner), [r#"1,1 A(1x1)"inner""#]);
        assert!(
            tables
                .grid(2, usize::MAX, &control())
                .unwrap()
                .parent
                .is_none()
        );
    }

    #[test]
    fn a_table_nested_in_a_covered_cell_points_at_that_position_only() {
        let body = concat!(
            "<table:table><table:table-row>",
            r#"<table:table-cell table:number-columns-spanned="2"/>"#,
            "<table:covered-table-cell><table:table><table:table-row><table:table-cell/></table:table-row></table:table></table:covered-table-cell>",
            "</table:table-row></table:table>",
        );
        let tables = read(body).unwrap();
        let outer = tables.grid(0, usize::MAX, &control()).unwrap();
        assert!(matches!(&outer.cells[0], TableCell::Anchor(anchor) if anchor.tables.is_empty()));
        let inner = tables.grid(1, usize::MAX, &control()).unwrap();
        assert_eq!(
            inner.parent.map(|parent| (parent.row, parent.col)),
            Some((Some(1), Some(2)))
        );
    }

    #[test]
    fn sizes_resolve_through_parent_and_default_styles() {
        let common = concat!(
            r#"<style:default-style style:family="table-column"><style:table-column-properties style:column-width="2cm"/></style:default-style>"#,
            r#"<style:default-style style:family="table-row"><style:table-row-properties style:min-row-height="0.5cm"/></style:default-style>"#,
            r#"<style:style style:name="Base" style:family="table"><style:table-properties style:width="17cm" style:rel-width="80%"/></style:style>"#,
            r#"<style:style style:name="BaseRow" style:family="table-row"><style:table-row-properties style:row-height="0.9cm"/></style:style>"#,
        );
        let automatic = concat!(
            r#"<style:style style:name="T1" style:family="table" style:parent-style-name="Base"><style:table-properties style:width="16cm"/></style:style>"#,
            r#"<style:style style:name="C1" style:family="table-column"><style:table-column-properties style:column-width="3cm" style:rel-column-width="1418*"/></style:style>"#,
            r#"<style:style style:name="R1" style:family="table-row" style:parent-style-name="BaseRow"/>"#,
        );
        let body = format!(
            concat!(
                r#"<table:table table:name="表格1" table:style-name="T1">"#,
                r#"<table:table-column table:style-name="C1"/><table:table-column/>"#,
                r#"<table:table-row table:style-name="R1">{a}{b}</table:table-row>"#,
                "<table:table-row>{c}{d}</table:table-row></table:table>",
            ),
            a = cell("a"),
            b = cell("b"),
            c = cell("c"),
            d = cell("d"),
        );
        let tables = read_text_tables(
            content_with(automatic, "text", &body).as_bytes(),
            styles_with(common).as_bytes(),
            &control(),
        )
        .unwrap();
        let grid = tables.grid(0, usize::MAX, &control()).unwrap();
        assert_eq!(grid.name.as_deref(), Some("表格1"));
        assert_eq!(grid.width.as_deref(), Some("16cm"), "own value wins");
        assert_eq!(grid.rel_width.as_deref(), Some("80%"), "from the parent");
        assert_eq!(
            grid.columns,
            [
                TableColumn {
                    width: Some("3cm".to_owned()),
                    rel_width: Some("1418*".to_owned()),
                },
                TableColumn {
                    width: Some("2cm".to_owned()),
                    rel_width: None,
                },
            ]
        );
        assert_eq!(
            grid.rows,
            [
                TableRow {
                    height: Some("0.9cm".to_owned()),
                    min_height: Some("0.5cm".to_owned()),
                    header: false,
                },
                TableRow {
                    height: None,
                    min_height: Some("0.5cm".to_owned()),
                    header: false,
                },
            ]
        );
    }

    #[test]
    fn the_serialized_shape_omits_absent_keys_and_keeps_the_measured_names() {
        let body = format!(
            concat!(
                r#"<table:table table:name="T"><table:table-header-rows><table:table-row>"#,
                r#"<table:table-cell table:number-columns-spanned="2"><text:p>a</text:p></table:table-cell>"#,
                "<table:covered-table-cell/></table:table-row></table:table-header-rows>",
                "<table:table-row>{b}</table:table-row></table:table>",
            ),
            b = cell("b"),
        );
        let grid = only_grid(&body);
        assert_eq!(
            serde_json::to_value(&grid).unwrap(),
            json!({
                "address": "0",
                "name": "T",
                "rowCount": 2,
                "columnCount": 2,
                "columns": [],
                "rows": [{"header": true}, {}],
                "cells": [
                    {"row": 1, "col": 1, "rowSpan": 1, "colSpan": 2, "text": "a"},
                    {"row": 1, "col": 2, "coveredBy": {"row": 1, "col": 1}},
                    {"row": 2, "col": 1, "rowSpan": 1, "colSpan": 1, "text": "b"},
                    {"row": 2, "col": 2, "missing": true}
                ]
            })
        );
    }

    #[test]
    fn a_table_without_rows_is_empty_not_a_conflict() {
        let grid = only_grid(
            r#"<table:table><table:table-column table:number-columns-repeated="2"/></table:table>"#,
        );
        assert_eq!((grid.row_count, grid.column_count), (0, 2));
        assert_eq!(grid.columns.len(), 2);
        assert!(grid.rows.is_empty());
        assert!(grid.cells.is_empty());
    }

    #[test]
    fn a_covered_cell_with_text_reports_it_as_hidden_text() {
        let grid = only_grid(concat!(
            "<table:table><table:table-row>",
            r#"<table:table-cell table:number-columns-spanned="3"><text:p>a</text:p></table:table-cell>"#,
            "<table:covered-table-cell><text:p>ghost</text:p></table:covered-table-cell>",
            "<table:covered-table-cell><text:p/></table:covered-table-cell>",
            "</table:table-row></table:table>",
        ));
        let hidden: Vec<Option<&str>> = grid.cells[1..]
            .iter()
            .map(|cell| match cell {
                TableCell::Covered(cell) => cell.hidden_text.as_deref(),
                _ => panic!("expected a covered position"),
            })
            .collect();
        assert_eq!(hidden, [Some("ghost"), None]);
    }

    // ---- Cell text ----

    fn text(cell_content: &str) -> String {
        let grid = only_grid(&format!(
            "<table:table><table:table-row><table:table-cell>{cell_content}</table:table-cell></table:table-row></table:table>"
        ));
        match &grid.cells[0] {
            TableCell::Anchor(anchor) => anchor.text.clone(),
            _ => panic!("expected an anchor"),
        }
    }

    #[test]
    fn character_data_is_trimmed_and_space_runs_collapse() {
        assert_eq!(
            text("<text:p>  lead   and  runs  </text:p>"),
            "lead and runs"
        );
    }

    #[test]
    fn tab_cr_and_lf_in_character_data_are_spaces() {
        assert_eq!(text("<text:p>a&#9;b&#13;c&#10;d</text:p>"), "a b c d");
        assert_eq!(text("<text:p>a&#9; &#10;b</text:p>"), "a b");
    }

    #[test]
    fn a_space_element_does_not_collapse_with_character_data() {
        assert_eq!(
            text(r#"<text:p>a <text:s text:c="3"/>b</text:p>"#),
            "a    b"
        );
        assert_eq!(
            text(r#"<text:p>a<text:s text:c="3"/> b</text:p>"#),
            "a    b"
        );
        assert_eq!(text(r#"<text:p><text:s text:c="3"/>x </text:p>"#), "   x");
        assert_eq!(text("<text:p>a<text:s/>b</text:p>"), "a b");
    }

    #[test]
    fn tab_and_line_break_elements_are_kept() {
        assert_eq!(text("<text:p>a<text:tab/>b</text:p>"), "a\tb");
        // The two spaces around the break are adjacent in the character data,
        // so the second one collapses; the break itself is kept.
        assert_eq!(text("<text:p>a <text:line-break/> b</text:p>"), "a \nb");
    }

    #[test]
    fn paragraphs_join_with_newlines_and_empty_ones_count() {
        assert_eq!(
            text("<text:p>one</text:p><text:p/><text:h>two</text:h>"),
            "one\n\ntwo"
        );
    }

    #[test]
    fn spans_are_part_of_their_paragraph() {
        assert_eq!(
            text("<text:p>a<text:span> b </text:span>c</text:p>"),
            "a b c"
        );
    }

    #[test]
    fn notes_and_annotations_are_skipped() {
        assert_eq!(
            text(concat!(
                "<text:p>a<text:note><text:note-citation>1</text:note-citation>",
                "<text:note-body><text:p>note</text:p></text:note-body></text:note>b",
                "<office:annotation><dc:creator>x</dc:creator><text:p>comment</text:p></office:annotation>c</text:p>",
            )),
            "a1bc"
        );
    }

    #[test]
    fn paragraphs_in_lists_sections_and_text_boxes_are_found_in_document_order() {
        assert_eq!(
            text(concat!(
                "<text:list><text:list-item><text:p>li</text:p></text:list-item></text:list>",
                "<text:section><text:p>sec</text:p></text:section>",
                "<text:p>x<draw:frame><svg:title>t</svg:title><draw:text-box><text:p>box</text:p></draw:text-box></draw:frame>y</text:p>",
            )),
            "li\nsec\nxy\nbox"
        );
    }

    // ---- Conflicts and limits ----

    #[test]
    fn a_cell_under_a_span_is_a_conflict() {
        let body = format!(
            r#"<table:table><table:table-row><table:table-cell table:number-columns-spanned="2"/>{b}</table:table-row></table:table>"#,
            b = cell("b"),
        );
        assert_eq!(
            error_of(read(&body)),
            (
                "TABLE_GRID_CONFLICT".to_owned(),
                Some("cell-under-span:0:1:2".to_owned())
            )
        );
    }

    #[test]
    fn overlapping_spans_are_a_conflict() {
        let body = format!(
            concat!(
                r#"<table:table><table:table-row>{a}<table:table-cell table:number-rows-spanned="2"/></table:table-row>"#,
                r#"<table:table-row><table:table-cell table:number-columns-spanned="2"/></table:table-row></table:table>"#,
            ),
            a = cell("a"),
        );
        assert_eq!(
            error_of(read(&body)),
            (
                "TABLE_GRID_CONFLICT".to_owned(),
                Some("span-overlap:0:2:1".to_owned())
            )
        );
    }

    #[test]
    fn a_span_beyond_the_last_row_is_a_conflict() {
        let body = concat!(
            r#"<table:table><table:table-row><table:table-cell table:number-rows-spanned="3"/></table:table-row>"#,
            "<table:table-row><table:covered-table-cell/></table:table-row></table:table>",
        );
        assert_eq!(
            error_of(read(body)),
            (
                "TABLE_GRID_CONFLICT".to_owned(),
                Some("span-beyond-rows:0:1:1".to_owned())
            )
        );
    }

    #[test]
    fn a_covered_cell_outside_any_span_is_a_conflict() {
        let body = format!(
            r#"<table:table><table:table-row>{a}<table:covered-table-cell/></table:table-row></table:table>"#,
            a = cell("a"),
        );
        assert_eq!(
            error_of(read(&body)),
            (
                "TABLE_GRID_CONFLICT".to_owned(),
                Some("orphan-covered:0:1:2".to_owned())
            )
        );
    }

    #[test]
    fn a_conflict_in_a_nested_table_names_that_table() {
        let body = concat!(
            "<table:table><table:table-row><table:table-cell>",
            "<table:table><table:table-row><table:covered-table-cell/></table:table-row></table:table>",
            "</table:table-cell></table:table-row></table:table>",
        );
        assert_eq!(
            error_of(read(body)).1.as_deref(),
            Some("orphan-covered:0/0/0/0:1:1")
        );
    }

    #[test]
    fn the_position_limit_is_checked_before_anything_is_allocated() {
        let body = concat!(
            r#"<table:table><table:table-row table:number-rows-repeated="1000000000">"#,
            r#"<table:table-cell table:number-columns-repeated="1000000000"/></table:table-row></table:table>"#,
        );
        assert_eq!(
            error_of(read(body)),
            (
                "TABLE_GRID_EXCEEDS_LIMIT".to_owned(),
                Some("grid-positions:0".to_owned())
            )
        );
        let overflowing = concat!(
            r#"<table:table><table:table-row table:number-rows-repeated="99999999999999999999999">"#,
            "<table:table-cell/></table:table-row></table:table>",
        );
        assert_eq!(
            error_of(read(overflowing)).1.as_deref(),
            Some("grid-positions:0")
        );
        let rows_without_cells =
            r#"<table:table><table:table-row table:number-rows-repeated="100001"/></table:table>"#;
        assert_eq!(
            error_of(read(rows_without_cells)).1.as_deref(),
            Some("grid-positions:0")
        );
    }

    #[test]
    fn the_position_limit_is_inclusive() {
        let at_limit = concat!(
            r#"<table:table><table:table-row table:number-rows-repeated="1000">"#,
            r#"<table:table-cell table:number-columns-repeated="100"/></table:table-row></table:table>"#,
        );
        assert_eq!(read(at_limit).unwrap().len(), 1);
        let over = concat!(
            r#"<table:table><table:table-row table:number-rows-repeated="1000">"#,
            r#"<table:table-cell table:number-columns-repeated="100"/><table:table-cell/></table:table-row></table:table>"#,
        );
        assert_eq!(error_of(read(over)).1.as_deref(), Some("grid-positions:0"));
    }

    #[test]
    fn the_declared_column_limit_is_separate() {
        let body = r#"<table:table><table:table-column table:number-columns-repeated="100001"/></table:table>"#;
        assert_eq!(
            error_of(read(body)),
            (
                "TABLE_GRID_EXCEEDS_LIMIT".to_owned(),
                Some("declared-columns:0".to_owned())
            )
        );
    }

    #[test]
    fn cell_text_over_the_budget_fails_before_a_huge_space_run_is_built() {
        let body = concat!(
            "<table:table><table:table-row><table:table-cell>",
            r#"<text:p><text:s text:c="18446744073709551615"/></text:p>"#,
            "</table:table-cell></table:table-row></table:table>",
        );
        let tables = read(body).unwrap();
        let error = tables.grid(0, 3 * 1024 * 1024, &control()).unwrap_err();
        assert_eq!(error.diagnostic().code, "TABLE_GRID_EXCEEDS_LIMIT");
        assert_eq!(
            error.diagnostic().detail.as_deref(),
            Some("window-budget:0")
        );

        let small = read(&format!(
            "<table:table><table:table-row>{a}{b}</table:table-row></table:table>",
            a = cell("12345"),
            b = cell("67890"),
        ))
        .unwrap();
        assert!(small.grid(0, 10, &control()).is_ok());
        assert_eq!(
            small
                .grid(0, 9, &control())
                .unwrap_err()
                .diagnostic()
                .detail
                .as_deref(),
            Some("window-budget:0")
        );
    }

    #[test]
    fn repeated_cells_charge_their_text_once_per_position() {
        let tables = read(concat!(
            "<table:table><table:table-row>",
            r#"<table:table-cell table:number-columns-repeated="3"><text:p>abcd</text:p></table:table-cell>"#,
            "</table:table-row></table:table>",
        ))
        .unwrap();
        assert!(tables.grid(0, 12, &control()).is_ok());
        assert!(tables.grid(0, 11, &control()).is_err());
    }

    #[test]
    fn an_address_beyond_the_element_path_format_is_refused() {
        let body = format!(
            "{open}<table:table/>{close}",
            open = "<text:section>".repeat(16),
            close = "</text:section>".repeat(16),
        );
        assert_eq!(
            error_of(read(&body)).0,
            "PROJECTION_ADDRESS_UNREPRESENTABLE"
        );
        let body = format!(
            "{open}<table:table/>{close}",
            open = "<text:section>".repeat(15),
            close = "</text:section>".repeat(15),
        );
        assert_eq!(
            read(&body).unwrap().addresses().collect::<Vec<_>>(),
            ["0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0"]
        );
    }

    // ---- Relation to the projection ----

    #[test]
    fn a_document_the_projection_refuses_still_yields_its_tables() {
        let body = format!(
            concat!(
                r#"<table:table><table:table-column table:default-cell-style-name="Cell"/>"#,
                "<table:table-row>{a}</table:table-row></table:table>",
            ),
            a = cell("a"),
        );
        let content = content_with("", "text", &body);
        let styles = styles_with("");
        let refused =
            project_text_document(content.as_bytes(), styles.as_bytes(), &control()).unwrap_err();
        assert_eq!(
            refused.diagnostic().code,
            "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE"
        );
        let tables = read_text_tables(content.as_bytes(), styles.as_bytes(), &control()).unwrap();
        assert_eq!(
            layout(&tables.grid(0, usize::MAX, &control()).unwrap()),
            [r#"1,1 A(1x1)"a""#]
        );
    }

    #[test]
    fn only_text_documents_are_read() {
        for family in ["presentation", "spreadsheet", "drawing"] {
            let result = read_text_tables(
                content_with("", family, "").as_bytes(),
                styles_with("").as_bytes(),
                &control(),
            );
            assert_eq!(
                error_of(result).0,
                "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED",
                "{family}"
            );
        }
    }

    #[test]
    fn a_document_without_tables_has_none() {
        let tables = read("<text:p>no tables</text:p>").unwrap();
        assert!(tables.is_empty());
        let json: Value = serde_json::to_value(tables.addresses().collect::<Vec<_>>()).unwrap();
        assert_eq!(json, json!([]));
    }
}
